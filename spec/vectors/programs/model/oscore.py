# SPDX-License-Identifier: MIT OR Apache-2.0
"""The protection of messages with OSCORE: chapter 2, section 1."""

import math
from typing import NamedTuple, Optional

from model import aes_ccm, cbor, coap, hkdf
from model.refusals import Refused, Unreadable

AEAD = 10  # AES-CCM-16-64-128 in the registry of COSE
MOST_NUMBERS = 2**20
MOST_FAILURES = 2**14
MOST_IN_A_CIPHERTEXT = 4096
LONGEST_NODE_ID = aes_ccm.NONCE_SIZE - 6
LONGEST_ID_CONTEXT = 32
SHORTEST_ECHO, LONGEST_ECHO = 8, 40  # of an application. Those of a challenge are shorter

FOLLOW, STOP = b"", b"\x01"  # what the Observe option of a request can be
ALLOWED_OUTSIDE = {coap.URI_HOST, coap.URI_PORT, coap.PROXY_SCHEME}
NEVER_INSIDE = ALLOWED_OUTSIDE | {coap.OSCORE, coap.PROXY_URI}


class Stated(NamedTuple):
    """What an OSCORE option says (RFC 8613, section 6.1). None stands for what is not there."""

    number: Optional[int]
    id_context: Optional[bytes]
    sender: Optional[bytes]


def shortest(number):
    """The number of a message in the fewest bytes that hold it, and 0 in one."""
    return coap.integer(number) or b"\x00"


def write_stated(stated):
    number = b"" if stated.number is None else shortest(stated.number)
    flags, value = len(number), number
    if stated.id_context is not None:
        flags |= 0x10
        value += bytes([len(stated.id_context)]) + stated.id_context
    if stated.sender is not None:
        flags |= 0x08
        value += stated.sender
    return bytes([flags]) + value if flags else b""


def read_stated(value):
    if not value:
        return Stated(None, None, None)
    flags, rest, number, id_context = value[0], value[1:], None, None
    size = flags & 0x07
    if flags == 0 or flags & 0xE0 or size > 5 or len(rest) < size:
        raise Refused("malformed")
    if size:
        number, rest = int.from_bytes(rest[:size], "big"), rest[size:]
        if len(shortest(number)) != size:
            raise Refused("malformed")
    if flags & 0x10:
        if not rest or len(rest) < 1 + rest[0]:
            raise Refused("malformed")
        id_context, rest = rest[1 : 1 + rest[0]], rest[1 + rest[0] :]
    if flags & 0x08:
        return Stated(number, id_context, rest)
    if rest:
        raise Refused("malformed")
    return Stated(number, id_context, None)


class SentRequest:
    """A request that this node has sent, and which of the answers to it is the newest."""

    def __init__(self, number, follows):
        self.number, self.follows = number, follows
        self.newest = -1


class ReceivedRequest(NamedTuple):
    """A request that this node has received and has to answer or to challenge."""

    number: int
    follows: bool
    is_proven: bool


class Context:
    """What a node knows under one key."""

    def __init__(self, secret, salt, id_context, sender_id, recipient_id, stored):
        if (
            len(secret) < aes_ccm.KEY_SIZE
            or max(len(sender_id), len(recipient_id)) > LONGEST_NODE_ID
            or sender_id == recipient_id
            or len(id_context or b"") > LONGEST_ID_CONTEXT
            or stored > MOST_NUMBERS
        ):
            raise Refused("bad-parameter")
        self.sender_id, self.recipient_id, self.id_context = sender_id, recipient_id, id_context
        strong = hkdf.extract(salt, secret)
        self.sender_key = self._derive(strong, sender_id, "Key", aes_ccm.KEY_SIZE)
        self.recipient_key = self._derive(strong, recipient_id, "Key", aes_ccm.KEY_SIZE)
        self.common_iv = self._derive(strong, b"", "IV", aes_ccm.NONCE_SIZE)
        # Section 1.3: the number of the next message, the stored one with which this node has
        # started, the stored one now, and the highest one that somebody was told to store.
        self.next = self.start = self.stored = self.announced = stored
        # Section 1.4: the lowest number that the next request can have.
        self.lowest = 0
        # Section 1.5: from this number on a request is proven. None stands for no proof at all.
        self.proven_from = 0 if stored == 0 else None
        # The last value of a challenge that has come from the other node.
        self.echo = None
        self.failures = 0

    def _derive(self, strong, node_id, purpose, size):
        info = [node_id, self.id_context, AEAD, purpose, size]
        return hkdf.expand(strong, cbor.write(info), size)

    # Numbers (sections 1.3 and 1.7)

    def reserve(self, count):
        """The number that has to be stored so that this many more messages can go out."""
        if self.next >= MOST_NUMBERS:
            raise Refused("worn-out")
        end = min(self.next + max(count, 1), MOST_NUMBERS)
        self.announced = max(self.announced, self.stored, end)
        return self.announced

    def is_stored(self, number):
        self.stored = max(self.stored, min(number, MOST_NUMBERS))

    def need(self, count):
        """Refuses if there are not so many numbers left, under the key or in the storage."""
        if self.next + count > MOST_NUMBERS:
            raise Refused("worn-out")
        if self.next + count > self.stored:
            raise Refused("store-first")

    def _take_number(self):
        self.need(1)
        self.next += 1
        return self.next - 1

    def wear(self):
        """How much of what the key can bear is used up."""
        used = max(self.next / MOST_NUMBERS, self.failures / MOST_FAILURES)
        return "worn-out" if used >= 1 else "half-worn" if used >= 1 / 2 else "fresh"

    # What goes into the cipher

    def nonce(self, sender_id, number):
        """RFC 8613, section 5.2."""
        padded = sender_id.rjust(LONGEST_NODE_ID, b"\x00") + number.to_bytes(5, "big")
        return bytes(a ^ b for a, b in zip(bytes([len(sender_id)]) + padded, self.common_iv))

    def associated_data(self, asker_id, number):
        """RFC 8613, section 5.4. An answer has the asker and the number of its request here."""
        external = cbor.write([1, [AEAD], asker_id, shortest(number), b""])
        return cbor.write(["Encrypt0", b"", external])

    def _open(self, nonce, associated, ciphertext):
        try:
            return aes_ccm.unseal(self.recipient_key, nonce, associated, ciphertext)
        except Refused:
            self.failures += 1
            raise

    # Protecting. The checks are those of the second table in section 1.8

    def protect_request(self, content, outside=()):
        """The protected request, and what the node has to remember of it."""
        observe, echo = content.values(coap.OBSERVE), self._echo_in(content)
        if (
            not coap.is_request(content.code)
            or any(number in NEVER_INSIDE for number, _ in content.options)
            or any(number not in ALLOWED_OUTSIDE for number, _ in outside)
            or observe not in ([], [FOLLOW], [STOP])
            or (echo is not None and len(echo) < SHORTEST_ECHO and echo != self.echo)
        ):
            raise Refused("bad-content")
        plaintext = self._plaintext(content)
        if self.failures >= MOST_FAILURES:
            raise Refused("worn-out")
        number = self._take_number()
        nonce = self.nonce(self.sender_id, number)
        associated = self.associated_data(self.sender_id, number)
        ciphertext = aes_ccm.seal(self.sender_key, nonce, associated, plaintext)
        stated = Stated(number, self.id_context, self.sender_id)
        options = [*outside, *((coap.OBSERVE, value) for value in observe)]
        options.append((coap.OSCORE, write_stated(stated)))
        code = coap.FETCH if observe else coap.POST
        message = coap.Message(code, tuple(sorted(options)), ciphertext)
        return message, SentRequest(number, observe == [FOLLOW])

    def protect_answer(self, request, content):
        observe, echo = content.values(coap.OBSERVE), self._echo_in(content)
        if (
            not coap.is_answer(content.code)
            or any(number in NEVER_INSIDE for number, _ in content.options)
            or observe not in (([], [b""]) if request.follows else ([],))
            or (echo is not None and len(echo) < SHORTEST_ECHO)
        ):
            raise Refused("bad-content")
        return self._answer(request, content)

    def challenge(self, request):
        """The answer to a request that is not proven (section 1.5)."""
        echo = (coap.ECHO, coap.integer(self.start))
        return self._answer(request, coap.Message(coap.UNAUTHORIZED, (echo,)))

    def _answer(self, request, content):
        plaintext = self._plaintext(content)
        number = self._take_number()
        nonce = self.nonce(self.sender_id, number)
        associated = self.associated_data(self.recipient_id, request.number)
        ciphertext = aes_ccm.seal(self.sender_key, nonce, associated, plaintext)
        protection = (coap.OSCORE, write_stated(Stated(number, None, None)))
        if not content.values(coap.OBSERVE):
            return coap.Message(coap.CHANGED, (protection,), ciphertext)
        observe = (coap.OBSERVE, coap.integer(number % 2**24))
        return coap.Message(coap.CONTENT, (observe, protection), ciphertext)

    @staticmethod
    def _echo_in(content):
        """The Echo option of a message. There can be one, and it has a largest size."""
        values = content.values(coap.ECHO)
        if len(values) > 1 or any(len(value) > LONGEST_ECHO for value in values):
            raise Refused("bad-content")
        return values[0] if values else None

    @staticmethod
    def _plaintext(content):
        plaintext = coap.write_message(content)
        if len(plaintext) + aes_ccm.TAG_SIZE > MOST_IN_A_CIPHERTEXT:
            raise Refused("too-long")
        return plaintext

    # Accepting. The numbers are those of the first table in section 1.8

    def look_at(self, message, is_request):
        """What the message states, if it passes the checks that need no key."""
        values = message.values(coap.OSCORE)
        if not values:
            raise Refused("not-protected")  # 1
        if len(values) > 1:
            raise Refused("malformed")  # 2
        stated = read_stated(values[0])
        if is_request and (stated.number is None or stated.sender is None):
            raise Refused("malformed")  # 2
        if len(message.payload) <= aes_ccm.TAG_SIZE:
            raise Refused("malformed")  # 2
        if stated.sender not in (None, self.recipient_id):
            raise Refused("unknown-context")  # 3
        if stated.id_context not in (None, self.id_context):
            raise Refused("unknown-context")  # 3
        return stated

    def verify_request(self, message):
        """The content, or None if the request is not proven, and what has to be answered."""
        stated = self.look_at(message, is_request=True)
        if len(message.payload) > MOST_IN_A_CIPHERTEXT:
            raise Refused("too-long")  # 4
        if stated.number < self.lowest:
            raise Refused("not-new")  # 5
        if self.failures >= MOST_FAILURES:
            raise Refused("worn-out")  # 6
        self.need(1)  # 6 and 7: a number for the answer. So one was stored since the start, too
        nonce = self.nonce(self.recipient_id, stated.number)
        associated = self.associated_data(self.recipient_id, stated.number)
        plaintext = self._open(nonce, associated, message.payload)  # 8
        self.lowest = stated.number + 1
        content = self._content(plaintext, coap.is_request)  # 9
        is_proven = self.proven_from is not None and stated.number >= self.proven_from
        if content.first(coap.ECHO) == coap.integer(self.start) and not is_proven:
            self.proven_from, is_proven = stated.number, True
        request = ReceivedRequest(stated.number, asks_to_follow(content), is_proven)
        return content if is_proven else None, request  # 10

    def verify_answer(self, request, message):
        """The content of an answer to a request that this node has sent."""
        stated = self.look_at(message, is_request=False)
        if len(message.payload) > MOST_IN_A_CIPHERTEXT:
            raise Refused("too-long")  # 4
        age = 0 if stated.number is None else stated.number + 1
        if age <= request.newest:
            raise Refused("not-new")  # 5
        if self.failures >= MOST_FAILURES:
            raise Refused("worn-out")  # 6
        # 7 always holds here. The request has gone out since the start, because a node that is
        # started again has forgotten the ones before (section 1.6).
        if stated.number is None:
            nonce = self.nonce(self.sender_id, request.number)
        else:
            nonce = self.nonce(self.recipient_id, stated.number)
        associated = self.associated_data(self.sender_id, request.number)
        plaintext = self._open(nonce, associated, message.payload)  # 8
        content = self._content(plaintext, coap.is_answer)  # 9
        is_notification = bool(content.values(coap.OBSERVE))
        if is_notification and not request.follows:
            raise Refused("bad-content")  # 9
        request.newest = age if is_notification else math.inf
        if is_challenge_value(content.first(coap.ECHO)):
            self.echo = content.first(coap.ECHO)
        if stated.number is not None:
            # The other node has protected this after it had got something from this start.
            first = stated.number + 1
            self.proven_from = first if self.proven_from is None else min(self.proven_from, first)
        return content

    @staticmethod
    def _content(plaintext, is_expected):
        try:
            content = coap.read_message(plaintext)
        except Unreadable:
            raise Refused("bad-content") from None
        if not is_expected(content.code) or content.values(coap.OSCORE):
            raise Refused("bad-content")
        return content


def asks_to_follow(content):
    """Whether the Observe option of a request is the integer 0 (section 1.6)."""
    value = content.first(coap.OBSERVE)
    return value is not None and len(value) <= 3 and int.from_bytes(value, "big") == 0


def is_challenge_value(echo):
    """Whether this is so short that no application may have chosen it (section 1.5)."""
    return echo is not None and 1 <= len(echo) < SHORTEST_ECHO
