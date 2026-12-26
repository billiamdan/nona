# SPDX-License-Identifier: MIT OR Apache-2.0
"""Makes 02-handshake.txt: a node and its Head around a handshake, chapter 2, section 3.

In the stories datagrams are in hexadecimal, as they stand in the file. The Head is at the address
0a, the node at 0b, and a stranger at 0c. Every verb below carries out one line, or a few that
belong together. The result that it states has to be that of the model.

A comment in front of a story says which words of the chapter it tests, and in which section.
"""

import functools
from typing import NamedTuple

from cases.chance import Chance
from cases.crafted import altered, damaged
from cases.vector_file import VectorFile, flipped, from_hex, in_hex, or_none
from model import cbor, coap, edhoc, handshake, p256, transport
from model.coap import (
    ACKNOWLEDGEMENT,
    BAD_REQUEST,
    CHANGED,
    CONFIRMABLE,
    GET,
    NOT_CONFIRMABLE,
    NOT_FOUND,
    OSCORE,
    POST,
    PUT,
    RESET,
    URI_PATH,
)
from model.handshake import FORMAT_OF_ANSWER, FORMAT_OF_REQUEST, IT_BEGINS, PATH
from model.refusals import Refused, Unreadable

FILE = VectorFile("""
Test vectors for the handshake between a node and its Head, with datagrams, times and
stored keys: chapter 2 of the specification, section 3. README.md in this folder explains
the notation. The cases form stories.

In the stories the address of the Head is 0a, that of the node 0b, and 0c is a stranger.
Times are in milliseconds. All secrets here are published on purpose and must never be used.

The last line gives the number of cases.
""")


class Nodes:
    """Carries out the lines of a story, in the notation of README.md."""

    def __init__(self):
        self.clear()

    def clear(self):
        self.nodes = {}

    def answer(self, line):
        command, name, *words = line.split(" ")
        try:
            if command == "node":
                self.nodes[name] = node_of(words)
                return "ok"
            if command == "head":
                self.nodes[name] = handshake.Head(int(words[0]))
                return "ok"
            result = self.carry_out(self.nodes[name], command, words)
        except Refused as refusal:
            return f"refused {refusal}"
        except Unreadable as reason:
            return f"unreadable {reason}"
        return "ok" if result is None else " ".join(map(shown_word, result))

    @staticmethod
    def carry_out(node, command, words):
        if command == "node-poll":
            time, random, *words = words
            return node.poll(int(time), int(random), health_of(words))
        if command == "node-begin":
            name, key, own_id, random = map(from_hex, words)
            return node.begin(handshake.SharedKey(name, key), own_id, random)
        if command == "node-receive":
            time, *data = words
            return node.receive(int(time), *map(from_hex, data))
        if command == "node-stored":
            time, has_worked = words
            return node.stored(int(time), YES_OR_NO[has_worked])
        if command == "node-asked":
            return node.wish()
        if command == "node-address":
            return node.set_address(or_none(words[0]))
        if command == "node-may-ask":
            return ("yes" if node.may_ask() else "no",)
        if command == "head-add":
            return node.add(*known_node_of(words))
        if command == "head-address":
            number, address = words
            return node.set_address(int(number), or_none(address))
        if command == "head-remove":
            return node.remove(int(words[0]))
        if command == "head-receive":
            time, *data = words
            return node.receive(int(time), *map(from_hex, data))
        if command == "head-stored":
            *numbers, has_worked = words
            return node.stored(*map(int, numbers), YES_OR_NO[has_worked])
        if command == "head-health":
            time, number, *words = words
            return node.health(int(time), int(number), health_of(words))
        if command == "head-poll":
            return node.poll(int(words[0]))
        raise ValueError(command)


class Witness:
    """Looks at every line and its result, and checks what no story states by itself.

    The ID in the SESSION of a node is the one that it has chosen in the handshake, and the next
    handshake must not use it (section 3.4). Nothing at a node depends on that word, so nobody else
    would notice a wrong one.

    The header and the options of every datagram follow from the lines before. They stand here in
    hexadecimal, so that they do not come from the model.
    """

    PATH = "bb2e77656c6c2d6b6e6f776e056564686f63"  # Uri-Path: .well-known and edhoc
    REQUEST = PATH + "1141ff"  # and Content-Format 65, and the marker in front of the payload
    ANSWER = "c140ff"  # Content-Format 64
    REFUSED, OTHER_SUITE = "016772656675736564", "0202"  # the payloads of section 3.11

    def __init__(self):
        self.clear()

    def clear(self):
        # Of each node: the IDs of the present session and of the one that is not stored yet, the ID
        # and the random bytes of its handshake, how many answers it has accepted in that, and
        # the confirmable messages that have come.
        self.present_ids, self.next_ids, self.own_ids, self.random = {}, {}, {}, {}
        self.accepted, self.to_acknowledge = {}, {}
        # Of each Head: the requests that have come, and how many calls have gone out.
        self.requests, self.calls = {}, {}

    def look_at(self, line, result):
        command, name, *words = line.split(" ")
        is_sent = result.startswith("send ")
        if command == "node":
            self.present_ids[name] = self.next_ids[name] = None
            self.to_acknowledge[name] = set()
        elif command == "head":
            self.requests[name], self.calls[name] = set(), 0
        elif command == "node-begin" and result == "ok":
            own_id, random = words[2:]
            assert own_id != self.present_ids[name], "the present session has this ID"
            self.own_ids[name], self.random[name], self.accepted[name] = own_id, random, 0
        elif command == "node-receive":
            self.node_receives(name, *words[1:], result)
        elif command == "node-stored" and YES_OR_NO[words[1]]:
            self.present_ids[name] = self.next_ids[name]
        elif command == "node-poll":
            self.look_at_session(name, words[2])
            if is_sent:
                self.node_sends(name, *result.split(" ")[1:])
        elif command == "head-receive":
            _, address, data, _ = words
            self.requests[name].add((address, header_of(data)))
        elif command == "head-poll" and is_sent:
            self.head_sends(name, *result.split(" ")[1:])

    def look_at_session(self, name, own_id):
        if own_id == "none":
            self.present_ids[name] = None
        else:
            present_id = self.present_ids[name] or own_id
            assert own_id == present_id, f"the ID of this session is {present_id}"
            self.present_ids[name] = own_id

    def node_receives(self, name, address, data, result):
        if result.startswith("finished "):
            self.next_ids[name] = result.split(" ")[6]
        if data.startswith("4"):
            self.to_acknowledge[name].add((address, data[4:8]))
        if data[2:4] == "44" and result == "nothing":
            self.accepted[name] += 1

    def node_sends(self, name, address, data):
        if data.startswith("6000"):
            assert (address, data[4:]) in self.to_acknowledge[name]
            return
        random, count = self.random[name], self.accepted[name]
        token, message_id = random[64 + 8 * count :][:8], random[80 + 4 * count :][:4]
        front = f"4402{message_id}{token}{self.REQUEST}"
        if count == 0:  # message 1: that it begins, the method, the suite, a public key and the ID
            own_id = self.own_ids[name]
            size = "" if len(own_id) == 2 else f"{0x40 + len(own_id) // 2:02x}"
            front += "f5 04 02 5820".replace(" ", "")
            assert data[len(front) + 64 :] == size + own_id
        assert data.startswith(front), f"it begins with {front}"

    def head_sends(self, name, address, data):
        if data.startswith("5"):  # the last call, for another address, or the next one
            last, following = (f"5002{self.calls[name] + n:04x}{self.PATH}" for n in (-1, 0))
            assert data in (last, following)
            self.calls[name] += data == following
            return
        header = header_of(data)
        assert data[0] == "6" and (address, header) in self.requests[name]
        code, content = data[2:4], data[4 + len(header) :]
        front, payload = content[: len(self.ANSWER)], content[len(self.ANSWER) :]
        size = len(payload) // 2  # message 2 has 37 bytes, and message 4 has 9
        is_message = code == "44" and (size, payload[:2]) in ((37, "58"), (9, "48"))
        is_error = code == "80" and payload in (self.REFUSED, self.OTHER_SUITE)
        assert front == self.ANSWER and (is_message or is_error)


def header_of(data):
    """The message ID and the token of a datagram, if it has both."""
    return data[4 : 8 + 2 * int(data[1], 16)]


YES_OR_NO = {"yes": True, "no": False}


def node_of(words):
    given, seen, other, own_credential, head_credential, *times = words
    addresses = map(or_none, (given, seen, other))
    credentials = from_hex(own_credential), from_hex(head_credential)
    return handshake.Node(*addresses, credentials, *map(int, times))


def known_node_of(words):
    """A node as the Head learns of it, with one shared key or with two."""
    number, given, seen, other, node_credential, own_credential, *keys = words
    addresses = map(or_none, (given, seen, other))
    credentials = from_hex(node_credential), from_hex(own_credential)
    pairs = zip(map(from_hex, keys[::2]), map(from_hex, keys[1::2]))
    return int(number), *addresses, credentials, [handshake.SharedKey(*pair) for pair in pairs]


def health_of(words):
    if words == ["none"]:
        return None
    own_id, accepted, given_up, wear, business, seen, other = words
    counts = int(accepted), int(given_up)
    addresses = or_none(seen), or_none(other)
    return handshake.Health(from_hex(own_id), *counts, wear, business, *addresses)


def shown_word(word):
    return in_hex(word) if isinstance(word, bytes) else str(word)


NODES, WITNESS = Nodes(), Witness()
RANDOM = Chance()


def random_of_node():
    """A private key, two tokens and two message IDs."""
    return (RANDOM.private_key() + RANDOM.randbytes(12)).hex()


def random_of_head(ids=None):
    """A private key, and four IDs from which the Head takes one."""
    return RANDOM.private_key().hex() + (ids or RANDOM.randbytes(8).hex())


# For a datagram that a Head refuses before it needs any random bytes
NOT_USED = "a46d55b98b57539ca9a8561b5827cabada66680da93e85e4af2aeb99b3522c053c418ecd5eaa0909"


def credential(name):
    return cbor.write({2: name, 8: {1: {1: 4, 2: bytes.fromhex(NAME)}}}).hex()


NAME, KEY = "0731", bytes(range(32)).hex()
FIRST_KEY = f"{NAME} {KEY}"  # the shared key with which the stories begin
SENSOR, LAMP, HEAD = map(credential, ("sensor", "lamp", "head"))  # the node is the sensor


# One line of the file each


def do(line, stated):
    result = FILE.case(line, NODES.answer(line), stated)
    WITNESS.look_at(line, result)
    return result


def story(title):
    FILE.blank()
    FILE.story(title)
    NODES.clear()
    WITNESS.clear()


def health(
    accepted=0, given_up=0, wear="fresh", business="quiet", seen="0a", other="none", own_id="0b"
):
    """How the session goes: the seven words that README.md calls SESSION."""
    return f"{own_id} {accepted} {given_up} {wear} {business} {seen} {other}"


def node_starts(
    given="0a", seen="none", other="none", credential=SENSOR, longest_session=0,
    longest_silence=0, name="node",
):  # fmt: skip
    """It knows the address of the Head that somebody has stated, and those that it has learned."""
    addresses, credentials = f"{given} {seen} {other}", f"{credential} {HEAD}"
    do(f"node {name} {addresses} {credentials} {longest_session} {longest_silence}", "ok")


def node_polls(time, stated, health="none", random=0, name="node"):
    return do(f"node-poll {name} {time} {random} {health}", stated)


def node_waits(time, until, health="none", random=0, name="node"):
    node_polls(time, f"wait {until}", health, random, name)


def node_is_idle(time, health="none"):
    node_polls(time, "idle", health)


def node_sends(time, to, datagram="...", health="none", random=0, name="node"):
    """This datagram goes to one address, or the same one to each of several. Returns it."""
    for address in [to] if isinstance(to, str) else to:
        result = node_polls(time, f"send {address} {datagram}", health, random, name)
        datagram = result.split(" ")[2]
    return datagram


def node_gets(time, sender, datagram, stated="nothing", name="node"):
    do(f"node-receive {name} {time} {sender} {datagram}", stated)


def node_is_called(time, sender, number=0):
    node_gets(time, sender, call(number))


def node_has_stored(time, has_worked=True, name="node"):
    do(f"node-stored {name} {time} {'yes' if has_worked else 'no'}", "ok")


def node_is_asked_for_handshake():
    """The Head has asked for it under the session."""
    do("node-asked node", "ok")


def node_is_given(address):
    """Somebody states another address of the Head."""
    do(f"node-address node {address}", "ok")


def node_may_ask(stated):
    do("node-may-ask node", stated)


def head_starts(places=2, **what_it_knows):
    """It knows one node."""
    head_without_nodes_starts(places)
    head_learns_of(1, **what_it_knows)


def head_without_nodes_starts(places=2, name="head"):
    do(f"head {name} {places}", "ok")


def another_head_starts():
    """It has nothing to do with the node."""
    head_without_nodes_starts(name="other")


def head_learns_of(
    number, credential=SENSOR, keys=FIRST_KEY, given="none", seen="none", other="none", stated="ok"
):
    """The node with this number has one shared key, or two of which the older one comes first."""
    addresses, credentials = f"{given} {seen} {other}", f"{credential} {HEAD}"
    do(f"head-add head {number} {addresses} {credentials} {keys}", stated)


def head_polls(time, stated, name="head"):
    return do(f"head-poll {name} {time}", stated)


def head_waits(time, until):
    head_polls(time, f"wait {until}")


def head_is_idle(time):
    head_polls(time, "idle")


def head_sends(time, to, datagram="...", name="head"):
    """This datagram goes to one address, or the same one to each of several. Returns it."""
    for address in [to] if isinstance(to, str) else to:
        datagram = head_polls(time, f"send {address} {datagram}", name).split(" ")[2]
    return datagram


def head_calls(time, to, number):
    """The call with this number goes to one address, or to each of several."""
    head_sends(time, to, call(number))


def head_gets(time, sender, datagram, stated="nothing", random=None, name="head"):
    random = random or random_of_head()
    return do(f"head-receive {name} {time} {sender} {datagram} {random}", stated)


def head_gets_protected(time, sender, datagram=None):
    """A message under a session that the Head does not have."""
    datagram = datagram or PROTECTED_REQUEST
    head_gets(time, sender, datagram, "refused unexpected", NOT_USED)


def head_has_stored(time, ticket, stated="nothing", number=1, has_worked=True):
    return do(f"head-stored head {time} {number} {ticket} {'yes' if has_worked else 'no'}", stated)


def head_hears(time, session, accepted=0, given_up=0, seen="0b", number=1, **more):
    """How the session with this node goes."""
    words = health(accepted, given_up, seen=seen, own_id=session.head_id, **more)
    do(f"head-health head {time} {number} {words}", "ok")


def head_is_given(number, address):
    """Somebody states another address of this node."""
    do(f"head-address head {number} {address}", "ok")


def head_removes(number):
    do(f"head-remove head {number}", "ok")


# Datagrams


def datagram(kind, message_id, token, code, options=(), payload=b""):
    message = coap.Message(code, tuple(options), payload)
    token = bytes.fromhex(token)
    return coap.write_datagram(coap.Datagram(kind, message_id, token, message)).hex()


def request(payload, message_id=1, token="01"):
    """What a node sends to its Head in a handshake."""
    return datagram(CONFIRMABLE, message_id, token, POST, (*PATH, FORMAT_OF_REQUEST), payload)


def answer_to(request, payload, code=CHANGED, options=(FORMAT_OF_ANSWER,), **header):
    """An acknowledgement with this content, to which the token of the request belongs."""
    message = coap.Message(code, options, payload)
    return altered(request, type=ACKNOWLEDGEMENT, message=message, **header)


REFUSED, OTHER_SUITE = b"\x01\x67refused", b"\x02\x02"  # the errors of section 3.11


def call(number=0):
    return datagram(NOT_CONFIRMABLE, number, "", POST, PATH)


def parts(data):
    return coap.read_datagram(bytes.fromhex(data))


def payload_of(data):
    return parts(data).message.payload


def empty(kind, request):
    """An empty message with the ID of this request: an acknowledgement, a reset, or a ping."""
    return transport.empty(kind, parts(request).id).hex()


def acknowledgement_of(request):
    return empty(ACKNOWLEDGEMENT, request)


def protected(kind=CONFIRMABLE, code=POST):
    """It belongs to no session, so nobody looks at what is in it."""
    return datagram(kind, 7, "0b05", code, [(OSCORE, OSCORE_OPTIONS[code])], bytes(12))


OSCORE_OPTIONS = {POST: bytes.fromhex("09050b"), CHANGED: b""}
PROTECTED_REQUEST = protected()
ANOTHER_PROTECTED_REQUEST = datagram(
    CONFIRMABLE,
    1,
    "",
    POST,
    [(OSCORE, OSCORE_OPTIONS[POST])],
    bytes.fromhex("112233445566778899aabb"),
)


# The steps of a handshake


class Session(NamedTuple):
    """What both have after a handshake. The IDs are the ones that each of them has chosen."""

    secret: str = "-"
    salt: str = "-"
    node_id: str = "-"
    head_id: str = "-"


def node_makes_message_1(time, key=FIRST_KEY, own_id=None, health="none", random=0, name="node"):
    """It is time for a handshake. The ID is another one than that of the present session."""
    node_polls(time, "begin", health, random, name)
    own_id = own_id or ("0c" if health.startswith("0b ") else "0b")
    do(f"node-begin {name} {key} {own_id} {random_of_node()}", "ok")


def node_begins(time, to="0a", key=FIRST_KEY, own_id=None, health="none", random=0, name="node"):
    """The same, and message 1 goes to this address. Returns it."""
    node_makes_message_1(time, key, own_id, health, random, name)
    return node_sends(time, to, health=health, random=random, name=name)


def node_cannot_begin(reason, key=FIRST_KEY, own_id="0b", random=None):
    random = random or random_of_node()
    do(f"node-begin node {key} {own_id} {random}", f"refused {reason}")


def request_that_is_ready():
    """What the node is going to send, before it has gone out."""
    return NODES.nodes["node"].request.hex()


def head_answers(time, message_1, sender="0b", ids=None, name="head"):
    """Returns message 2."""
    head_gets(time, sender, message_1, random=random_of_head(ids), name=name)
    return head_sends(time, sender, name=name)


def node_answers(time, message_2, sender="0a", health="none", name="node"):
    """Message 3 goes to where message 2 came from. Returns it."""
    node_gets(time, sender, message_2, name=name)
    return node_sends(time, sender, health=health, name=name)


def head_accepts(time, message_3, key=FIRST_KEY, ticket=1, number=1, sender="0b"):
    """The node with this number has made message 3 with this key. Returns the next one."""
    stated = f"store {number} {ticket} {key} ..."
    result = head_gets(time, sender, message_3, stated)
    return " ".join(result.split(" ")[-2:])


def head_stores(time, ticket=1, number=1, sender="0b"):
    """It has stored the next key, and answers. Returns the session and message 4."""
    result = head_has_stored(time, ticket, "session ...", number)
    *session, address = result.split(" ")[1:]
    assert address == sender
    return Session(*session), head_sends(time, sender)


def node_gets_message_4(time, message_4, key, session, sender="0a", name="node"):
    """What comes out is what the Head has, with the IDs the other way round."""
    ids = f"{session.head_id} {session.node_id}"
    stated = f"finished {key} {session.secret} {session.salt} {ids} {sender}"
    node_gets(time, sender, message_4, stated, name)


def node_finishes(time, message_4, key, session, sender="0a", name="node"):
    """The same, and the node has stored it."""
    node_gets_message_4(time, message_4, key, session, sender, name)
    node_has_stored(time, name=name)


# The steps from 1 to 4 without anything special. There are ten milliseconds between them


def up_to_message_3(time=0, key=FIRST_KEY, own_id=None, health="none", name="node"):
    """From when the node begins. Returns message 3."""
    message_1 = node_begins(time, key=key, own_id=own_id, health=health, name=name)
    message_2 = head_answers(time + 10, message_1)
    return node_answers(time + 20, message_2, health=health, name=name)


def from_message_1(time, message_1, key=FIRST_KEY, ticket=1, sender="0a", health="none"):
    """From when message 1 arrives. The answers come from this address. Returns as below."""
    message_2 = head_answers(time, message_1)
    message_3 = node_answers(time + 10, message_2, sender, health)
    return from_message_3(time + 20, message_3, key, ticket, sender)


def from_message_3(time, message_3, key=FIRST_KEY, ticket=1, sender="0a", name="node"):
    """From when message 3 arrives. Returns the next key, and the session that both have."""
    next_key = head_accepts(time, message_3, key, ticket)
    session, message_4 = head_stores(time + 10, ticket)
    node_finishes(time + 20, message_4, next_key, session, sender, name)
    return next_key, session


def whole_handshake(time=0, key=FIRST_KEY, ticket=1, own_id=None, health="none", name="node"):
    """Returns the next key, and the session that both have."""
    message_3 = up_to_message_3(time, key, own_id, health, name)
    return from_message_3(time + 30, message_3, key, ticket, name=name)


def head_drops_old_key(time, next_key, ticket=2):
    """The node has shown that it has the next key, and that is the only one now."""
    head_polls(time, f"store 1 {ticket} {next_key}")
    head_has_stored(time, ticket)


# Handshakes that come to nothing


def another_head_answers(time, message_1, sender="0a", refuses=False, health="none"):
    """Message 1 gets to another Head, and message 2 comes from this address.

    Message 3 goes there, and nothing comes of it: this Head refuses it, or only acknowledges it.
    Then the node waits for 30 seconds.
    """
    message_2 = head_answers(time, message_1, name="other")
    message_3 = node_answers(time + 10, message_2, sender, health)
    if refuses:
        head_gets(time + 20, "0b", message_3, "refused unknown-key", name="other")
        error = head_sends(time + 20, "0b", name="other")
        node_gets(time + 20, sender, error, "refused error")
    else:
        node_gets(time + 20, sender, acknowledgement_of(message_3))


def handshake_with_another_head(time, to, sender, refuses=False, health="none", random=0):
    """Message 1 goes to this address, and that Head answers from the other one."""
    message_1 = node_begins(time, to, health=health, random=random)
    another_head_answers(time + 10, message_1, sender, refuses, health)


# What somebody else makes


def somebody_begins(own_id="0b"):
    """Returns their side of the handshake, and message 1 in its request."""
    side = edhoc.Initiator()
    message_1 = side.begin(bytes.fromhex(own_id), RANDOM.private_key())
    return side, request(IT_BEGINS + message_1)


# A good message 1 with what stands in front of it, for requests in which something else is wrong
SOME_BEGINNING = bytes.fromhex(
    "f5 04 02 5820 a9a19eb2885d3c370a11b77bff837c1fff15917b281b502dd1a7b6e88f78dbb5 0b"
)


def somebody_answers(side, message_2, key=KEY, more=""):
    """Returns what stands in the request with message 3, which was made with this key.

    More can stand behind the tag: external authorization data, which nobody at the Head knows.
    """
    head_id = side.receive_2(payload_of(message_2))
    shared = map(bytes.fromhex, (NAME, key, SENSOR, HEAD))
    return edhoc.write_short(head_id) + side.answer_2(*shared, bytes.fromhex(more))


def somebody_takes_place(time, sender):
    """A handshake with the wrong key gets as far as message 2. Returns message 3."""
    side, message_1 = somebody_begins("0c")
    message_2 = head_answers(time, message_1, sender)
    wrong_key = KEY[:-2] + "00"
    return request(somebody_answers(side, message_2, wrong_key), token="0102")


def has_its_place(time, sender, message_3):
    """Only for a handshake that the Head knows, it finds out that the key is wrong."""
    head_gets(time, sender, message_3, "refused not-authentic")
    head_sends(time, sender)


def has_lost_its_place(time, sender, message_3):
    head_gets(time, sender, message_3, "refused unknown-handshake")
    head_sends(time, sender)


FOUR_IDS = "1111222233334444"


def head_takes_id(time, sender, node_id, stated):
    """Somebody begins from there with this ID, and the Head takes the stated one of four."""
    side, message_1 = somebody_begins(node_id)
    message_2 = head_answers(time, message_1, sender, ids=FOUR_IDS)
    assert side.receive_2(payload_of(message_2)).hex() == stated


# The stories


def whole_handshakes():
    story("A whole handshake, and the old key goes")
    node_starts()
    head_starts()
    node_may_ask("yes")
    message_1 = node_begins(0)
    node_waits(0, 2000)
    message_2 = head_answers(10, message_1)
    head_waits(10, 100010)
    FILE.comment("During a handshake a new request could lose its answer.")
    node_may_ask("no")
    message_3 = node_answers(20, message_2)
    node_may_ask("no")
    node_waits(20, 2020)
    FILE.comment("The Head answers only when the next key is stored next to the old one.")
    next_key = head_accepts(30, message_3)
    FILE.comment("That can take any time.")
    head_is_idle(30)
    session, message_4 = head_stores(40)
    node_gets_message_4(50, message_4, next_key, session)
    node_may_ask("no")
    FILE.comment("Nothing is due until the caller has stored the key and the session.")
    node_is_idle(50)
    node_has_stored(60)
    node_may_ask("yes")
    node_polls(60, "ask", health())
    node_is_idle(60, health(business="asking"))
    node_is_idle(80, health(1))
    FILE.comment("Until then copies of message 3 get the same answer. That began with message 4.")
    head_hears(70, session)
    head_waits(70, 60040)
    FILE.comment("The first message under the new session shows that the node has the next key.")
    head_hears(70, session, 1)
    head_drops_old_key(70, next_key)
    head_waits(70, 60040)
    FILE.comment("If nothing else is heard of the node for 64 minutes, the Head calls it.")
    head_waits(60070, 3840070)
    sizes = [len(message) // 2 for message in (message_1, message_2, message_3, message_4)]
    assert sizes == [67, 48, 45, 20], "the last line of the table in section 3.7"

    story("The second handshake uses the key that came out of the first one")
    node_starts()
    head_starts()
    next_key, session = whole_handshake()
    head_hears(50, session, 1)
    head_drops_old_key(60, next_key)
    node_is_idle(60, health(1))
    node_is_asked_for_handshake()
    node_waits(60, 60000, health(2))
    whole_handshake(60000, next_key, ticket=3, health=health(2))

    story("Everything is lost at least once")
    node_starts()
    head_starts()
    message_1 = node_begins(0)
    node_waits(1999, 2000)
    node_sends(2000, "0a", message_1)
    node_waits(2000, 6000)
    message_2 = head_answers(2010, message_1)
    FILE.comment(
        "Message 2 was lost, too. The Head sends the same once more, and does not begin again."
    )
    node_sends(6000, "0a", message_1)
    head_gets(6010, "0b", message_1)
    head_sends(6010, "0b", message_2)
    head_waits(6010, 102010)
    message_3 = node_answers(6020, message_2)
    node_waits(6020, 8020)
    node_sends(8020, "0a", message_3)
    next_key = head_accepts(8030, message_3)
    session, message_4 = head_stores(8040)
    node_sends(12020, "0a", message_3)
    FILE.comment("A copy of message 3 gets the same answer, and nothing has to be stored again.")
    head_gets(12030, "0b", message_3)
    head_sends(12030, "0b", message_4)
    FILE.comment("A late copy of message 1 gets its answer, too.")
    head_gets(12040, "0b", message_1)
    head_sends(12040, "0b", message_2)
    node_gets(12050, "0a", message_2, "refused unexpected")
    node_finishes(12060, message_4, next_key, session)
    FILE.comment("The handshake is over for the node.")
    node_gets(12070, "0a", message_4, "refused unexpected")

    story("Whatever stands in the header of a copy, that is where its answer goes")
    node_starts()
    head_starts()
    message_1 = node_begins(0)
    message_2 = head_answers(10, message_1)
    header = {"id": 0x7777, "token": bytes.fromhex("aabbccddeeff0011")}
    head_gets(20, "0c", altered(message_1, **header))
    head_sends(20, "0c", altered(message_2, **header))
    message_3 = node_answers(30, message_2)
    without_format = datagram(CONFIRMABLE, 0x7778, "", POST, PATH, payload_of(message_3))
    head_gets(40, "0c", without_format, "store 1 1 ...")
    FILE.comment(
        "The first copy came from a stranger, so the answer goes there. The next one brings it to "
        "the node."
    )
    head_has_stored(40, 1, "session ...")
    head_sends(50, "0c")
    head_gets(60, "0b", message_3)
    message_4 = head_sends(60, "0b")
    node_gets(70, "0a", message_4, "finished ...")

    story("A copy of message 3 arrives while the storage is at work")
    node_starts()
    head_starts()
    message_3 = up_to_message_3()
    head_accepts(30, message_3)
    head_gets(2030, "0b", message_3)
    head_is_idle(2030)
    FILE.comment("Another message 3 for this handshake finds nobody who waits for it.")
    has_lost_its_place(2031, "0b", damaged(message_3))
    head_has_stored(2031, 1, "session ...")
    message_4 = head_sends(2040, "0b")
    head_gets(6030, "0b", message_3)
    head_sends(6030, "0b", message_4)


def nobody_answers():
    story("Nobody answers, and the pauses get longer")
    node_starts()
    message_1 = node_begins(0)
    for time in (2000, 6000, 14000, 30000):
        node_sends(time, "0a", message_1)
    node_waits(30000, 62000)
    FILE.comment(
        "It is given up. The next one may begin two minutes after the beginning of this one."
    )
    node_waits(62000, 120000)
    node_waits(119999, 120000)
    time = 120000
    for pause in (240000, 480000, 960000, 1920000, 3840000, 3840000):
        message_1 = node_begins(time)
        node_waits(time, time + 2000)
        for later in (2000, 6000, 14000, 30000):
            node_sends(time + later, "0a", message_1)
        node_waits(time + 62000, time + pause)
        time += pause

    story("What the random number does")
    node_starts()
    FILE.comment(
        "The first wait of a message is 2000 + RANDOM mod 1001, and the first pause 60000 + RANDOM "
        "mod 30001."
    )
    message_1 = node_begins(0, random=1000)
    node_waits(0, 3000, random=1000)
    FILE.comment(
        "Nobody answers, and the node has slept for more than 45 seconds. So it gives up. Now the "
        "pause is 120000 + RANDOM mod 60001."
    )
    node_sends(45000, "0a", message_1)
    node_waits(45000, 51000)
    node_waits(51000, 180000, random=60000)
    node_polls(180000, "begin", random=30000)
    FILE.comment(
        "If the node does not begin, it is told again after the pause, which is not longer then."
    )
    node_waits(180000, 270000)
    node_polls(270000, "begin", random=30001)
    node_waits(270000, 330000)


def empty_acknowledgements():
    story("An empty acknowledgement ends the repetition of message 3, and the answer may follow")
    node_starts()
    head_starts()
    message_1 = node_begins(0)
    message_2 = head_answers(10, message_1)
    FILE.comment(
        "It does not end that of message 1, because the others of its addresses may not have got "
        "it."
    )
    node_gets(20, "0a", acknowledgement_of(message_1), "refused unexpected")
    node_waits(20, 2000)
    node_sends(2000, "0a", message_1)
    FILE.comment("The answer can come in a message of its own, and that is acknowledged.")
    node_gets(2010, "0a", altered(message_2, type=CONFIRMABLE, id=0x1234))
    node_sends(2010, "0a", "60001234")
    message_3 = node_sends(2010, "0a")
    node_gets(2020, "0a", acknowledgement_of(message_3))
    node_waits(2020, 32020)
    FILE.comment("A second one does not make the time longer.")
    node_gets(5000, "0a", acknowledgement_of(message_3), "refused unexpected")
    node_waits(5000, 32020)
    next_key = head_accepts(5020, message_3)
    session, message_4 = head_stores(5030)
    FILE.comment("An answer that is not confirmable is as good.")
    by_itself = altered(message_4, type=NOT_CONFIRMABLE, id=0x1235)
    node_gets_message_4(5040, by_itself, next_key, session)
    node_is_idle(5040)


def errors_and_forged_answers():
    story("Errors and forged answers prove nothing")
    node_starts()
    head_starts()
    message_1 = node_begins(0)
    message_2 = head_answers(10, message_1)
    right = payload_of(message_2)
    refused = functools.partial(node_gets, stated="refused unexpected")
    FILE.comment(
        "Wrong message ID, wrong token, an acknowledgement from a stranger, an option that has to "
        "be understood, a reset, a ping, an answer that is a request"
    )
    refused(20, "0a", answer_to(message_1, right, id=0))
    refused(20, "0a", answer_to(message_1, right, token=bytes.fromhex("01020304")))
    refused(20, "0c", acknowledgement_of(message_1))
    refused(20, "0a", answer_to(message_1, right, options=((OSCORE, b""), FORMAT_OF_ANSWER)))
    refused(20, "0a", empty(RESET, message_1))
    refused(20, "0a", empty(CONFIRMABLE, message_1))
    refused(20, "0a", "60000000")
    refused(20, "0a", altered(message_1, id=1, message=coap.Message(POST, PATH, right)))
    node_gets(20, "0a", "6044", "unreadable truncated")
    FILE.comment("Messages with the right header and the wrong content")
    node_gets(20, "0a", answer_to(message_1, b""), "refused malformed")
    another_key = flipped(right, 10)
    assert not p256.point_with(another_key[2 : 2 + p256.SIZE]), "this one is no key"
    node_gets(20, "0a", answer_to(message_1, another_key, options=()), "refused bad-key")
    node_waits(20, 2000)
    FILE.comment("An error changes nothing. If it wants to be acknowledged, it is.")
    error = answer_to(message_1, bytes.fromhex("0202"), BAD_REQUEST)
    node_gets(30, "0a", error, "refused error")
    node_waits(30, 2000)
    not_found = altered(message_1, type=CONFIRMABLE, id=0x4321, message=coap.Message(NOT_FOUND))
    node_gets(40, "0a", not_found, "refused error")
    node_sends(40, "0a", "60004321")
    node_waits(40, 2000)
    message_3 = node_answers(50, message_2)
    FILE.comment("Now the token of the first request is worth nothing.")
    node_gets(60, "0a", message_2, "refused unexpected")
    next_key = head_accepts(60, message_3)
    session, message_4 = head_stores(70)
    node_gets(80, "0a", damaged(message_4), "refused not-authentic")
    too_short = answer_to(message_3, bytes.fromhex("4101"))
    node_gets(80, "0a", too_short, "refused not-authentic")
    node_waits(80, 2050)
    FILE.comment(
        "After message 3 an error is as good as an empty acknowledgement. The right answer still "
        "counts."
    )
    error = answer_to(message_3, REFUSED, BAD_REQUEST)
    node_gets(85, "0a", error, "refused error")
    node_waits(85, 30085)
    node_finishes(90, message_4, next_key, session)

    story("Before a request has gone out, nobody can have answered it")
    node_starts()
    head_starts()
    node_makes_message_1(0)
    message_1 = request_that_is_ready()
    message_2 = head_answers(10, message_1)
    node_gets(10, "0a", message_2, "refused unexpected")
    node_sends(10, "0a", message_1)
    node_gets(10, "0a", message_2)


def what_a_head_does_not_take():
    story("Datagrams that a Head does not take")
    head_starts()
    random_of_head(), RANDOM.private_key()  # nobody uses these, but all later stories need them

    def not_taken(data, stated="refused unexpected"):
        head_gets(0, "0b", data, stated, NOT_USED)
        head_is_idle(0)

    def similar(kind=CONFIRMABLE, code=POST, options=(*PATH, FORMAT_OF_REQUEST)):
        return datagram(kind, 1, "01", code, options, SOME_BEGINNING)

    FILE.comment("Not a datagram")
    not_taken("40", "unreadable truncated")
    FILE.comment("A ping, an acknowledgement, a reset, an answer")
    for data in ("40000001", "60000001", "70000001"):
        not_taken(data)
    not_taken(similar(code=CHANGED, options=(FORMAT_OF_ANSWER,)))
    FILE.comment("Another method, another path, or more of it")
    not_taken(similar(code=PUT))
    not_taken(similar(options=PATH[:1]))
    not_taken(similar(options=PATH[1:]))
    not_taken(similar(options=(*PATH, (URI_PATH, b""))))
    not_taken(similar(options=()))
    FILE.comment("Not confirmable")
    not_taken(similar(kind=NOT_CONFIRMABLE))
    FILE.comment(
        "An option that has to be understood: a query, a part of a body, one that nobody knows"
    )
    q_block_1, block_1 = 19, 27
    not_taken(similar(options=(*PATH, (coap.URI_QUERY, b"a"))))
    not_taken(similar(options=(*PATH, (q_block_1, b""), (block_1, b"\x0e"))))
    not_taken(similar(options=((1, b""), *PATH)))
    FILE.comment(
        "What a server needs to find out that a request is for it, and what can be skipped"
    )
    server = (coap.URI_HOST, b"head"), (coap.OBSERVE, b""), (coap.URI_PORT, bytes.fromhex("1633"))
    can_be_skipped = (coap.CONTENT_FORMAT, b""), (coap.MAX_AGE, b"")
    head_gets(0, "0b", similar(options=(*server, *PATH, *can_be_skipped)))
    head_sends(0, "0b", "6144000101c140ff5823...")


def what_a_head_refuses():
    def answer_with(error):
        return datagram(ACKNOWLEDGEMENT, 1, "0102", BAD_REQUEST, (FORMAT_OF_ANSWER,), error)

    def refused(time, payload, reason, error=REFUSED):
        head_gets(time, "0b", request(payload, token="0102"), f"refused {reason}")
        head_sends(time, "0b", answer_with(error))

    story("What is refused in a handshake gets the same error for every reason but one")
    node_starts()
    head_starts()
    FILE.comment("This handshake takes one of the two places.")
    first = edhoc.Initiator().begin(b"\x0b", RANDOM.private_key())
    first_request = request(IT_BEGINS + first, token="0102")
    head_gets(0, "0c", first_request)
    first_answer = head_sends(0, "0c")
    good = edhoc.Initiator().begin(b"\x0b", RANDOM.private_key())
    text = good.hex()
    FILE.comment(
        "No payload, no message behind the front, something else in front, a longer form, and "
        "garbage behind it"
    )
    for payload in (
        "", "f5", "0b", f"f4{text}", f"f6{text}", f"1817{text}", f"182a{text}", "410b4101",
        f"60{text}", f"f5{text}ff", f"f5{text[:-2]}",
    ):  # fmt: skip
        refused(0, bytes.fromhex(payload), "malformed")
    FILE.comment("Message 1")
    method, suite, key, own_id = good[:1], good[1:2], good[2:36], good[36:]
    refused(0, IT_BEGINS + good + bytes(130), "too-long")
    refused(0, IT_BEGINS + b"\x03" + suite + key + own_id, "method")
    refused(0, IT_BEGINS + method + b"\x03" + key + own_id, "suite", OTHER_SUITE)
    refused(0, IT_BEGINS + method + b"\x82\x02\x03" + key + own_id, "suite", OTHER_SUITE)
    no_key = key[:2] + b"\xff" * 32
    refused(0, IT_BEGINS + method + suite + no_key + own_id, "bad-key")
    refused(0, IT_BEGINS + method + suite + key + b"\x48" + b"\x01" * 8, "bad-id")
    refused(0, IT_BEGINS + good + b"\x20", "critical")
    FILE.comment("None of this has cost a place. Now another handshake waits for message 3.")
    message_3 = up_to_message_3()
    head_id, right = payload_of(message_3)[:3], payload_of(message_3)[3:]
    refused(30, b"\x42\x00\x00" + right, "unknown-handshake")
    refused(30, b"\x05" + right, "unknown-handshake")
    refused(30, head_id + b"\x01", "malformed")
    refused(30, head_id + cbor.write(bytes(127)), "too-long")
    refused(30, head_id + b"\x40", "bad-content")
    FILE.comment("The name of another key, and a wrong tag")
    refused(30, head_id + flipped(right, 2), "unknown-key")
    refused(30, head_id + flipped(right, -1), "not-authentic")
    FILE.comment(
        "An error of the node gets no answer, whatever its code is. Behind the first byte of "
        "message 1 it is no error."
    )
    for error in (REFUSED.hex(), "0202", "03f5", "0000", "20820102"):
        data = request(head_id + bytes.fromhex(error), token="0102")
        head_gets(30, "0b", data, "refused error")
        head_waits(30, 100000)
    for error in (REFUSED, b"\x04\x02"):
        refused(30, IT_BEGINS + error, "malformed")
    FILE.comment(
        "A number alone, two items behind it, and something else in front of the last one are no "
        "errors."
    )
    for items in ("01", "010203", "4101f5"):
        refused(30, head_id + bytes.fromhex(items), "malformed")
    FILE.comment("It is still waiting for the right one, and the first one has its place, too.")
    next_key = head_accepts(40, message_3)
    session, message_4 = head_stores(50)
    node_finishes(60, message_4, next_key, session)
    head_gets(60, "0c", first_request)
    head_sends(60, "0c", first_answer)


def ids():
    story("Other names: the ID of a Head can be a small number, or have up to seven bytes")
    for head_id in ("05", "20", "2a", "01020304050607"):
        node_starts()
        message_1 = node_begins(0, own_id="0102030405")
        head = edhoc.Responder()
        head.receive_1(payload_of(message_1)[len(IT_BEGINS) :])
        message_2 = head.answer_1(bytes.fromhex(head_id), RANDOM.private_key())
        node_gets(10, "0a", answer_to(message_1, message_2))
        message_3 = node_sends(10, "0a")
        front = edhoc.write_short(bytes.fromhex(head_id))
        assert payload_of(message_3).startswith(front)
        head.receive_3(payload_of(message_3)[len(front) :])
        head.accept_3(*map(bytes.fromhex, (NAME, KEY, SENSOR, HEAD)))
        message_4 = head.answer_3()
        # The labels and the sizes of section 3.5: the name of the next key and that key, and the
        # Master Secret and the Master Salt of the session
        exports = ((3, 2), (2, 32), (0, 16), (1, 8))
        result = " ".join(head.export(label, b"", size).hex() for label, size in exports)
        stated = f"finished {result} {head_id} 0102030405 0a"
        node_gets(20, "0a", answer_to(message_3, message_4), stated)
    FILE.comment("One that is too long, and that of the node itself")
    node_starts()
    message_1 = node_begins(0, own_id="0c")
    for head_id in ("0102030405060708", "0c"):
        head = edhoc.Responder()
        head.receive_1(payload_of(message_1)[len(IT_BEGINS) :])
        plaintext = edhoc.write_short(bytes.fromhex(head_id))
        message_2 = head.message_2(RANDOM.private_key(), plaintext)
        node_gets(10, "0a", answer_to(message_1, message_2), "refused bad-id")

    story("Which ID the Head takes")
    head_starts(places=3)
    FILE.comment("The first of the four at the end of the random bytes that nobody has")
    head_takes_id(0, "0b", "0b", "1111")
    head_takes_id(0, "0b", "2222", "3333")
    head_takes_id(0, "0b", "0b0c", "2222")
    _, message_1 = somebody_begins("4444")
    head_gets(0, "0c", message_1, "refused failed", random_of_head(FOUR_IDS))
    FILE.comment("That is no fault of the node. It gets no answer, and repeats its message.")
    head_waits(0, 100000)
    FILE.comment("A session keeps its ID, also when the handshake is forgotten.")
    node_starts()
    head_starts()
    message_1 = node_begins(0)
    message_2 = head_answers(10, message_1, ids=FOUR_IDS)
    message_3 = node_answers(20, message_2)
    head_accepts(30, message_3)
    head_takes_id(40, "0b", "0c", "2222")
    head_has_stored(40, 1, "session ...")
    head_sends(50, "0b")
    head_waits(50, 60040)
    FILE.comment("The node has not shown yet that it has the session, so it gets a call.")
    head_calls(200000, "0b", 0)
    head_takes_id(200000, "0b", "0c", "2222")


def places():
    story("More handshakes than places")
    head_starts()
    first = somebody_takes_place(0, "0b")
    second = somebody_takes_place(1, "0c")
    FILE.comment(
        "The two are there. The key is wrong, but that shows only for a handshake that is known."
    )
    has_its_place(2, "0b", first)
    has_its_place(2, "0c", second)
    FILE.comment("Another one from 0c takes the place of its own.")
    third = somebody_takes_place(3, "0c")
    has_its_place(4, "0b", first)
    has_lost_its_place(4, "0c", second)
    FILE.comment("One from somewhere else takes the place of the oldest.")
    fourth = somebody_takes_place(5, "0d")
    has_lost_its_place(6, "0b", first)
    has_its_place(6, "0c", third)
    has_its_place(6, "0d", fourth)

    story("How long a handshake stays")
    node_starts()
    head_starts()
    message_3 = up_to_message_3()
    head_waits(100009, 100010)
    has_lost_its_place(100010, "0b", message_3)
    head_is_idle(100010)
    FILE.comment("Another one is just in time. After message 4 it stays for a minute.")
    node_starts()
    message_3 = up_to_message_3(200000)
    head_accepts(300009, message_3)
    _, message_4 = head_stores(300019)
    head_waits(300019, 360019)
    head_gets(360018, "0b", message_3)
    head_sends(360018, "0b", message_4)
    head_gets(360019, "0b", message_3, "refused unknown-handshake")


def power_fails():
    story("The power fails at the Head before it has stored the next key")
    node_starts()
    head_starts()
    message_3 = up_to_message_3()
    head_accepts(30, message_3)
    head_starts()
    node_sends(2020, "0a", message_3)
    head_gets(2030, "0b", message_3, "refused unknown-handshake")
    error = head_sends(2030, "0b")
    node_gets(2040, "0a", error, "refused error")
    node_waits(32040, 120000)
    whole_handshake(120000)

    story("The power fails at the Head after that: it has both keys, and the node the old one")
    node_starts()
    head_starts()
    message_3 = up_to_message_3()
    lost_key = head_accepts(30, message_3)
    head_starts(keys=f"{FIRST_KEY} {lost_key}")
    node_sends(2020, "0a", message_3)
    head_gets(2030, "0b", message_3, "refused unknown-handshake")
    node_starts()
    message_3 = up_to_message_3(3000)
    FILE.comment(
        "The node has used the older one, so the next key takes the place of the newer one."
    )
    next_key, _ = from_message_3(3030, message_3)
    assert next_key != lost_key

    story("The power fails at the node before it has stored the next key")
    node_starts()
    head_starts()
    message_3 = up_to_message_3()
    lost_key = head_accepts(30, message_3)
    session, message_4 = head_stores(40)
    node_gets_message_4(50, message_4, lost_key, session)
    node_starts()
    next_key, _ = whole_handshake(1000, ticket=2)
    assert next_key != lost_key

    story(
        "The power fails at the node after that, and at the Head before it has erased the old key"
    )
    node_starts()
    head_starts()
    message_3 = up_to_message_3()
    next_key = head_accepts(30, message_3)
    session, message_4 = head_stores(40)
    node_gets_message_4(50, message_4, next_key, session)
    node_starts()
    head_starts(keys=f"{FIRST_KEY} {next_key}")
    message_3 = up_to_message_3(1000, next_key)
    FILE.comment("The node has used the newer one, so the older one goes.")
    from_message_3(1030, message_3, next_key)

    story("Message 4 never arrives")
    node_starts()
    head_starts()
    message_3 = up_to_message_3()
    head_accepts(30, message_3)
    head_stores(40)
    node_gets(50, "0a", acknowledgement_of(message_3))
    node_may_ask("no")
    node_waits(30050, 120000)
    node_may_ask("yes")
    whole_handshake(120000, ticket=2)


def storage_fails():
    story("The storage of the Head fails, and a copy of message 3 makes it try again")
    node_starts()
    head_starts()
    message_3 = up_to_message_3()
    next_key = head_accepts(30, message_3)
    head_has_stored(30, 1, has_worked=False)
    head_waits(40, 100010)
    head_gets(2030, "0b", message_3, f"store 1 2 {FIRST_KEY} {next_key}")
    FILE.comment("A late word about the first try says nothing about the second one.")
    head_has_stored(2030, 1)
    head_is_idle(2040)
    head_has_stored(2040, 2, "session ...")
    message_4 = head_sends(2050, "0b")
    head_has_stored(2050, 2)
    node_gets(2060, "0a", message_4, f"finished {next_key} ...")

    story("The storage of the node fails, and gets the same once more")
    node_starts()
    head_starts()
    message_3 = up_to_message_3()
    next_key = head_accepts(30, message_3)
    session, message_4 = head_stores(40)
    node_gets_message_4(50, message_4, next_key, session)
    node_has_stored(60, has_worked=False)
    FILE.comment(
        "The node has no session until the result is stored, and begins no other handshake. The "
        "waits are 1, 2, 4 and up to 64 minutes."
    )
    node_may_ask("no")
    time = 60
    for minutes in (1, 2, 4, 8, 16, 32, 64, 64):
        later = time + minutes * 60000
        node_waits(time, later)
        node_polls(later, "store")
        node_is_idle(later)
        time = later + 10
        node_has_stored(time, has_worked=False)
    FILE.comment("A call changes nothing about that.")
    node_is_called(time, "0a")
    node_waits(time, time + 64 * 60000)
    FILE.comment(
        "The caller may try sooner. When it has worked, the node uses the session at once."
    )
    node_has_stored(time + 100)
    node_may_ask("yes")
    node_polls(time + 100, "ask", health())
    node_is_idle(time + 100, health(business="asking"))


def which_key_counts():
    story("Somebody holds message 3 back until a later handshake has been accepted")
    node_starts()
    head_starts(places=3)
    late_message_3 = up_to_message_3()
    node_gets(30, "0a", acknowledgement_of(late_message_3))
    node_waits(30030, 120000)
    node_waits(95000, 120000)
    node_starts(name="again")
    next_key, _ = whole_handshake(95000, name="again")
    head_gets(95060, "0b", late_message_3, "refused too-old")
    head_sends(95060, "0b")
    FILE.comment("The key that the node has is still there.")
    node_waits(95060, 155000, name="again")
    message_3 = up_to_message_3(155000, next_key, name="again")
    head_accepts(155030, message_3, next_key, ticket=2)

    story("Two nodes whose keys have the same name")
    node_starts(credential=LAMP)
    head_starts()
    head_learns_of(2, LAMP, f"{NAME} {'ff' * 32}")
    head_learns_of(3, LAMP)
    head_learns_of(3, LAMP, stated="refused bad-parameter")
    message_3 = up_to_message_3()
    next_key = head_accepts(30, message_3, number=3)
    session, message_4 = head_stores(40, number=3)
    node_finishes(50, message_4, next_key, session)

    story("A node that is removed")
    node_starts()
    head_starts()
    message_3 = up_to_message_3()
    head_accepts(30, message_3)
    head_removes(1)
    head_has_stored(30, 1)
    head_is_idle(40)
    node_sends(2020, "0a", message_3)
    has_lost_its_place(2030, "0b", message_3)
    head_is_idle(2030)
    RANDOM.private_key()  # nobody uses this one either
    head_removes(1)
    head_hears(2030, Session(head_id="0a0b"), 1)

    story("A node that is removed and added again: what has begun before that is too old")
    node_starts()
    head_starts()
    FILE.comment(
        "Somebody holds back message 3. The node is started again and makes another handshake with "
        "the same key."
    )
    late_message_3 = up_to_message_3()
    node_starts()
    next_key, _ = whole_handshake(1000, own_id="0c")
    head_removes(1)
    head_removes(1)
    head_learns_of(1, keys=f"{FIRST_KEY} {next_key}", given="0b")
    head_gets(1060, "0b", late_message_3, "refused too-old")
    head_sends(1060, "0b")
    FILE.comment(
        "The Head has no session with the node any more, and calls it. The node has the newer key."
    )
    head_calls(1060, "0b", 0)
    node_starts()
    message_3 = up_to_message_3(2000, next_key)
    head_accepts(2030, message_3, next_key, ticket=2)

    story("The old key is erased only once, and only by the right session")
    node_starts()
    head_starts()
    next_key, session = whole_handshake()
    FILE.comment("A message under another session says nothing.")
    head_hears(50, session._replace(head_id="0000"), 5)
    head_waits(60, 60040)
    head_hears(60, session, 1)
    head_polls(60, f"store 1 2 {next_key}")
    FILE.comment("The storage fails. There is another try after a minute.")
    head_has_stored(60, 2, has_worked=False)
    head_waits(60, 60040)
    head_hears(60, session, 2)
    head_waits(60040, 60060)
    head_polls(60060, f"store 1 3 {next_key}")
    head_waits(60060, 120060)
    FILE.comment("This one takes longer than a minute, so there is one more. Each of them will do.")
    head_polls(120060, f"store 1 4 {next_key}")
    head_has_stored(120060, 3)
    head_waits(120060, 3840060)
    head_has_stored(120060, 4)
    head_waits(120060, 3840060)
    FILE.comment("The old key is not accepted any more, whether that was stored or not.")
    node_starts(name="old")
    message_3 = up_to_message_3(120100, own_id="0c", name="old")
    head_gets(120130, "0b", message_3, "refused unknown-key")

    story("Another handshake begins before the old key is erased")
    node_starts()
    head_starts()
    next_key, session = whole_handshake()
    node_is_asked_for_handshake()
    node_polls(60, "ask", health())
    message_3 = up_to_message_3(60000, next_key, health=health())
    third_key = head_accepts(60030, message_3, next_key, ticket=2)
    FILE.comment(
        "What was under way under the old session arrives late. The older key goes, but not before "
        "the next one is stored."
    )
    head_hears(60030, session, 1)
    head_waits(60035, 60040)
    next_session, _ = head_stores(60040, ticket=2)
    head_waits(60040, 120040)
    head_hears(60040, session, 2)
    head_waits(60040, 120040)
    head_hears(60040, next_session, 1)
    head_polls(60040, f"store 1 3 {third_key}")

    story("Somebody uses the old key while the node already has the next one")
    node_starts()
    head_starts()
    next_key, session = whole_handshake()
    node_starts(name="thief")
    message_1 = node_begins(100, own_id="0c", name="thief")
    message_2 = head_answers(110, message_1, sender="0c")
    message_3 = node_answers(120, message_2, name="thief")
    head_accepts(130, message_3, ticket=2, sender="0c")
    FILE.comment(
        "Now the node shows that it has the next key. The handshake of the thief comes to nothing."
    )
    head_hears(130, session, 1)
    head_has_stored(130, 2)
    head_polls(140, f"store 1 3 {next_key}")


def a_head_calls():
    story("The Head has been started, and calls its nodes")
    head_starts(places=4, given="0b")
    head_learns_of(2, LAMP)
    assert call(0) == "50020000bb2e77656c6c2d6b6e6f776e056564686f63"
    FILE.comment(
        "The first wait has ten seconds, and each one after that is twice as long, up to 16 "
        "minutes."
    )
    time = 1000
    for number, seconds in enumerate((10, 20, 40, 80, 160, 320, 640, 960, 960, 960, 960)):
        head_calls(time, "0b", number)
        head_waits(time, time + seconds * 1000)
        time += seconds * 1000

    story("A call goes to both addresses that the Head knows of a node")
    head_starts(given="0b", seen="0d")
    head_calls(0, ("0d", "0b"), 0)
    head_waits(0, 10000)
    FILE.comment(
        "The owner says that the node is somewhere else. That does not change where it was last. "
        "One more call goes out at once, but not within a second."
    )
    head_is_given(1, "0e")
    head_is_given(2, "0f")
    head_waits(0, 1000)
    head_calls(1000, ("0d", "0e"), 1)
    head_waits(1000, 11000)
    FILE.comment("An address that the Head knows already is nothing new, and neither is none.")
    head_is_given(1, "0d")
    head_waits(1500, 11000)
    head_calls(11000, "0d", 2)
    head_waits(11000, 31000)
    head_is_given(1, "none")
    head_calls(31000, "0d", 3)
    head_waits(31000, 71000)
    head_is_given(1, "0b")
    head_calls(32000, ("0d", "0b"), 4)
    head_waits(32000, 72000)
    FILE.comment("What comes from either of them comes from the node.")
    head_gets_protected(40000, "0b")
    head_calls(40000, ("0d", "0b"), 5)
    head_waits(40000, 80000)

    story("The conversation has learned another address")
    node_starts()
    head_starts(given="0b")
    next_key, session = whole_handshake()
    FILE.comment("Somebody has passed on a message on each side. The good address is still there.")
    head_hears(50, session, 1, seen="0c", other="0e")
    head_drops_old_key(60, next_key)
    head_gets_protected(2000, "0e")
    head_calls(2000, ("0c", "0e", "0b"), 0)
    head_waits(2000, 12000)
    node_is_idle(60, health(1, seen="0c", other="0d"))
    node_is_called(2000, "0f")
    now = health(1, 1, seen="0c", other="0d")
    node_polls(60000, "ask", now)
    message_1 = node_begins(75000, "0c", next_key, health=now)
    node_sends(77000, ("0c", "0d", "0a", "0f"), message_1, now)
    node_waits(77000, 81000, now)

    story("Not more than ten nodes are called in a second, and none that has just made a handshake")
    head_without_nodes_starts(places=4)
    addresses = [f"{0x10 + number:02x}" for number in range(12)]
    for number, address in enumerate(addresses):
        another = credential(f"node {number}")
        head_learns_of(number, SENSOR if number == 3 else another, given=address)
    for number in range(3):
        head_calls(100 + number, addresses[number], number)
    node_starts()
    message_1 = node_begins(100)
    message_2 = head_answers(110, message_1, sender="13")
    message_3 = node_answers(120, message_2)
    head_accepts(130, message_3, number=3, sender="13")
    head_has_stored(130, 1, "session ...", number=3)
    head_sends(140, "13")
    for number in range(4, 11):
        head_calls(150, addresses[number], number - 1)
    head_waits(150, 1100)
    head_waits(1099, 1100)
    head_calls(1100, addresses[11], 10)
    head_waits(1100, 10100)
    head_calls(10102, addresses[0], 11)

    story("A protected message that belongs to no session gets a call")
    head_starts()
    head_gets_protected(0, "0b")
    head_calls(0, "0b", 0)
    head_is_idle(0)
    FILE.comment(
        "So does a protected answer or notification, whatever its type is. One that is not "
        "protected gets nothing."
    )
    head_gets_protected(1, "0b", protected(CONFIRMABLE, CHANGED))
    head_calls(1, "0b", 1)
    head_gets_protected(2, "0b", protected(ACKNOWLEDGEMENT, CHANGED))
    head_calls(2, "0b", 2)
    without = datagram(CONFIRMABLE, 7, "0b05", CHANGED, (), bytes(12))
    head_gets(3, "0b", without, "refused unexpected", NOT_USED)
    head_is_idle(3)
    FILE.comment("There are ten of them in a second.")
    for number in range(3, 10):
        head_gets_protected(number, "0b")
        head_calls(number, "0b", number)
    head_gets_protected(999, "0c")
    head_is_idle(999)
    head_gets_protected(1000, "0c")
    head_calls(1000, "0c", 10)


def a_node_is_called():
    story("A call to a node without a session")
    node_starts()
    node_begins(0, random=30000)
    node_waits(0, 2971)
    node_is_called(100, "0a")
    FILE.comment(
        "During a handshake the node only remembers it. When that has failed, the next one begins "
        "after the shortest wait. That is a minute and what was drawn at the beginning, and the "
        "call takes nothing away from it."
    )
    node_waits(45001, 90000, random=60000)
    FILE.comment("Another call changes nothing.")
    node_is_called(50000, "0a", 1)
    node_waits(50000, 90000)
    node_begins(90000)
    FILE.comment("The waits go on growing from where they were.")
    node_waits(135001, 330000)
    node_is_called(160000, "0a", 2)
    node_begins(160000)
    node_waits(205001, 640000)

    story("A protected request that belongs to no session is as good as a call")
    node_starts()
    node_begins(0)
    node_waits(45001, 120000)
    node_gets(50000, "0a", PROTECTED_REQUEST)
    node_waits(50000, 60000)
    FILE.comment("An answer and a notification are not.")
    node_gets(50000, "0a", protected(CONFIRMABLE, CHANGED), "refused unexpected")
    node_starts()
    node_polls(0, "ask", health(7))
    node_is_idle(10, health(8))
    node_gets(1000, "0a", PROTECTED_REQUEST)
    node_polls(1000, "ask", health(8))

    story("A call to a node with a session that still works")
    node_starts()
    node_polls(0, "ask", health(7))
    node_is_idle(0, health(7, business="asking"))
    node_is_idle(100, health(8))
    node_is_called(1000, "0a")
    node_polls(1000, "ask", health(8))
    node_waits(1000, 16000, health(8, business="asking"))
    FILE.comment("Another call in this time is remembered.")
    node_is_called(1500, "0a", 1)
    node_waits(1500, 16000, health(8, business="asking"))
    FILE.comment(
        "The answer comes, and settles all calls up to then. For a minute the node takes up no "
        "other one."
    )
    node_is_idle(2000, health(9))
    node_is_called(12500, "0a", 3)
    node_waits(61999, 62000, health(9))
    FILE.comment(
        "Then it asks once more. The Head was started again in the meantime, and nothing comes "
        "back."
    )
    node_polls(62000, "ask", health(9))
    node_waits(62000, 77000, health(9, business="asking"))
    node_waits(76999, 77000, health(9, business="asking"))
    node_polls(77000, "begin", health(9, business="asking"))

    story("If the Head has acknowledged a request, the node waits for what comes of that")
    node_starts()
    node_polls(0, "ask", health(7))
    node_is_idle(100, health(8))
    FILE.comment("A request that is open is as good as another question.")
    node_is_called(1000, "0a")
    node_waits(1000, 16000, health(8, business="asking"))
    node_waits(2000, 16000, health(8, business="promised"))
    node_is_idle(16000, health(8, business="promised"))
    node_is_idle(25000, health(9))
    FILE.comment(
        "That took 24 seconds, so the next time the Head has 48. Nothing comes, and the "
        "application gives the request up."
    )
    node_is_called(90000, "0a", 1)
    node_waits(90000, 138000, health(9, business="promised"))
    node_is_idle(138000, health(9, business="promised"))
    node_polls(140000, "begin", health(9))

    story("A call to a node whose session the Head has lost")
    node_starts()
    node_polls(0, "ask", health(7))
    node_is_called(1000, "0d")
    node_polls(1000, "ask", health(7))
    asking, given_up = health(7, business="asking"), health(7, 1)
    node_waits(15999, 16000, asking)
    FILE.comment("It begins although a request is open, because that will not get an answer.")
    message_1 = node_begins(16000, health=asking)
    FILE.comment(
        "The call came from an address that the node did not know. What is repeated goes there, "
        "too."
    )
    node_sends(18000, ("0a", "0d"), message_1, asking)
    node_waits(18000, 22000, given_up)
    head_starts()
    message_2 = head_answers(18010, message_1)
    node_gets(18020, "0d", message_2)
    FILE.comment("Message 3 goes to where message 2 came from.")
    message_3 = node_sends(18020, "0d", health=given_up)
    node_sends(20020, ("0d", "0a"), message_3, given_up)
    node_waits(20020, 24020, given_up)
    next_key = head_accepts(20030, message_3)
    session, message_4 = head_stores(20040)
    node_gets_message_4(20050, message_4, next_key, session, "0d")
    node_has_stored(20060)
    node_polls(20060, "ask", health(seen="0d", own_id="0c"))
    node_is_asked_for_handshake()
    FILE.comment("The next one goes there at once.")
    node_begins(76000, "0d", next_key, health=health(1, seen="none", own_id="0c"))


def another_head_is_there():
    story("Another Head has the address that the node was given")
    node_starts()
    another_head_starts()
    head_starts()
    FILE.comment("The Head of this node calls it from its new address.")
    node_is_called(0, "0d")
    message_1 = node_begins(0, random=1000)
    message_2 = head_answers(10, message_1, name="other")
    message_3 = node_answers(20, message_2)
    head_gets(30, "0b", message_3, "refused unknown-key", name="other")
    error = head_sends(30, "0b", name="other")
    node_gets(40, "0a", error, "refused error")
    FILE.comment(
        "Somebody has answered. So the other address has its turn after the shortest wait, which "
        "is 60000 + RANDOM mod 30001 from the beginning."
    )
    node_waits(30040, 61000)
    message_1 = node_begins(61000, "0d")
    from_message_1(61010, message_1, sender="0d")

    story("The session works, and another Head is quicker than the right one")
    seen_at_0d = functools.partial(health, seen="0d")
    node_starts(seen="0d")
    another_head_starts()
    node_polls(0, "ask", seen_at_0d(0))
    node_is_asked_for_handshake()
    FILE.comment(
        "Message 1 is for both addresses, and the answer comes from the second one. So the first "
        "one has a turn, and then the second one."
    )
    handshake_with_another_head(1000, "0d", "0a", health=seen_at_0d(1))
    FILE.comment(
        "A call from an address that is new counts for nothing here, because the session works."
    )
    node_is_called(5000, "0e")
    FILE.comment(
        "After each of them the node asks whether the session still works. There is no hurry, so "
        "the waits grow."
    )
    node_polls(31030, "ask", seen_at_0d(1))
    node_waits(31100, 121000, seen_at_0d(2))
    handshake_with_another_head(121000, "0d", "0a", health=seen_at_0d(2))
    node_polls(151030, "ask", seen_at_0d(2))
    now = seen_at_0d(3)
    node_waits(151100, 361000, now)
    message_1 = node_begins(361000, "0a", health=now)
    node_sends(363000, "0a", message_1, now)
    node_waits(363000, 367000, now)
    FILE.comment(
        "Nobody has answered, and that is no reason to doubt. The next message is for both again."
    )
    node_waits(406001, 841000, now)
    message_1 = node_begins(841000, "0d", health=now)
    node_sends(843000, ("0d", "0a"), message_1, now)
    node_waits(843000, 847000, now)

    story("The session gets lost while the addresses have their turns")
    node_starts(seen="0d")
    another_head_starts()
    now, asking = seen_at_0d(1), seen_at_0d(1, business="asking")
    node_polls(0, "ask", seen_at_0d(0))
    node_is_asked_for_handshake()
    node_is_called(500, "0e")
    handshake_with_another_head(1000, "0d", "0d", health=now)
    node_polls(31030, "ask", now)
    node_waits(31030, 46030, asking)
    FILE.comment(
        "Now the node looks for its Head from the beginning. Message 1 is for all addresses, and "
        "that of the call is one of them."
    )
    node_waits(46030, 61000, now)
    handshake_with_another_head(61000, "0d", "0a", health=now)
    node_polls(91030, "ask", now)
    FILE.comment(
        "It is urgent, so the next ones have their turn after a minute each: first the one of the "
        "call, then those before the one that has answered."
    )
    node_waits(91030, 106030, asking)
    node_waits(106030, 121000, now)
    node_begins(121000, "0e", health=now)
    node_waits(166001, 181000, now)
    node_begins(181000, "0d", health=now)
    node_waits(226001, 241000, now)
    node_begins(241000, "0a", health=now)
    FILE.comment(
        "That was the last one. So the next message is for all again, and the waits go on growing "
        "from one minute."
    )
    node_waits(286001, 361000, now)

    story("A stranger who calls all the time does not keep the node from hearing of its Head")
    node_starts()
    now = health(8, business="asking")
    node_polls(0, "ask", health(7))
    node_is_idle(100, health(8))
    node_is_called(1000, "0c")
    node_polls(1000, "ask", health(8))
    FILE.comment(
        "There are three places for new addresses. A call from a fourth one counts, but the node "
        "does not note where it came from."
    )
    for time, sender in enumerate(("0c", "0d", "0c", "0a", "0e", "0f"), 2):
        node_is_called(1000 * time, sender)
    node_waits(7000, 16000, now)
    message_1 = node_begins(16000, health=now)
    node_is_called(17000, "0f", 1)
    node_sends(18000, ("0a", "0c", "0d", "0e"), message_1, now)
    node_waits(18000, 22000, now)
    FILE.comment(
        "Nobody has answered. So all of them had their chance, and new ones take their places in "
        "this order."
    )
    node_waits(61001, 76000, now)
    node_is_called(62000, "0f", 2)
    node_is_called(63000, "0c", 2)
    message_1 = node_begins(76000, health=now)
    node_sends(78000, ("0a", "0f", "0c", "0e"), message_1, now)
    node_waits(78000, 82000, now)
    FILE.comment("Until one is needed, an address keeps its place.")
    node_waits(121001, 316000, now)
    message_1 = node_begins(316000, health=now)
    node_sends(318000, ("0a", "0f", "0c", "0e"), message_1, now)
    node_waits(318000, 322000, now)


def calls_and_questions():
    story("Calls that are none")
    node_starts()
    node_polls(0, "ask", health(7))
    FILE.comment(
        "Confirmable, with a token, with a payload, with another path, with another method, or "
        "with an option that has to be understood"
    )
    for data in (
        datagram(CONFIRMABLE, 0, "", POST, PATH),
        datagram(NOT_CONFIRMABLE, 0, "01", POST, PATH),
        datagram(NOT_CONFIRMABLE, 0, "", POST, PATH, b"\x01"),
        datagram(NOT_CONFIRMABLE, 0, "", POST, PATH[:1]),
        datagram(NOT_CONFIRMABLE, 0, "", GET, PATH),
        datagram(NOT_CONFIRMABLE, 0, "", POST, (*PATH, (coap.URI_QUERY, b"a"))),
    ):
        node_gets(0, "0a", data, "refused unexpected")
    node_is_idle(0, health(8))
    FILE.comment("The name of the server is allowed, and what can be skipped is skipped.")
    options = (coap.URI_HOST, b"a"), *PATH, FORMAT_OF_REQUEST
    node_gets(0, "0a", datagram(NOT_CONFIRMABLE, 9, "", POST, options))
    node_polls(0, "ask", health(8))

    story("A node that knows no address waits for a call")
    node_starts(given="none")
    node_is_idle(0)
    node_cannot_begin("bad-parameter")
    node_is_called(1000, "0d")
    node_begins(1000, "0d")
    FILE.comment("Or for its owner.")
    node_starts(given="none")
    node_is_idle(0)
    node_is_given("0a")
    message_1 = node_begins(1000)
    node_is_given("none")
    node_sends(3000, "0a", message_1)
    node_waits(3000, 7000)

    story("A question that cannot be asked at once")
    node_starts()
    time = 0
    for seconds in (1, 2, 4, 8, 16, 32, 64, 64):
        node_polls(time, "ask", health(3))
        node_waits(time, time + seconds * 1000, health(3))
        time += seconds * 1000
    FILE.comment("As long as a request of the node is open, there is nothing else to ask.")
    node_is_idle(time, health(3, business="asking"))
    node_polls(time, "ask", health(3, business="open"))
    node_is_idle(time, health(4))
    FILE.comment(
        "If a message is given up, the node doubts, and asks anew. When the session is lost, there "
        "is nothing more to ask."
    )
    node_starts()
    now = health(3, 1)
    node_polls(0, "ask", health(3))
    node_polls(900, "ask", now)
    node_waits(900, 1900, now)
    node_polls(1900, "ask", now)
    node_waits(1900, 3900, now)
    node_begins(15900, health=now)
    node_waits(60901, 135900, now)


def reasons_and_doubts():
    story(
        "Reasons that can wait: half of the key is used up, the Head asks for it, the session is "
        "old"
    )
    a_day = 86400000
    node_starts(longest_session=a_day)
    node_polls(0, "ask", health())
    node_waits(10, a_day, health(1))
    node_waits(1000, 121000, health(1, wear="half-worn", business="open"))
    node_begins(2000, health=health(1, wear="half-worn"))
    FILE.comment("It waits for two minutes at most, if something is open all the time.")
    node_starts(longest_session=a_day)
    node_polls(0, "ask", health())
    node_is_asked_for_handshake()
    node_waits(1000, 121000, health(1, business="open"))
    node_waits(60000, 121000, health(2, business="asking"))
    node_waits(120999, 121000, health(3, business="open"))
    node_begins(121000, health=health(3, business="open"))
    FILE.comment("That comes to nothing, and the reason remains.")
    node_waits(166001, 241000, health(5))
    node_waits(241000, 361000, health(5, business="open"))
    node_polls(241001, "begin", health(5))
    node_starts(longest_session=a_day)
    node_polls(5, "ask", health())
    node_waits(a_day + 4, a_day + 5, health(1))
    node_waits(a_day + 5, a_day + 120005, health(1, business="open"))
    node_polls(a_day + 6, "begin", health(1))
    FILE.comment("If the key is used up altogether, nothing that is open can come to an end.")
    node_starts()
    node_polls(0, "ask", health())
    node_waits(10, 120010, health(1, wear="half-worn", business="asking"))
    node_polls(20, "begin", health(1, wear="worn-out", business="asking"))

    story("A message has got no answer: the node doubts, and if nothing comes, the session is lost")
    node_starts()
    node_polls(0, "ask", health(3, 2))
    node_is_idle(0, health(3, 2, business="asking"))
    node_polls(1000, "ask", health(3, 3, business="open"))
    node_waits(1000, 16000, health(3, 3, business="asking"))
    FILE.comment("Another one is nothing new.")
    node_waits(5000, 16000, health(3, 4, business="asking"))
    FILE.comment("Now it is urgent, so it does not wait until nothing is open.")
    node_begins(16000, health=health(3, 4, business="asking"))
    node_waits(61001, 136000, health(3, 5))
    node_waits(61001, 136000, health(3, 5))
    FILE.comment(
        "Something from the Head arrives after all. So the session works, and there is no reason "
        "any more."
    )
    node_is_idle(70000, health(4, 5))
    FILE.comment(
        "That took more than a minute. So the next time the Head has two, which is the longest "
        "time."
    )
    node_polls(80000, "ask", health(4, 6))
    node_waits(80000, 200000, health(4, 6, business="asking"))
    FILE.comment(
        "This answer comes at once, and after that it is 15 seconds again. If it takes half of "
        "that, it stays so, but not if it takes longer."
    )
    node_is_idle(80100, health(5, 6))
    node_polls(90000, "ask", health(5, 7))
    node_waits(90000, 105000, health(5, 7, business="asking"))
    node_is_idle(97500, health(6, 7))
    node_polls(100000, "ask", health(6, 8))
    node_waits(100000, 115000, health(6, 8, business="asking"))
    node_is_idle(107501, health(7, 8))
    node_polls(110000, "ask", health(7, 9))
    node_waits(110000, 125002, health(7, 9, business="asking"))
    FILE.comment("If the key is used up altogether, there is no use in waiting for an answer.")
    worn_out = health(7, 9, wear="worn-out", business="asking")
    node_polls(110010, "begin", worn_out)
    node_waits(110010, 125002, worn_out)
    FILE.comment("If the session is gone altogether, nothing settles that but a handshake.")
    node_waits(110020, 170010)

    story("What is given up during a handshake counts after it")
    node_starts()
    node_polls(0, "ask", health(7))
    node_is_asked_for_handshake()
    node_begins(1000, health=health(8))
    node_waits(1010, 3000, health(8, 1))
    node_polls(46001, "ask", health(8, 1))
    node_waits(46001, 61001, health(8, 1, business="asking"))

    story("A node asks something from time to time")
    node_starts(longest_silence=600000)
    node_polls(0, "ask", health(3))
    node_waits(0, 600000, health(3, business="asking"))
    node_waits(50, 600050, health(4))
    node_waits(400000, 1000000, health(5))
    node_polls(1000000, "ask", health(5))
    node_waits(1000000, 1600000, health(5, business="asking"))
    node_waits(1000050, 1600050, health(6))
    FILE.comment(
        "During a handshake it asks nothing, because the answer could be lost. It does so after "
        "that."
    )
    node_is_asked_for_handshake()
    node_begins(1600000, health=health(6))
    node_waits(1600060, 1602000, health(6))
    node_polls(1645001, "ask", health(6))
    node_waits(1645001, 1720000, health(6, business="asking"))


def a_head_doubts():
    story("The Head asks a node for another handshake")
    node_starts()
    head_starts()
    next_key, session = whole_handshake()
    node_polls(60, "ask", health())
    head_hears(60, session, 1)
    head_drops_old_key(60, next_key)
    FILE.comment("Whatever is open: the wish is the next request.")
    head_hears(70000, session, 9, wear="half-worn", business="asking")
    head_polls(70000, "renew 1")
    head_waits(70000, 190000)
    head_polls(190000, "renew 1")
    FILE.comment("After the handshake there is no reason any more.")
    node_is_asked_for_handshake()
    third_key, session = whole_handshake(190000, next_key, ticket=3, health=health(9))
    head_hears(190050, session, 1)
    head_drops_old_key(190060, third_key, ticket=4)
    head_waits(400000, 4030050)

    story("The key of a session is used up at the Head")
    node_starts()
    head_starts()
    next_key, session = whole_handshake()
    head_hears(50, session, 1)
    head_drops_old_key(60, next_key)
    FILE.comment("It cannot accept anything any more, so a wish would be in vain. It calls.")
    head_hears(70000, session, 1, wear="worn-out")
    head_calls(70000, "0b", 0)
    head_waits(70000, 80000)
    head_hears(75000, session, 1, wear="worn-out")
    head_waits(75000, 80000)
    head_calls(80000, "0b", 1)
    head_waits(80000, 100000)
    FILE.comment(
        "If it has only used up its own numbers, it hears the node all the same. But it cannot "
        "answer, so it goes on calling."
    )
    head_hears(85000, session, 2, wear="worn-out")
    head_waits(85000, 100000)
    head_calls(100000, "0b", 2)

    story("A Head doubts the session again when it has given up a message")
    node_starts()
    head_starts()
    next_key, session = whole_handshake()
    head_hears(50, session, 1)
    head_drops_old_key(60, next_key)
    head_hears(100000, session, 5, 1)
    head_calls(100000, "0b", 0)
    head_waits(100000, 110000)
    FILE.comment("It gives up another one. That brings one more call, and the waits go on.")
    head_hears(105000, session, 5, 2)
    head_calls(105000, "0b", 1)
    head_waits(105000, 115000)
    head_calls(115000, "0b", 2)
    head_waits(115000, 135000)
    FILE.comment("Nothing is new, so the doubt goes on.")
    head_hears(115100, session, 5, 2)
    head_waits(115100, 135000)
    FILE.comment("The node shows that it still has the session. No call is owed any more.")
    head_hears(115500, session, 5, 3)
    head_waits(115500, 116000)
    head_hears(115900, session, 6, 3)
    head_waits(116000, 3955900)

    story("A Head that has heard nothing of a node for 64 minutes doubts the session")
    node_starts()
    head_starts()
    next_key, session = whole_handshake()
    head_hears(50, session, 1)
    head_drops_old_key(60, next_key)
    head_waits(60060, 3840050)
    head_waits(3840049, 3840050)
    head_calls(3840050, "0b", 0)
    head_waits(3840050, 3850050)
    head_calls(3850050, "0b", 1)
    head_waits(3850050, 3870050)
    FILE.comment("The node says something. So the next call comes after 64 minutes without a word.")
    head_hears(3860000, session, 2)
    head_waits(3860000, 7700000)


def limits():
    story("A handshake that cannot begin")
    node_starts()
    node_polls(0, "begin")
    random = random_of_node()
    node_cannot_begin("bad-parameter", own_id="-", random=random)
    node_cannot_begin("bad-parameter", own_id="010203040506", random=random)
    node_cannot_begin("bad-parameter", f"{NAME} {KEY[:30]}", random=random)
    node_cannot_begin("bad-parameter", f"{NAME} {'00' * 65}", random=random)
    node_cannot_begin("bad-parameter", f"010203040506070809 {KEY}", random=random)
    node_cannot_begin("failed", random="00" * 32 + random[64:])
    do(f"node-begin node {FIRST_KEY} 0b {random}", "ok")
    node_cannot_begin("busy", random=random)
    FILE.comment("The shortest key and the longest one, and the longest name")
    for key in (f"- {KEY[:32]}", f"0102030405060708 {KEY * 2}"):
        node_starts()
        head_starts(keys=key)
        whole_handshake(key=key)

    story("The last ID that a Head can take")
    head_starts(places=5)
    for time, taken in enumerate(("1111", "2222", "3333", "4444")):
        head_takes_id(time, f"1{time}", "0b", taken)
    _, message_1 = somebody_begins()
    head_gets(5, "0c", message_1, "refused failed", random_of_head(FOUR_IDS))

    story("A handshake keeps its place until its result is stored, however long that takes")
    node_starts(credential=LAMP, name="lamp")
    node_starts()
    head_starts()
    head_learns_of(2, LAMP)
    message_1 = node_begins(0, name="lamp")
    message_2 = head_answers(1, message_1, sender="0d")
    message_3 = node_answers(2, message_2, name="lamp")
    head_accepts(3, message_3, number=2, sender="0d")
    message_1 = node_begins(5)
    message_2 = head_answers(10, message_1, ids=FOUR_IDS)
    message_3 = node_answers(20, message_2)
    next_key = head_accepts(30, message_3, ticket=2)
    FILE.comment("Somebody else finds no place, and gets no answer.")
    _, another = somebody_begins("0c")
    head_gets(40, "0c", another, "refused failed")
    head_is_idle(40)
    for time in (2020, 6020, 14020, 30020):
        node_sends(time, "0a", message_3)
    session, message_4 = head_stores(61000, ticket=2)
    node_finishes(61010, message_4, next_key, session)
    head_hears(61010, session, 1)
    head_drops_old_key(61010, next_key, ticket=3)
    FILE.comment("The minute for copies has begun only now.")
    head_waits(61010, 121000)
    head_gets(120999, "0b", message_3)
    head_sends(120999, "0b", message_4)
    FILE.comment("Now the place can go to somebody else. The ID stays with the session.")
    head_takes_id(120999, "0c", "0c", "2222")

    story("Nobody gets more than half of the places from others")
    head_starts(places=4)
    first, second, third, fourth = (
        somebody_takes_place(time, sender) for time, sender in enumerate(("0b", "0c", "0d", "0e"))
    )
    FILE.comment(
        "Everything is taken. The first one more from 0c takes the place of the oldest one."
    )
    fifth = somebody_takes_place(4, "0c")
    has_lost_its_place(5, "0b", first)
    has_its_place(5, "0c", second)
    has_its_place(5, "0d", third)
    has_its_place(5, "0e", fourth)
    FILE.comment(
        "Now half of the places belong to 0c, and the next ones from there push out their own."
    )
    sixth = somebody_takes_place(6, "0c")
    seventh = somebody_takes_place(7, "0c")
    has_lost_its_place(8, "0c", second)
    has_lost_its_place(8, "0c", fifth)
    has_its_place(8, "0c", sixth)
    has_its_place(8, "0c", seventh)
    has_its_place(8, "0d", third)
    has_its_place(8, "0e", fourth)
    FILE.comment("Of three places these are two.")
    head_starts(places=3)
    first, second, third, fourth, fifth = (
        somebody_takes_place(time, sender)
        for time, sender in enumerate(("0b", "0c", "0d", "0c", "0c"))
    )
    has_lost_its_place(8, "0b", first)
    has_lost_its_place(8, "0c", second)
    has_its_place(8, "0d", third)
    has_its_place(8, "0c", fourth)
    has_its_place(8, "0c", fifth)

    story(
        "One address has half of the places, and the Head is still storing what has come of these"
    )
    node_starts(credential=LAMP, name="lamp")
    node_starts()
    head_starts(places=4)
    head_learns_of(2, LAMP)
    message_1 = node_begins(0, name="lamp")
    message_2 = head_answers(1, message_1, sender="0c")
    message_3 = node_answers(2, message_2, name="lamp")
    head_accepts(3, message_3, number=2, sender="0c")
    message_1 = node_begins(5)
    message_2 = head_answers(6, message_1, sender="0c")
    message_3 = node_answers(7, message_2)
    head_accepts(8, message_3, ticket=2, sender="0c")
    third = somebody_takes_place(9, "0d")
    fourth = somebody_takes_place(10, "0e")
    FILE.comment(
        "Neither a place of these two can go, nor one of somebody else. So the next one from there "
        "gets none."
    )
    _, another = somebody_begins()
    head_gets(11, "0c", another, "refused failed")
    head_waits(11, 100009)
    has_its_place(12, "0d", third)
    has_its_place(12, "0e", fourth)
    FILE.comment("Whoever has less takes the place of the oldest one that can go.")
    somebody_takes_place(13, "0f")
    has_lost_its_place(14, "0d", third)
    has_its_place(14, "0e", fourth)


def after_message_3():
    story("A handshake comes to nothing after message 3: the Head may have ended the session")
    node_starts()
    head_starts(places=3)
    node_polls(0, "ask", health(7))
    node_is_asked_for_handshake()
    message_3 = up_to_message_3(1000, health=health(8))
    FILE.comment(
        "Something that the Head has sent under the session before that arrives late. It settles "
        "nothing."
    )
    node_waits(1030, 3020, health(9))
    head_accepts(1040, message_3)
    head_stores(1050)
    FILE.comment("Message 4 is lost, and somebody has made the node wait for it.")
    node_gets(1060, "0a", acknowledgement_of(message_3))
    node_may_ask("no")
    node_polls(31060, "ask", health(9))
    node_may_ask("yes")
    asking = health(9, business="asking")
    node_waits(31060, 46060, asking)
    FILE.comment(
        "Nothing comes, because the Head has ended the session. That is urgent, so it need not "
        "wait until 121000."
    )
    node_waits(46060, 61000, asking)
    node_begins(61000, health=asking)
    FILE.comment("A handshake that comes to nothing before message 3 is no reason to doubt.")
    node_starts()
    node_polls(0, "ask", health(7))
    node_is_asked_for_handshake()
    node_begins(1000, health=health(8))
    node_waits(1010, 3000, health(8))
    node_waits(46001, 121000, health(8))

    story("A session that was taken for lost works after all, and somebody else answers message 1")
    node_starts()
    another_head_starts()
    node_polls(0, "ask", health(7))
    node_is_idle(100, health(8))
    asking = health(8, 1, business="asking")
    node_waits(1000, 16000, asking)
    handshake_with_another_head(16000, "0a", "0d", health=asking)
    FILE.comment(
        "Nobody could ask during the handshake. Now the node does, and gets an answer. So it needs "
        "no handshake any more."
    )
    node_polls(46030, "ask", health(8, 1))
    node_waits(46030, 61030, asking)
    node_is_idle(46100, health(9, 1))

    story("The storage of the node fails, and the Head has ended the session")
    node_starts()
    head_starts()
    node_polls(0, "ask", health(7))
    node_is_asked_for_handshake()
    message_3 = up_to_message_3(1000, health=health(8))
    next_key = head_accepts(1030, message_3)
    session, message_4 = head_stores(1040)
    node_gets_message_4(1050, message_4, next_key, session)
    node_has_stored(1060, has_worked=False)
    FILE.comment(
        "Whatever the node still hears under the old session, it must not ask anything under it."
    )
    node_waits(1060, 61060, health(9))
    node_may_ask("no")
    node_polls(61060, "store", health(9, 1))
    node_has_stored(61070)
    node_polls(61070, "ask", health(own_id="0c"))
    FILE.comment("The wish is settled as well.")
    node_is_idle(61080, health(1, own_id="0c"))
    FILE.comment("The next result gets its first new try after a minute again.")
    node_is_asked_for_handshake()
    now = health(2, own_id="0c")
    message_3 = up_to_message_3(61090, next_key, own_id="0d", health=now)
    third_key = head_accepts(61120, message_3, next_key, ticket=2)
    session, message_4 = head_stores(61130, ticket=2)
    node_gets_message_4(61140, message_4, third_key, session)
    node_has_stored(61150, has_worked=False)
    node_waits(61150, 121150, now)


def a_head_looks_for_its_node():
    story("A Head calls until the node has shown the session")
    node_starts()
    head_starts()
    next_key, session = whole_handshake()
    head_waits(60, 60040)
    head_waits(120039, 120040)
    head_calls(120040, "0b", 0)
    head_waits(120040, 360040)
    head_hears(120040, session)
    head_calls(360040, "0b", 1)
    head_hears(360040, session, 1)
    head_drops_old_key(360040, next_key)
    head_waits(360040, 4200040)
    FILE.comment(
        "Now the node uses a session that the Head does not have, so the Head doubts the one that "
        "it has."
    )
    head_gets_protected(400000, "0b")
    head_calls(400000, "0b", 2)
    head_waits(400000, 410000)
    node_starts()
    whole_handshake(400010, next_key, ticket=3, own_id="0c")
    FILE.comment("It has not shown this one yet, whatever it has shown before.")
    head_waits(520049, 520050)
    head_calls(520050, "0b", 3)

    story("A node gets no more than one call in a second")
    head_starts(given="0b")
    head_gets_protected(0, "0b")
    head_calls(0, "0b", 0)
    head_waits(0, 10000)
    head_gets_protected(100, "0b")
    head_waits(100, 1000)
    FILE.comment("Strangers do not use up its calls, and it does not use up theirs.")
    for number in range(1, 11):
        head_gets_protected(200, "0c")
        head_calls(200, "0c", number)
    head_gets_protected(200, "0c")
    head_waits(200, 1000)
    head_calls(1000, "0b", 11)
    head_waits(1000, 11000)
    head_calls(11000, "0b", 12)
    head_waits(11000, 31000)

    story("A Head hears through the session that a node has moved, and calls it there")
    node_starts()
    head_starts()
    next_key, session = whole_handshake()
    head_hears(50, session, 1, seen="0c")
    head_drops_old_key(60, next_key)
    FILE.comment(
        "What comes from 0c belongs to the node now. The address before is the other one, so a "
        "call goes there as well."
    )
    head_gets_protected(100, "0c")
    head_waits(100, 1040)
    head_calls(1040, ("0c", "0b"), 0)
    FILE.comment("What comes from 0e belongs to a stranger.")
    head_gets_protected(1100, "0e")
    head_calls(1100, "0e", 1)
    FILE.comment("A session that says nothing about the address changes nothing.")
    head_hears(1100, session, 1, seen="none")
    head_gets_protected(5000, "0b")
    head_calls(5000, ("0c", "0b"), 2)
    head_waits(5000, 15000)


def one_key_after_the_other():
    story("An old key that could not be erased goes at once after the next handshake")
    node_starts()
    head_starts()
    next_key, session = whole_handshake()
    head_hears(50, session, 1)
    head_polls(60, f"store 1 2 {next_key}")
    head_has_stored(60, 2, has_worked=False)
    node_polls(60, "ask", health())
    node_is_asked_for_handshake()
    third_key, session = whole_handshake(60000, next_key, ticket=3, health=health(1))
    FILE.comment("The next try was due at 60060. This is about another key.")
    head_hears(60050, session, 1)
    head_polls(60055, f"store 1 4 {third_key}")

    story("A late word about an old key says nothing about the next one")
    node_starts()
    head_starts()
    next_key, session = whole_handshake()
    head_hears(50, session, 1)
    head_polls(60, f"store 1 2 {next_key}")
    node_polls(60, "ask", health())
    node_is_asked_for_handshake()
    third_key, session = whole_handshake(60000, next_key, ticket=3, health=health(1))
    head_hears(60050, session, 1)
    head_has_stored(60050, 2)
    head_polls(60060, f"store 1 4 {third_key}")

    story("A Head can wish for a handshake again right after one")
    node_starts()
    head_starts()
    next_key, session = whole_handshake()
    head_hears(50, session, 1, wear="half-worn")
    head_drops_old_key(60, next_key)
    head_polls(60, "renew 1")
    node_polls(60, "ask", health())
    node_is_asked_for_handshake()
    third_key, session = whole_handshake(60000, next_key, ticket=3, health=health(1))
    head_hears(60050, session, 1, wear="half-worn")
    head_drops_old_key(60060, third_key, ticket=4)
    head_polls(60060, "renew 1")

    story("A call for one node does not swallow the wish for another one")
    node_starts()
    head_starts()
    next_key, session = whole_handshake()
    head_learns_of(2, LAMP, f"{NAME} {'ff' * 32}", given="0d")
    head_hears(50, session, 1, wear="half-worn")
    head_drops_old_key(60, next_key)
    head_calls(60, "0d", 0)
    head_polls(60, "renew 1")
    head_waits(60, 10060)

    story("Each of three nodes has two keys, and the last one uses its older one")
    head_without_nodes_starts()
    for number, credential_of_node in ((1, LAMP), (2, LAMP), (3, SENSOR)):
        older, newer = f"{NAME} {f'a{number}' * 32}", f"aaaa {f'b{number}' * 32}"
        head_learns_of(number, credential_of_node, f"{older} {newer}")
    node_starts()
    older = f"{NAME} {'a3' * 32}"
    message_3 = up_to_message_3(key=older)
    next_key = head_accepts(30, message_3, older, number=3)
    session, message_4 = head_stores(40, number=3)
    node_finishes(50, message_4, next_key, session)


def one_handshake_after_the_other():
    story("Message 3 with a token of one byte, and with none")
    for token, header in (("07", "6144000207"), ("", "60440002")):
        head_starts()
        side, message_1 = somebody_begins("0c")
        message_2 = head_answers(0, altered(message_1, token=bytes.fromhex(token)))
        head_accepts(10, request(somebody_answers(side, message_2), 2, token))
        head_has_stored(10, 1, "session ...")
        head_sends(10, "0b", f"{header}c140ff...")

    story("After a handshake that has succeeded the pauses begin with one minute again")
    node_starts()
    head_starts()
    node_begins(0)
    node_waits(45001, 120000)
    next_key, _ = whole_handshake(120000)
    node_is_asked_for_handshake()
    now = health(1, seen="none")
    node_begins(180000, key=next_key, health=now)
    FILE.comment(
        "This is the second one that has failed. But there was a good one in between, so the pause "
        "is 120000 again."
    )
    node_waits(225001, 300000, now)

    story("An address that was learned is not forgotten when the session does not name it any more")
    node_starts()
    head_starts(given="0b")
    next_key, session = whole_handshake()
    head_hears(50, session, 1, seen="0c", other="0e")
    head_drops_old_key(60, next_key)
    head_hears(70, session, 1, 1, seen="none")
    head_calls(1040, ("0c", "0e", "0b"), 0)
    head_waits(1040, 11040)
    node_is_idle(60, health(1, seen="0c", other="0d"))
    now = health(1, 1, seen="none")
    node_polls(60000, "ask", now)
    message_1 = node_begins(75000, "0c", next_key, health=now)
    node_sends(77000, ("0c", "0d", "0a"), message_1, now)
    node_waits(77000, 81000, now)

    story("The name of a shared key can have one byte, or none")
    for name_at_node, name_at_head, stated in (
        ("08", "07", "refused unknown-key"),
        ("-", "07", "refused unknown-key"),
        ("07", "07", "store 1 1 ..."),
        ("-", "-", "store 1 1 ..."),
    ):
        node_starts()
        head_starts(keys=f"{name_at_head} {KEY}")
        message_3 = up_to_message_3(key=f"{name_at_node} {KEY}")
        head_gets(30, "0b", message_3, stated)

    story("A node that has shown one session has to show the next one, too")
    node_starts()
    head_starts()
    next_key, session = whole_handshake()
    head_hears(50, session, 1)
    head_drops_old_key(50, next_key)
    node_is_asked_for_handshake()
    whole_handshake(60000, next_key, ticket=3, health=health(1))
    head_waits(180039, 180040)
    head_calls(180040, "0b", 0)
    head_waits(180040, 420040)

    story("A call that turns out to be right brings the next handshake forward")
    node_starts()
    head_starts()
    from_message_1(10, node_begins(0, random=30000))
    node_is_idle(100, health(1))
    FILE.comment(
        "The Head wants another handshake, and gives no answer to it. So the next one has to wait "
        "until 210000."
    )
    node_is_asked_for_handshake()
    node_waits(200, 90000, health(1))
    node_begins(90000, health=health(1), random=10000)
    node_waits(135001, 210000, health(1))
    node_is_called(136000, "0a")
    node_polls(136000, "ask", health(1))
    node_waits(136000, 151000, health(1, business="asking"))
    FILE.comment(
        "Now the session is lost, so the shortest wait is enough, and there is nothing more to ask."
    )
    node_waits(151000, 160000, health(1))
    node_polls(160000, "begin", health(1))

    story("A handshake that has succeeded settles every wish and every call")
    node_starts()
    head_starts()
    node_polls(0, "ask", health(7))
    node_is_asked_for_handshake()
    message_1 = node_begins(10, health=health(8))
    message_2 = head_answers(20, message_1)
    node_is_called(25, "0a")
    message_3 = node_answers(30, message_2, health=health(8))
    from_message_3(40, message_3)
    FILE.comment("This is the first question of every session, and nobody waits for its answer.")
    node_polls(60, "ask", health(own_id="0c"))
    node_is_idle(60, health(business="asking", own_id="0c"))
    node_is_idle(70, health(1, own_id="0c"))

    story("A node without a session has nothing to ask")
    node_starts(longest_session=50000, longest_silence=40000)
    node_polls(0, "begin")
    node_waits(0, 60000)

    story("The handshake that has begun last is too old as well when its node is added again")
    node_starts()
    head_starts()
    message_3 = up_to_message_3()
    head_removes(1)
    head_learns_of(1)
    head_gets(30, "0b", message_3, "refused too-old")
    head_sends(30, "0b")
    head_waits(30, 100010)

    story("A place that was used before is as good as a new one")
    node_starts()
    head_starts()
    next_key, _ = whole_handshake()
    node_starts()
    third_key, _ = whole_handshake(100, next_key, ticket=2, own_id="0c")
    FILE.comment(
        "Both places still wait for copies. The third handshake gets that of the first one."
    )
    node_starts()
    whole_handshake(200, third_key, ticket=3, own_id="0d")

    story("A late word that the keys are stored after all")
    node_starts()
    head_starts()
    message_3 = up_to_message_3()
    head_accepts(30, message_3)
    head_has_stored(40, 1, has_worked=False)
    head_has_stored(50, 1)
    head_waits(50, 100010)
    head_accepts(2030, message_3, ticket=2)
    head_has_stored(2030, 2, "session ...")

    story("What a Head knows about one session says nothing about the next one")
    node_starts()
    head_starts()
    next_key, session = whole_handshake()
    head_hears(50, session, 1, 1, wear="half-worn")
    head_drops_old_key(50, next_key)
    head_polls(50, "renew 1")
    node_is_asked_for_handshake()
    message_3 = up_to_message_3(60000, next_key, health=health(1))
    third_key = head_accepts(60030, message_3, next_key, ticket=3)
    head_gets_protected(60035, "0b")
    session, message_4 = head_stores(60040, ticket=3)
    node_finishes(60050, message_4, third_key, session)
    FILE.comment("No call and no wish is left. The node has two minutes to show the new session.")
    head_waits(60050, 120040)
    head_hears(60050, session)
    head_waits(60050, 120040)
    head_waits(120040, 180040)

    story("A handshake with a key that has gone keeps no place")
    node_starts()
    head_starts()
    _, session = whole_handshake()
    node_starts(name="thief")
    message_1 = node_begins(100, own_id="0c", name="thief")
    message_2 = head_answers(110, message_1, sender="0c")
    message_3 = node_answers(120, message_2, name="thief")
    head_accepts(130, message_3, ticket=2, sender="0c")
    head_hears(130, session, 1)
    head_gets(140, "0c", message_3, "refused unknown-handshake")

    story("Paths that are nearly the right one")
    node_starts()
    head_starts()
    node_polls(0, "ask", health(7))
    first, second = PATH
    for path in (
        (first, (URI_PATH, b"edhod")),
        ((URI_PATH, b".well-knowm"), second),
        (second, first),
    ):
        options = *path, FORMAT_OF_REQUEST
        data = datagram(CONFIRMABLE, 1, "01", POST, options, SOME_BEGINNING)
        head_gets(0, "0b", data, "refused unexpected", NOT_USED)
        node_gets(0, "0a", datagram(NOT_CONFIRMABLE, 0, "", POST, path), "refused unexpected")
    node_is_idle(0, health(8))

    story("Two nodes have been at the same address")
    head_starts(given="0b")
    head_learns_of(2, LAMP, f"{NAME} {'ff' * 32}", given="0c", seen="0b")
    head_calls(0, "0b", 0)
    head_calls(0, ("0b", "0c"), 1)
    head_waits(0, 10000)
    FILE.comment("Either of them can have sent this.")
    head_gets_protected(2000, "0b")
    head_calls(2000, "0b", 2)
    head_calls(2000, ("0b", "0c"), 3)
    head_waits(2000, 12000)

    story("A word about an earlier write does not mean that the old key is gone")
    node_starts()
    head_starts()
    next_key, session = whole_handshake()
    head_hears(50, session, 1)
    head_polls(50, f"store 1 2 {next_key}")
    head_has_stored(50, 1)
    head_waits(50, 60040)
    head_polls(60050, f"store 1 3 {next_key}")
    FILE.comment("Whichever of the two has worked, the old key is gone.")
    head_has_stored(60050, 2)
    head_waits(60050, 3840050)

    story("A node begins again while the Head still stores what came of the handshake before")
    node_starts()
    head_starts()
    first_message_3 = up_to_message_3()
    head_accepts(30, first_message_3)
    node_starts()
    message_3 = up_to_message_3(100, own_id="0c")
    next_key = head_accepts(130, message_3, ticket=2)
    FILE.comment("Nothing can come of the first one any more, and it keeps no place.")
    has_lost_its_place(140, "0b", first_message_3)
    head_has_stored(150, 1)
    session, message_4 = head_stores(160, ticket=2)
    node_finishes(170, message_4, next_key, session)


def addresses_of_a_head():
    story("Another device has the address that the Head had before, and refuses everything")
    node_starts(seen="0d")
    head_starts(given="0b")
    message_1 = node_begins(0, "0d")
    FILE.comment(
        "4.04 (Not Found), an empty acknowledgement, and a reset. The message still goes to the "
        "other address."
    )
    not_found = answer_to(message_1, b"", NOT_FOUND, options=())
    node_gets(10, "0d", not_found, "refused error")
    node_gets(10, "0d", acknowledgement_of(message_1), "refused unexpected")
    node_gets(10, "0d", empty(RESET, message_1), "refused unexpected")
    node_waits(10, 2000)
    node_sends(2000, ("0d", "0a"), message_1)
    node_waits(2000, 6000)
    message_2 = head_answers(2010, message_1)
    message_3 = node_answers(2020, message_2)
    FILE.comment(
        "A copy of message 3 goes to both as well. Only what comes from where message 2 came from "
        "counts."
    )
    node_sends(4020, ("0a", "0d"), message_3)
    not_found = answer_to(message_3, b"", NOT_FOUND, options=())
    node_gets(4030, "0d", not_found, "refused error")
    node_gets(4030, "0d", acknowledgement_of(message_3), "refused unexpected")
    node_waits(4030, 8020)
    next_key, _ = from_message_3(4040, message_3)
    FILE.comment(
        "From now on the right one comes first. The one before is the other one, so what is "
        "repeated goes there as well."
    )
    node_is_asked_for_handshake()
    message_1 = node_begins(60000, key=next_key, health=health(1))
    node_sends(62000, ("0a", "0d"), message_1, health(1))
    node_waits(62000, 66000, health(1))

    story("Somebody passes on the last two messages of a handshake from an address of their own")
    node_starts(given="none", seen="0a")
    head_starts(seen="0b")
    message_3 = up_to_message_3()
    next_key = head_accepts(30, message_3, sender="0c")
    session, message_4 = head_stores(40, sender="0c")
    node_finishes(50, message_4, next_key, session, sender="0c")
    FILE.comment(
        "Each of the two takes that for the address of the other one now. But neither forgets the "
        "one before."
    )
    head_calls(120040, ("0c", "0b"), 0)
    message_1 = node_begins(130000, "0c", next_key, own_id="0c")
    node_sends(132000, ("0c", "0a"), message_1)
    from_message_1(132010, message_1, next_key, ticket=2)
    FILE.comment("After this one it is the other way round.")
    head_calls(252040, ("0b", "0c"), 1)

    story("After a start each of the two looks at all the addresses that it has stored")
    node_starts(seen="0d", other="0c")
    message_1 = node_begins(0, "0d")
    node_sends(2000, ("0d", "0c", "0a"), message_1)
    node_waits(2000, 6000)
    head_starts(given="0b", seen="0e", other="0f")
    head_calls(0, ("0e", "0f", "0b"), 0)
    head_waits(0, 10000)
    FILE.comment("If nobody has stated one, the others are enough.")
    for learned in ({"seen": "0d"}, {"other": "0c"}):
        (address,) = learned.values()
        node_starts(given="none", **learned)
        message_1 = node_begins(0, address)
        node_sends(2000, address, message_1)
        node_waits(2000, 6000)

    story("A handshake that has succeeded makes the node forget where calls came from")
    node_starts()
    head_starts()
    node_is_called(0, "0d")
    message_1 = node_begins(0)
    node_is_called(0, "0e")
    next_key, _ = from_message_1(10, message_1)
    FILE.comment(
        "The node loses its session. That is urgent, so the addresses of calls would count."
    )
    message_1 = node_begins(60000, key=next_key, own_id="0c")
    node_sends(62000, "0a", message_1)
    node_waits(62000, 66000)

    story("A handshake begins with a key that cannot be used, or while there is another one")
    node_starts()
    node_begins(0)
    node_cannot_begin("bad-parameter", f"{NAME} {'00' * 15}", own_id="0c")
    node_cannot_begin("busy", own_id="0c")
    node_waits(0, 2000)


def every_address_has_a_turn():
    story("Another Head is quicker than whoever has called, and then every address has its turn")
    node_starts()
    another_head_starts()
    node_is_called(0, "0d")
    message_1 = node_begins(0)
    node_sends(2000, ("0a", "0d"), message_1)
    node_is_called(2005, "0e")
    another_head_answers(2010, message_1)
    node_waits(32030, 60000)
    FILE.comment("Now each of the two has its turn, and message 1 goes to no other address.")
    message_1 = node_begins(60000, "0d")
    node_sends(62000, "0d", message_1)
    node_waits(62000, 66000)
    node_waits(105001, 120000)
    message_1 = node_begins(120000, "0e")
    node_sends(122000, "0e", message_1)
    node_waits(122000, 126000)
    node_waits(165001, 180000)
    node_begins(180000)
    FILE.comment(
        "That was the last turn. The call from 0e is still noted, so the next handshake begins a "
        "minute after this one, and not after two."
    )
    node_waits(225001, 240000)
    message_1 = node_begins(240000)
    node_sends(242000, ("0a", "0d", "0e"), message_1)
    node_waits(285001, 480000)

    story("The answer in vain comes from the address of a call, and that one has the last turn")
    node_starts()
    another_head_starts()
    node_is_called(0, "0d")
    message_1 = node_begins(0)
    node_sends(2000, ("0a", "0d"), message_1)
    node_is_called(2005, "0e")
    another_head_answers(2010, message_1, "0d")
    node_waits(32030, 60000)
    for time, to in ((60000, "0e"), (120000, "0a"), (180000, "0d")):
        node_begins(time, to)
        node_waits(time + 45001, time + 60000)

    story("When the address of a call has had its chance, and who has a turn")
    node_starts(seen="0b")
    another_head_starts()
    for sender in ("0d", "0e", "0f"):
        node_is_called(0, sender)
    handshake_with_another_head(0, "0b", "0a")
    FILE.comment(
        "Somebody has answered before message 1 has gone to these three. So they keep their "
        "places, and there is none for another address."
    )
    node_is_called(5000, "1a", 1)
    node_waits(30030, 60000)
    node_is_called(40000, "1a", 2)
    message_1 = node_begins(60000, "0d")
    node_sends(62000, "0d", message_1)
    node_waits(62000, 66000)
    FILE.comment(
        "This one had its turn. The new address takes its place, but not its turn, because that is "
        "over."
    )
    node_waits(105001, 120000)
    node_is_called(105002, "1a", 3)
    FILE.comment(
        "This one had its turn, too, although the answer comes from an address that nobody knows."
    )
    handshake_with_another_head(120000, "0e", "1b")
    node_waits(150030, 180000)
    node_is_called(150040, "1c", 4)
    node_begins(180000, "0f")
    node_waits(225001, 240000)
    FILE.comment(
        "A turn whose address is gone is left out. A new address has one, because its place is "
        "still to come."
    )
    node_is_given("0c")
    FILE.comment("But then the node looks for its Head from the beginning.")
    node_waits(225002, 240000)
    message_1 = node_begins(240000, "0b")
    node_sends(242000, ("0b", "0c", "1a", "1c", "0f"), message_1)
    node_waits(242000, 246000)

    story("An address is gone before it can have the last turn, and message 1 is for all again")
    node_starts(seen="0b")
    another_head_starts()
    handshake_with_another_head(0, "0b", "0a")
    node_waits(30030, 60000)
    node_begins(60000, "0b")
    node_waits(105001, 120000)
    node_is_given("none")
    node_is_called(105002, "0d")
    message_1 = node_begins(120000, "0b")
    node_sends(122000, ("0b", "0d"), message_1)
    node_waits(122000, 126000)

    story("A single address has no turn of its own")
    node_starts()
    another_head_starts()
    handshake_with_another_head(0, "0a", "0a")
    node_waits(30030, 120000)
    handshake_with_another_head(120000, "0a", "0c")
    node_waits(150030, 360000)

    story("A node sleeps for so long that message 1 goes to the first address only")
    node_starts(seen="0b")
    node_is_called(0, "0d")
    node_begins(0, "0b")
    node_waits(50000, 60000)
    for time, to, pause in ((60000, "0a", 60000), (120000, "0d", 60000), (180000, "0b", 120000)):
        node_begins(time, to)
        node_waits(time + 50000, time + pause)
    FILE.comment("Here it wakes in time to repeat the message once, and that goes to all.")
    message_1 = node_begins(300000, "0b")
    node_sends(340000, ("0b", "0a", "0d"), message_1)
    node_waits(390000, 540000)


def calls_of_another_head():
    def another_head_refuses_six_times(sender):
        """The next handshake has to wait for 64 minutes. Returns when the last one has begun."""
        time = 0
        for minutes in (2, 4, 8, 16, 32, 64):
            begun, time = time, time + minutes * 60000
            handshake_with_another_head(begun, "0a", sender, refuses=True, random=20000)
            node_waits(begun + 30030, time)
        return begun

    story(
        "A call from another Head makes the wait shorter, but not as short as one from anywhere "
        "else"
    )
    node_starts()
    another_head_starts()
    begun = another_head_refuses_six_times("0c")
    FILE.comment(
        "The answers came from 0c, and so did the errors. But message 1 had gone to 0a only, so "
        "the other Head has that address as well. The shortest wait is 80000 here, and after a "
        "call from there it is 15 minutes more."
    )
    node_is_called(begun + 40000, "0a")
    node_waits(begun + 40000, begun + 980000)
    FILE.comment("Another call counts more, whichever comes first.")
    node_is_called(begun + 50000, "0d")
    node_is_called(begun + 50000, "0a")
    node_waits(begun + 50000, begun + 80000)
    FILE.comment("After that the wait is as long as before.")
    message_1 = node_begins(begun + 80000)
    node_sends(begun + 82000, ("0a", "0d"), message_1)
    node_waits(begun + 125001, begun + 80000 + 3840000)

    story("If there was no error to message 3, it may have been the right Head, but not 16 times")
    node_starts()
    another_head_starts()
    FILE.comment(
        "Message 4 may have been lost, or the storage of the Head was slow. So a call from there "
        "counts in full."
    )
    for count in range(15):
        time, minutes = 80000 * count, min(2 ** (count + 1), 64)
        handshake_with_another_head(time, "0a", "0a", random=20000)
        node_waits(time + 30030, time + minutes * 60000)
        node_is_called(time + 31000, "0a")
        node_waits(time + 31000, time + 80000)
    FILE.comment(
        "But if that has happened 16 times, something is wrong there for longer. Perhaps the "
        "storage of that Head does not work any more."
    )
    handshake_with_another_head(1200000, "0a", "0a", random=20000)
    node_waits(1230030, 1200000 + 3840000)
    node_is_called(1231000, "0a")
    node_waits(1231000, 1200000 + 980000)

    story("Two other Heads have the addresses that the node knows, and both call")
    node_starts(seen="0d")
    another_head_starts()
    FILE.comment("The first one answers before message 1 has gone to the second one.")
    handshake_with_another_head(0, "0d", "0d", refuses=True)
    node_waits(30030, 60000)
    node_is_called(31000, "0d")
    node_waits(31000, 60000)
    FILE.comment("Each has a turn. There is no longer wait before that, whoever calls.")
    handshake_with_another_head(60000, "0a", "0a", refuses=True)
    node_waits(90030, 120000)
    handshake_with_another_head(120000, "0d", "0d", refuses=True)
    node_waits(150030, 240000)
    FILE.comment(
        "The node remembers both. Now the wait has grown to two minutes, and neither of the two "
        "makes it any shorter. A third one does."
    )
    node_is_called(151000, "0d")
    node_is_called(152000, "0a")
    node_waits(152000, 240000)
    node_is_called(153000, "0e")
    node_waits(153000, 180000)

    story("Message 1 has gone to two addresses, and the answer comes from a third one")
    node_starts(seen="0d")
    another_head_starts()
    message_1 = node_begins(0, "0d")
    node_sends(2000, ("0d", "0a"), message_1)
    FILE.comment(
        "Nobody knows which of the two belongs to this Head. So nothing speaks against either of "
        "them."
    )
    another_head_answers(2100, message_1, "0e", refuses=True)
    node_waits(32120, 60000)
    node_begins(60000, "0a")
    node_waits(105001, 120000)
    node_begins(120000, "0d")
    node_waits(165001, 240000)
    node_is_called(166000, "0d")
    node_waits(166000, 180000)

    story("An address that takes the place of one of another Head counts for as much as any")
    node_starts()
    another_head_starts()
    begun = another_head_refuses_six_times("0a")
    FILE.comment(
        "Somebody states another address, and then the old one once more. Nothing is left of what "
        "the node had learned about it."
    )
    node_is_given("0d")
    node_is_given("0a")
    node_waits(begun + 40000, begun + 80000)
    node_begins(begun + 80000)
    node_waits(begun + 125001, begun + 200000)
    node_is_called(begun + 126000, "0a")
    node_waits(begun + 126000, begun + 140000)


def what_makes_a_wait_shorter():
    story("Somebody states where the Head is")
    node_starts()
    time = 0
    for minutes in (2, 4, 8, 16):
        begun, time = time, time + minutes * 60000
        node_begins(begun, random=7000)
        node_waits(begun + 45001, time)
    FILE.comment("The same address again is no news.")
    node_is_given("0a")
    node_waits(begun + 50000, time)
    FILE.comment("Without any address there is nothing to do.")
    node_is_given("none")
    node_is_idle(begun + 50000)
    FILE.comment(
        "Another one is news, also if the node knows it from a call. Then the shortest wait is "
        "enough, which was drawn at the beginning, and the waits start again, too."
    )
    node_is_given("0e")
    node_waits(begun + 50000, begun + 67000, random=9999)
    message_1 = node_begins(begun + 67000, "0e")
    node_is_given("0d")
    FILE.comment(
        "This comes during a handshake. That goes on, now to the new address as well, and the node "
        "looks anew after it."
    )
    node_sends(begun + 69000, ("0e", "0d"), message_1)
    node_waits(begun + 69000, begun + 73000)
    node_waits(begun + 112001, begun + 127000)
    node_begins(begun + 127000, "0d")
    node_waits(begun + 172001, begun + 247000)
    FILE.comment("If the session works, there is nothing to look for.")
    node_starts()
    node_polls(0, "ask", health(7))
    node_is_given("0e")
    node_is_idle(10, health(8))

    story("A wish of the Head makes no wait any shorter, because the session works")
    node_starts()
    node_polls(0, "ask", health(7))
    node_is_asked_for_handshake()
    node_begins(1000, health=health(8))
    node_waits(46001, 121000, health(8))
    node_is_asked_for_handshake()
    node_waits(46001, 121000, health(8))

    story("As long as the session works, nothing goes to where only a call has come from")
    node_starts()
    node_polls(0, "ask", health(7))
    node_is_called(10, "0d")
    node_is_asked_for_handshake()
    message_1 = node_begins(1000, health=health(8))
    node_sends(3000, "0a", message_1, health(8))
    node_waits(3000, 7000, health(8))
    FILE.comment("Its key is used up while message 1 is still under way.")
    worn_out = health(8, wear="worn-out")
    node_sends(7000, ("0a", "0d"), message_1, worn_out)
    node_waits(7000, 15000, worn_out)
    node_waits(46001, 61000, worn_out)

    story("A Head with several addresses answers from others than the one that it was asked at")
    node_starts()
    head_starts()
    message_1 = node_begins(0)
    message_2 = head_answers(10, message_1)
    FILE.comment(
        "The token shows that this is the answer. Message 3 goes to where it came from, and only "
        "then to the address that the node knows."
    )
    message_3 = node_answers(20, message_2, sender="0c")
    node_sends(3020, ("0c", "0a"), message_3)
    FILE.comment("An acknowledgement from there says nothing, and neither does an error.")
    node_gets(3030, "0a", acknowledgement_of(message_3), "refused unexpected")
    error = answer_to(message_3, b"", BAD_REQUEST)
    by_itself = altered(error, type=NOT_CONFIRMABLE, id=0x4321)
    node_gets(3030, "0a", by_itself, "refused error")
    node_waits(3030, 7020)
    next_key = head_accepts(3040, message_3)
    session, message_4 = head_stores(3050)
    node_gets_message_4(3060, message_4, next_key, session, sender="0d")
    FILE.comment("The session begins with the address from which message 4 came.")
    node_has_stored(3070)
    node_polls(3070, "ask", health(seen="0d"))
    node_polls(3080, "ask", health(0, 1, seen="0d"))
    node_waits(18080, 60000, health(0, 1, seen="0d"))
    node_begins(60000, "0d")


# Each story from here on was written for one rule that no story before it had tested. The comment
# in front of it says which one, in the words of the chapter


def rules_about_calls():
    # 3.10: "until a handshake has sent message 1 there and no message 2 has come from anywhere"
    story(
        "The addresses of calls keep their places if message 1 went there, too, but somebody else "
        "was quicker"
    )
    node_starts()
    another_head_starts()
    for sender in ("0d", "0e", "0f"):
        node_is_called(0, sender)
    message_1 = node_begins(0)
    node_sends(2000, ("0a", "0d", "0e", "0f"), message_1)
    another_head_answers(2010, message_1)
    node_waits(32030, 60000)
    FILE.comment(
        "Message 1 has gone to all three, but somebody has answered. So none of them had its "
        "chance, and another address finds no place."
    )
    node_is_called(40000, "1a")
    for time, to in ((60000, "0d"), (120000, "0e"), (180000, "0f")):
        node_begins(time, to)
        node_waits(time + 45001, time + 60000)

    # 3.9: "if somebody states another address of the Head than before"
    story(
        "Nobody knows any more where the Head is, and somebody states an address that the node has "
        "learned"
    )
    node_starts(seen="0b")
    message_1 = node_begins(0, "0b")
    node_sends(2000, ("0b", "0a"), message_1)
    node_waits(45001, 120000)
    FILE.comment(
        "If there is no stated address any more, that is no new one. The other one is still there."
    )
    node_is_given("none")
    node_waits(46000, 120000)
    FILE.comment("This is another one than before, although the node has seen its Head there.")
    node_is_given("0b")
    node_waits(47000, 60000)

    # 3.9: "A call can make one wait shorter"
    story("A call from another Head makes no wait longer")
    node_starts()
    another_head_starts()
    handshake_with_another_head(0, "0a", "0a", refuses=True)
    node_waits(30030, 120000)
    FILE.comment("Fifteen minutes after the shortest wait would be 960000.")
    node_is_called(40000, "0a")
    node_waits(40000, 120000)

    # 3.10: "If the reason for a handshake is not urgent, or if there is none, the node doubts"
    story("A call from another Head is a reason to doubt a session that works, too")
    node_starts()
    another_head_starts()
    node_polls(0, "ask", health(3))
    node_is_idle(10, health(4))
    node_is_asked_for_handshake()
    handshake_with_another_head(10, "0a", "0a", refuses=True, health=health(4))
    node_polls(30040, "ask", health(4))
    node_waits(30100, 120010, health(5))
    FILE.comment("The quiet minute is over at 90100.")
    node_is_called(100000, "0a")
    node_polls(100000, "ask", health(5))
    node_waits(100000, 115000, health(5, business="asking"))

    # 3.10: "Until then no handshake begins"
    story("While a node doubts its session, no handshake begins")
    node_starts()
    node_polls(0, "ask", health(3))
    node_is_idle(10, health(4))
    node_is_called(1000, "0a")
    node_polls(1000, "ask", health(4))
    node_is_asked_for_handshake()
    FILE.comment("The conversation could not take the question. It comes again after a second.")
    node_waits(1010, 2000, health(4))
    FILE.comment("The Head has the session. So now the wish counts.")
    node_polls(2000, "begin", health(5))

    # 3.10: "The node takes it up when no handshake is under way and it does not doubt already"
    story("A call that comes during a doubt is settled with it")
    node_starts()
    another_head_starts()
    node_polls(0, "ask", health(3))
    node_polls(1000, "ask", health(3, 1))
    handshake_with_another_head(16000, "0a", "0a", health=health(3, 1))
    node_polls(46030, "ask", health(3, 1))
    node_is_called(47000, "0d")
    node_waits(47000, 61030, health(3, 1, business="asking"))
    FILE.comment(
        "The answer comes. So the node has a session, and the call is settled, too. It has made no "
        "wait shorter."
    )
    node_is_idle(48000, health(4, 1))
    node_is_asked_for_handshake()
    node_waits(50000, 136000, health(4, 1))

    # 3.10: "When the session is lost, there is nothing more to ask"
    story("When a session is lost, a long silence is no reason to ask")
    node_starts(longest_silence=40000)
    node_polls(0, "ask", health(3))
    node_waits(10, 40010, health(4))
    now = health(4, 1)
    node_polls(1000, "ask", now)
    message_1 = node_begins(16000, health=now)
    node_sends(18000, "0a", message_1, now)
    node_waits(61001, 136000, now)

    # 3.10: "is tried again after a second, then after two, and so on, up to 64"
    story("A long silence does not change when a question comes again")
    node_starts(longest_silence=5000)
    for time in (0, 1000, 3000):
        node_polls(time, "ask", health(3))
    node_waits(5000, 7000, health(3))
    node_polls(7000, "ask", health(3))

    # 3.10: "With such a key the node does not begin to doubt either"
    story("A node whose key is used up asks nothing after a handshake that has failed")
    node_starts()
    another_head_starts()
    node_polls(0, "ask", health(3))
    node_is_idle(10, health(4))
    worn_out = health(4, wear="worn-out")
    handshake_with_another_head(20, "0a", "0a", health=worn_out)
    node_waits(30050, 120020, worn_out)

    # 3.10: "from the beginning of the last doubt"
    story("How long the Head needs counts from the last doubt, and not from the first one")
    node_starts()
    another_head_starts()
    node_polls(0, "ask", health(3))
    node_is_idle(10, health(4))
    node_polls(1000, "ask", health(4, 1))
    handshake_with_another_head(16000, "0a", "0a", health=health(4, 1))
    node_polls(46030, "ask", health(4, 1))
    FILE.comment("This answer has taken two seconds, not 47.")
    node_is_idle(48030, health(5, 1))
    node_polls(200000, "ask", health(5, 2))
    node_waits(200000, 215000, health(5, 2, business="asking"))

    # 3.10: "Another call from an address that has a place changes nothing about it"
    story("Another call from an address that had its chance does not bring that back")
    node_starts()
    for sender in ("0d", "0e", "0f"):
        node_is_called(0, sender)
    message_1 = node_begins(0)
    node_sends(2000, ("0a", "0d", "0e", "0f"), message_1)
    node_waits(45001, 120000)
    node_is_called(50000, "0d")
    FILE.comment("So the new address takes the first place.")
    node_is_called(50001, "1a")
    message_1 = node_begins(60000)
    node_sends(62000, ("0a", "1a", "0e", "0f"), message_1)
    node_waits(62000, 66000)

    # 3.10: "A new address takes the first empty place"
    story("No address of a call has to go as long as there is an empty place")
    node_starts()
    node_is_called(0, "0d")
    message_1 = node_begins(0)
    node_sends(2000, ("0a", "0d"), message_1)
    node_waits(45001, 120000)
    node_is_called(50000, "1a")
    message_1 = node_begins(60000)
    node_sends(62000, ("0a", "0d", "1a"), message_1)
    node_waits(62000, 66000)

    # 3.10: "until a handshake has sent message 1 there"
    story("What has gone to the last address in a place was no chance for the new one")
    node_starts()
    for sender in ("0d", "0e", "0f"):
        node_is_called(0, sender)
    message_1 = node_begins(0)
    node_sends(2000, ("0a", "0d", "0e", "0f"), message_1)
    node_waits(45001, 120000)
    message_1 = node_begins(120000)
    node_sends(122000, ("0a", "0d", "0e", "0f"), message_1)
    FILE.comment(
        "This one takes the first place. The node sleeps, so it does not get message 1 any more."
    )
    node_is_called(123000, "1a")
    node_waits(165001, 180000)
    FILE.comment("So it still has to get its chance, and the next one takes the second place.")
    node_is_called(166000, "1b")
    message_1 = node_begins(180000)
    node_sends(182000, ("0a", "1a", "1b", "0f"), message_1)


def rules_about_success():
    # 3.7: "the one from which the last accepted message came"
    story("After a handshake the address from which message 4 came is the first one")
    node_starts()
    head_starts()
    message_1 = node_begins(0)
    next_key, _ = from_message_1(10, message_1, sender="0d")
    node_polls(60, "ask", health(seen="none"))
    node_is_asked_for_handshake()
    now = health(1, seen="none")
    message_1 = node_begins(60000, "0d", next_key, health=now)
    node_sends(62000, ("0d", "0a"), message_1, now)

    # 3.7: "One that succeeds ends them"
    story("A handshake that succeeds during the turns ends them")
    node_starts(seen="0b")
    another_head_starts()
    head_starts()
    node_is_called(0, "0d")
    handshake_with_another_head(0, "0b", "0b")
    node_waits(30030, 60000)
    next_key, _ = whole_handshake(60000)
    node_polls(60060, "ask", health(other="0e"))
    node_is_asked_for_handshake()
    now = health(1, other="0e")
    message_1 = node_begins(120000, key=next_key, health=now)
    node_sends(122000, ("0a", "0e"), message_1, now)
    node_waits(122000, 126000, now)

    # 3.10: "until a handshake succeeds or another address takes the place"
    story("After a handshake that has succeeded a call from where another Head was counts in full")
    node_starts()
    another_head_starts()
    head_starts()
    handshake_with_another_head(0, "0a", "0a", refuses=True)
    node_waits(30030, 120000)
    next_key, _ = whole_handshake(120000)
    message_1 = node_begins(180000, key=next_key, own_id="0c")
    node_sends(182000, "0a", message_1)
    node_waits(225001, 300000)
    node_is_called(226000, "0a")
    node_waits(226000, 240000)

    # 3.10: "and the Head has as much time as before"
    story("A handshake changes nothing about how long the Head has to show the session")
    node_starts()
    head_starts()
    node_polls(0, "ask", health(3))
    node_is_idle(10, health(4))
    node_polls(1000, "ask", health(4, 1))
    FILE.comment("That took 12 seconds, so from now on the Head has 24.")
    node_is_idle(13000, health(5, 1))
    node_is_asked_for_handshake()
    whole_handshake(13000, health=health(5, 1))
    node_polls(13060, "ask", health(own_id="0c"))
    node_is_idle(13100, health(1, own_id="0c"))
    node_polls(20000, "ask", health(1, 1, own_id="0c"))
    node_waits(20000, 44000, health(1, 1, business="asking", own_id="0c"))

    # 3.10: "But a handshake that succeeds ends the doubt"
    with RANDOM.bytes_of_its_own("a handshake ends the doubt"):
        story(
            "A handshake ends the doubt, and what comes after it does not count for how long the "
            "Head has"
        )
        node_starts()
        head_starts()
        node_polls(0, "ask", health(3))
        node_is_idle(10, health(4))
        FILE.comment("The Head was started again, and calls.")
        node_is_called(100000, "0a")
        node_polls(100000, "ask", health(4))
        asking = health(4, business="asking")
        node_waits(100000, 115000, asking)
        next_key, _ = whole_handshake(115000, health=asking)
        node_polls(115060, "ask", health(own_id="0c"))
        FILE.comment(
            "The node accepts something for the first time since the doubt began, 15 seconds ago. "
            "But the handshake has ended that one."
        )
        node_is_idle(115070, health(1, own_id="0c"))
        FILE.comment("The Head is started once more. It has 15 seconds again, and not 30.")
        node_is_called(200000, "0a")
        node_polls(200000, "ask", health(1, own_id="0c"))
        asking = health(1, business="asking", own_id="0c")
        node_waits(200000, 215000, asking)
        node_makes_message_1(215000, next_key, health=asking)

    # 3.10: "not before a minute has passed since the last doubt that was wrong"
    story("The quiet minute after a doubt goes on after a handshake")
    node_starts()
    head_starts()
    node_polls(0, "ask", health(3))
    node_is_idle(10, health(4))
    node_is_called(1000, "0a")
    node_polls(1000, "ask", health(4))
    node_is_idle(1010, health(5))
    node_is_asked_for_handshake()
    whole_handshake(1010, health=health(5))
    node_polls(1070, "ask", health(own_id="0c"))
    node_is_idle(1100, health(1, own_id="0c"))
    node_is_called(2000, "0a")
    node_waits(2000, 61010, health(1, own_id="0c"))
    node_polls(61010, "ask", health(1, own_id="0c"))

    # 3.7: "the other one"
    story("The other address of the Head is still known after a handshake")
    node_starts()
    head_starts()
    node_polls(0, "ask", health(3, other="0d"))
    node_is_asked_for_handshake()
    next_key, _ = whole_handshake(10, health=health(4, other="0d"))
    node_polls(70, "ask", health(own_id="0c"))
    node_is_asked_for_handshake()
    now = health(1, own_id="0c")
    message_1 = node_begins(60010, key=next_key, health=now)
    node_sends(62010, ("0a", "0d"), message_1, now)


def rules_about_turns():
    # 3.7: "or behind the first one if the node does not know that address"
    story(
        "Somebody answers from an address that the node does not know: the turns begin behind the "
        "first one"
    )
    node_starts(seen="0b")
    another_head_starts()
    handshake_with_another_head(0, "0b", "0d")
    node_waits(30030, 60000)
    for time, to, until in ((60000, "0a", 120000), (120000, "0b", 240000)):
        message_1 = node_begins(time, to)
        node_sends(time + 2000, to, message_1)
        node_waits(time + 45001, until)

    # 3.7: "One that is gone has none"
    story(
        "If the address that has its turn is gone, the next one has its turn, and not all of them"
    )
    node_starts(seen="0b")
    another_head_starts()
    node_is_called(0, "0d")
    handshake_with_another_head(0, "0b", "0b")
    node_waits(30030, 60000)
    node_is_given("none")
    message_1 = node_begins(60000, "0d")
    node_sends(62000, "0d", message_1)
    node_waits(62000, 66000)
    node_waits(105001, 120000)
    node_begins(120000, "0b")

    # 3.7: "they go there again and to all others that the node knows at that moment"
    story("Message 3 is repeated to all addresses, also if message 1 was for one of them only")
    node_starts(seen="0b")
    another_head_starts()
    handshake_with_another_head(0, "0b", "0b")
    node_waits(30030, 60000)
    message_1 = node_begins(60000)
    message_2 = head_answers(60010, message_1, name="other")
    message_3 = node_answers(60020, message_2)
    node_sends(62020, ("0a", "0b"), message_3)
    node_waits(62020, 66020)

    # 3.10: "until a handshake has sent message 1 there"
    story("Message 3 is no chance for the address of a call")
    node_starts()
    another_head_starts()
    for sender in ("0d", "0e", "0f"):
        node_is_called(0, sender)
    handshake_with_another_head(0, "0a", "0a")
    node_waits(30030, 60000)
    message_1 = node_begins(60000, "0d")
    message_2 = head_answers(60010, message_1, name="other")
    message_3 = node_answers(60020, message_2, "0d")
    node_sends(62020, ("0d", "0a", "0e", "0f"), message_3)
    node_gets(62030, "0d", acknowledgement_of(message_3))
    node_waits(92030, 120000)
    FILE.comment(
        "Only 0d had its chance. So there is one place for a new address, and no second one."
    )
    node_is_called(93000, "1a")
    node_is_called(93001, "1b")
    message_1 = node_begins(120000, "0e")
    node_sends(122000, "0e", message_1)
    node_waits(165001, 180000)
    node_begins(180000, "0f")


def rules_about_a_head():
    # 3.12: "the first empty acknowledgement of message 3 from where message 2 came from"
    story(
        "Neither a ping nor a reset acknowledges message 3, and a second error makes no time longer"
    )
    node_starts()
    another_head_starts()
    message_1 = node_begins(0)
    message_2 = head_answers(10, message_1, name="other")
    message_3 = node_answers(20, message_2)
    node_gets(30, "0a", empty(CONFIRMABLE, message_3), "refused unexpected")
    node_gets(30, "0a", empty(NOT_CONFIRMABLE, message_3), "unreadable type")
    node_gets(30, "0a", empty(RESET, message_3), "refused unexpected")
    node_waits(30, 2020)
    node_sends(2020, "0a", message_3)
    error = answer_to(message_3, b"", BAD_REQUEST, options=())
    node_gets(2030, "0a", error, "refused error")
    node_waits(2030, 32030)
    node_gets(10000, "0a", error, "refused error")
    node_waits(10000, 32030)

    # 3.10: "In one second a Head calls no more than ten nodes"
    story("Ten calls in a second, also if there was one some time before")
    head_without_nodes_starts()
    head_gets(0, "0c", ANOTHER_PROTECTED_REQUEST, "refused unexpected")
    head_calls(0, "0c", 0)
    for number in range(1, 13):
        head_gets(5000, "0c", ANOTHER_PROTECTED_REQUEST, "refused unexpected")
        if number <= 10:
            head_calls(5000, "0c", number)
        else:
            head_is_idle(5000)

    # 3.10: "As long as it doubts, it calls"
    story("Another address of a node whose session works brings no call")
    node_starts()
    head_starts(given="0b")
    head_calls(0, "0b", 0)
    next_key, session = whole_handshake()
    head_hears(100, session, 1)
    head_drops_old_key(100, next_key)
    head_is_given(1, "0d")
    head_waits(100, 60040)
    FILE.comment("As soon as the Head doubts again, it calls there, too.")
    head_hears(200, session, 1, 1)
    head_calls(1040, ("0b", "0d"), 1)

    # 3.6: "If message 3 comes with the older one, the node has not got the newer one"
    story("Message 4 gets lost twice, and the node still has the key that the Head knows")
    head_starts()
    for ticket, comment in enumerate(
        (
            "The first one.",
            "The node was started again, and has the same key. That is the older one now.",
            "So it is at the third time. If the Head had kept the two newer ones, this node would "
            "be locked out.",
        ),
        1,
    ):
        FILE.comment(comment)
        node_starts()
        time = 60000 * (ticket - 1)
        message_3 = up_to_message_3(time)
        head_accepts(time + 30, message_3, ticket=ticket)
        head_stores(time + 40, ticket)

    # 3.8: "if half of the places or more belong to handshakes from the same address as the new one"
    story("A handshake that is being stored counts for its address")
    node_starts()
    head_starts(places=4)
    old_messages_3 = {}
    for time, name in enumerate(("0d", "0e")):
        node_starts(name=name)
        message_1 = node_begins(0, name=name)
        message_2 = head_answers(time, message_1, sender=name)
        old_messages_3[name] = node_answers(5, message_2, name=name)
    message_1 = node_begins(10)
    message_2 = head_answers(20, message_1, sender="0c")
    message_3 = node_answers(30, message_2)
    head_accepts(40, message_3, sender="0c")
    FILE.comment(
        "This one is from 0c, too. Now half of the places belong to 0c, one of them with what is "
        "being stored."
    )
    for time, name in ((60, "n0"), (61, "n1")):
        node_starts(name=name)
        message_1 = node_begins(50, name=name)
        head_answers(time, message_1, sender="0c")
    FILE.comment(
        "So the second one has taken the place of the first one, and not that of the oldest one. "
        "That one is still there, but too old."
    )
    head_gets(70, "0d", old_messages_3["0d"], "refused too-old")


def rules_about_doubts():
    # 3.9: "A handshake that is under way goes on even if its reason has ended"
    story("The Head shows during a handshake that it still has the session")
    node_starts()
    node_polls(0, "ask", health(3))
    node_polls(1000, "ask", health(3, 1))
    message_1 = node_begins(16000, health=health(3, 1))
    FILE.comment("There is no reason for a handshake any more. This one goes on all the same.")
    node_waits(17000, 18000, health(4, 1))
    node_sends(18000, "0a", message_1, health(4, 1))
    FILE.comment("But when it has come to nothing, there is no other one.")
    node_is_idle(61001, health(4, 1))

    # 3.10: "A call can come from an address that the node does not know yet"
    story("A call from an address that the node knows otherwise takes no place from others")
    node_starts(seen="0b")
    node_polls(0, "ask", health(3, seen="0b", other="0e"))
    node_is_idle(10, health(4, seen="0b", other="0e"))
    for sender in ("0b", "0e", "0a", "0d", "0f", "1a"):
        node_is_called(1000, sender)
    FILE.comment(
        "The session is gone. So the addresses of calls count, too, and all three have found a "
        "place."
    )
    message_1 = node_begins(2000, "0b")
    node_sends(4000, ("0b", "0e", "0a", "0d", "0f", "1a"), message_1)

    # 3.10: "until a handshake has sent message 1 there and no message 2 has come from anywhere"
    story("Where message 1 went in the last handshake does not count for the next one")
    node_starts()
    another_head_starts()
    for sender in ("0d", "0e", "0f"):
        node_is_called(0, sender)
    message_1 = node_begins(0)
    node_sends(2000, ("0a", "0d", "0e", "0f"), message_1)
    another_head_answers(2010, message_1)
    node_waits(32030, 60000)
    node_begins(60000, "0d")
    node_waits(105001, 120000)
    FILE.comment("0d had its turn. So there is one place for a new address, and no second one.")
    node_is_called(106000, "1a")
    node_is_called(106001, "1b")
    for time, to in ((120000, "0e"), (180000, "0f")):
        node_begins(time, to)
        node_waits(time + 45001, time + 60000)

    # 3.12: "an answer to the request that is open"
    story("Before message 3 has gone out, nobody can have acknowledged it")
    node_starts()
    another_head_starts()
    message_1 = node_begins(0)
    message_2 = head_answers(10, message_1, name="other")
    node_gets(20, "0a", message_2)
    message_3 = request_that_is_ready()
    node_gets(20, "0a", acknowledgement_of(message_3), "refused unexpected")
    node_sends(20, "0a", message_3)
    node_gets(20, "0a", acknowledgement_of(message_3))

    # 3.10: "to the next message that the node has accepted"
    story("How long the Head needs is measured once, up to the next message")
    node_starts()
    node_polls(0, "ask", health(3))
    node_is_idle(10, health(4))
    node_polls(1000, "ask", health(4, 1))
    FILE.comment(
        "Six seconds are less than half of the time that the Head has. So it has that the next "
        "time, too."
    )
    node_is_idle(7000, health(5, 1))
    FILE.comment(
        "The next message has nothing to do with a doubt. No quiet minute begins, and the Head "
        "gets no more time."
    )
    node_is_idle(100000, health(6, 1))
    node_is_called(100010, "0a")
    node_polls(100010, "ask", health(6, 1))
    node_waits(100010, 115010, health(6, 1, business="asking"))
    FILE.comment(
        "The session is lost, but nobody begins a handshake. After 50 seconds it turns out to work."
    )
    node_polls(115010, "begin", health(6, 1))
    node_is_idle(150010, health(7, 1))
    node_polls(300000, "ask", health(7, 2))
    node_waits(300000, 400000, health(7, 2, business="asking"))

    # 3.9: "The node draws it when a handshake begins, and nothing makes the next one begin sooner"
    story(
        "Nothing takes the random part of the shortest wait away, not even a handshake that has "
        "succeeded"
    )
    node_starts()
    head_starts()
    node_makes_message_1(0, random=20000)
    message_1 = node_sends(0, "0a")
    next_key, _ = from_message_1(10, message_1)
    node_polls(60, "ask", health())
    node_is_asked_for_handshake()
    node_waits(100, 80000, health(1))
    node_makes_message_1(80000, next_key, health=health(1))

    # 3.10: "After a call from such an address"
    story("When the Head turns up somewhere else, a call from there counts in full")
    node_starts()
    another_head_starts()
    node_polls(0, "ask", health(3))
    node_polls(1000, "ask", health(3, 1))
    handshake_with_another_head(16000, "0a", "0a", refuses=True, health=health(3, 1))
    node_polls(46030, "ask", health(3, 1))
    FILE.comment(
        "Another Head is at 0a now. The right one still has the session, and answers from 0d."
    )
    node_is_idle(50000, health(4, 1, seen="0d", other="0a"))
    now = health(4, 2, seen="0d", other="0a")
    node_polls(200000, "ask", now)
    message_1 = node_begins(215000, "0d", health=now)
    node_sends(217000, ("0d", "0a"), message_1, now)
    node_waits(260001, 335000, now)
    node_is_called(261000, "0d")
    node_waits(261000, 275000, now)

    # 3.9: "A call can make one wait shorter"
    seen_at_0b = functools.partial(health, seen="0b")
    story("The session gets lost during the turns, and a call from that time counts once")
    node_starts(seen="0b")
    another_head_starts()
    node_polls(0, "ask", seen_at_0b(3))
    node_is_idle(10, seen_at_0b(4))
    node_is_asked_for_handshake()
    handshake_with_another_head(10, "0b", "0b", health=seen_at_0b(4))
    node_polls(30040, "ask", seen_at_0b(4))
    node_waits(30100, 120010, seen_at_0b(5))
    now = seen_at_0b(5, 1)
    node_polls(100000, "ask", now)
    node_is_called(101000, "0a")
    node_waits(101000, 115000, seen_at_0b(5, 1, business="asking"))
    FILE.comment(
        "Now the session is lost. The call counts for this handshake, and not for the one after it."
    )
    message_1 = node_begins(115000, "0b", health=now)
    node_sends(117000, ("0b", "0a"), message_1, now)
    node_waits(160001, 235000, now)

    # 3.10: "A message that is given up during a doubt, or when the session is lost, is nothing new"
    story("What is given up during a doubt is no reason for another one")
    node_starts()
    node_polls(0, "ask", health(3))
    node_is_idle(10, health(4))
    node_is_called(1000, "0a")
    node_polls(1000, "ask", health(4))
    FILE.comment(
        "Now a notification from before gets no acknowledgement either. The doubt is there already."
    )
    node_waits(5000, 16000, health(4, 1, business="asking"))
    node_is_idle(5010, health(5, 1))

    # 3.7: "The node acknowledges each one that has this token"
    story("A confirmable message with another token gets no acknowledgement")
    node_starts()
    message_1 = node_begins(0)
    useless = datagram(CONFIRMABLE, 7, "01020304", CHANGED, payload=b"\x00")
    node_gets(10, "0a", useless, "refused unexpected")
    node_waits(10, 2000)
    FILE.comment("With the right token it does, even if nothing in it can be used.")
    useless = altered(message_1, id=8, message=coap.Message(CHANGED, payload=b"\x00"))
    node_gets(20, "0a", useless, "refused malformed")
    node_sends(20, "0a", "60000008")

    # 3.9: "There are no turns any more, and message 1 is for all addresses"
    story(
        "The session works again during the turns, and then it is lost once more: the node looks "
        "for its Head anew"
    )
    node_starts(seen="0b")
    another_head_starts()
    node_polls(0, "ask", seen_at_0b(3))
    node_polls(1000, "ask", seen_at_0b(3, 1))
    handshake_with_another_head(16000, "0b", "0b", health=seen_at_0b(3, 1))
    node_polls(46030, "ask", seen_at_0b(3, 1))
    FILE.comment("The Head has the session after all. So there is no reason for a handshake.")
    node_is_idle(46090, seen_at_0b(4, 1))
    now = seen_at_0b(4, 2)
    node_polls(50000, "ask", now)
    FILE.comment("Now it is lost. 0a would have had its turn, but message 1 is for all again.")
    message_1 = node_begins(76000, "0b", health=now)
    node_sends(78000, ("0b", "0a"), message_1, now)

    # 3.7: "the turns go on and do not begin again"
    story(
        "The session works again during the turns, and the wish for another one remains: the turns "
        "go on"
    )
    node_starts(seen="0b")
    another_head_starts()
    node_polls(0, "ask", seen_at_0b(3))
    node_is_asked_for_handshake()
    node_polls(1000, "ask", seen_at_0b(3, 1))
    handshake_with_another_head(16000, "0b", "0b", health=seen_at_0b(3, 1))
    node_polls(46030, "ask", seen_at_0b(3, 1))
    now = seen_at_0b(4, 1)
    node_waits(46090, 76000, now)
    message_1 = node_begins(76000, health=now)
    node_sends(78000, "0a", message_1, now)
    node_waits(78000, 82000, now)

    # 3.10: "not before a minute has passed since the last doubt that was wrong"
    story("The quiet minute goes on when the key is used up")
    node_starts()
    node_polls(0, "ask", health(3))
    node_is_idle(10, health(4))
    node_is_called(1000, "0a")
    node_polls(1000, "ask", health(4))
    FILE.comment("The doubt was wrong. So until 61010 no call is taken up.")
    node_is_idle(1010, health(5))
    worn_out = health(5, wear="worn-out")
    message_1 = node_begins(2000, health=worn_out)
    node_sends(4000, "0a", message_1, worn_out)
    node_waits(47001, 122000, worn_out)
    node_is_called(48000, "0a")
    node_waits(48000, 61010, worn_out)
    node_waits(61010, 62000, worn_out)

    # 3.10: "The node remembers that there was one"
    with RANDOM.bytes_of_its_own("a call that has to wait"):
        story("A call that has to wait is not forgotten when a handshake begins")
        node_starts()
        node_polls(0, "ask", health(3))
        node_is_idle(10, health(4))
        node_is_called(1000, "0a")
        node_polls(1000, "ask", health(4))
        FILE.comment("The doubt was wrong. The next call comes in the quiet minute after it.")
        node_is_idle(1010, health(5))
        node_is_called(1500, "0a")
        node_waits(1500, 61010, health(5))
        FILE.comment("The key is used up, so a handshake begins all the same. Nobody answers.")
        message_1 = node_begins(2000, health=worn_out)
        node_sends(4000, "0a", message_1, worn_out)
        FILE.comment("Without the call the next one would begin at 122000.")
        node_waits(47001, 61010, worn_out)
        node_waits(61010, 62000, worn_out)
        node_makes_message_1(62000, health=worn_out)

    # 3.10: "A second begins with the first call after the last one was over"
    story("A second begins with a call, so nineteen can go out one after the other")
    head_without_nodes_starts()
    number = 0
    for time, tries, calls in ((0, 1, 1), (999, 10, 9), (1000, 11, 10)):
        for count in range(tries):
            head_gets(time, "0c", ANOTHER_PROTECTED_REQUEST, "refused unexpected")
            if count < calls:
                head_calls(time, "0c", number)
                number += 1
            else:
                head_is_idle(time)


def rules_about_another_head():
    # 3.7: "One that is gone has none"
    story("If the address with the last turn is gone, the turns are over")
    node_starts(seen="0b")
    another_head_starts()
    message_1 = node_begins(0, "0b")
    node_sends(2000, ("0b", "0a"), message_1)
    another_head_answers(2010, message_1)
    node_waits(32030, 60000)
    node_begins(60000, "0b")
    FILE.comment(
        "Now 0a would be the last one. But nobody knows it any more, so message 1 is for all "
        "again, and the waits grow."
    )
    node_is_given("none")
    node_waits(105001, 180000)

    # 3.10: "until a handshake succeeds or another address takes the place"
    story("An address that takes the place of another Head begins from nothing")
    node_starts()
    another_head_starts()
    for sender in ("0d", "0e", "0f"):
        node_is_called(0, sender)
    message_1 = node_begins(0)
    node_sends(2000, ("0a", "0d", "0e", "0f"), message_1)
    another_head_answers(2010, message_1, "0d", refuses=True)
    node_waits(32030, 60000)
    for time, to in ((60000, "0e"), (120000, "0f"), (180000, "0a")):
        node_begins(time, to)
        node_waits(time + 45001, time + 60000)
    handshake_with_another_head(240000, "0d", "0d", refuses=True)
    node_waits(270030, 360000)
    FILE.comment(
        "Every address has had its turn. So this one takes the place of the first one, and its "
        "call counts in full."
    )
    node_is_called(271000, "1a")
    node_waits(271000, 300000)
    message_1 = node_begins(300000)
    node_sends(302000, ("0a", "1a", "0e", "0f"), message_1)
    node_waits(345001, 540000)
    FILE.comment(
        "So does the next one. That another Head was in this place before does not matter."
    )
    node_is_called(346000, "1a")
    node_waits(346000, 360000)

    # 3.10: "an address belongs to another Head if message 2 came from there"
    story("A Head that was away for long is not taken for another one")
    node_starts()
    FILE.comment(
        "Nobody answers message 1. That happens 17 times, and it says nothing about whose address "
        "this is."
    )
    time = 0
    for count in range(17):
        begun, time = time, time + min(2 ** (count + 1), 64) * 60000
        node_begins(begun)
        node_waits(begun + 45001, time)
    node_is_called(begun + 46000, "0a")
    node_waits(begun + 46000, begun + 60000)

    # 3.7: "From any other address they mean nothing"
    story("An error to message 3 counts only if it comes from where message 2 came from")
    node_starts()
    another_head_starts()
    message_1 = node_begins(0)
    message_2 = head_answers(10, message_1, name="other")
    message_3 = node_answers(20, message_2)
    head_gets(30, "0b", message_3, "refused unknown-key", name="other")
    error = head_sends(30, "0b", name="other")
    node_gets(40, "0d", error, "refused error")
    node_waits(45021, 120000)
    FILE.comment("So a call from the address of the Head counts in full.")
    node_is_called(46000, "0a")
    node_waits(46000, 60000)


def rules_about_an_answer():
    # 3.7: "the node acknowledges each one that has its token and no critical option"
    story("A confirmable answer with an option that has to be understood gets no acknowledgement")
    node_starts()
    message_1 = node_begins(0)
    unknown = coap.Message(CHANGED, ((2049, b""),), b"\x00")
    node_gets(10, "0a", altered(message_1, id=0x4321, message=unknown), "refused unexpected")
    node_waits(10, 2000)
    FILE.comment("Without the option it is of no use, either. But the node acknowledges it.")
    of_no_use = coap.Message(CHANGED, (), b"\x00")
    node_gets(20, "0a", altered(message_1, id=0x4322, message=of_no_use), "refused malformed")
    node_sends(20, "0a", "60004322")
    node_waits(20, 2000)

    # 3.7: "As long as this request is open"
    story("Message 2 comes in a message of its own, and once more when it is of no use any more")
    node_starts()
    head_starts()
    message_1 = node_begins(0)
    node_gets(10, "0a", acknowledgement_of(message_1), "refused unexpected")
    message_2 = altered(head_answers(10, message_1), type=CONFIRMABLE, id=0x4321)
    node_gets(20, "0a", message_2)
    node_sends(20, "0a", "60004321")
    message_3 = node_sends(20, "0a")
    FILE.comment("The acknowledgement gets lost. But message 1 has its answer.")
    node_gets(2010, "0a", message_2, "refused unexpected")
    node_waits(2010, 2020)
    from_message_3(2015, message_3)

    # 3.12: "the first empty acknowledgement of message 3"
    story("An acknowledgement with another message ID does not end the repetition of message 3")
    node_starts()
    head_starts()
    message_3 = up_to_message_3()
    right = acknowledgement_of(message_3)
    node_gets(30, "0a", altered(right, id=parts(right).id ^ 1), "refused unexpected")
    node_waits(30, 2020)
    node_sends(2020, "0a", message_3)
    node_gets(2030, "0a", right)
    node_waits(2030, 32030)


def rules_about_other_addresses():
    # 2.2: "When the first of these changes, the address before becomes the second one"
    story("A node learns the first address of its Head, and keeps the other one")
    node_starts(given="none", other="0d")
    head_starts()
    message_1 = node_begins(0, "0d")
    message_2 = head_answers(10, message_1)
    message_3 = node_answers(20, message_2, "0a")
    next_key, _ = from_message_3(30, message_3)
    state = health(1, wear="worn-out")
    message_1 = node_begins(60000, key=next_key, health=state)
    node_sends(62000, ("0a", "0d"), message_1, state)

    story("A Head learns the first address of a node, and keeps the other one")
    node_starts()
    head_starts(other="0d")
    head_calls(0, "0d", 0)
    head_waits(0, 10000)
    whole_handshake(100)
    head_calls(120140, ("0b", "0d"), 1)


def rules_about_keys_and_storage():
    # 3.2: "16 to 64 bytes for the key, and at most 8 for the name", "The two must be different"
    story("Keys and credentials that nobody can use")
    head_without_nodes_starts()
    another_key = f"{NAME} {'11' * 15}"
    for keys in (
        another_key,
        f"{NAME} {'11' * 65}",
        f"{'01' * 9} {KEY}",
        f"{FIRST_KEY} {another_key}",
    ):
        head_learns_of(1, keys=keys, stated="refused bad-parameter")
    FILE.comment("These can be used, although Nona does not make them.")
    head_learns_of(1, keys=f"{NAME} {'11' * 16}")
    head_learns_of(2, keys=f"{'01' * 8} {'11' * 64}")
    FILE.comment("The credential of the Head itself, one that is cut off, and two in a row.")
    for wrong in (HEAD, HEAD[:-2], SENSOR + LAMP):
        head_learns_of(3, wrong, stated="refused bad-parameter")
        do(f"node node 0a none none {wrong} {HEAD} 0 0", "refused bad-parameter")

    # 3.6: "In step 2 ... The node tries to store the same result once more", and only then
    story("A word about the storage that nobody waits for changes nothing")
    node_starts()
    head_starts()
    node_has_stored(0)
    node_has_stored(0, has_worked=False)
    message_1 = node_begins(0)
    node_has_stored(5)
    message_2 = head_answers(10, message_1)
    message_3 = node_answers(20, message_2)
    next_key = head_accepts(30, message_3)
    session, message_4 = head_stores(40)
    node_gets_message_4(50, message_4, next_key, session)
    node_has_stored(50, has_worked=False)
    node_waits(50, 60050)
    FILE.comment("The caller has tried sooner, and that has worked. Then it says so once more.")
    node_has_stored(60)
    node_is_asked_for_handshake()
    node_has_stored(70)
    FILE.comment(
        "So the wish of the Head is still there. And the time for another try is not left over "
        "from the first handshake."
    )
    state = health(1)
    message_3 = up_to_message_3(61000, next_key, health=state)
    last_key = head_accepts(61030, message_3, next_key, 2)
    session, message_4 = head_stores(61040, 2)
    node_gets_message_4(61050, message_4, last_key, session)
    node_is_idle(61050, state)

    # 3.6: "until one of these is reported as done. Each of them will do"
    story("The first of three tries to erase the old key has worked after all")
    node_starts()
    head_starts()
    next_key, session = whole_handshake()
    head_hears(100, session, 1)
    for time, ticket in ((100, 2), (60100, 3), (120100, 4)):
        head_polls(time, f"store 1 {ticket} {next_key}")
    head_has_stored(120200, 2)
    FILE.comment("So there is nothing left to erase. The next thing is a long silence.")
    head_waits(180100, 3840100)

    # 3.8: "unless nothing can come of it any more: ... or the Head has forgotten the node"
    story("A node is removed while its key is being stored, and that frees only its own place")
    node_starts()
    head_starts()
    head_learns_of(2, LAMP)
    message_3 = up_to_message_3()
    another = somebody_takes_place(25, "0c")
    head_accepts(30, message_3)
    head_removes(1)
    has_its_place(40, "0c", another)
    one_more = somebody_takes_place(50, "0d")
    has_its_place(60, "0c", another)
    has_its_place(60, "0d", one_more)

    # 3.12: "The tag is right, for one of the keys with this name", and two checks come after it
    story("Message 3 opens with the key of one node, and another one has a key with this name, too")
    head_starts(4)
    head_learns_of(2, LAMP, f"{NAME} {'55' * 32}")
    FILE.comment(
        "Something that nobody knows and that is critical, then something that is no external "
        "authorization data, and then something that can be skipped"
    )
    for time, more, stated in (
        (0, "20", "refused critical"),
        (20, "40", "refused bad-content"),
        (40, "00", None),
    ):
        side, message_1 = somebody_begins()
        message_2 = head_answers(time, message_1)
        message_3 = request(somebody_answers(side, message_2, more=more), token="0102")
        if stated:
            head_gets(time + 10, "0b", message_3, stated)
            head_sends(time + 10, "0b")
        else:
            head_accepts(time + 10, message_3)


def rules_about_waits():
    # 3.9: "Each of these gets up to half of its length on top, at random"
    story("A longer wait gets up to half of its length on top, and no more")
    for random, until in ((59999, 179999), (60000, 180000), (60001, 120000)):
        node_starts()
        node_begins(0)
        node_waits(45001, until, random=random)

    # 3.10: "that also holds for the first handshake after them", for each of the calls
    story("Of two calls during the turns the one counts that makes the wait shorter")
    node_starts()
    another_head_starts()
    node_is_called(0, "0c")
    handshake_with_another_head(0, "0a", "0a", refuses=True)
    FILE.comment(
        "So 0a belongs to another Head, and a call from there counts for less. The one from 0d "
        "counts in full. Then nobody answers any more."
    )
    node_begins(60000, "0c")
    node_is_called(61000, "0a")
    node_is_called(62000, "0d")
    node_begins(120000, "0d")
    node_begins(180000, "0a")
    node_waits(225001, 240000)


def fifteen_handshakes_in_vain(time, one, other, **more):
    """Another Head answers from the one of the two addresses to which message 1 did not go.

    So each handshake counts for both. When message 1 was for all, both have a turn after that.
    Returns when the last one began. After it all have had their turn.
    """
    for minutes in (2, 4, 8, 16, 32):
        handshake_with_another_head(time, one, other, **more)
        handshake_with_another_head(time + 60000, one, other, **more)
        begun = time + 120000
        handshake_with_another_head(begun, other, one, **more)
        time = begun + minutes * 60000
    return begun


def nobody_answers_at_two_addresses(time, one, other, **more):
    """Message 1 goes twice, and nothing comes of it. That says nothing about the addresses."""
    message_1 = node_begins(time, one, **more)
    node_sends(time + 2000, (one, other), message_1, **more)
    node_waits(time + 45001, time + 3840000, **more)


def how_often_in_vain():
    # 3.10: "The node counts these handshakes for each of the six addresses, too"
    story("A new address counts from nothing: one that was stated, and one from which a call came")
    node_starts(given="none")
    another_head_starts()
    node_is_given("0e")
    node_is_called(0, "0c")
    begun = fifteen_handshakes_in_vain(0, "0e", "0c")
    node_waits(begun + 30030, begun + 1920000)
    FILE.comment("After 15 handshakes in vain a call from there still counts in full.")
    node_is_called(begun + 31000, "0c")
    node_waits(begun + 31000, begun + 60000)
    time = begun + 60000
    nobody_answers_at_two_addresses(time, "0e", "0c")
    node_is_called(time + 46000, "0e")
    node_waits(time + 46000, time + 60000)

    # 3.10: "until a handshake succeeds or another address takes the place"
    story("After a handshake that has succeeded every address counts from nothing")
    node_starts()
    head_starts()
    another_head_starts()
    whole_handshake()
    FILE.comment(
        "The session has learned the address 0d as well. Then its key is used up, so the node "
        "needs another one, and only another Head answers."
    )
    state = health(1, other="0d", wear="worn-out")
    begun = fifteen_handshakes_in_vain(60000, "0a", "0d", health=state)
    node_waits(begun + 30030, begun + 1920000, state)
    node_is_called(begun + 31000, "0d")
    node_waits(begun + 31000, begun + 60000, state)
    time = begun + 60000
    nobody_answers_at_two_addresses(time, "0a", "0d", health=state)
    node_is_called(time + 46000, "0a")
    node_waits(time + 46000, time + 60000, state)
    FILE.comment(
        "This is the 16th for both. The node remembers that as long as they stay where they are. "
        "After the turns a call from there counts for less."
    )
    time += 60000
    handshake_with_another_head(time, "0a", "0d", health=state)
    node_begins(time + 60000, "0a", health=state)
    last = time + 120000
    node_begins(last, "0d", health=state)
    node_waits(last + 45001, last + 3840000, state)
    node_is_called(last + 46000, "0d")
    node_waits(last + 46000, last + 960000, state)


def make():
    FILE.clear()
    RANDOM.seed("nona handshake")
    whole_handshakes()
    nobody_answers()
    empty_acknowledgements()
    errors_and_forged_answers()
    what_a_head_does_not_take()
    what_a_head_refuses()
    ids()
    places()
    power_fails()
    storage_fails()
    which_key_counts()
    a_head_calls()
    a_node_is_called()
    another_head_is_there()
    calls_and_questions()
    reasons_and_doubts()
    a_head_doubts()
    limits()
    after_message_3()
    a_head_looks_for_its_node()
    one_key_after_the_other()
    one_handshake_after_the_other()
    addresses_of_a_head()
    every_address_has_a_turn()
    calls_of_another_head()
    what_makes_a_wait_shorter()
    rules_about_calls()
    rules_about_success()
    rules_about_turns()
    rules_about_a_head()
    rules_about_doubts()
    rules_about_another_head()
    rules_about_an_answer()
    rules_about_other_addresses()
    rules_about_keys_and_storage()
    rules_about_waits()
    how_often_in_vain()
    FILE.blank()
    return FILE.text()
