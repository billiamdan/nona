# SPDX-License-Identifier: MIT OR Apache-2.0
"""How a node joins over the cable, and how it is reset: chapter 5.

The forms are those of the file 05-joining.cddl, and the numbers behind a refusal those of the
checks in sections 2.1, 3.2 and 3.3. How an admission is sealed is in seal.py.
"""

import re
from typing import NamedTuple, Optional

from model import cbor, credential, descriptor, ecdsa, p256, seal
from model.forms import is_bytes, is_int, is_map, need, read_item
from model.hkdf import digest
from model.refusals import Refused

# A line, section 2.1

ASK, ANSWER = b"nona-ask", b"nona-answer"  # the marks
ENDS = b"\n\r"
LONGEST_LINE = 9000


def check_of(message):
    return digest(message)[:4]


def write_line(mark, message):
    line = b" ".join([mark, message.hex().encode(), check_of(message).hex().encode()])
    assert len(line) <= LONGEST_LINE
    return b"\n" + line + b"\n"


def read_line(mark, line):
    """The message in a line, without its end, for a side that listens for this mark."""
    need(len(line) <= LONGEST_LINE, "too-long")  # 1
    need(line.startswith(mark + b" "), "foreign")  # 2
    parts = re.fullmatch(rb"((?:[0-9a-f]{2})+) ([0-9a-f]{8})", line[len(mark) + 1 :])
    need(parts, "garbled")  # 3
    message, check = (bytes.fromhex(part.decode()) for part in parts.groups())
    need(check == check_of(message), "garbled")  # 4
    return message


def read_lines(mark, arrived):
    """What a side makes of all that has arrived: a message or a refusal for each line that has an
    end and is not empty."""
    *whole, _ = re.split(rb"[\n\r]", arrived)
    for line in filter(None, whole):
        try:
            yield read_line(mark, line)
        except Refused as refusal:
            yield refusal


# The messages, section 3

WHO, PROVE, ADMIT = 0, 1, 2
# The stages of section 3.1
BLANK, TRIES, NO_NETWORK, NOT_LET_IN, NO_HEAD, JOINED, DAMAGED = range(7)
NO_SETTINGS, WIFI = 0, 1  # what a node needs for its network
NONA_0 = 0  # the profile
# The reasons of section 3.5
FAILED, NEEDS_RESET, BAD_ADMISSION, OTHER_PROOF = 12, 19, 20, 21
KIND = "application/x.nona.joining"


def is_list(value, *lengths):
    return type(value) is list and len(value) in lengths


# Who is there? Section 3.1


class Here(NamedTuple):
    stage: int
    key: Optional[bytes]  # encoded, as it stands in a record
    needs: int


def write_here(stage, key, needs):
    keys = [] if key is None else [key]
    return cbor.write([WHO, descriptor.VERSION, stage, keys, needs])


def version_in(message):
    """This part is the same in every version."""
    parts = read_item(message, "malformed")
    need(type(parts) is list and len(parts) >= 2, "malformed")
    need(is_int(parts[0], WHO, WHO) and type(parts[1]) is int, "malformed")
    return parts[1]


def read_here(message):
    need(version_in(message) == descriptor.VERSION, "version")
    parts = cbor.read_item(message)
    need(is_list(parts, 5), "bad-content")
    _, _, stage, keys, needs = parts
    need(is_int(stage, BLANK, DAMAGED) and is_int(needs, NO_SETTINGS, WIFI), "bad-content")
    need(is_list(keys, 1) or (stage == DAMAGED and keys == []), "bad-content")
    for key in keys:
        need(is_bytes(key) and credential.is_key(read_item(key, "bad-content")), "bad-content")
        credential.read_key(key)  # whether its point is on the curve
    return Here(stage, keys[0] if keys else None, needs)


def digits(name):
    """What the display and the screen show of an ID."""
    return re.sub("(.{4})(?=.)", r"\1 ", name.hex()[:16])


# Who are you really? Section 3.2


def write_question(head, number):
    return cbor.write([PROVE, head, number])


def make_proof(private_key, offer, head, number, fresh_key):
    """What is new in each proof is the fresh key. So there are no additional random bytes of chapter
    1, section 1.4."""
    name = credential.id_of(credential.write_key(ecdsa.public_key(private_key)))
    content = {1: number, 2: name, 3: digest(offer), 4: head, 5: fresh_key}
    proof = credential.make_record(KIND, [private_key], [b""], content)
    return cbor.write([PROVE, offer, [proof]])


class Proven(NamedTuple):
    """What the computer takes out of a good proof. The last two are for the seal."""

    offer: bytes
    fresh_key: bytes
    digest: bytes


def check_proof(key, head, number, message):
    """The key is the one from the answer before."""
    parts = read_item(message, "malformed")
    need(is_list(parts, 3) and is_int(parts[0], PROVE, PROVE), "malformed")  # 1
    _, offer, proofs = parts
    need(is_bytes(offer) and is_list(proofs, 1) and is_bytes(proofs[0]), "malformed")
    record = credential.read_record(proofs[0])  # 2
    need(record.kind == KIND, "kind")  # 3
    content = read_item(record.payload, "bad-content")
    need(is_map(content, 1, 2, 3, 4, 5), "bad-content")  # 4
    need(all(is_bytes(value, 32) for value in content.values()), "bad-content")
    known = credential.read_key(key)
    need(content[1] == number, "other-number")  # 5
    need(content[4] == head, "other-head")  # 6
    need(content[2] == credential.id_of(known), "other-node")  # 7
    need(content[3] == digest(offer), "other-descriptor")  # 8
    credential.check_signatures(record, [known])  # 9 and 10
    need(p256.point_with(content[5]), "bad-key")  # 11
    descriptor.read(offer)  # 12
    return Proven(offer, content[5], digest(record.payload))


# The admission, section 3.3


class Admission(NamedTuple):
    root: bytes
    head: bytes  # the credential of the Head
    credential: bytes
    key_name: bytes
    key: bytes
    address: bytes
    network: Optional[tuple]  # the name and the password of a Wi-Fi network


def write_admission(admission):
    *signed, key_name, key, address, network = admission
    settings = None if network is None else [WIFI, *network]
    data = cbor.write([*signed, [NONA_0, key_name, key], address, settings])
    assert read_admission(data) == admission
    return data


def read_admission(data):
    parts = read_item(data, "malformed")
    need(is_list(parts, 6), "malformed")
    *signed, first, address, settings = parts
    need(all(map(is_bytes, signed)), "malformed")
    need(is_list(first, 3) and is_int(first[0], NONA_0, NONA_0), "malformed")
    need(is_bytes(first[1], 2) and is_bytes(first[2], 32), "malformed")
    need(is_bytes(address, 6) or is_bytes(address, 18), "malformed")
    if settings is not None:
        need(is_list(settings, 3) and is_int(settings[0], WIFI, WIFI), "malformed")
        need(is_bytes(settings[1]) and 1 <= len(settings[1]) <= 32, "malformed")
        need(is_bytes(settings[2]) and len(settings[2]) <= 64, "malformed")
        settings = settings[1], settings[2]
    return Admission(*signed, first[1], first[2], address, settings)


def check_admission(name, needs, admission):
    """Whether it is for the node with this ID. Returns the credential of the Head."""
    # For this it has seen no epoch, and it has no clock. So that of a Client is refused.
    reader = credential.Reader(credential.read_root(admission.root))  # 7
    head = credential.check_head(reader, admission.head)  # 8
    found = credential.check_admitted(reader, admission.head, admission.credential)
    need(found.name == name, "other-node")  # 9
    need((admission.network is not None) == (needs == WIFI), "network")  # 10
    return head


# How it crosses the cable, sections 3.3 and 3.4


def write_sealed(proven, private_key, nonce, admission):
    """For the node that has made this proof. The private key is that of the one-time key pair."""
    return cbor.write(
        [ADMIT, seal.write(proven.fresh_key, proven.digest, private_key, nonce, admission)]
    )


def read_sealed(message):
    parts = read_item(message, "malformed")
    need(is_list(parts, 2) and is_int(parts[0], ADMIT, ADMIT), "malformed")
    return seal.read(parts[1])


# When the node cannot do it, section 3.5


def refusal(kind, reason):
    return cbor.write([kind, reason])


def reason_in(kind, message):
    """The reason in an answer to this kind of question, or None if it is another answer."""
    parts = read_item(message, "malformed")
    is_right = is_list(parts, 2) and is_int(parts[0], kind, kind) and is_int(parts[1], 1, 65535)
    return parts[1] if is_right else None


STORED = cbor.write([ADMIT])


# The node: what it has stored, and what it does with each question


class Node:
    """Between two questions it remembers what it has stored, how its last try in the network has
    ended, and for its newest proof the fresh private key and the digest of what it has signed."""

    def __init__(self, private_key, offer, needs):
        self.offer, self.needs = offer, needs
        self.cryptography_works = self.writes = self.says_so = True
        self.is_reset(private_key)

    def is_reset(self, private_key):
        """Section 5: everything else is gone, and it has another key pair."""
        self.private_key = private_key
        self.key = cbor.write(credential.write_key(ecdsa.public_key(private_key)))
        self.name = digest(self.key)
        self.admission, self.has_shaken_hands, self.unreadable = None, False, set()
        self.random = None  # the next bytes that it draws, for a fresh private key
        self.starts()

    def starts(self):
        """It goes by what it finds in its storage."""
        self.last_try, self.fresh = TRIES, None
        self.writes_once_more()

    def writes_once_more(self):
        """What it has stored last, section 3.1. Before that has worked it is not sure of it."""
        self.is_sure = self.writes and self.says_so

    def stage(self):
        # Without its session it makes another handshake.
        if self.unreadable - {"session"} or not self.is_sure:
            return DAMAGED
        if self.admission is None:
            return BLANK
        if self.has_shaken_hands:
            return JOINED
        return NO_HEAD if self.needs == NO_SETTINGS else self.last_try

    def answer(self, message):
        """The answer to a question, or None if there is none."""
        if message == cbor.write([WHO]):
            if not self.is_sure:
                self.writes_once_more()
            # A blank node has stored nothing after its private key.
            is_hidden = "key" in self.unreadable or not (self.is_sure or self.admission)
            return write_here(self.stage(), None if is_hidden else self.key, self.needs)
        try:
            parts = read_item(message, "malformed")
        except Refused:
            return None
        if is_list(parts, 3) and is_int(parts[0], PROVE, PROVE):
            return self.proves(*parts[1:])
        return self.is_admitted(message)

    def proves(self, head, number):
        if not (is_bytes(head, 32) and is_bytes(number, 32)):
            return None
        if self.stage() in (JOINED, DAMAGED):
            return refusal(PROVE, NEEDS_RESET)
        self.fresh = None
        if not (self.cryptography_works and p256.is_private_key(self.random)):
            return refusal(PROVE, FAILED)
        private_key, public_key = self.random, p256.public_key(self.random)
        proof = make_proof(self.private_key, self.offer, head, number, public_key)
        self.fresh = private_key, check_proof(self.key, head, number, proof).digest
        return proof

    def is_admitted(self, message):
        if self.stage() in (JOINED, DAMAGED):  # 1
            return None
        try:
            sealed = read_sealed(message)  # 2
        except Refused:
            return None
        fresh, self.fresh = self.fresh, None
        if fresh is None:  # 3
            return refusal(ADMIT, OTHER_PROOF)
        if not self.cryptography_works:
            return refusal(ADMIT, FAILED)
        try:
            opened = seal.unseal(*fresh, sealed)  # 4 and 5
        except Refused:
            return refusal(ADMIT, OTHER_PROOF)
        try:
            admission = read_admission(opened)  # 6
            check_admission(self.name, self.needs, admission)
        except Refused:
            return refusal(ADMIT, BAD_ADMISSION)
        if self.writes:  # 11
            self.admission = admission
        # It can be there, although the storage says that it has failed.
        self.starts()
        return STORED if self.is_sure else refusal(ADMIT, FAILED)


# The Head: which keys it has, and what it does when the owner agrees, section 4


class Head:
    def __init__(self, private_key, root, own, address):
        """The private key is that for records. Here every node gets the same address."""
        self.private_key, self.root, self.own, self.address = private_key, root, own, address
        reader = credential.Reader(credential.read_root(root))
        self.credential = credential.check_head(reader, own)
        self.keys, self.first, self.withdrawn = {}, {}, set()

    def admits(self, key, tags, random, first_key, network):
        """The owner has agreed. The first key is for a node that has none yet: a name and a key."""
        name = credential.id_of(credential.read_key(key))
        need(name not in self.withdrawn, "withdrawn")
        keys = self.keys.setdefault(name, [first_key])
        first = self.first.setdefault(name, first_key)
        need(first in keys, "joined")
        public = credential.public_of(cbor.read_item(key))
        realm, signer = self.credential.realm, self.credential.name
        signed = credential.make_admitted(
            [self.private_key], [random], realm, public, tags, signer
        )
        return write_admission(
            Admission(self.root, self.own, signed, *first, self.address, network)
        )

    def accepts_message_3(self, name, used, following):
        """Chapter 2, section 3.6, step 1. The next key stands beside the one that was used."""
        assert used in self.keys[name]
        self.keys[name] = [used, following]

    def accepts_first_message(self, name):
        """Step 3: the node has the newer key, and the older one goes."""
        self.keys[name] = self.keys[name][-1:]

    def withdraws(self, name):
        self.withdrawn.add(name)
        self.keys.pop(name, None)
