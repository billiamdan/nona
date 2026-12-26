# SPDX-License-Identifier: MIT OR Apache-2.0
"""Key pairs that everybody can know, and what can be made with them: credentials as they should be,
and others that no good node would sign.

Whoever has a key can sign anything with it. So the cases build every record here, piece by piece,
and do not ask the model to make it. The numbers are those of 01-credentials.cddl.
"""

import functools
import hashlib

from model import cbor, ecdsa, p256

KIND = "application/x.nona.credential"
LEASE = "application/x.nona.lease"  # a kind that does not exist yet
ES256, ESP256, ML_DSA_65 = -7, -9, -49
END = 1_800_000_000  # some day in January 2027


# What no writer of the strict form would write


class Raw(bytes):
    """These bytes, whatever they are."""

    def encoded(self):
        return bytes(self)


class Pairs(list):
    """A map with its entries in this order, right or wrong, and with keys that may come twice."""

    def encoded(self):
        entries = b"".join(cbor.encoded(key) + cbor.encoded(value) for key, value in self)
        return cbor.head(cbor.MAP, len(self)) + entries


# Keys


def digest(data):
    return hashlib.sha256(data).digest()


class Pair:
    """A key pair. Its private key is the digest of a name."""

    def __init__(self, name):
        self.private_key = digest(b"a test key of Nona: " + name.encode())
        self.public = ecdsa.public_key(self.private_key)
        self.x, self.y = self.public[1:33], self.public[33:]
        self.key = {1: 2, 3: ESP256, -1: 1, -2: self.x, -3: self.y}
        self.encoded_key = key_with(self.x, self.y)
        self.name = digest(self.encoded_key)  # the ID of the node that has it


def key_with(x, y):
    """How a public key stands in a record, byte by byte."""
    return bytes.fromhex("a5010203282001215820") + x + bytes.fromhex("225820") + y


ROOT, SECOND_ROOT, OTHER_ROOT = Pair("root"), Pair("second root"), Pair("another root")
HEAD, RECORDS, MORE_RECORDS = Pair("head"), Pair("records"), Pair("more records")
OTHER_HEAD, OTHER_RECORDS = Pair("another head"), Pair("records of another head")
NODE, OTHER_NODE, PHONE = Pair("node"), Pair("another node"), Pair("phone")

# One that has the right form, but is not on the curve.
OFF_CURVE = {**NODE.key, -3: bytes([NODE.y[0] ^ 1]) + NODE.y[1:]}


def many(count):
    return [Pair(f"many {number}") for number in range(count)]


def almost(name):
    """IDs that differ from this one in the first or in the last bit only."""
    return bytes([name[0] ^ 128]) + name[1:], name[:-1] + bytes([name[-1] ^ 1])


def root_of(*pairs):
    return cbor.write([pair.key for pair in pairs])


def realm_of(*pairs):
    return digest(root_of(*pairs))


REALM, OTHER_REALM = realm_of(ROOT), realm_of(OTHER_ROOT)

# IDs that begin with a zero, where a comparison of text would end. The numbers were found by
# trying.
ZERO_ROOT, ZERO_HEAD, ZERO_NODE = Pair("a root 274"), Pair("a head 480"), Pair("a node 320")
assert realm_of(ZERO_ROOT)[0] == ZERO_HEAD.name[0] == ZERO_NODE.name[0] == 0


# What a credential says


ENTRIES = {"realm": 1, "role": 2, "tags": 3, "epoch": 4, "keys": 5, "signer": 6}


def changed(entries, others):
    """With other values, or without an entry if the value is Ellipsis."""
    entries = entries | {ENTRIES.get(name, name): value for name, value in others.items()}
    return {label: value for label, value in entries.items() if value is not ...}


def renamed(entries, labels):
    """The same values under other labels."""
    return {labels.get(label, label): value for label, value in entries.items()}


def about_head(**others):
    return changed({1: REALM, 2: 1, 3: {}, 4: 7, 5: [RECORDS.key]}, others)


def about_node(**others):
    return changed({1: REALM, 2: 2, 3: {}, 6: HEAD.name}, others)


def about_client(**others):
    return about_node(**{"role": 3, **others})


def tagged(*tags):
    return {tag: True for tag in tags}


def claims(pair, about, end=None):
    key = pair.key if isinstance(pair, Pair) else pair
    return ({} if end is None else {4: end}) | {8: {1: key}, -65537: about}


# Records


HEADER, OWN = cbor.write({16: KIND}), cbor.write({1: ESP256})


def covered(payload, header=HEADER, own=OWN, context="Signature", external=b""):
    """What a signature covers. The last two are always the same in Nona."""
    return cbor.write([context, header, own, external, payload])


@functools.cache
def signature_of(pair, message):
    """The random bytes are the digest of the message, so that every run gives the same."""
    return ecdsa.sign(pair.private_key, message, digest(message))


def record(payload, *signers, header=HEADER, own=OWN, signatures=None, unprotected=None, **others):
    """A signed record. Whatever comes after the signers makes something that is wrong."""
    payload = payload if isinstance(payload, bytes) else cbor.encoded(payload)
    if signatures is None:
        message = covered(payload, header, own, **others)
        signatures = [[own, {}, signature_of(pair, message)] for pair in signers]
    return cbor.encoded([header, unprotected or {}, payload, signatures])


def head(pair=HEAD, by=(ROOT,), **others):
    return record(claims(pair, about_head(**others)), *by)


def node(pair=NODE, by=(RECORDS,), **others):
    return record(claims(pair, about_node(**others)), *by)


def client(pair=PHONE, by=(RECORDS,), end=END, **others):
    return record(claims(pair, about_client(**others), end), *by)


def other_signature(signature):
    """The second one that is valid for the same message. Anybody can compute it."""
    s = p256.ORDER - ecdsa.number_of(signature[32:])
    return signature[:32] + ecdsa.in_bytes(s)
