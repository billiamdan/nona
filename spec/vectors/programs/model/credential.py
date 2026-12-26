# SPDX-License-Identifier: MIT OR Apache-2.0
"""Signed records, roots and credentials: chapter 1.

What stands in a record is a value of model/cbor.py here. The forms are those of the file
01-credentials.cddl, and the numbers behind a refusal those of the checks in sections 4.1 and 4.2.
"""

import re
from typing import NamedTuple, Optional

from model import cbor, ecdsa
from model.hkdf import digest
from model.refusals import Refused

KIND = "application/x.nona.credential"
HEAD, EXTENSION, CLIENT = 1, 2, 3
ESP256 = -9
MOST_BYTES = 1024
MOST_TAGS = 8


def need(condition, name):
    if not condition:
        raise Refused(name)


def read_item(data, name):
    """An item in the strict form of chapter 0. For whatever is none, this is the refusal."""
    try:
        return cbor.read_item(data)
    except Refused:
        raise Refused(name) from None


def is_int(value, low, high):
    return type(value) is int and low <= value <= high  # True is none


def is_bytes(value, size=None):
    return type(value) is bytes and size in (None, len(value))


def is_map(value, *keys):
    """Whether it is a map with exactly these keys, here in the order of the strict form."""
    return type(value) is dict and list(value) == list(keys)


# Keys and names, sections 1.4 and 2


def is_key(value):
    """The form `key`. The coordinates can still be those of no point."""
    return (
        is_map(value, 1, 3, -1, -2, -3)
        and all(is_int(value[label], what, what) for label, what in ((1, 2), (3, ESP256), (-1, 1)))
        and all(is_bytes(value[label], ecdsa.SIZE) for label in (-2, -3))
    )


def is_list_of_keys(value):
    return type(value) is list and value != [] and all(map(is_key, value))


def are_all_different(keys):
    return len(set(map(cbor.write, keys))) == len(keys)


def write_key(public):
    need(ecdsa.read_point(public) is not None, "bad-key")
    return {1: 2, 3: ESP256, -1: 1, -2: public[1:33], -3: public[33:]}


def public_of(key):
    return b"\x04" + key[-2] + key[-3]


def is_point(key):
    return ecdsa.read_point(public_of(key)) is not None


def read_key(data):
    key = read_item(data, "malformed")
    need(is_key(key), "malformed")
    need(is_point(key), "bad-key")
    return key


def id_of(key):
    return digest(cbor.write(key))


# What a reader has, section 4.1


class Root(NamedTuple):
    keys: list
    realm: bytes


def read_root(data):
    need(len(data) <= MOST_BYTES, "too-long")  # 1
    keys = read_item(data, "malformed")  # 2
    need(is_list_of_keys(keys) and are_all_different(keys), "malformed")
    need(all(map(is_point, keys)), "bad-key")  # 3
    return Root(keys, digest(data))


class Reader(NamedTuple):
    root: Root
    epoch: int = 0
    withdrawn: tuple = ()  # Extensions and Clients
    time: Optional[int] = None


# Signed records, section 1


class Record(NamedTuple):
    header: bytes
    kind: str
    payload: bytes
    signatures: list  # of the header, its algorithm, and the signature itself


def read_record(data):
    parts = read_item(data, "malformed")
    need(type(parts) is list and len(parts) == 4, "malformed")
    header, unprotected, payload, signatures = parts
    need(is_bytes(header) and is_map(unprotected) and is_bytes(payload), "malformed")
    said = read_item(header, "malformed")
    need(is_map(said, 16) and type(said[16]) is str, "malformed")
    need(type(signatures) is list and signatures, "malformed")
    found = []
    for signature in signatures:
        need(type(signature) is list and len(signature) == 3, "malformed")
        own, unprotected, content = signature
        need(is_bytes(own) and is_map(unprotected) and is_bytes(content), "malformed")
        algorithm = read_item(own, "malformed")
        need(is_map(algorithm, 1) and type(algorithm[1]) is int, "malformed")
        found.append((own, algorithm[1], content))
    return Record(header, said[16], payload, found)


def signed_bytes(header, own, payload):
    """What a signature covers (section 1.2): both headers and the payload as they are."""
    return cbor.write(["Signature", header, own, b"", payload])


def check_signatures(record, keys):
    """The reader has the keys, and knows their order (section 1.3)."""
    algorithms = [algorithm for _, algorithm, _ in record.signatures]
    need(algorithms == [key[3] for key in keys], "signatures")  # 8
    for (own, _, signature), key in zip(record.signatures, keys):
        message = signed_bytes(record.header, own, record.payload)
        need(ecdsa.is_right(public_of(key), message, signature), "not-authentic")  # 9


# Credentials, sections 3 and 4.2


class Credential(NamedTuple):
    name: bytes  # the ID that follows from the key
    role: int
    tags: list
    key: dict
    realm: bytes
    epoch: int = 0  # that of the Head behind it, which can be this one
    keys: list = ()  # for records, if it is a Head
    signer: Optional[bytes] = None
    end: Optional[int] = None


def read_tags(value):
    need(type(value) is dict and len(value) <= MOST_TAGS, "bad-content")
    for tag, mark in value.items():
        need(type(tag) is str and re.fullmatch("[a-z0-9][a-z0-9-]{0,31}", tag), "bad-content")
        need(mark is True, "bad-content")
    return list(value)


def read_claims(data):
    """Section 3.1. The entries are exactly those of the role."""
    claims = read_item(data, "bad-content")
    need(is_map(claims, 8, -65537) or is_map(claims, 4, 8, -65537), "bad-content")
    confirmation, about = claims[8], claims[-65537]
    need(is_map(confirmation, 1) and is_key(confirmation[1]), "bad-content")
    key = confirmation[1]
    is_head = is_map(about, 1, 2, 3, 4, 5)
    need(is_head or is_map(about, 1, 2, 3, 6), "bad-content")
    need(is_bytes(about[1], 32), "bad-content")
    need(is_int(about[2], *((HEAD, HEAD) if is_head else (EXTENSION, CLIENT))), "bad-content")
    need((about[2] == CLIENT) == (4 in claims), "bad-content")
    found = Credential(id_of(key), about[2], read_tags(about[3]), key, about[1])
    if is_head:
        need(is_int(about[4], 0, 2**32 - 1) and is_list_of_keys(about[5]), "bad-content")
        need(are_all_different([key, *about[5]]), "bad-content")
        return found._replace(epoch=about[4], keys=about[5])
    need(is_bytes(about[6], 32), "bad-content")
    if found.role == CLIENT:
        need(is_int(claims[4], 0, 2**63 - 1), "bad-content")
    return found._replace(signer=about[6], end=claims.get(4))


def check(reader, data, signer=None):
    """The signer is the credential of a Head that has been accepted, or None for the root."""
    need(len(data) <= MOST_BYTES, "too-long")  # 1
    record = read_record(data)  # 2
    need(record.kind == KIND, "kind")  # 3
    found = read_claims(record.payload)  # 4
    need(found.realm == reader.root.realm, "other-realm")  # 5
    need((found.role == HEAD) == (signer is None), "role")  # 6
    need(signer is None or found.signer == signer.name, "other-signer")  # 7
    check_signatures(record, signer.keys if signer else reader.root.keys)  # 8 and 9
    need(all(map(is_point, [found.key, *found.keys])), "bad-key")  # 10
    if signer is None:
        need(found.epoch >= reader.epoch, "old-epoch")  # 11
        return found
    need(found.name not in reader.withdrawn, "withdrawn")  # 12
    if found.role == CLIENT:
        need(reader.time is not None, "no-clock")  # 13
        need(reader.time < found.end, "expired")  # 14
    return found._replace(epoch=signer.epoch)


def check_head(reader, data):
    return check(reader, data)


def check_admitted(reader, head, data):
    return check(reader, data, check(reader, head))


# How they are made, section 3.3: whoever signs checks the result like a reader


def make_root(publics):
    data = cbor.write([write_key(public) for public in publics])
    read_root(data)
    return data


def make_head(private_keys, randoms, realm, public, tags, epoch, publics):
    """The private keys are those of the root. So this reader has their public keys as its root."""
    about = {1: realm, 2: HEAD, 3: write_tags(tags), 4: epoch, 5: list(map(write_key, publics))}
    data = _signed(private_keys, randoms, {8: {1: write_key(public)}, -65537: about})
    root = public_keys_of(private_keys)
    check(Reader(Root(root, digest(cbor.write(root)))), data)
    return data


def make_admitted(private_keys, randoms, realm, public, tags, signer, end=None):
    """The private keys are those for records of the Head with this ID. Only a Client has an end."""
    about = {1: realm, 2: EXTENSION if end is None else CLIENT, 3: write_tags(tags), 6: signer}
    claims = {8: {1: write_key(public)}, -65537: about} | ({} if end is None else {4: end})
    data = _signed(private_keys, randoms, claims)
    head = Credential(signer, HEAD, [], {}, realm, keys=public_keys_of(private_keys))
    check(Reader(Root([], realm), time=0), data, head)
    return data


def public_keys_of(private_keys):
    return [write_key(ecdsa.public_key(private_key)) for private_key in private_keys]


def write_tags(tags):
    need(len(set(tags)) == len(tags), "bad-content")  # a map has each key once
    return {tag: True for tag in tags}


def _signed(private_keys, randoms, claims):
    header, own, payload = map(cbor.write, ({16: KIND}, {1: ESP256}, claims))
    message = signed_bytes(header, own, payload)
    signatures = [
        [own, {}, ecdsa.sign(private_key, message, random)]
        for private_key, random in zip(private_keys, randoms)
    ]
    return cbor.write([header, {}, payload, signatures])


# In a handshake, section 6


def session_credential(name, key_name):
    """The small credential of a node: its ID as text, and the name of the first shared key."""
    need(len(key_name) <= 8, "bad-content")
    return cbor.write({2: name.hex(), 8: {1: {1: 4, 2: key_name}}})
