# SPDX-License-Identifier: MIT OR Apache-2.0
"""A third reader of spec/01-credentials.md, written from its text alone.

It gives the expected results of the test vectors. The comments give the rows of the tables in
section 4 of the chapter.
"""

import dataclasses
import hashlib
import re

import p256
import strict

KIND = "application/x.nona.credential"
ROLES = {1: "head", 2: "extension", 3: "client"}
MOST = 1024
MOST_TAGS = 8


class Refused(Exception):
    pass


def need(condition, name):
    if not condition:
        raise Refused(name)


def digest(data):
    return hashlib.sha256(data).digest()


def parse(data, name):
    try:
        return strict.read(data)
    except strict.NotStrict:
        raise Refused(name) from None


def is_int(item, low, high):
    return type(item.value) is int and low <= item.value <= high


def is_bytes(item, size=None):
    return type(item.value) is bytes and size in (None, len(item.value))


def is_map(item, *keys):
    """Whether it is a map with exactly these keys."""
    return type(item.value) is dict and list(item.value) == list(keys)


def is_key(item):
    if not is_map(item, 1, 3, -1, -2, -3):
        return False
    entries = item.value
    numbers = [entries[label].value for label in (1, 3, -1)]
    return (
        all(type(number) is int for number in numbers)
        and numbers == [2, -9, 1]
        and is_bytes(entries[-2], 32)
        and is_bytes(entries[-3], 32)
    )


def is_list_of_keys(item):
    return type(item.value) is list and item.value != [] and all(map(is_key, item.value))


def are_all_different(keys):
    return len({key.encoded for key in keys}) == len(keys)


def point_of(key):
    """The public key in the form of p256.py."""
    return b"\x04" + key.value[-2].value + key.value[-3].value


def is_point(key):
    return p256.decode(point_of(key)) is not None


@dataclasses.dataclass
class Root:
    keys: list
    realm: bytes


def read_root(data):
    need(len(data) <= MOST, "too-long")  # 1
    item = parse(data, "malformed")  # 2
    need(is_list_of_keys(item) and are_all_different(item.value), "malformed")
    need(all(map(is_point, item.value)), "bad-key")  # 3
    return Root(item.value, digest(data))


@dataclasses.dataclass
class Trust:
    """What a reader knows. The withdrawn nodes are Extensions and Clients. The time can be None."""

    root: Root
    epoch: int = 0
    withdrawn: tuple = ()
    time: "int | None" = None


@dataclasses.dataclass
class Credential:
    id: bytes
    role: str
    tags: list
    key: strict.Item
    epoch: int = 0  # that of the Head behind it, which can be this one
    keys: list = ()
    until: int = 0
    realm: bytes = b""
    signer: bytes = b""


@dataclasses.dataclass
class Record:
    header: strict.Item
    kind: str
    payload: strict.Item
    signatures: list  # of the header, the algorithm and the signature


def read_record(data):
    item = parse(data, "malformed")
    parts = item.value
    need(type(parts) is list and len(parts) == 4, "malformed")
    header, unprotected, payload, signatures = parts
    need(is_bytes(header) and is_map(unprotected) and is_bytes(payload), "malformed")
    kind = parse(header.value, "malformed")
    need(is_map(kind, 16) and type(kind.value[16].value) is str, "malformed")
    need(type(signatures.value) is list and signatures.value, "malformed")
    found = []
    for signature in signatures.value:
        need(type(signature.value) is list and len(signature.value) == 3, "malformed")
        own, unprotected, content = signature.value
        need(is_bytes(own) and is_map(unprotected) and is_bytes(content), "malformed")
        algorithm = parse(own.value, "malformed")
        need(is_map(algorithm, 1) and type(algorithm.value[1].value) is int, "malformed")
        found.append((own, algorithm.value[1].value, content.value))
    return Record(header, kind.value[16].value, payload, found)


def signed_bytes(body, own, payload):
    """Section 1.2: the structure, with byte strings in the place of its parts."""
    return strict.write(["Signature", body, own, b"", payload])


def check_signatures(record, keys):
    algorithms = [algorithm for _, algorithm, _ in record.signatures]
    need(algorithms == [key.value[3].value for key in keys], "signatures")  # 8
    for (own, _, signature), key in zip(record.signatures, keys):
        message = signed_bytes(record.header.value, own.value, record.payload.value)
        need(p256.verify(point_of(key), message, signature), "not-authentic")  # 9


def read_tags(item):
    need(type(item.value) is dict and len(item.value) <= MOST_TAGS, "bad-content")
    for tag, value in item.value.items():
        need(type(tag) is str and re.fullmatch("[a-z0-9][a-z0-9-]{0,31}", tag), "bad-content")
        need(value.value is True, "bad-content")
    return list(item.value)


def read_claims(data):
    claims = parse(data, "bad-content")
    need(is_map(claims, 8, -65537) or is_map(claims, 4, 8, -65537), "bad-content")
    confirmation, about = claims.value[8], claims.value[-65537]
    need(is_map(confirmation, 1) and is_key(confirmation.value[1]), "bad-content")
    key = confirmation.value[1]
    is_head = is_map(about, 1, 2, 3, 4, 5)
    need(is_head or is_map(about, 1, 2, 3, 6), "bad-content")
    about = about.value
    need(is_bytes(about[1], 32), "bad-content")
    need(is_int(about[2], 1, 1) if is_head else is_int(about[2], 2, 3), "bad-content")
    role = ROLES[about[2].value]
    need((role == "client") == (4 in claims.value), "bad-content")
    found = Credential(digest(key.encoded), role, read_tags(about[3]), key, realm=about[1].value)
    if is_head:
        need(is_int(about[4], 0, 2**32 - 1) and is_list_of_keys(about[5]), "bad-content")
        need(are_all_different([key, *about[5].value]), "bad-content")
        found.epoch, found.keys = about[4].value, about[5].value
    else:
        need(is_bytes(about[6], 32), "bad-content")
        found.signer = about[6].value
    if role == "client":
        need(is_int(claims.value[4], 0, 2**63 - 1), "bad-content")
        found.until = claims.value[4].value
    return found


def check(trust, data, signer, keys):
    """The signer is a Head, or None for the root."""
    need(len(data) <= MOST, "too-long")  # 1
    record = read_record(data)  # 2
    need(record.kind == KIND, "kind")  # 3
    found = read_claims(record.payload.value)  # 4
    need(found.realm == trust.root.realm, "other-realm")  # 5
    need((found.role == "head") == (signer is None), "role")  # 6
    need(signer is None or found.signer == signer.id, "other-signer")  # 7
    check_signatures(record, keys)  # 8 and 9
    need(all(map(is_point, [found.key, *found.keys])), "bad-key")  # 10
    if signer is None:
        need(found.epoch >= trust.epoch, "old-epoch")  # 11
    else:
        need(found.id not in trust.withdrawn, "withdrawn")  # 12
        found.epoch = signer.epoch
    if found.role == "client":
        need(trust.time is not None, "no-clock")  # 13
        need(trust.time < found.until, "expired")  # 14
    return found


def check_head(trust, data):
    return check(trust, data, None, trust.root.keys)


def check_admitted(trust, head, data):
    signer = check_head(trust, head)
    return check(trust, data, signer, signer.keys)


def session_credential(name, key_name):
    """Section 6: the small credential of the handshake."""
    return strict.write({2: name.hex(), 8: {1: {1: 4, 2: key_name}}})
