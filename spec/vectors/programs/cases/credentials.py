# SPDX-License-Identifier: MIT OR Apache-2.0
"""Makes 01-credentials.txt: what a reader checks, chapter 1, sections 1 to 4 and 6.

What a credential says is stated with the names of the key pairs in cases/forged.py. So a line of
the file shows the ID and the key of HEAD, and here stands is_head(HEAD).
"""

import struct

from cases.forged import (
    END, ES256, ESP256, HEAD, HEADER, KIND, LEASE, ML_DSA_65, MORE_RECORDS, NODE, OFF_CURVE,
    OTHER_HEAD, OTHER_NODE, OTHER_REALM, OTHER_RECORDS, OTHER_ROOT, OWN, PHONE, REALM, RECORDS,
    ROOT, SECOND_ROOT, ZERO_HEAD, ZERO_NODE, ZERO_ROOT, Pairs, Raw, about_client, about_head,
    about_node, almost, changed, claims, client, covered, digest, head, key_with, many, node,
    other_signature, realm_of, record, renamed, root_of, signature_of, tagged,
)  # fmt: skip
from cases.vector_file import VectorFile, flipped, from_hex, in_hex
from model import cbor, credential, ecdsa, p256
from model.refusals import Refused

FILE = VectorFile("""
Test vectors for credentials: chapter 1 of the specification, sections 1 to 4 and 6.
README.md in this folder explains the notation. One case per line:

  key PUBLIC = KEY                                       a public key as it stands in a record
  id KEY = ID                                            the ID of the node with this key
  root ROOT = is REALM                                   the root keys of a realm, and its ID
  check-head ROOT EPOCH WITHDRAWN CREDENTIAL = is ...    the credential of a Head
  check-admitted ROOT EPOCH WITHDRAWN TIME HEAD CREDENTIAL = is ...    that of another node
  session-credential ID NAME = CREDENTIAL                the small one for a handshake

Each of them can end in "refused" and a name instead.

The keys are published here on purpose and must never be used on a real node.
The last line gives the number of cases, so that a reader notices a lost one.
""")
ROLES = {credential.HEAD: "head", credential.EXTENSION: "extension", credential.CLIENT: "client"}


def answer(line):
    """What comes out of a line of the notation."""
    try:
        return carry_out(*line.split(" "))
    except Refused as refusal:
        return f"refused {refusal}"


def carry_out(command, *words):
    if command == "key":
        return in_hex(cbor.write(credential.write_key(from_hex(words[0]))))
    if command == "id":
        return in_hex(credential.id_of(credential.read_key(from_hex(words[0]))))
    if command == "root":
        return f"is {in_hex(credential.read_root(from_hex(words[0])).realm)}"
    if command == "check-head":
        *known, data = words
        return says(credential.check_head(reader(*known), from_hex(data)))
    if command == "check-admitted":
        *known, signer, data = words
        found = credential.check_admitted(reader(*known), from_hex(signer), from_hex(data))
        return says(found)
    if command == "session-credential":
        return in_hex(credential.session_credential(*map(from_hex, words)))
    raise ValueError(command)


def reader(root, epoch, withdrawn, time="none"):
    withdrawn = from_hex(withdrawn)
    names = tuple(withdrawn[at : at + 32] for at in range(0, len(withdrawn), 32))
    time = None if time == "none" else int(time)
    return credential.Reader(credential.read_root(from_hex(root)), int(epoch), names, time)


def says(found):
    words = [ROLES[found.role], in_hex(found.name), ",".join(found.tags) or "-"]
    words += [in_hex(cbor.write(found.key)), str(found.epoch)]
    if found.role == credential.HEAD:
        words.append(in_hex(b"".join(map(cbor.write, found.keys))))
    if found.role == credential.CLIENT:
        words.append(str(found.end))
    return " ".join(["is", *words])


# What a reader learns. The defaults are what head(), node() and client() in cases/forged.py say.


def is_head(pair=HEAD, tags="-", epoch=7, keys=(RECORDS,)):
    keys = b"".join(one.encoded_key for one in keys)
    return f"is head {in_hex(pair.name)} {tags} {in_hex(pair.encoded_key)} {epoch} {in_hex(keys)}"


def is_extension(pair=NODE, tags="-", epoch=7):
    return f"is extension {in_hex(pair.name)} {tags} {in_hex(pair.encoded_key)} {epoch}"


def is_client(pair=PHONE, tags="-", epoch=7, end=END):
    return f"is client {in_hex(pair.name)} {tags} {in_hex(pair.encoded_key)} {epoch} {end}"


# One line of the file each. What is stated is the result, or the name of a refusal.


def do(line, stated):
    is_result = stated is None or stated.startswith("is ")
    return FILE.case(line, answer(line), stated if is_result else f"refused {stated}")


def write_key(public, stated):
    line = f"key {in_hex(public)}"
    is_key = isinstance(stated, bytes)
    FILE.case(line, answer(line), in_hex(stated) if is_key else f"refused {stated}")


def name_key(key, stated=None):
    do(f"id {in_hex(key)}", stated)


def check_root(data, stated="is ..."):
    do(f"root {in_hex(data)}", stated)


def check_head(data, stated, root=(ROOT,), seen=0, withdrawn=()):
    known = f"{in_hex(root_of(*root))} {seen} {in_hex(b''.join(withdrawn))}"
    do(f"check-head {known} {in_hex(data)}", stated)


def check_admitted(data, stated, by=None, seen=0, withdrawn=(), time=END - 1):
    known = f"{in_hex(root_of(ROOT))} {seen} {in_hex(b''.join(withdrawn))}"
    time = "none" if time is None else time
    signer = GOOD_HEAD if by is None else by
    do(f"check-admitted {known} {time} {in_hex(signer)} {in_hex(data)}", stated)


# The credential of HEAD and its parts. Most of what is wrong below begins with them.

GOOD_HEAD = head()
CLAIMS = cbor.write(claims(HEAD, about_head()))
SIGNED = signature_of(ROOT, covered(CLAIMS))
GOOD = [OWN, {}, SIGNED]
UNKNOWN = [cbor.write({1: ML_DSA_65}), {}, bytes(3309 // 8)]  # it would have 3,309 bytes
LONGEST_TAGS = [f"{number}" + "a" * 31 for number in range(8)]
KEY = ROOT.key


def small_coordinates():
    """Two points of which one coordinate is small. With the prime added, it still has 32 bytes."""
    small_y = 0x6916FAC45E568B6B9E2E2ECD611B282E5FCC40A3067D601057F879CE5A8A73CC, 1
    small_x = p256.point_with(ecdsa.in_bytes(5))
    return (small_y, (small_y[0], 1 + p256.PRIME)), (small_x, (5 + p256.PRIME, small_x[1]))


def second_form():
    x, y = small_coordinates()[1][1]
    return {**KEY, -2: ecdsa.in_bytes(x), -3: ecdsa.in_bytes(y)}


# Keys and roots


def keys():
    FILE.section("Public keys, and the IDs of the nodes that have them.")
    for pair in (ROOT, HEAD, NODE):
        write_key(pair.public, pair.encoded_key)
        name_key(pair.encoded_key)
    swapped = b"\x04" + ROOT.y + ROOT.x
    for wrong in (
        swapped, bytes(65), ROOT.public[1:], ROOT.public + b"\0", b"\x02" + ROOT.x, b"",
    ):  # fmt: skip
        write_key(wrong, "bad-key")
    name_key(cbor.write(OFF_CURVE), "bad-key")
    for wrong in ({**KEY, 3: ES256}, {**KEY, 2: b"1"}, [KEY], b"", {}):
        name_key(cbor.write(wrong), "malformed")
    name_key(ROOT.encoded_key + b"\0", "malformed")
    FILE.comment("The number in front is not that of its entries, and the rest is right.")
    for wrong in (b"\xa4", b"\xa6"):
        name_key(wrong + ROOT.encoded_key[1:], "malformed")

    FILE.comment(
        "A small coordinate has a second form in 32 bytes. With it, one key would have two IDs."
    )
    for (x, y), (other_x, other_y) in small_coordinates():
        key = key_with(ecdsa.in_bytes(x), ecdsa.in_bytes(y))
        write_key(ecdsa.write_point((x, y)), key)
        name_key(key)
        write_key(ecdsa.write_point((other_x, other_y)), "bad-key")
        name_key(key_with(ecdsa.in_bytes(other_x), ecdsa.in_bytes(other_y)), "bad-key")


def roots():
    FILE.section("Roots, with one key and with more. The order counts.")
    check_root(root_of(ROOT))
    check_root(root_of(ROOT, SECOND_ROOT))
    check_root(root_of(SECOND_ROOT, ROOT))
    check_root(root_of(ROOT, SECOND_ROOT, OTHER_ROOT))
    FILE.comment("Two keys with the same x are two keys.")
    mirrored = {**KEY, -3: ecdsa.in_bytes(p256.PRIME - ecdsa.number_of(ROOT.y))}
    check_root(cbor.write([KEY, mirrored]))

    FILE.section(
        "Not a root: no key, the same key twice, or something else in its place."
    )
    for wrong in (
        [], [KEY, KEY], [KEY, SECOND_ROOT.key, KEY], [KEY, None], [KEY, 1], [[KEY]], KEY, {1: KEY},
        [ROOT.encoded_key], None,
    ):  # fmt: skip
        check_root(cbor.write(wrong), "malformed")
    good = root_of(ROOT)
    for wrong in (
        b"", good[:-1], good + b"\0", b"\x98\x01" + good[1:], b"\x9f" + good[1:] + b"\xff",
        b"\xd8\x65" + good, b"\x81\xc1" + good[1:], b"\x80" + good[1:], b"\x82" + good[1:],
        b"\x81" + root_of(ROOT, SECOND_ROOT)[1:],
    ):  # fmt: skip
        check_root(wrong, "malformed")

    FILE.section("""
Not a key: other entries, another order, another algorithm, a short form, or a number
that is only the same in its last 32 bits.
""")
    for wrong in no_keys():
        check_root(cbor.encoded([wrong]), "malformed")

    FILE.section(
        "Keys that have the right form and are none: not on the curve, or not below its prime."
    )
    for wrong in (
        [OFF_CURVE], [KEY, OFF_CURVE], [OFF_CURVE, KEY], [KEY, SECOND_ROOT.key, OFF_CURVE],
        [{**KEY, -2: bytes(32), -3: bytes(32)}], [{**KEY, -2: ROOT.y, -3: ROOT.x}],
        [{**KEY, -2: b"\xff" * 32}],
    ):  # fmt: skip
        check_root(cbor.write(wrong), "bad-key")

    FILE.section("The size of a root: 1,024 bytes at most, whatever is in it.")
    check_root(sized(root_of(*many(13)), 1002))
    check_root(sized(cbor.write([bytes(1020)]), 1024), "malformed")
    check_root(sized(cbor.write([bytes(1021)]), 1025), "too-long")
    check_root(root_of(*many(14)), "too-long")


def sized(data, size):
    assert len(data) == size, len(data)
    return data


def no_keys():
    x, y = ROOT.x, ROOT.y
    yield from (
        {**KEY, 3: ES256}, {**KEY, 3: ML_DSA_65}, {**KEY, 3: 0}, {**KEY, 3: "ESP256"},
        {**KEY, 3: None}, {**KEY, 1: 1}, {**KEY, 1: 3}, {**KEY, 1: 7}, {**KEY, 1: "EC2"},
        {**KEY, -1: 2}, {**KEY, -1: 8}, {**KEY, -1: "P-256"}, {**KEY, 2: b"1"}, {**KEY, 4: [2]},
        {**KEY, -4: ROOT.private_key}, {**KEY, "x": 1}, {**KEY, 0: 0},
    )  # fmt: skip
    for missing in (1, 3, -1, -2, -3):
        yield {label: value for label, value in KEY.items() if label != missing}
    yield from (
        {**KEY, -3: y[-1] % 2 == 1}, {**KEY, -2: x[1:]}, {**KEY, -2: b"\0" + x},
        {**KEY, -3: y[1:]}, {**KEY, -3: b"\0" + y}, {**KEY, -2: b""},
        {**KEY, -2: ecdsa.number_of(x[:7])}, {**KEY, -3: in_hex(y)[:32]},
        {1: 7, 3: ML_DSA_65, -1: bytes(64)}, {},
        {**KEY, 1: 2 + 2**32}, {**KEY, 3: ESP256 - 2**32}, {**KEY, 3: ESP256 + 2**32},
        {**KEY, -1: 1 + 2**32},
    )  # fmt: skip
    for labels in (
        {1: 0}, {3: 2}, {-1: 4}, {-3: -4}, {-2: -3, -3: -4}, {1: 2, 3: 4}, {3: 3 + 2**32},
        {-3: -3 - 2**32},
    ):  # fmt: skip
        yield renamed(KEY, labels)
    yield from (
        Pairs([(1, 2), (3, -9), (-1, 1), (-3, y), (-2, x)]),
        Pairs([(3, -9), (1, 2), (-1, 1), (-2, x), (-3, y)]),
        Pairs([(1, 2), (1, 2), (3, -9), (-1, 1), (-2, x), (-3, y)]),
    )


# Heads


def good_heads():
    FILE.section(
        "The credential of a Head: the smallest one, then with tags, epochs and more keys."
    )
    for data, size in ((GOOD_HEAD, 319), (node(), 273), (client(), 279)):
        sized(data, size)
    check_head(GOOD_HEAD, is_head())
    check_head(head(tags=tagged("kitchen")), is_head(tags="kitchen"))
    check_head(head(tags=tagged("b", "a", "aa", "0", "z-9")), is_head(tags="0,a,b,aa,z-9"))
    check_head(head(tags=tagged(*LONGEST_TAGS)), is_head(tags=",".join(LONGEST_TAGS)))
    highest = 2**32 - 1
    for epoch, seen in ((0, 0), (7, 7), (7, 6), (highest, 7), (highest, highest)):
        check_head(head(epoch=epoch), is_head(epoch=epoch), seen=seen)
    check_head(
        head(keys=[RECORDS.key, MORE_RECORDS.key]), is_head(keys=(RECORDS, MORE_RECORDS))
    )


def several_root_keys():
    FILE.section("Two root keys: both have to sign, in their order.")
    two = ROOT, SECOND_ROOT
    realm = realm_of(*two)
    check_head(head(by=two, realm=realm), is_head(), root=two)
    for stated, *by in (
        ("signatures", ROOT),
        ("signatures", SECOND_ROOT),
        ("signatures", ROOT, SECOND_ROOT, ROOT),
        ("not-authentic", SECOND_ROOT, ROOT),
        ("not-authentic", ROOT, ROOT),
        ("not-authentic", SECOND_ROOT, SECOND_ROOT),
        ("not-authentic", ROOT, OTHER_ROOT),
    ):
        check_head(head(by=by, realm=realm), stated, root=two)
    FILE.comment("The realm with one of the two keys is another realm.")
    check_head(head(by=two, realm=realm), "other-realm")
    check_head(head(by=two), "signatures")
    check_head(GOOD_HEAD, "other-realm", root=two)
    check_head(GOOD_HEAD, "other-realm", root=(SECOND_ROOT,))

    FILE.comment("And with three, all three.")
    three = ROOT, SECOND_ROOT, OTHER_ROOT
    realm = realm_of(*three)
    check_head(head(by=three, realm=realm), is_head(), root=three)
    for stated, *by in (
        ("not-authentic", ROOT, SECOND_ROOT, ROOT),
        ("not-authentic", ROOT, OTHER_ROOT, OTHER_ROOT),
        ("signatures", ROOT, SECOND_ROOT),
    ):
        check_head(head(by=by, realm=realm), stated, root=three)


def other_algorithms():
    FILE.section("""
A signature with another algorithm than its key. No reader skips one that it does not know.
""")
    for algorithm in (ES256, ML_DSA_65, 0, 10, -(2**63), ESP256 - 2**32, ESP256 + 2**32):
        check_head(record(CLAIMS, ROOT, own=cbor.write({1: algorithm})), "signatures")
    for signatures in ([GOOD, UNKNOWN], [UNKNOWN, GOOD], [GOOD, GOOD]):
        check_head(record(CLAIMS, signatures=signatures), "signatures")

    FILE.comment("The algorithms are compared before anybody looks at a signature.")
    two = ROOT, SECOND_ROOT
    of_two = claims(HEAD, about_head(realm=realm_of(*two)))
    wrong = [OWN, {}, bytes(64)]
    check_head(record(of_two, signatures=[wrong, UNKNOWN]), "signatures", root=two)
    check_head(record(of_two, signatures=[wrong, wrong]), "not-authentic", root=two)


def wrong_signatures():
    FILE.section(
        "A signature that is wrong: something was changed, or it covers something else."
    )
    check_head(head(by=(OTHER_ROOT,)), "not-authentic")
    check_head(head(by=(HEAD,)), "not-authentic")
    check_head(record(CLAIMS, ROOT, context="Signature1"), "not-authentic")
    check_head(record(CLAIMS, ROOT, external=b"nona"), "not-authentic")
    for wrong in (
        b"", SIGNED[:-1], SIGNED + b"\0", bytes(64), SIGNED[32:] + SIGNED[:32], flipped(SIGNED, -1),
        flipped(SIGNED, 0, 0x80),
    ):  # fmt: skip
        check_head(record(CLAIMS, signatures=[[OWN, {}, wrong]]), "not-authentic")
    for other in (
        about_head(epoch=8), about_head(tags=tagged("kitchen")),
        about_head(keys=[OTHER_RECORDS.key]),
    ):  # fmt: skip
        check_head(record(claims(HEAD, other), signatures=[GOOD]), "not-authentic")
    check_head(record(claims(OTHER_HEAD, about_head()), signatures=[GOOD]), "not-authentic")
    FILE.comment("The second valid signature that anybody can make from the first one.")
    check_head(record(CLAIMS, signatures=[[OWN, {}, other_signature(SIGNED)]]), is_head())


def other_kinds():
    FILE.section("Another kind of record, or another version of this kind.")
    for kind in (
        LEASE, KIND + "-2", KIND[:-1], KIND[:-1] + "n", KIND.upper(), KIND + "\0", "", "nona",
    ):  # fmt: skip
        check_head(record(CLAIMS, ROOT, header=cbor.write({16: kind})), "kind")


def no_records():
    FILE.section("Not a signed record.")
    for wrong in (
        b"", b"\x80", b"\x80" + GOOD_HEAD[1:], b"\x83" + GOOD_HEAD[1:], b"\x85" + GOOD_HEAD[1:],
        GOOD_HEAD[:-1], GOOD_HEAD + b"\0", b"\xd8\x62" + GOOD_HEAD, b"\xd2" + GOOD_HEAD,
        b"\x9f" + GOOD_HEAD[1:] + b"\xff", CLAIMS, b"\x40", b"\xf6",
    ):  # fmt: skip
        check_head(wrong, "malformed")
    parts = [HEADER, {}, CLAIMS, [GOOD]]
    for wrong in (
        parts[:3], [*parts, None], [HEADER, {}, CLAIMS, SIGNED], [{16: KIND}, *parts[1:]],
        [HEADER, {}, None, [GOOD]], [HEADER, {}, claims(HEAD, about_head()), [GOOD]],
        [HEADER, {4: b"11"}, *parts[2:]], [HEADER, None, *parts[2:]], [HEADER, b"", *parts[2:]],
        [HEADER, [], *parts[2:]], [HEADER, {}, CLAIMS, []], [HEADER, {}, CLAIMS, GOOD],
        [HEADER, {}, CLAIMS, {0: GOOD}], dict(enumerate(parts)),
    ):  # fmt: skip
        check_head(cbor.write(wrong), "malformed")
    for signatures in (
        [GOOD, None], [None], [GOOD[:2]], [[*GOOD, None]], [[OWN, {4: b"11"}, SIGNED]],
        [[OWN, None, SIGNED]], [[OWN, {}, None]], [[OWN, {}, in_hex(SIGNED)]],
        [[{1: ESP256}, {}, SIGNED]],
    ):  # fmt: skip
        check_head(cbor.write([HEADER, {}, CLAIMS, signatures]), "malformed")

    FILE.comment("A header with something else in it, or with nothing.")
    for wrong in (
        b"", b"\xa0", {16: 65000}, {16: KIND.encode()}, {3: KIND}, {16: KIND, 4: b"11"},
        {1: ESP256, 16: KIND}, {16: None}, [16, KIND], HEADER + b"\0", HEADER[:-1],
        b"\xb8\x01" + HEADER[1:], {2: [16], 16: KIND}, {16: KIND, "x": 1}, {16 + 2**32: KIND},
        Pairs([(16, KIND), (16, KIND)]), b"\xbf" + HEADER[1:] + b"\xff", b"\xc1" + HEADER,
        b"\xa0" + HEADER[1:], b"\xa2" + HEADER[1:],
    ):  # fmt: skip
        check_head(record(CLAIMS, ROOT, header=in_bytes(wrong)), "malformed")
    for wrong in (
        b"", b"\xa0", {1: "ESP256"}, {1: None}, {3: ESP256}, {1: ESP256, 4: b"11"}, [1, ESP256],
        OWN + b"\0", OWN[:-1], b"\xa1\x01\x38\x08", {1: ESP256, 2: [1]}, {0: 0, 1: ESP256},
        {1 + 2**32: ESP256}, Pairs([(1, ESP256), (1, ESP256)]), b"\xbf" + OWN[1:] + b"\xff",
        b"\xc1" + OWN, b"\xa0" + OWN[1:], b"\xa2" + OWN[1:],
    ):  # fmt: skip
        check_head(record(CLAIMS, ROOT, own=in_bytes(wrong)), "malformed")

    FILE.comment("A longer form, or a length that is not stated.")
    long_payload = Raw(b"\x59" + len(CLAIMS).to_bytes(2, "big") + CLAIMS)
    long_signature, no_end = Raw(b"\x59\x00\x40" + SIGNED), Raw(b"\xbf\xff")
    for wrong in (
        Raw(b"\x98\x04" + GOOD_HEAD[1:]),
        [HEADER, {}, long_payload, [GOOD]],
        [HEADER, {}, CLAIMS, [[OWN, {}, long_signature]]],
        [HEADER, no_end, CLAIMS, [GOOD]],
        [HEADER, {}, CLAIMS, [[OWN, no_end, SIGNED]]],
    ):
        check_head(cbor.encoded(wrong), "malformed")


def in_bytes(value):
    return value if isinstance(value, bytes) else cbor.encoded(value)


def wrong_claims_of_a_head():
    FILE.section("Claims that a Head does not have, or that are missing or wrong.")
    good = claims(HEAD, about_head())
    key, about = good[8], good[-65537]
    for wrong in (
        b"", b"\0", CLAIMS + b"\0", CLAIMS[:-1], [CLAIMS], None, b"\xa1" + CLAIMS[1:],
        b"\xa3" + CLAIMS[1:], {8: key}, {-65537: about}, {},
        good | {4: END}, good | {4: -1}, good | {4: "never"}, good | {4: None},
        good | {1: "coap://root"}, good | {2: "head"}, good | {3: "x"}, good | {5: 0},
        good | {6: 1}, good | {7: b"\1"}, good | {-65538: 1}, good | {-65536: 1}, good | {"": 1},
        good | {9: 1},
        good | {8: HEAD.key}, good | {8: {}}, good | {8: {3: HEAD.name}},
        good | {8: {1: HEAD.key, 3: b"1"}}, good | {8: {2: HEAD.key}},
        good | {8: {1: HEAD.encoded_key}}, good | {8: {1: {**HEAD.key, 3: ES256}}},
        good | {8: {1: {**HEAD.key, 2: b"1"}}}, good | {8: None}, good | {8: [1, HEAD.key]},
        good | {-65537: None}, good | {-65537: []}, good | {-65537: {}},
        {8: key, -65536: about}, {8: key, -65538: about}, {7: key, -65537: about},
        {8: key, -65537 - 2**32: about}, good | {8: {0: HEAD.key}},
        Pairs([(-65537, about), (8, key)]), Pairs([(8, key), (8, key), (-65537, about)]),
    ):  # fmt: skip
        check_head(record(wrong, ROOT), "bad-content")

    FILE.comment("The entries about the Head itself.")
    for others in (
        *({"realm": value} for value in (..., REALM[:31], REALM + b"\0", in_hex(REALM), 0)),
        *({"role": value} for value in (..., 0, 2, 3, 4, -1, "head", True, 2**32 + 1)),
        *({"epoch": value} for value in (..., -1, 2**32, 2**63 - 1, None, b"\7")),
        *({"epoch": Raw(value)} for value in (b"\x18\x07", b"\xc1\x07")),
        *({"keys": value} for value in (..., [], RECORDS.key, [None], [RECORDS.encoded_key], {})),
        {"keys": [RECORDS.key, {}]}, {"keys": [{**RECORDS.key, 3: ES256}]},
        {"keys": Raw(b"\x9f" + RECORDS.encoded_key + b"\xff")},
        {"keys": [{**RECORDS.key, 3: ML_DSA_65}]},
        {"keys": [RECORDS.key, {1: 7, 3: ML_DSA_65, -1: bytes(32)}]},
        {"signer": HEAD.name}, {"signer": REALM}, {0: 0}, {7: 0}, {-1: 0}, {"x": 0},
    ):  # fmt: skip
        check_head(record(claims(HEAD, changed(about_head(), others)), ROOT), "bad-content")
    FILE.comment("The right values under other labels.")
    for labels in (
        {1: 0}, {5: 6}, {5: 5 + 2**32}, {4: 5, 5: 6}, {3: 4, 4: 5, 5: 6},
        *({label: label + more for label in range(1, 6)} for more in (1, -1, -6)),
    ):  # fmt: skip
        check_head(record(claims(HEAD, renamed(about_head(), labels)), ROOT), "bad-content")
    FILE.comment("One key for two purposes, or twice for the same.")
    for pairs in (
        [HEAD], [RECORDS, HEAD], [RECORDS, RECORDS], [RECORDS, MORE_RECORDS, RECORDS],
    ):  # fmt: skip
        check_head(head(keys=[pair.key for pair in pairs]), "bad-content")


def tags():
    FILE.section("""
Tags: 1 to 32 characters from a to z, 0 to 9 and the hyphen, but not at the beginning.
Eight at most.
""")
    check_head(head(tags=tagged("a" * 32, "a")), is_head(tags="a," + "a" * 32))
    check_head(head(tags=tagged("a-", "0--9", "9")), is_head(tags="9,a-,0--9"))
    eight = [f"t{number}" for number in range(8)]
    for wrong in (
        ..., None, [], ["kitchen"], {"kitchen": False}, {"kitchen": None}, {"kitchen": 1},
        {"kitchen": {}}, {1: True}, tagged(""), tagged("-"), tagged("-a"), tagged("a", "-b"),
        tagged("a" * 33), tagged("Kitchen"), tagged("kitchen "), tagged("a_b"), tagged("a.b"),
        tagged("a/b"), tagged("a:b"), tagged("`"), tagged("{"), tagged("@"), tagged("["),
        tagged("\0"), tagged("k\xfcche"), tagged("a", "B"), {"a": True, "b": False},
        tagged(0, "a"), tagged(*eight, "t8"), tagged("a" * 31 + "A"), tagged("a" * 31 + "_"),
        tagged("a", "b", "c_"), {"a": True, "b": True, "c": False}, tagged(*eight[:7], "last!"),
        tagged("kitchen\n"), tagged("room\u0661"), tagged(*eight) | {"t7": False},
        *(
            Pairs([(one, True), (other, True)])
            for one, other in (("b", "a"), ("a", "a"), ("aa", "b"))
        ),
    ):  # fmt: skip
        check_head(record(claims(HEAD, about_head(tags=wrong)), ROOT), "bad-content")
    check_head(head(tags=tagged(*eight)), is_head(tags="t0,t1,t2,t3,t4,t5,t6,t7"))


def bad_keys_and_realms():
    FILE.section("Keys that are none, although the root has signed them.")
    check_head(record(claims(OFF_CURVE, about_head()), ROOT), "bad-key")
    check_head(record(claims(second_form(), about_head()), ROOT), "bad-key")
    for wrong in (
        [OFF_CURVE], [RECORDS.key, OFF_CURVE], [OFF_CURVE, RECORDS.key],
        [RECORDS.key, MORE_RECORDS.key, OFF_CURVE],
    ):  # fmt: skip
        check_head(head(keys=wrong), "bad-key")

    FILE.section("Another realm, although its ID differs in one bit only.")
    for name in almost(REALM):
        check_head(head(realm=name), "other-realm")
    FILE.comment("An ID can begin with a zero.")
    root, realm = (ZERO_ROOT,), realm_of(ZERO_ROOT)
    check_head(head(by=root, realm=realm), is_head(), root=root)
    check_head(head(by=root, realm=almost(realm)[1]), "other-realm", root=root)


def epochs_and_roles():
    FILE.section("An epoch that is over.")
    for epoch, seen in ((6, 7), (0, 1), (2**32 - 2, 2**32 - 1)):
        check_head(head(epoch=epoch), "old-epoch", seen=seen)
    FILE.comment("All 32 bits of it count.")
    for epoch in (2**8, 2**16, 2**24, 2**31):
        check_head(head(epoch=epoch), is_head(epoch=epoch), seen=1)
        check_head(head(epoch=1), "old-epoch", seen=epoch)
    FILE.comment("The set of the withdrawn nodes says nothing about a Head.")
    check_head(GOOD_HEAD, is_head(), withdrawn=(HEAD.name,))
    check_head(GOOD_HEAD, is_head(), seen=7, withdrawn=(NODE.name, HEAD.name, PHONE.name))

    FILE.section("The credential of an Extension or a Client where that of a Head is expected.")
    for data in (node(), node(by=(ROOT,)), client(by=(ROOT,))):
        check_head(data, "role")


TEN = many(10)
SIGNS_TEN_TIMES = head(keys=[pair.key for pair in TEN])


def size_of_a_head():
    FILE.section("The size of a credential: 1,024 bytes at most.")
    keys = many(7)
    long_tags = [f"{number}" + "b" * 31 for number in range(6)]
    for last, size in (("6" * 29, 1024), ("6" * 30, 1025)):
        full = head(tags=tagged(*long_tags, last), keys=[pair.key for pair in keys])
        learned = is_head(tags=",".join([last, *long_tags]), keys=keys)
        check_head(sized(full, size), learned if size == 1024 else "too-long")
    check_head(bytes(1024), "malformed")
    check_head(bytes(1025), "too-long")
    FILE.comment("""
As many keys as fit: ten root keys, and ten for records. A root can have more, but then no
credential of a Head is short enough.
""")
    realm = realm_of(*TEN)
    check_head(head(by=TEN, realm=realm), is_head(), root=TEN)
    check_head(head(by=[*TEN[:9], TEN[0]], realm=realm), "not-authentic", root=TEN)
    check_head(SIGNS_TEN_TIMES, is_head(keys=TEN))


# Extensions and Clients


def good_nodes():
    FILE.section("The credentials of Extensions and Clients.")
    check_admitted(node(), is_extension())
    check_admitted(node(), is_extension(), time=None)
    check_admitted(node(tags=tagged("kitchen", "light")), is_extension(tags="light,kitchen"))
    check_admitted(node(tags=tagged(*LONGEST_TAGS)), is_extension(tags=",".join(LONGEST_TAGS)))
    check_admitted(client(), is_client())
    check_admitted(client(tags=tagged("family")), is_client(tags="family"), time=0)
    latest = 2**63 - 1
    check_admitted(client(end=latest), is_client(end=latest), time=latest - 1)
    check_admitted(client(end=1), is_client(end=1), time=0)
    check_admitted(node(OTHER_NODE), is_extension(OTHER_NODE), seen=7, withdrawn=(NODE.name,))
    FILE.comment("The epoch is that of the Head, and it can be a new one for the reader.")
    check_admitted(node(), is_extension(epoch=7), seen=6)
    highest = 2**32 - 1
    check_admitted(client(), is_client(epoch=highest), by=head(epoch=highest), seen=7)

    FILE.comment("A Head with two keys for records signs with both.")
    both = RECORDS, MORE_RECORDS
    signs_twice = head(keys=[pair.key for pair in both])
    check_admitted(node(by=both), is_extension(), by=signs_twice)
    check_admitted(node(by=(RECORDS,)), "signatures", by=signs_twice)
    check_admitted(node(by=(MORE_RECORDS, RECORDS)), "not-authentic", by=signs_twice)
    check_admitted(node(by=both), "signatures")
    FILE.comment("And one with ten signs with all ten. Then the size counts here, too.")
    check_admitted(node(by=TEN), is_extension(), by=SIGNS_TEN_TIMES)
    check_admitted(node(by=[*TEN[:9], TEN[8]]), "not-authentic", by=SIGNS_TEN_TIMES)
    long_tags = ["0" + "b" * 31, "1" + "b" * 31]
    for last, size in (("2" * 29, 1024), ("2" * 30, 1025)):
        full = node(by=TEN, tags=tagged(*long_tags, last))
        learned = is_extension(tags=",".join([last, *long_tags]))
        stated = learned if size == 1024 else "too-long"
        check_admitted(sized(full, size), stated, by=SIGNS_TEN_TIMES)


def the_head_behind_a_node():
    FILE.section("Whatever is wrong with the credential of the Head is said first.")
    for signer, stated in (
        (bytes(1025), "too-long"),
        (b"", "malformed"),
        (record(CLAIMS, ROOT, header=cbor.write({16: LEASE})), "kind"),
        (head(epoch=-1), "bad-content"),
        (head(realm=OTHER_REALM), "other-realm"),
    ):
        check_admitted(node(), stated, by=signer)
    check_admitted(node(OTHER_NODE), "role", by=node())
    for signer, stated in (
        (head(by=(ROOT, SECOND_ROOT)), "signatures"),
        (head(by=(OTHER_ROOT,)), "not-authentic"),
        (head(keys=[OFF_CURVE]), "bad-key"),
    ):
        check_admitted(node(), stated, by=signer)
    check_admitted(node(), "old-epoch", seen=8)
    check_admitted(b"", "old-epoch", seen=8)

    FILE.section(
        "Nobody but this Head can have signed it, and only with its keys for records."
    )
    for signer in (ROOT, HEAD, NODE, OTHER_RECORDS):
        check_admitted(node(by=(signer,)), "not-authentic")
    for name in (OTHER_HEAD.name, REALM, RECORDS.name, *almost(HEAD.name)):
        check_admitted(node(signer=name), "other-signer")
    zero = ZERO_HEAD.name
    check_admitted(node(signer=zero), is_extension(), by=head(ZERO_HEAD))
    check_admitted(node(signer=almost(zero)[1]), "other-signer", by=head(ZERO_HEAD))
    check_admitted(node(), "other-signer", by=ANOTHER_HEAD)
    by_another = node(signer=OTHER_HEAD.name, by=(OTHER_RECORDS,))
    check_admitted(by_another, is_extension(), by=ANOTHER_HEAD)
    for realm in (OTHER_REALM, *almost(REALM)):
        check_admitted(node(realm=realm), "other-realm")

    FILE.section("The credential of a Head where that of an Extension or a Client is expected.")
    check_admitted(GOOD_HEAD, "role")
    check_admitted(head(OTHER_HEAD, by=(RECORDS,), keys=[OTHER_RECORDS.key]), "role")

    FILE.section("""
A key that serves two purposes in two credentials. No reader notices that. It is up to those
who sign (section 3.3).
""")
    check_head(head(ROOT), is_head(ROOT))
    check_head(head(keys=[ROOT.key]), is_head(keys=(ROOT,)))
    check_admitted(node(HEAD), is_extension(HEAD))
    check_admitted(node(RECORDS), is_extension(RECORDS))
    check_admitted(client(ROOT), is_client(ROOT))


ANOTHER_HEAD = head(OTHER_HEAD, keys=[OTHER_RECORDS.key])


def wrong_claims_of_a_node():
    FILE.section(
        "Claims that an Extension or a Client does not have, or that are missing or wrong."
    )
    good, without_end = claims(NODE, about_node()), claims(PHONE, about_client())
    for wrong in (
        good | {4: END}, good | {4: -1}, good | {4: "never"}, good | {2: "node"}, good | {5: 0},
        {8: good[8]}, {-65537: good[-65537]}, b"", None,
        without_end, without_end | {4: -1}, without_end | {4: "tomorrow"}, without_end | {4: None},
        without_end | {5: END}, without_end | {3: "x", 4: END},
        Pairs([(8, good[8]), (4, END), (-65537, about_client())]),
    ):  # fmt: skip
        check_admitted(record(wrong, RECORDS), "bad-content")
    for others in (
        *({"signer": value} for value in (..., HEAD.name[:31], HEAD.name + b"\0")),
        {"signer": in_hex(HEAD.name)}, {"signer": None},
        *({"role": value} for value in (1, 0, 4, "extension")),
        {"epoch": 7}, {"keys": [RECORDS.key]}, {"epoch": 7, "keys": [RECORDS.key]},
        {"realm": REALM[1:]}, {"tags": ...}, {"tags": tagged("A")},
        {"tags": tagged(*(f"t{number}" for number in range(9)))}, {7: 0},
    ):  # fmt: skip
        check_admitted(record(claims(NODE, changed(about_node(), others)), RECORDS), "bad-content")
    for labels in (
        {1: 0}, {6: 4}, {6: 5}, {6: 7}, {6: 6 + 2**32}, {3: 4}, {2: 3, 3: 4}, {1: 2, 2: 3, 3: 4},
    ):  # fmt: skip
        check_admitted(record(claims(NODE, renamed(about_node(), labels)), RECORDS), "bad-content")
    for others in ({"signer": ...}, {"signer": None}, {7: 0}, {"epoch": 7}, {"tags": ...}):
        about = changed(about_client(), others)
        check_admitted(record(claims(PHONE, about, END), RECORDS), "bad-content")
    in_64_bits = b"\x1b" + END.to_bytes(8, "big")
    for end in (
        b"\x1b\x80" + bytes(7), b"\xc1" + cbor.write(END), b"\xfb" + struct.pack(">d", END),
        in_64_bits,
    ):  # fmt: skip
        check_admitted(record(without_end | {4: Raw(end)}, RECORDS), "bad-content")


def withdrawn_or_over():
    FILE.section("A key that is none, a node that is withdrawn, and a Client whose time is over.")
    check_admitted(record(claims(OFF_CURVE, about_node()), RECORDS), "bad-key")
    one, other, phone = NODE.name, OTHER_NODE.name, PHONE.name
    for withdrawn in ((one,), (one, other), (other, one), (other, one, phone)):
        check_admitted(node(), "withdrawn", withdrawn=withdrawn)
    check_admitted(client(), "withdrawn", withdrawn=(other, phone))
    FILE.comment("""
The set contains the Head that has signed it, or the realm, or an ID that is almost the same.
""")
    check_admitted(node(), is_extension(), withdrawn=(HEAD.name, REALM, RECORDS.name, ROOT.name))
    check_admitted(node(), is_extension(), withdrawn=almost(one))
    check_admitted(client(), is_client(), withdrawn=almost(phone))
    zero = ZERO_NODE.name
    check_admitted(node(ZERO_NODE), "withdrawn", withdrawn=(zero,))
    check_admitted(node(ZERO_NODE), is_extension(ZERO_NODE), withdrawn=almost(zero)[1:])
    FILE.comment("There can be many of them.")
    others = [digest(bytes([number, 0])) for number in range(256)]
    check_admitted(node(), is_extension(), withdrawn=others)
    check_admitted(node(), "withdrawn", withdrawn=[*others, one])
    check_admitted(node(), "withdrawn", withdrawn=[one, *others[1:]])

    FILE.comment("The time of a Client.")
    check_admitted(client(), "no-clock", time=None)
    for time in (END, END + 1, 2**64 - 1):
        check_admitted(client(), "expired", time=time)
    check_admitted(client(end=0), "expired", time=0)
    FILE.comment("All 64 bits of it count.")
    for late in (2**31, 2**32, 2**40, 2**62):
        check_admitted(client(end=late), is_client(end=late), time=1)
        check_admitted(client(end=1), "expired", time=late)
        check_admitted(client(end=late + 1), is_client(end=late + 1), time=late)
    check_admitted(client(end=2**63 - 1), "expired", time=2**63)


def order_of_the_checks():
    FILE.section("The order of the checks: each of these fails two of them in a row.")
    lease = cbor.write({16: LEASE})
    check_head(GOOD_HEAD + bytes(1024), "too-long")
    check_head(record(CLAIMS, ROOT, header=lease, unprotected={4: b"1"}), "malformed")
    check_head(record(CLAIMS, header=lease, signatures=[]), "malformed")
    check_head(record(CLAIMS, header=lease, signatures=[GOOD, None]), "malformed")
    check_head(record(CLAIMS, ROOT, header=lease, own=cbor.write({1: None})), "malformed")
    check_head(record(claims(HEAD, about_head(epoch=-1)), ROOT, header=lease), "kind")
    check_head(head(realm=OTHER_REALM, epoch=-1), "bad-content")
    check_head(node(realm=OTHER_REALM), "other-realm")
    check_head(node(by=(RECORDS, RECORDS)), "role")
    check_head(head(by=(OTHER_ROOT, OTHER_ROOT)), "signatures")
    check_head(head(by=(OTHER_ROOT,), keys=[OFF_CURVE]), "not-authentic")
    check_head(head(keys=[OFF_CURVE], epoch=6), "bad-key", seen=7)
    check_admitted(head(by=(RECORDS,)), "role", by=ANOTHER_HEAD)
    check_admitted(node(by=(RECORDS, RECORDS)), "other-signer", by=ANOTHER_HEAD)
    check_admitted(node(by=(NODE, NODE)), "signatures")
    off_curve = claims(OFF_CURVE, about_node())
    check_admitted(record(off_curve, NODE), "not-authentic")
    its_name = digest(cbor.write(OFF_CURVE))
    check_admitted(record(off_curve, RECORDS), "bad-key", withdrawn=(its_name,))
    for time in (None, END):
        check_admitted(client(), "withdrawn", withdrawn=(PHONE.name,), time=time)
    check_admitted(client(by=(NODE,)), "not-authentic", time=END)
    check_admitted(client(), "old-epoch", seen=8, withdrawn=(PHONE.name,), time=None)


def small_credentials():
    FILE.section("The small credentials of a node and of its Head (section 6).")
    for name, key_name in (
        (NODE.name, "0731"), (HEAD.name, "0731"), (NODE.name, "0000"), (bytes(32), ""),
        (b"\xff" * 32, "3132333435363738"),
    ):  # fmt: skip
        # A map with 2, the ID as text, and 8, a map with 1 in it: a COSE_Key of kind 4 with a name.
        as_text = in_hex(name).encode().hex()
        size = len(key_name) // 2
        stated = f"a2027840{as_text}08a101a2010402{0x40 + size:02x}{key_name}"
        line = f"session-credential {in_hex(name)} {key_name or '-'}"
        FILE.case(line, answer(line), stated)
    do(f"session-credential {in_hex(NODE.name)} {in_hex(b'123456789')}", "bad-content")


def make():
    FILE.clear()
    keys()
    roots()
    good_heads()
    several_root_keys()
    other_algorithms()
    wrong_signatures()
    other_kinds()
    no_records()
    wrong_claims_of_a_head()
    tags()
    bad_keys_and_realms()
    epochs_and_roles()
    size_of_a_head()
    good_nodes()
    the_head_behind_a_node()
    wrong_claims_of_a_node()
    withdrawn_or_over()
    order_of_the_checks()
    small_credentials()
    FILE.blank()
    return FILE.text()
