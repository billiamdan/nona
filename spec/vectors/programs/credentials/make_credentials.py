# SPDX-License-Identifier: MIT OR Apache-2.0
"""Writes spec/vectors/01-credentials.txt and 01-making.txt. With --check it only compares them.

For every root and credential the refusal, or that there is none, is stated here by hand, next to
its case. model.py works it out from the text of the chapter, and the two have to agree. What an
accepted one contains comes from the model. check.py compares the other lines of 01-credentials.txt
with the model. The refusals in 01-making.txt are stated by hand only.
"""

import hashlib
import itertools
import pathlib
import struct
import sys

import model
import p256
import strict
from model import KIND
from strict import Pairs, Raw

ES256, ESP256, ML_DSA_65 = -7, -9, -49


class Pair:
    """A key pair that everybody can know."""

    def __init__(self, name):
        self.secret = hashlib.sha256(b"a test key of Nona: " + name.encode()).digest()
        self.public = p256.public_key(self.secret)
        self.key = {1: 2, 3: ESP256, -1: 1, -2: self.public[1:33], -3: self.public[33:]}
        self.encoded = strict.write(self.key)
        self.id = model.digest(self.encoded)


ROOT, SECOND, OTHER_ROOT = Pair("root"), Pair("second root"), Pair("another root")
HEAD, RECORDS, MORE_RECORDS = Pair("head"), Pair("records"), Pair("more records")
OTHER_HEAD, OTHER_RECORDS = Pair("another head"), Pair("records of another head")
NODE, OTHER_NODE, PHONE = Pair("node"), Pair("another node"), Pair("phone")


def root_of(*pairs):
    return strict.write([pair.key for pair in pairs])


REALM = model.digest(root_of(ROOT))
OTHER_REALM = model.digest(root_of(OTHER_ROOT))
OFF_CURVE = {**NODE.key, -3: bytes([NODE.key[-3][0] ^ 1]) + NODE.key[-3][1:]}
MIRRORED = {**ROOT.key, -3: (p256.P - p256.number_of(ROOT.key[-3])).to_bytes(32, "big")}
END = 1_800_000_000  # some day in January 2027


# Making records, right ones and wrong ones


def signature_of(pair, message):
    """The random bytes are the digest of the message, so that every run gives the same."""
    return p256.sign(pair.secret, message, model.digest(message))


def record(payload, *signers, kind=KIND, header=None, own=None, unprotected=None, shape=list,
           signatures=None, context="Signature", external=b"", change=None):  # fmt: skip
    """A signed record. Everything after the signers makes something that is wrong."""
    payload = payload if isinstance(payload, bytes) else strict.write(payload)
    header = strict.write({16: kind}) if header is None else header
    own = strict.write({1: ESP256}) if own is None else own
    if signatures is None:
        message = strict.write([context, header, own, external, payload])
        signatures = [[own, {}, signature_of(pair, message)] for pair in signers]
    parts = [header, {} if unprotected is None else unprotected, payload, signatures]
    return strict.write(change(parts) if change else shape(parts))


def about_head(**more):
    entries = {1: REALM, 2: 1, 3: {}, 4: 7, 5: [RECORDS.key]}
    return changed(entries, more)


def about_node(**more):
    entries = {1: REALM, 2: 2, 3: {}, 6: HEAD.id}
    return changed(entries, more)


def renamed(entries, labels):
    """The same values under other labels."""
    return {labels.get(label, label): value for label, value in entries.items()}


NAMES = {"realm": 1, "role": 2, "tags": 3, "epoch": 4, "keys": 5, "signer": 6}


def changed(entries, more):
    """With other values, or without an entry if the value is Ellipsis."""
    entries |= {NAMES.get(name, name): value for name, value in more.items()}
    return {label: value for label, value in entries.items() if value is not ...}


def claims(pair, about, end=None):
    key = pair if isinstance(pair, dict) else pair.key
    return ({} if end is None else {4: end}) | {8: {1: key}, -65537: about}


def head(pair=HEAD, by=(ROOT,), **more):
    return record(claims(pair, about_head(**more)), *by)


def node(pair=NODE, by=(RECORDS,), **more):
    return record(claims(pair, about_node(**more)), *by)


def client(pair=PHONE, by=(RECORDS,), end=END, **more):
    return record(claims(pair, about_node(**{"role": 3} | more), end), *by)


# The file


def shown(data):
    return bytes(data).hex() or "-"


def with_zero(name, id_of=lambda pair: pair.id):
    """A key pair with an ID that begins with a zero, where a comparison of text would end."""
    pairs = (Pair(f"{name} {number}") for number in itertools.count())
    return next(pair for pair in pairs if id_of(pair)[0] == 0)


def almost(name):
    """IDs that differ from this one in the first or in the last bit only."""
    return bytes([name[0] ^ 128]) + name[1:], name[:-1] + bytes([name[-1] ^ 1])


def tags_of(tags):
    return ",".join(tags) or "-"


class File:
    def __init__(self, text):
        self.lines, self.cases, self.wrong = [text], 0, []

    def section(self, title, *more):
        self.lines.append("\n" + "\n".join(f"# {line}" for line in (title, *more)))

    def note(self, *text):
        self.lines += [f"# {line}" for line in text]

    def case(self, question, expected, work, show):
        """Expected is a refusal, or None if it is accepted."""
        try:
            found = show(work())
        except model.Refused as refusal:
            found = f"refused {refusal}"
        stated = f"refused {expected}" if expected else found
        if stated != found or (expected is None and found.startswith("refused")):
            self.wrong.append(f"{question[:300]}\n  stated: {expected}\n  found: {found[:200]}")
        self.lines.append(f"{question} = {found}")
        self.cases += 1

    def root(self, data, expected=None):
        self.case(f"root {shown(data)}", expected, lambda: model.read_root(data),
                  lambda root: f"is {root.realm.hex()}")  # fmt: skip

    def head(self, data, expected=None, root=None, epoch=0, withdrawn=()):
        root = root or root_of(ROOT)
        trust = model.Trust(model.read_root(root), epoch, withdrawn)
        question = f"check-head {shown(root)} {epoch} {shown(b''.join(withdrawn))} {shown(data)}"
        self.case(question, expected, lambda: model.check_head(trust, data), show)

    def admitted(self, data, expected=None, by=None, root=None, epoch=0, withdrawn=(), time=END - 1):
        root, by = root or root_of(ROOT), head() if by is None else by
        trust = model.Trust(model.read_root(root), epoch, withdrawn, time)
        time = "none" if time is None else time
        question = f"check-admitted {shown(root)} {epoch} {shown(b''.join(withdrawn))} {time} {shown(by)}"
        self.case(f"{question} {shown(data)}", expected, lambda: model.check_admitted(trust, by, data),
                  show)  # fmt: skip

    def line(self, question, answer):
        self.lines.append(f"{question} = {answer}")
        self.cases += 1

    def text(self):
        assert not self.wrong, "\n".join(self.wrong)
        return "\n".join(self.lines).replace("\n\n\n", "\n\n") + f"\n\ncases {self.cases}\n"


def show(found):
    words = [found.role, found.id.hex(), tags_of(found.tags), found.key.encoded.hex(), str(found.epoch)]
    if found.role == "head":
        words.append(b"".join(key.encoded for key in found.keys).hex())
    if found.role == "client":
        words.append(str(found.until))
    return "is " + " ".join(words)


HEAD_TEXT = """\
# Test vectors for credentials: chapter 1 of the specification, sections 1 to 4 and 6.
# README.md in this folder explains the notation. One case per line:
#
#   key PUBLIC = KEY                                       a public key as it stands in a record
#   id KEY = ID                                            the ID of the node with this key
#   root ROOT = is REALM                                   the root keys of a realm, and its ID
#   check-head ROOT EPOCH WITHDRAWN CREDENTIAL = is ...    the credential of a Head
#   check-admitted ROOT EPOCH WITHDRAWN TIME HEAD CREDENTIAL = is ...    that of another node
#   session-credential ID NAME = CREDENTIAL                the small one for a handshake
#
# Each of them can end in "refused" and a name instead.
#
# The keys are published here on purpose and must never be used on a real node.
# The last line gives the number of cases, so that a reader notices a lost one.
"""


def make_credentials():
    """The whole text of 01-credentials.txt."""
    file = File(HEAD_TEXT)

    file.section("Public keys, and the IDs of the nodes that have them.")
    for pair in (ROOT, HEAD, NODE):
        file.line(f"key {pair.public.hex()}", pair.encoded.hex())
        file.line(f"id {pair.encoded.hex()}", pair.id.hex())
    k = ROOT.key
    off_curve = b"\x04" + k[-3] + k[-2]
    for wrong in (off_curve, bytes(65), ROOT.public[1:], ROOT.public + b"\0", b"\x02" + k[-2], b""):
        file.line(f"key {shown(wrong)}", "refused bad-key")
    file.line(f"id {strict.write(OFF_CURVE).hex()}", "refused bad-key")
    for wrong in ({**k, 3: ES256}, {**k, 2: b"1"}, [k], b"", {}):
        file.line(f"id {strict.write(wrong).hex()}", "refused malformed")
    file.line(f"id {(ROOT.encoded + bytes(1)).hex()}", "refused malformed")
    file.note("The number in front is not that of its entries, and the rest is right.")
    for wrong in (b"\xa4", b"\xa6"):
        file.line(f"id {(wrong + ROOT.encoded[1:]).hex()}", "refused malformed")

    file.note("A small coordinate has a second form in 32 bytes. With it, one key would have two IDs.")
    small_y = 0x6916FAC45E568B6B9E2E2ECD611B282E5FCC40A3067D601057F879CE5A8A73CC, 1
    small_x = 5, pow(5**3 - 3 * 5 + p256.B, (p256.P + 1) // 4, p256.P)
    for x, y, other_x, other_y in ((*small_y, 0, p256.P), (*small_x, p256.P, 0)):
        assert p256.is_on_curve((x, y))
        for point, is_first in (((x, y), True), ((x + other_x, y + other_y), False)):
            twice = {**k, -2: point[0].to_bytes(32, "big"), -3: point[1].to_bytes(32, "big")}
            written = strict.write(twice)
            file.line(f"key {p256.encode(point).hex()}", written.hex() if is_first else "refused bad-key")
            file.line(f"id {written.hex()}", model.digest(written).hex() if is_first else "refused bad-key")
    second_form = twice

    file.section("Roots, with one key and with more. The order counts.")
    file.root(root_of(ROOT))
    file.root(root_of(ROOT, SECOND))
    file.root(root_of(SECOND, ROOT))
    file.root(root_of(ROOT, SECOND, OTHER_ROOT))
    file.note("Two keys with the same x are two keys.")
    file.root(strict.write([ROOT.key, MIRRORED]))

    file.section("Not a root: no key, the same key twice, or something else in its place.")
    for wrong in ([], [k, k], [k, SECOND.key, k], [k, None], [k, 1], [[k]], k, {1: k}, [ROOT.encoded], None):
        file.root(strict.write(wrong), "malformed")
    good = root_of(ROOT)
    for wrong in (b"", good[:-1], good + b"\0", b"\x98\x01" + good[1:], b"\x9f" + good[1:] + b"\xff",
                  b"\xd8\x65" + good, b"\x81\xc1" + good[1:], b"\x80" + good[1:], b"\x82" + good[1:],
                  b"\x81" + root_of(ROOT, SECOND)[1:]):  # fmt: skip
        file.root(wrong, "malformed")

    file.section("Not a key: other entries, another order, another algorithm, a short form, or a number",
                 "that is only the same in its last 32 bits.")
    x, y = k[-2], k[-3]
    for wrong in (
        {**k, 3: ES256}, {**k, 3: ML_DSA_65}, {**k, 3: 0}, {**k, 3: "ESP256"}, {**k, 3: None},
        {**k, 1: 1}, {**k, 1: 3}, {**k, 1: 7}, {**k, 1: "EC2"}, {**k, -1: 2}, {**k, -1: 8}, {**k, -1: "P-256"},
        {**k, 2: b"1"}, {**k, 4: [2]}, {**k, -4: ROOT.secret}, {**k, "x": 1}, {**k, 0: 0},
        {l: v for l, v in k.items() if l != 1}, {l: v for l, v in k.items() if l != 3},
        {l: v for l, v in k.items() if l != -1}, {l: v for l, v in k.items() if l != -2},
        {l: v for l, v in k.items() if l != -3},
        {**k, -3: y[-1] % 2 == 1}, {**k, -2: x[1:]}, {**k, -2: b"\0" + x}, {**k, -3: y[1:]}, {**k, -3: b"\0" + y},
        {**k, -2: b""}, {**k, -2: int.from_bytes(x[:7], "big")}, {**k, -3: y.hex()[:32]},
        {1: 7, 3: ML_DSA_65, -1: bytes(64)}, {},
        {**k, 1: 2 + 2**32}, {**k, 3: ESP256 - 2**32}, {**k, 3: ESP256 + 2**32}, {**k, -1: 1 + 2**32},
        renamed(k, {1: 0}), renamed(k, {3: 2}), renamed(k, {-1: 4}), renamed(k, {-3: -4}),
        renamed(k, {-2: -3, -3: -4}), renamed(k, {1: 2, 3: 4}), renamed(k, {3: 3 + 2**32}),
        renamed(k, {-3: -3 - 2**32}),
        Pairs([(1, 2), (3, -9), (-1, 1), (-3, y), (-2, x)]), Pairs([(3, -9), (1, 2), (-1, 1), (-2, x), (-3, y)]),
        Pairs([(1, 2), (1, 2), (3, -9), (-1, 1), (-2, x), (-3, y)]),
    ):  # fmt: skip
        file.root(strict.write([wrong]), "malformed")

    file.section("Keys that have the right form and are none: not on the curve, or not below its prime.")
    file.root(strict.write([OFF_CURVE]), "bad-key")
    file.root(strict.write([k, OFF_CURVE]), "bad-key")
    file.root(strict.write([OFF_CURVE, k]), "bad-key")
    file.root(strict.write([k, SECOND.key, OFF_CURVE]), "bad-key")
    file.root(strict.write([{**k, -2: bytes(32), -3: bytes(32)}]), "bad-key")
    file.root(strict.write([{**k, -2: y, -3: x}]), "bad-key")
    file.root(strict.write([{**k, -2: b"\xff" * 32}]), "bad-key")

    file.section("The size of a root: 1,024 bytes at most, whatever is in it.")
    many = root_of(*(Pair(f"many {i}") for i in range(13)))
    assert len(many) == 1002
    file.root(many)
    file.root(strict.write([bytes(1020)]), "malformed")
    file.root(strict.write([bytes(1021)]), "too-long")
    file.root(root_of(*(Pair(f"many {i}") for i in range(14))), "too-long")

    # Heads

    file.section("The credential of a Head: the smallest one, then with tags, epochs and more keys.")
    assert len(head()) == 319 and len(node()) == 273 and len(client()) == 279
    file.head(head())
    file.head(head(tags={"kitchen": True}))
    file.head(head(tags={"b": True, "a": True, "aa": True, "0": True, "z-9": True}))
    longest = {f"{i}" + "a" * 31: True for i in range(8)}
    file.head(head(tags=longest))
    for epoch, seen in ((0, 0), (7, 7), (7, 6), (2**32 - 1, 7), (2**32 - 1, 2**32 - 1)):
        file.head(head(epoch=epoch), epoch=seen)
    file.head(head(keys=[RECORDS.key, MORE_RECORDS.key]))

    file.section("Two root keys: both have to sign, in their order.")
    two = root_of(ROOT, SECOND)
    realm = model.digest(two)
    both = dict(root=two)
    file.head(head(by=(ROOT, SECOND), realm=realm), **both)
    file.head(head(by=(ROOT,), realm=realm), "signatures", **both)
    file.head(head(by=(SECOND,), realm=realm), "signatures", **both)
    file.head(head(by=(ROOT, SECOND, ROOT), realm=realm), "signatures", **both)
    file.head(head(by=(SECOND, ROOT), realm=realm), "not-authentic", **both)
    file.head(head(by=(ROOT, ROOT), realm=realm), "not-authentic", **both)
    file.head(head(by=(SECOND, SECOND), realm=realm), "not-authentic", **both)
    file.head(head(by=(ROOT, OTHER_ROOT), realm=realm), "not-authentic", **both)
    file.note("The realm with one of the two keys is another realm.")
    file.head(head(by=(ROOT, SECOND), realm=realm), "other-realm")
    file.head(head(by=(ROOT, SECOND)), "signatures")
    file.head(head(), "other-realm", **both)
    file.head(head(), "other-realm", root=root_of(SECOND))

    file.note("And with three, all three.")
    three = root_of(ROOT, SECOND, OTHER_ROOT)
    more = model.digest(three)
    file.head(head(by=(ROOT, SECOND, OTHER_ROOT), realm=more), root=three)
    file.head(head(by=(ROOT, SECOND, ROOT), realm=more), "not-authentic", root=three)
    file.head(head(by=(ROOT, OTHER_ROOT, OTHER_ROOT), realm=more), "not-authentic", root=three)
    file.head(head(by=(ROOT, SECOND), realm=more), "signatures", root=three)

    file.section("A signature with another algorithm than its key. No reader skips one that it does not know.")
    good_claims = strict.write(claims(HEAD, about_head()))
    for algorithm in (ES256, ML_DSA_65, 0, 10, -(2**63), ESP256 - 2**32, ESP256 + 2**32):
        own = strict.write({1: algorithm})
        file.head(record(good_claims, ROOT, own=own), "signatures")
    header, own = strict.write({16: KIND}), strict.write({1: ESP256})
    signed = signature_of(ROOT, model.signed_bytes(header, own, good_claims))
    good = [own, {}, signed]
    unknown = [strict.write({1: ML_DSA_65}), {}, bytes(3309 // 8)]
    file.head(record(good_claims, signatures=[good, unknown]), "signatures")
    file.head(record(good_claims, signatures=[unknown, good]), "signatures")
    file.head(record(good_claims, signatures=[good, good]), "signatures")

    file.note("The algorithms are compared before anybody looks at a signature.")
    of_two = strict.write(claims(HEAD, about_head(realm=realm)))
    wrong = [own, {}, bytes(64)]
    file.head(record(of_two, signatures=[wrong, unknown]), "signatures", **both)
    file.head(record(of_two, signatures=[wrong, wrong]), "not-authentic", **both)

    file.section("A signature that is wrong: something was changed, or it covers something else.")
    file.head(head(by=(OTHER_ROOT,)), "not-authentic")
    file.head(head(by=(HEAD,)), "not-authentic")
    file.head(record(good_claims, ROOT, context="Signature1"), "not-authentic")
    file.head(record(good_claims, ROOT, external=b"nona"), "not-authentic")
    for wrong in (b"", signed[:-1], signed + b"\0", bytes(64), signed[32:] + signed[:32],
                  signed[:-1] + bytes([signed[-1] ^ 1]), bytes([signed[0] ^ 128]) + signed[1:]):  # fmt: skip
        file.head(record(good_claims, signatures=[[own, {}, wrong]]), "not-authentic")
    for other in (dict(epoch=8), dict(tags={"kitchen": True}), dict(keys=[OTHER_RECORDS.key])):
        moved = strict.write(claims(HEAD, about_head(**other)))
        file.head(record(moved, signatures=[good]), "not-authentic")
    file.head(record(claims(OTHER_HEAD, about_head()), signatures=[good]), "not-authentic")
    file.note("The second valid signature that anybody can make from the first one.")
    file.head(record(good_claims, signatures=[[own, {}, p256.other_signature(signed)]]))

    file.section("Another kind of record, or another version of this kind.")
    for kind in ("application/x.nona.lease", KIND + "-2", KIND[:-1], KIND[:-1] + "n", KIND.upper(), KIND + "\0", "",
                 "nona"):  # fmt: skip
        file.head(record(good_claims, ROOT, kind=kind), "kind")

    file.section("Not a signed record.")
    right = record(good_claims, ROOT)
    for wrong in (b"", b"\x80", b"\x80" + right[1:], b"\x83" + right[1:], b"\x85" + right[1:], right[:-1],
                  right + b"\0", b"\xd8\x62" + right, b"\xd2" + right,
                  b"\x9f" + right[1:] + b"\xff", good_claims, b"\x40", b"\xf6"):  # fmt: skip
        file.head(wrong, "malformed")
    parts = [header, {}, good_claims, [good]]
    for wrong in (
        parts[:3], [*parts, None], [header, {}, good_claims, signed], [{16: KIND}, *parts[1:]],
        [header, {}, None, [good]], [header, {}, claims(HEAD, about_head()), [good]],
        [header, {4: b"11"}, *parts[2:]], [header, None, *parts[2:]], [header, b"", *parts[2:]],
        [header, [], *parts[2:]], [header, {}, good_claims, []], [header, {}, good_claims, good],
        [header, {}, good_claims, {0: good}], dict(enumerate(parts)),
        [header, {}, good_claims, [good, None]], [header, {}, good_claims, [None]],
        [header, {}, good_claims, [good[:2]]], [header, {}, good_claims, [[*good, None]]],
        [header, {}, good_claims, [[own, {4: b"11"}, signed]]], [header, {}, good_claims, [[own, None, signed]]],
        [header, {}, good_claims, [[own, {}, None]]], [header, {}, good_claims, [[own, {}, signed.hex()]]],
        [header, {}, good_claims, [[{1: ESP256}, {}, signed]]],
    ):  # fmt: skip
        file.head(strict.write(wrong), "malformed")
    file.note("A header with something else in it, or with nothing.")
    for wrong in (b"", b"\xa0", strict.write({16: 65000}), strict.write({16: KIND.encode()}), strict.write({3: KIND}),
                  strict.write({16: KIND, 4: b"11"}), strict.write({1: ESP256, 16: KIND}), strict.write({16: None}),
                  strict.write([16, KIND]), header + b"\0", header[:-1], b"\xb8\x01" + header[1:],
                  strict.write({2: [16], 16: KIND}), strict.write({16: KIND, "x": 1}),
                  strict.write({16 + 2**32: KIND}), strict.write(Pairs([(16, KIND), (16, KIND)])),
                  b"\xbf" + header[1:] + b"\xff", b"\xc1" + header, b"\xa0" + header[1:], b"\xa2" + header[1:]):  # fmt: skip
        file.head(record(good_claims, ROOT, header=wrong), "malformed")
    for wrong in (b"", b"\xa0", strict.write({1: "ESP256"}), strict.write({1: None}), strict.write({3: ESP256}),
                  strict.write({1: ESP256, 4: b"11"}), strict.write([1, ESP256]), own + b"\0", own[:-1],
                  Raw(b"\xa1\x01\x38\x08"), strict.write({1: ESP256, 2: [1]}), strict.write({0: 0, 1: ESP256}),
                  strict.write({1 + 2**32: ESP256}), strict.write(Pairs([(1, ESP256), (1, ESP256)])),
                  b"\xbf" + own[1:] + b"\xff", b"\xc1" + own, b"\xa0" + own[1:], b"\xa2" + own[1:]):  # fmt: skip
        file.head(record(good_claims, ROOT, own=bytes(wrong)), "malformed")
    file.note("A longer form, or a length that is not stated.")
    long_payload = Raw(b"\x59" + len(good_claims).to_bytes(2, "big") + good_claims)
    no_end = Raw(b"\xbf\xff")
    for wrong in (b"\x98\x04" + right[1:], strict.write([header, {}, long_payload, [good]]),
                  strict.write([header, {}, good_claims, [[own, {}, Raw(b"\x59\x00\x40" + signed)]]]),
                  strict.write([header, no_end, good_claims, [good]]),
                  strict.write([header, {}, good_claims, [[own, no_end, signed]]])):  # fmt: skip
        file.head(wrong, "malformed")

    file.section("Claims that a Head does not have, or that are missing or wrong.")
    c = claims(HEAD, about_head())
    for wrong in (
        b"", b"\0", good_claims + b"\0", good_claims[:-1], strict.write([good_claims]), strict.write(None),
        b"\xa1" + good_claims[1:], b"\xa3" + good_claims[1:],
        {8: c[8]}, {-65537: c[-65537]}, {}, c | {4: END}, c | {4: -1}, c | {4: "never"}, c | {4: None},
        c | {1: "coap://root"}, c | {2: "head"}, c | {3: "x"},
        c | {5: 0}, c | {6: 1}, c | {7: b"\1"}, c | {-65538: 1}, c | {-65536: 1}, c | {"": 1}, c | {9: 1},
        c | {8: HEAD.key}, c | {8: {}}, c | {8: {3: HEAD.id}}, c | {8: {1: HEAD.key, 3: b"1"}}, c | {8: {2: HEAD.key}},
        c | {8: {1: HEAD.encoded}}, c | {8: {1: {**HEAD.key, 3: ES256}}}, c | {8: {1: {**HEAD.key, 2: b"1"}}},
        c | {8: None}, c | {8: [1, HEAD.key]}, c | {-65537: None}, c | {-65537: []}, c | {-65537: {}},
        {8: c[8], -65536: c[-65537]}, {8: c[8], -65538: c[-65537]}, {7: c[8], -65537: c[-65537]},
        {8: c[8], -65537 - 2**32: c[-65537]}, c | {8: {0: HEAD.key}},
        Pairs([(-65537, c[-65537]), (8, c[8])]), Pairs([(8, c[8]), (8, c[8]), (-65537, c[-65537])]),
    ):  # fmt: skip
        file.head(record(wrong, ROOT), "bad-content")
    file.note("The entries about the Head itself.")
    for more in (
        dict(realm=...), dict(realm=REALM[:31]), dict(realm=REALM + b"\0"), dict(realm=REALM.hex()), dict(realm=0),
        dict(role=...), dict(role=0), dict(role=2), dict(role=3), dict(role=4), dict(role=-1), dict(role="head"),
        dict(role=True), dict(role=2**32 + 1),
        dict(epoch=...), dict(epoch=-1), dict(epoch=2**32), dict(epoch=2**63 - 1), dict(epoch=None), dict(epoch=b"\7"),
        dict(epoch=Raw(b"\x18\x07")), dict(epoch=Raw(b"\xc1\x07")),
        dict(keys=...), dict(keys=[]), dict(keys=RECORDS.key), dict(keys=[None]), dict(keys=[RECORDS.encoded]),
        dict(keys={}), dict(keys=[RECORDS.key, {}]), dict(keys=[{**RECORDS.key, 3: ES256}]),
        dict(keys=Raw(b"\x9f" + RECORDS.encoded + b"\xff")),
        dict(keys=[{**RECORDS.key, 3: ML_DSA_65}]), dict(keys=[RECORDS.key, {1: 7, 3: ML_DSA_65, -1: bytes(32)}]),
        dict(signer=HEAD.id), dict(signer=REALM), {0: 0}, {7: 0}, {-1: 0}, {"x": 0},
    ):  # fmt: skip
        file.head(record(claims(HEAD, changed(about_head(), more)), ROOT), "bad-content")
    file.note("The right values under other labels.")
    for labels in ({1: 0}, {5: 6}, {5: 5 + 2**32}, {4: 5, 5: 6}, {3: 4, 4: 5, 5: 6}, {l: l + 1 for l in range(1, 6)},
                   {l: l - 1 for l in range(1, 6)}, {l: l - 6 for l in range(1, 6)}):  # fmt: skip
        file.head(record(claims(HEAD, renamed(about_head(), labels)), ROOT), "bad-content")
    file.note("One key for two purposes, or twice for the same.")
    for keys in ([HEAD.key], [RECORDS.key, HEAD.key], [RECORDS.key, RECORDS.key],
                 [RECORDS.key, MORE_RECORDS.key, RECORDS.key]):  # fmt: skip
        file.head(head(keys=keys), "bad-content")

    file.section("Tags: 1 to 32 characters from a to z, 0 to 9 and the hyphen, but not at the beginning.",
                 "Eight at most.")
    file.head(head(tags={"a" * 32: True, "a": True}))
    file.head(head(tags={"a-": True, "0--9": True, "9": True}))
    for wrong in (
        ..., None, [], ["kitchen"], {"kitchen": False}, {"kitchen": None}, {"kitchen": 1}, {"kitchen": {}}, {1: True},
        {"": True}, {"-": True}, {"-a": True}, {"a": True, "-b": True}, {"a" * 33: True}, {"Kitchen": True}, {"kitchen ": True}, {"a_b": True}, {"a.b": True},
        {"a/b": True}, {"a:b": True}, {"`": True}, {"{": True}, {"@": True}, {"[": True}, {"\0": True}, {"k\xfcche": True},
        {"a": True, "B": True}, {"a": True, "b": False}, {0: True, "a": True}, {f"t{i}": True for i in range(9)},
        {"a" * 31 + "A": True}, {"a" * 31 + "_": True}, {"a": True, "b": True, "c_": True},
        {"a": True, "b": True, "c": False}, {f"t{i}": True for i in range(7)} | {"last!": True},
        {"kitchen\n": True}, {"room\u0661": True},
        {f"t{i}": i < 7 for i in range(8)},
        Pairs([("b", True), ("a", True)]), Pairs([("a", True), ("a", True)]), Pairs([("aa", True), ("b", True)]),
    ):  # fmt: skip
        file.head(record(claims(HEAD, about_head(tags=wrong)), ROOT), "bad-content")
    file.head(head(tags={f"t{i}": True for i in range(8)}))

    file.section("Keys that are none, although the root has signed them.")
    file.head(record(claims(OFF_CURVE, about_head()), ROOT), "bad-key")
    file.head(record(claims(second_form, about_head()), ROOT), "bad-key")
    file.head(head(keys=[OFF_CURVE]), "bad-key")
    file.head(head(keys=[RECORDS.key, OFF_CURVE]), "bad-key")
    file.head(head(keys=[OFF_CURVE, RECORDS.key]), "bad-key")
    file.head(head(keys=[RECORDS.key, MORE_RECORDS.key, OFF_CURVE]), "bad-key")

    file.section("Another realm, although its ID differs in one bit only.")
    for name in almost(REALM):
        file.head(head(realm=name), "other-realm")
    file.note("An ID can begin with a zero.")
    zero_root = with_zero("a root", lambda pair: model.digest(root_of(pair)))
    zero_realm = model.digest(root_of(zero_root))
    file.head(head(by=(zero_root,), realm=zero_realm), root=root_of(zero_root))
    file.head(head(by=(zero_root,), realm=almost(zero_realm)[1]), "other-realm", root=root_of(zero_root))

    file.section("An epoch that is over.")
    file.head(head(epoch=6), "old-epoch", epoch=7)
    file.head(head(epoch=0), "old-epoch", epoch=1)
    file.head(head(epoch=2**32 - 2), "old-epoch", epoch=2**32 - 1)
    file.note("All 32 bits of it count.")
    for epoch in (2**8, 2**16, 2**24, 2**31):
        file.head(head(epoch=epoch), epoch=1)
        file.head(head(epoch=1), "old-epoch", epoch=epoch)
    file.note("The set of the withdrawn nodes says nothing about a Head.")
    file.head(head(), withdrawn=(HEAD.id,))
    file.head(head(), epoch=7, withdrawn=(NODE.id, HEAD.id, PHONE.id))

    file.section("The credential of an Extension or a Client where that of a Head is expected.")
    file.head(node(), "role")
    file.head(node(by=(ROOT,)), "role")
    file.head(client(by=(ROOT,)), "role")

    file.section("The size of a credential: 1,024 bytes at most.")
    many = [Pair(f"many {i}").key for i in range(7)]
    for size, expected in ((1024, None), (1025, "too-long")):
        tags = {f"{i}" + "b" * 31: True for i in range(6)} | {"6" * (size - 995): True}
        full = head(tags=tags, keys=many)
        assert len(full) == size
        file.head(full, expected)
    file.head(bytes(1024), "malformed")
    file.head(bytes(1025), "too-long")
    file.note("As many keys as fit: ten root keys, and ten for records. A root can have more, but then no",
              "credential of a Head is short enough.")
    ten = [Pair(f"many {i}") for i in range(10)]
    realm = model.digest(root_of(*ten))
    file.head(head(by=ten, realm=realm), root=root_of(*ten))
    file.head(head(by=[*ten[:9], ten[0]], realm=realm), "not-authentic", root=root_of(*ten))
    signs_ten_times = head(keys=[pair.key for pair in ten])
    file.head(signs_ten_times)

    # Extensions and Clients

    file.section("The credentials of Extensions and Clients.")
    file.admitted(node())
    file.admitted(node(), time=None)
    file.admitted(node(tags={"kitchen": True, "light": True}))
    file.admitted(node(tags=longest))
    file.admitted(client())
    file.admitted(client(tags={"family": True}), time=0)
    file.admitted(client(end=2**63 - 1), time=2**63 - 2)
    file.admitted(client(end=1), time=0)
    file.admitted(node(OTHER_NODE), epoch=7, withdrawn=(NODE.id,))
    file.note("The epoch is that of the Head, and it can be a new one for the reader.")
    file.admitted(node(), epoch=6)
    file.admitted(client(), by=head(epoch=2**32 - 1), epoch=7)
    file.note("A Head with two keys for records signs with both.")
    signs_twice = head(keys=[RECORDS.key, MORE_RECORDS.key])
    file.admitted(node(by=(RECORDS, MORE_RECORDS)), by=signs_twice)
    file.admitted(node(by=(RECORDS,)), "signatures", by=signs_twice)
    file.admitted(node(by=(MORE_RECORDS, RECORDS)), "not-authentic", by=signs_twice)
    file.admitted(node(by=(RECORDS, MORE_RECORDS)), "signatures")
    file.note("And one with ten signs with all ten. Then the size counts here, too.")
    file.admitted(node(by=ten), by=signs_ten_times)
    file.admitted(node(by=[*ten[:9], ten[8]]), "not-authentic", by=signs_ten_times)
    for last, size, expected in ((29, 1024, None), (30, 1025, "too-long")):
        full = node(by=ten, tags={"0" + "b" * 31: True, "1" + "b" * 31: True, "2" * last: True})
        assert len(full) == size, len(full)
        file.admitted(full, expected, by=signs_ten_times)

    file.section("Whatever is wrong with the credential of the Head is said first.")
    file.admitted(node(), "too-long", by=bytes(1025))
    file.admitted(node(), "malformed", by=b"")
    file.admitted(node(), "kind", by=record(good_claims, ROOT, kind="application/x.nona.lease"))
    file.admitted(node(), "bad-content", by=head(epoch=-1))
    file.admitted(node(), "other-realm", by=head(realm=OTHER_REALM))
    file.admitted(node(OTHER_NODE), "role", by=node())
    file.admitted(node(), "signatures", by=head(by=(ROOT, SECOND)))
    file.admitted(node(), "not-authentic", by=head(by=(OTHER_ROOT,)))
    file.admitted(node(), "bad-key", by=head(keys=[OFF_CURVE]))
    file.admitted(node(), "old-epoch", epoch=8)
    file.admitted(b"", "old-epoch", epoch=8)

    file.section("Nobody but this Head can have signed it, and only with its keys for records.")
    file.admitted(node(by=(ROOT,)), "not-authentic")
    file.admitted(node(by=(HEAD,)), "not-authentic")
    file.admitted(node(by=(NODE,)), "not-authentic")
    file.admitted(node(by=(OTHER_RECORDS,)), "not-authentic")
    file.admitted(node(signer=OTHER_HEAD.id), "other-signer")
    file.admitted(node(signer=REALM), "other-signer")
    file.admitted(node(signer=RECORDS.id), "other-signer")
    for name in almost(HEAD.id):
        file.admitted(node(signer=name), "other-signer")
    zero_head = with_zero("a head")
    file.admitted(node(signer=zero_head.id), by=head(zero_head))
    file.admitted(node(signer=almost(zero_head.id)[1]), "other-signer", by=head(zero_head))
    other = head(OTHER_HEAD, keys=[OTHER_RECORDS.key])
    file.admitted(node(), "other-signer", by=other)
    file.admitted(node(signer=OTHER_HEAD.id, by=(OTHER_RECORDS,)), by=other)
    file.admitted(node(realm=OTHER_REALM), "other-realm")
    for name in almost(REALM):
        file.admitted(node(realm=name), "other-realm")

    file.section("The credential of a Head where that of an Extension or a Client is expected.")
    file.admitted(head(), "role")
    file.admitted(head(OTHER_HEAD, by=(RECORDS,), keys=[OTHER_RECORDS.key]), "role")

    file.section("A key that serves two purposes in two credentials. No reader notices that. It is up to those",
                 "who sign (section 3.3).")
    file.head(head(ROOT))
    file.head(head(keys=[ROOT.key]))
    file.admitted(node(HEAD))
    file.admitted(node(RECORDS))
    file.admitted(client(ROOT))

    file.section("Claims that an Extension or a Client does not have, or that are missing or wrong.")
    n = claims(NODE, about_node())
    for wrong in (n | {4: END}, n | {4: -1}, n | {4: "never"}, n | {2: "node"}, n | {5: 0}, {8: n[8]}, {-65537: n[-65537]}, b"", None,
                  claims(PHONE, about_node(role=3)), claims(PHONE, about_node(role=3), -1),
                  claims(PHONE, about_node(role=3), "tomorrow"), claims(PHONE, about_node(role=3)) | {4: None},
                  claims(PHONE, about_node(role=3)) | {5: END}, claims(PHONE, about_node(role=3)) | {3: "x", 4: END},
                  Pairs([(8, n[8]), (4, END), (-65537, about_node(role=3))])):  # fmt: skip
        payload = strict.write(None) if wrong is None else wrong
        file.admitted(record(payload, RECORDS), "bad-content")
    for more in (dict(signer=...), dict(signer=HEAD.id[:31]), dict(signer=HEAD.id + b"\0"), dict(signer=HEAD.id.hex()),
                 dict(signer=None), dict(role=1), dict(role=0), dict(role=4), dict(role="extension"), dict(epoch=7),
                 dict(keys=[RECORDS.key]), dict(epoch=7, keys=[RECORDS.key]), dict(realm=REALM[1:]), dict(tags=...),
                 dict(tags={"A": True}), dict(tags={f"t{i}": True for i in range(9)}), {7: 0}):  # fmt: skip
        file.admitted(record(claims(NODE, changed(about_node(), more)), RECORDS), "bad-content")
    for labels in ({1: 0}, {6: 4}, {6: 5}, {6: 7}, {6: 6 + 2**32}, {3: 4}, {2: 3, 3: 4}, {1: 2, 2: 3, 3: 4}):
        file.admitted(record(claims(NODE, renamed(about_node(), labels)), RECORDS), "bad-content")
    for more in (dict(signer=...), dict(signer=None), {7: 0}, dict(epoch=7), dict(tags=...)):
        file.admitted(record(claims(PHONE, changed(about_node(role=3), more), END), RECORDS), "bad-content")
    for end in (b"\x1b\x80" + bytes(7), b"\xc1" + strict.write(END), b"\xfb" + struct.pack(">d", END),
                b"\x1b" + END.to_bytes(8, "big")):  # fmt: skip
        file.admitted(record(claims(PHONE, about_node(role=3)) | {4: Raw(end)}, RECORDS), "bad-content")

    file.section("A key that is none, a node that is withdrawn, and a Client whose time is over.")
    file.admitted(record(claims(OFF_CURVE, about_node()), RECORDS), "bad-key")
    file.admitted(node(), "withdrawn", withdrawn=(NODE.id,))
    for withdrawn in ((NODE.id, OTHER_NODE.id), (OTHER_NODE.id, NODE.id), (OTHER_NODE.id, NODE.id, PHONE.id)):
        file.admitted(node(), "withdrawn", withdrawn=withdrawn)
    file.admitted(client(), "withdrawn", withdrawn=(OTHER_NODE.id, PHONE.id))
    file.note("The set contains the Head that has signed it, or the realm, or an ID that is almost the same.")
    file.admitted(node(), withdrawn=(HEAD.id, REALM, RECORDS.id, ROOT.id))
    file.admitted(node(), withdrawn=almost(NODE.id))
    file.admitted(client(), withdrawn=almost(PHONE.id))
    zero_node = with_zero("a node")
    file.admitted(node(zero_node), "withdrawn", withdrawn=(zero_node.id,))
    file.admitted(node(zero_node), withdrawn=(almost(zero_node.id)[1],))
    file.note("There can be many of them.")
    others = [model.digest(bytes([number, number // 256])) for number in range(256)]
    file.admitted(node(), withdrawn=others)
    file.admitted(node(), "withdrawn", withdrawn=[*others, NODE.id])
    file.admitted(node(), "withdrawn", withdrawn=[NODE.id, *others[1:]])
    file.note("The time of a Client.")
    file.admitted(client(), "no-clock", time=None)
    file.admitted(client(), "expired", time=END)
    file.admitted(client(), "expired", time=END + 1)
    file.admitted(client(), "expired", time=2**64 - 1)
    file.admitted(client(end=0), "expired", time=0)
    file.note("All 64 bits of it count.")
    for late in (2**31, 2**32, 2**40, 2**62):
        file.admitted(client(end=late), time=1)
        file.admitted(client(end=1), "expired", time=late)
        file.admitted(client(end=late + 1), time=late)
    file.admitted(client(end=2**63 - 1), "expired", time=2**63)

    file.section("The order of the checks: each of these fails two of them in a row.")
    lease = "application/x.nona.lease"
    bad_epoch = claims(HEAD, about_head(epoch=-1))
    file.head(right + bytes(1024), "too-long")
    file.head(record(good_claims, ROOT, kind=lease, unprotected={4: b"1"}), "malformed")
    file.head(record(good_claims, kind=lease, signatures=[]), "malformed")
    file.head(record(good_claims, kind=lease, signatures=[good, None]), "malformed")
    file.head(record(good_claims, ROOT, kind=lease, own=strict.write({1: None})), "malformed")
    file.head(record(bad_epoch, ROOT, kind=lease), "kind")
    file.head(record(claims(HEAD, about_head(realm=OTHER_REALM, epoch=-1)), ROOT), "bad-content")
    file.head(node(realm=OTHER_REALM), "other-realm")
    file.head(node(by=(RECORDS, RECORDS)), "role")
    file.head(head(by=(OTHER_ROOT, OTHER_ROOT)), "signatures")
    file.head(head(by=(OTHER_ROOT,), keys=[OFF_CURVE]), "not-authentic")
    file.head(head(keys=[OFF_CURVE], epoch=6), "bad-key", epoch=7)
    file.admitted(head(by=(RECORDS,)), "role", by=other)
    file.admitted(node(by=(RECORDS, RECORDS)), "other-signer", by=other)
    file.admitted(node(by=(NODE, NODE)), "signatures")
    file.admitted(record(claims(OFF_CURVE, about_node()), NODE), "not-authentic")
    off = model.digest(strict.write(OFF_CURVE))
    file.admitted(record(claims(OFF_CURVE, about_node()), RECORDS), "bad-key", withdrawn=(off,))
    file.admitted(client(), "withdrawn", withdrawn=(PHONE.id,), time=None)
    file.admitted(client(), "withdrawn", withdrawn=(PHONE.id,), time=END)
    file.admitted(client(by=(NODE,)), "not-authentic", time=END)
    file.admitted(client(), "old-epoch", epoch=8, withdrawn=(PHONE.id,), time=None)

    file.section("The small credentials of a node and of its Head (section 6).")
    for name, key_name in ((NODE.id, b"\x07\x31"), (HEAD.id, b"\x07\x31"), (NODE.id, b"\x00\x00"),
                           (bytes(32), b""), (b"\xff" * 32, b"12345678")):  # fmt: skip
        file.line(f"session-credential {name.hex()} {shown(key_name)}",
                  model.session_credential(name, key_name).hex())  # fmt: skip
    file.line(f"session-credential {NODE.id.hex()} {b'123456789'.hex()}", "refused bad-content")

    return file.text()


MAKING_TEXT = """\
# Test vectors for making signatures and credentials: chapter 1 of the specification, sections 1.4 and 3.
# README.md in this folder explains the notation. One case per line:
#
#   sign KEY RANDOM MESSAGE = SIGNATURE
#   make-root PUBLIC... = ROOT
#   make-head KEYS RANDOM REALM PUBLIC TAGS EPOCH RECORDS = CREDENTIAL
#   make-extension KEYS RANDOM REALM PUBLIC TAGS SIGNER = CREDENTIAL
#   make-client KEYS RANDOM REALM PUBLIC TAGS SIGNER END = CREDENTIAL
#
# KEY is what a private key is made from. KEYS and RECORDS are several keys in a row, and RANDOM has
# 32 bytes for each signature.
#
# The keys are published here on purpose and must never be used on a real node.
# The last line gives the number of cases, so that a reader notices a lost one.
"""


def make_making():
    """The whole text of 01-making.txt."""
    file = File(MAKING_TEXT)

    file.section("RFC 6979, Appendix A.2.5: without additional random bytes.")
    secret = bytes.fromhex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721")
    for message in (b"sample", b"test"):
        file.line(f"sign {secret.hex()} - {message.hex()}", p256.sign(secret, message).hex())

    file.section("With 32 random bytes, as section 3.6 of the RFC describes.")
    for number in range(12):
        pair, extra = Pair(f"signer {number}"), hashlib.sha256(bytes([number])).digest()
        message = hashlib.sha512(extra).digest() * (number % 4) + bytes(number)
        extra = {10: bytes(32), 11: b"\xff" * 32}.get(number, extra)
        file.line(f"sign {pair.secret.hex()} {extra.hex()} {shown(message)}", p256.sign(pair.secret, message, extra).hex())
    edge = (p256.N - 1).to_bytes(32, "big")
    file.line(f"sign {edge.hex()} {bytes(32).hex()} {b'edge'.hex()}", p256.sign(edge, b"edge", bytes(32)).hex())
    file.note("The bytes for the key are none.")
    for wrong in (bytes(32), b"\xff" * 32, p256.N.to_bytes(32, "big")):
        file.line(f"sign {wrong.hex()} {bytes(32).hex()} {b'x'.hex()}", "refused not-a-key")

    file.section("Roots.")
    for pairs in ((ROOT,), (ROOT, SECOND), (SECOND, ROOT)):
        file.line("make-root " + " ".join(pair.public.hex() for pair in pairs), root_of(*pairs).hex())
    file.line(f"make-root {ROOT.public.hex()} {ROOT.public.hex()}", "refused malformed")
    many = [Pair(f"many {i}") for i in range(14)]
    file.line("make-root " + " ".join(pair.public.hex() for pair in many[:13]), root_of(*many[:13]).hex())
    file.line("make-root " + " ".join(pair.public.hex() for pair in many), "refused too-long")

    def make(command, signers, about, pair, end=None, tags=None):
        randoms = [hashlib.sha256(b"random" + bytes([file.cases, i])).digest() for i in range(len(signers))]
        header, own = strict.write({16: KIND}), strict.write({1: ESP256})
        payload = strict.write(claims(pair, about, end))
        message = model.signed_bytes(header, own, payload)
        signatures = [[own, {}, p256.sign(s.secret, message, r)] for s, r in zip(signers, randoms)]
        words = [command, b"".join(s.secret for s in signers).hex(), b"".join(randoms).hex(), about[1].hex(),
                 pair.public.hex(), tags or tags_of(sorted(about[3], key=lambda tag: strict.write(tag)))]  # fmt: skip
        if 6 in about:
            words.append(about[6].hex())
            words += [] if end is None else [str(end)]
        else:
            words += [str(about[4]), "".join(p256.encode(point(key)).hex() for key in about[5])]
        file.line(" ".join(words), record(payload, signatures=signatures).hex())

    def point(key):
        return p256.number_of(key[-2]), p256.number_of(key[-3])

    file.section("Credentials.")
    make("make-head", [ROOT], about_head(), HEAD)
    make("make-head", [ROOT], about_head(epoch=0, tags={"kitchen": True, "a": True}), HEAD)
    make("make-head", [ROOT], about_head(epoch=2**32 - 1, keys=[RECORDS.key, MORE_RECORDS.key]), OTHER_HEAD)
    make("make-head", [ROOT, SECOND], about_head(realm=model.digest(root_of(ROOT, SECOND))), HEAD)
    make("make-extension", [RECORDS], about_node(), NODE)
    make("make-extension", [RECORDS, MORE_RECORDS], about_node(tags={"light": True, "kitchen": True}), NODE)
    make("make-client", [RECORDS], about_node(role=3), PHONE, END)
    make("make-client", [RECORDS], about_node(role=3, tags={"family": True}), PHONE, 2**63 - 1)
    file.note("The tags can come in any order.")
    make("make-head", [ROOT], about_head(tags={"a": True, "b": True}), HEAD, tags="b,a")
    words = {word: True for word in ("light", "a", "kitchen", "b2", "b", "9", "b1", "0")}
    make("make-extension", [RECORDS], about_node(tags=words), NODE, tags=",".join(words))

    many = [Pair(f"many {i}").key for i in range(7)]
    tags = {f"{i}" + "b" * 31: True for i in range(6)} | {"6" * 29: True}
    make("make-head", [ROOT], about_head(tags=tags, keys=many), HEAD)
    assert len(file.lines[-1].split(" = ")[1]) == 2 * 1024

    file.section("What nobody may make. The first one would have 1,025 bytes.")
    r, more = bytes(32).hex(), "refused bad-content"
    start = f"{ROOT.secret.hex()} {r} {REALM.hex()} {HEAD.public.hex()}"
    many = "".join(Pair(f"many {i}").public.hex() for i in range(11))
    one_more = ",".join(["6" * 30, *(f"{i}" + "b" * 31 for i in range(6))])
    file.line(f"make-head {start} {one_more} 7 {many[: 7 * 130]}", "refused too-long")
    file.line(f"make-head {start} Kitchen 7 {RECORDS.public.hex()}", more)
    file.line(f"make-head {start} a,a 7 {RECORDS.public.hex()}", more)
    file.line(f"make-head {start} b,a,b 7 {RECORDS.public.hex()}", more)
    file.line(f"make-head {start} {','.join(f't{i}' for i in range(9))} 7 {RECORDS.public.hex()}", more)
    file.line(f"make-head {start} - 7 {HEAD.public.hex()}", more)
    file.line(f"make-head {start} - 7 {RECORDS.public.hex()}{RECORDS.public.hex()}", more)
    file.line(f"make-head {start} - 7 -", more)
    file.line(f"make-head {start} - 7 {many}", "refused too-long")
    file.note("The keys that sign are not those of this realm, or not all of them, or not in their order.")
    two = model.digest(root_of(ROOT, SECOND)).hex()
    for signers, realm in (
        ([ROOT], OTHER_REALM.hex()), ([OTHER_ROOT], REALM.hex()), ([HEAD], REALM.hex()), ([ROOT], two), ([SECOND], two),
        ([SECOND, ROOT], two), ([ROOT, SECOND, ROOT], two), ([ROOT, ROOT], REALM.hex()),
    ):  # fmt: skip
        keys = b"".join(pair.secret for pair in signers).hex()
        rest = f"{r * len(signers)} {realm} {HEAD.public.hex()} - 7 {RECORDS.public.hex()}"
        file.line(f"make-head {keys} {rest}", "refused other-realm")

    return file.text()


def main():
    folder = pathlib.Path(__file__).resolve().parents[2]
    for name, make in (("01-credentials.txt", make_credentials), ("01-making.txt", make_making)):
        text = make()
        if sys.argv[1:] != ["--check"]:
            (folder / name).write_text(text)
        elif (folder / name).read_text() != text:
            sys.exit(f"{name} is not what this program makes")
        print(name, text.split()[-1])


if __name__ == "__main__":
    main()
