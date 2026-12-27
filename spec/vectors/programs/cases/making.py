# SPDX-License-Identifier: MIT OR Apache-2.0
"""Makes 01-making.txt: how signatures and credentials are made, chapter 1, sections 1.4 and 3.

The model makes each credential from the words of its line. What has to come out is put together
here from the parts in cases/forged.py. In every refused case only one thing is wrong.
"""

import hashlib

from cases.forged import (
    END, HEAD, MORE_RECORDS, NODE, OTHER_HEAD, OTHER_REALM, OTHER_ROOT, OWN, PHONE, REALM, RECORDS,
    ROOT, SECOND_ROOT, Pair, about_client, about_head, about_node, claims, covered, digest, many,
    realm_of, record, root_of, tagged,
)  # fmt: skip
from cases.signatures import KEY_6979, SIGNED_6979
from cases.vector_file import VectorFile, from_hex, in_hex
from model import cbor, credential, ecdsa, p256
from model.refusals import Refused

FILE = VectorFile("""
Test vectors for making signatures and credentials: chapter 1 of the specification, \
sections 1.4 and 3.
README.md in this folder explains the notation. One case per line:

  sign KEY RANDOM MESSAGE = SIGNATURE
  make-root PUBLIC... = ROOT
  make-head KEYS RANDOM REALM PUBLIC TAGS EPOCH RECORDS = CREDENTIAL
  make-extension KEYS RANDOM REALM PUBLIC TAGS SIGNER = CREDENTIAL
  make-client KEYS RANDOM REALM PUBLIC TAGS SIGNER END = CREDENTIAL

KEY is what a private key is made from. KEYS and RECORDS are several keys in a row, and RANDOM has
32 bytes for each signature.

The keys are published here on purpose and must never be used on a real node.
The last line gives the number of cases, so that a reader notices a lost one.
""")
WRONG = "refused bad-content"


def answer(line):
    """What comes out of a line of the notation."""
    try:
        return in_hex(carry_out(*line.split(" ")))
    except Refused as refusal:
        return f"refused {refusal}"


def carry_out(command, *words):
    if command == "sign":
        private_key, random, message = map(from_hex, words)
        return ecdsa.sign(private_key, message, random)
    if command == "make-root":
        return credential.make_root(list(map(from_hex, words)))
    keys, randoms, realm, public, tags, *rest = words
    keys, randoms = cut(keys, 32), cut(randoms, 32)
    tags = [] if tags == "-" else tags.split(",")
    known = keys, randoms, from_hex(realm), from_hex(public), tags
    if command == "make-head":
        epoch, publics = rest
        return credential.make_head(*known, int(epoch), cut(publics, 65))
    signer, *end = rest
    assert len(end) == {"make-extension": 0, "make-client": 1}[command]
    return credential.make_admitted(*known, from_hex(signer), *map(int, end))


def cut(word, size):
    data = from_hex(word)
    return [data[at : at + size] for at in range(0, len(data), size)]


# One line of the file each


def case(command, words, stated):
    line = " ".join([command, *map(as_text, words)])
    FILE.case(line, answer(line), as_text(stated))


def as_text(value):
    return in_hex(value) if isinstance(value, bytes) else value


def sign(private_key, random, message, stated=None):
    case("sign", (private_key, random, message), stated)


def make_root(pairs, stated=None):
    case("make-root", [pair.public for pair in pairs], stated or root_of(*pairs))


def make_credential(command, signers, about, pair, tags="-", end=None):
    """The random bytes are different for each signature, so that no two cases are alike."""
    randoms = [digest(b"random" + bytes([FILE.count, number])) for number in range(len(signers))]
    payload = cbor.write(claims(pair, about, end))
    message = covered(payload)
    signed = [
        [OWN, {}, ecdsa.sign(signer.private_key, message, random)]
        for signer, random in zip(signers, randoms)
    ]
    words = [private_keys_of(signers), b"".join(randoms), about[1], pair.public, tags]
    if command == "make-head":
        words += [str(about[4]), b"".join(map(credential.public_of, about[5]))]
    else:
        words += [about[6]] + ([] if end is None else [str(end)])
    stated = record(payload, signatures=signed)
    case(command, words, stated)
    return stated


def private_keys_of(pairs):
    return b"".join(pair.private_key for pair in pairs)


def no_head(stated, tags="-", keys=(RECORDS,), signers=(ROOT,), realm=REALM):
    """A Head that nobody may make."""
    publics = b"".join(pair.public for pair in keys)
    randoms = bytes(32 * len(signers))
    words = private_keys_of(signers), randoms, realm, HEAD.public, tags, "7", publics
    case("make-head", words, stated)


def nobody_admitted(stated, tags, signers=(RECORDS,), end=None):
    """An Extension that nobody may make, or a Client if there is an end."""
    command, pair = ("make-extension", NODE) if end is None else ("make-client", PHONE)
    randoms = bytes(32 * len(signers))
    words = [private_keys_of(signers), randoms, REALM, pair.public, tags, HEAD.name]
    case(command, words if end is None else [*words, str(end)], stated)


# The cases


def signatures():
    FILE.section("RFC 6979, Appendix A.2.5: without additional random bytes.")
    for message, stated in SIGNED_6979.items():
        sign(KEY_6979, b"", message, from_hex(stated))

    FILE.section("With 32 random bytes, as section 3.6 of the RFC describes.")
    for number in range(12):
        random = digest(bytes([number]))
        message = hashlib.sha512(random).digest() * (number % 4) + bytes(number)
        random = {10: bytes(32), 11: b"\xff" * 32}.get(number, random)
        sign(Pair(f"signer {number}").private_key, random, message)
    sign(ecdsa.in_bytes(p256.ORDER - 1), bytes(32), b"edge")
    FILE.comment("The bytes for the key are none.")
    for wrong in (0, 2**256 - 1, p256.ORDER):
        sign(ecdsa.in_bytes(wrong), bytes(32), b"x", "refused not-a-key")


def roots():
    FILE.section("Roots.")
    for pairs in ((ROOT,), (ROOT, SECOND_ROOT), (SECOND_ROOT, ROOT)):
        make_root(pairs)
    make_root((ROOT, ROOT), "refused malformed")
    make_root(many(13))
    make_root(many(14), "refused too-long")


LONG_TAGS = [f"{number}" + "b" * 31 for number in range(6)]


def credentials():
    FILE.section("Credentials.")
    make_credential("make-head", [ROOT], about_head(), HEAD)
    make_credential(
        "make-head", [ROOT], about_head(epoch=0, tags=tagged("kitchen", "a")), HEAD, "a,kitchen"
    )
    both = [RECORDS.key, MORE_RECORDS.key]
    make_credential("make-head", [ROOT], about_head(epoch=2**32 - 1, keys=both), OTHER_HEAD)
    two = ROOT, SECOND_ROOT
    make_credential("make-head", two, about_head(realm=realm_of(*two)), HEAD)
    make_credential("make-extension", [RECORDS], about_node(), NODE)
    of_two_rooms = about_node(tags=tagged("light", "kitchen"))
    make_credential("make-extension", [RECORDS, MORE_RECORDS], of_two_rooms, NODE, "light,kitchen")
    make_credential("make-client", [RECORDS], about_client(), PHONE, end=END)
    of_the_family = about_client(tags=tagged("family"))
    make_credential("make-client", [RECORDS], of_the_family, PHONE, "family", end=2**63 - 1)

    FILE.comment("The tags can come in any order.")
    make_credential("make-head", [ROOT], about_head(tags=tagged("a", "b")), HEAD, "b,a")
    tags = "light", "a", "kitchen", "b2", "b", "9", "b1", "0"
    in_disorder = about_node(tags=tagged(*tags))
    make_credential("make-extension", [RECORDS], in_disorder, NODE, ",".join(tags))
    tags = "6" * 29, *LONG_TAGS
    largest = about_head(tags=tagged(*tags), keys=[pair.key for pair in many(7)])
    assert len(make_credential("make-head", [ROOT], largest, HEAD, ",".join(tags))) == 1024


def what_nobody_may_make():
    FILE.section("What nobody may make. The first one would have 1,025 bytes.")
    no_head("refused too-long", tags=",".join(["6" * 30, *LONG_TAGS]), keys=many(7))
    nine = ",".join(f"t{number}" for number in range(9))
    for tags in ("Kitchen", "a,a", "b,a,b", nine):
        no_head(WRONG, tags=tags)
    for keys in ([HEAD], [RECORDS, RECORDS], []):
        no_head(WRONG, keys=keys)
    no_head("refused too-long", keys=many(11))

    FILE.comment(
        "The keys that sign are not those of this realm, or not all of them, or not in their order."
    )
    two = realm_of(ROOT, SECOND_ROOT)
    for realm, *signers in (
        (OTHER_REALM, ROOT),
        (REALM, OTHER_ROOT),
        (REALM, HEAD),
        (two, ROOT),
        (two, SECOND_ROOT),
        (two, SECOND_ROOT, ROOT),
        (two, ROOT, SECOND_ROOT, ROOT),
        (REALM, ROOT, ROOT),
    ):
        no_head("refused other-realm", signers=signers, realm=realm)

    FILE.comment("The tags of an Extension and of a Client follow the same rules.")
    for tags in ("Kitchen", "a,a", nine):
        nobody_admitted(WRONG, tags)
        nobody_admitted(WRONG, tags, end=END)
    eight = ",".join(f"{number}" + "b" * 31 for number in range(8))
    nobody_admitted("refused too-long", eight, signers=many(10))


def make():
    FILE.clear()
    signatures()
    roots()
    credentials()
    what_nobody_may_make()
    FILE.blank()
    return FILE.text()
