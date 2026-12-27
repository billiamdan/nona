# SPDX-License-Identifier: MIT OR Apache-2.0
"""Makes 01-signatures.txt: the borrowed signatures, chapter 1, section 1.4."""

from cases import published
from cases.forged import other_signature
from cases.vector_file import VectorFile, flipped, from_hex, in_hex
from model import cbor, credential, ecdsa, p256
from model.refusals import Refused

FILE = VectorFile("""
Test vectors for the borrowed signatures: chapter 1 of the specification, section 1.4.
README.md in this folder explains the notation. One case per line:

  verify PUBLIC MESSAGE SIGNATURE = ok        the signature belongs to this message and this key
  verify PUBLIC MESSAGE SIGNATURE = refused NAME
  signing-key RANDOM = PUBLIC                 the public key that belongs to these bytes

The keys are published here on purpose and must never be used on a real node.
The last line gives the number of cases, so that a reader notices a lost one.
""")
NOT_AUTHENTIC, BAD_KEY = "refused not-authentic", "refused bad-key"

# RFC 6979, Appendix A.2.5: the key, and its signatures of two messages with SHA-256.
KEY_6979 = from_hex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721")
PUBLIC_6979 = from_hex(
    "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
    "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"
)
SIGNED_6979 = {
    b"sample": "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
    "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
    b"test": "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367"
    "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083",
}

# RFC 8392: the key of Appendix A.2.3, and the signed token of Appendix A.3 without its tag.
KEY_8392 = from_hex("6c1382765aec5358f117733d281c1c7bdc39884d04a45a1e6c67c858bc206c19")
PUBLIC_8392 = from_hex(
    "04143329cce7868e416927599cf65a34f3ce2ffda55a7eca69ed8919a394d42f0f"
    "60f7f1a780d8a783bfb7a2dd6b2796e8128dbbcef9d3d168db9529971a36e7b9"
)
SIGNED_8392 = from_hex(
    "8443a10126a104524173796d6d657472696345434453413235365850a70175636f61703a2f2f61732e6578616d70"
    "6c652e636f6d02656572696b77037818636f61703a2f2f6c696768742e6578616d706c652e636f6d041a5612aeb0"
    "051a5610d9f0061a5610d9f007420b7158405427c1ff28d23fbad1f29c4c7c6a555e601d6fa29f9179bc3d7438ba"
    "caca5acd08c8d4d4f96131680c429a01f85951ecee743a52b9b63632c57209120e1c9e30"
)

PRIVATE_KEY = b"\x11" * 32
PUBLIC = ecdsa.public_key(PRIVATE_KEY)
X, Y = PUBLIC[1:33], PUBLIC[33:]
MESSAGE = b"a message"
GOOD = ecdsa.sign(PRIVATE_KEY, MESSAGE)
ZERO, ONE = bytes(32), ecdsa.in_bytes(1)


# One line of the file each


def answer(line):
    command, *words = line.split(" ")
    words = map(from_hex, words)
    try:
        if command == "signing-key":
            return in_hex(ecdsa.public_key(*words))
        public, message, signature = words
        if ecdsa.read_point(public) is None:
            return BAD_KEY
        return "ok" if ecdsa.is_right(public, message, signature) else NOT_AUTHENTIC
    except Refused as refusal:
        return f"refused {refusal}"


def verify(public, message, signature, stated="ok"):
    line = " ".join(["verify", *map(in_hex, (public, message, signature))])
    FILE.case(line, answer(line), stated)


def signing_key(private_key, stated=None):
    line = f"signing-key {in_hex(private_key)}"
    FILE.case(line, answer(line), stated)


# The cases


def of_other_standards():
    FILE.section("RFC 6979, Appendix A.2.5: P-256 with SHA-256.")
    signing_key(KEY_6979, in_hex(PUBLIC_6979))
    for message, stated in SIGNED_6979.items():
        verify(PUBLIC_6979, message, from_hex(stated))

    FILE.section(
        "RFC 8392, Appendix A.3: the signed CWT. The message is what its signature covers."
    )
    signing_key(KEY_8392, in_hex(PUBLIC_8392))
    header, _, payload, signature = cbor.read_item(SIGNED_8392)
    verify(PUBLIC_8392, cbor.write(["Signature1", header, b"", payload]), signature)

    FILE.section(
        "The examples of the COSE working group with ES256 on P-256, those of RFC 8152 among them."
    )
    for _, number, *words in published.read("cose-wg-es256.txt"):
        public, external, covered, message = map(from_hex, words)
        header, _, payload, rest = cbor.read_item(message)
        # COSE writes an empty header as no bytes at all in what is signed.
        header = b"" if header == cbor.write({}) else header
        if number == "one":
            signature = rest
            built = cbor.write(["Signature1", header, external, payload])
        else:
            own, _, signature = rest[int(number)]
            built = cbor.write(["Signature", header, own, external, payload])
            assert external or built == credential.signed_bytes(header, own, payload)
        assert built == covered
        verify(public, covered, signature)

    FILE.section("Wycheproof: ecdsa_secp256r1_sha256_p1363, every case.")
    for _, *words, result in published.read("wycheproof-ecdsa-secp256r1.txt"):
        verify(*map(from_hex, words), {"valid": "ok", "invalid": NOT_AUTHENTIC}[result])


def messages_and_signatures():
    FILE.section("Messages of other sizes, and the second signature that anybody can make.")
    for size in (0, 1, 55, 56, 63, 64, 65, 3000):
        verify(PUBLIC, bytes(size), ecdsa.sign(PRIVATE_KEY, bytes(size)))
    verify(PUBLIC, MESSAGE, GOOD)
    verify(PUBLIC, MESSAGE, other_signature(GOOD))
    verify(PUBLIC, b"a messagf", GOOD, NOT_AUTHENTIC)

    FILE.section("Signatures of the wrong size or with a number that is out of range.")
    r, s, order = GOOD[:32], GOOD[32:], ecdsa.in_bytes(p256.ORDER)
    for wrong in (b"", r, GOOD[:63], GOOD + b"\0", b"\0" + GOOD, ZERO + GOOD, s + r):
        verify(PUBLIC, MESSAGE, wrong, NOT_AUTHENTIC)
    for wrong in (ZERO + s, r + ZERO, order + s, r + order, ZERO + ZERO, b"\xff" * 64):
        verify(PUBLIC, MESSAGE, wrong, NOT_AUTHENTIC)


def public_keys():
    FILE.section("Public keys that are none.")
    # A small coordinate has a second form in 32 bytes: the same number plus the prime.
    small_x, small_y = next(filter(None, (p256.point_with(ecdsa.in_bytes(x)) for x in range(200))))
    prime, same_x = ecdsa.in_bytes(p256.PRIME), ecdsa.in_bytes(p256.PRIME + small_x)
    verify(ecdsa.write_point((small_x, small_y)), MESSAGE, GOOD, NOT_AUTHENTIC)
    odd = Y[-1] % 2
    for wrong in (
        b"\x04" + same_x + ecdsa.in_bytes(small_y),
        b"\x04" + X + ONE,
        b"\x04" + Y + X,
        b"\x04" + ZERO + ZERO,
        b"\x04" + X + prime,
        b"\x04" + prime + Y,
        b"\x04" + b"\xff" * 64,
        b"\x04" + X + flipped(Y, -1),
        bytes([2 + odd]) + X,  # the short form of SEC 1
        bytes([6 + odd]) + X + Y,  # and a third one, which is both
        b"\x02" + X + Y,
        b"\0" + X + Y,
        b"\0",
        X + Y,
        PUBLIC[:-1],
        PUBLIC + b"\0",
        b"",
    ):
        verify(wrong, MESSAGE, GOOD, BAD_KEY)
    minus = ecdsa.in_bytes(p256.PRIME - ecdsa.number_of(Y))
    verify(b"\x04" + X + minus, MESSAGE, GOOD, NOT_AUTHENTIC)


def private_keys():
    FILE.section(
        "What makes a private key: 32 bytes, from 1 to the order of the curve minus 1."
    )
    signing_key(ONE, in_hex(ecdsa.write_point(p256.BASE)))
    signing_key(ecdsa.in_bytes(2))
    base_x, base_y = p256.BASE
    signing_key(
        ecdsa.in_bytes(p256.ORDER - 1), in_hex(ecdsa.write_point((base_x, p256.PRIME - base_y)))
    )
    signing_key(PRIVATE_KEY)
    for number in (0, p256.ORDER, p256.ORDER + 1, 2**256 - 1):
        signing_key(ecdsa.in_bytes(number), "refused not-a-key")
    for wrong_size in (b"", b"\x11" * 31, b"\x11" * 33):
        signing_key(wrong_size, "refused not-a-key")


def a_zero_in_front():
    FILE.section("A signature has 64 bytes, also if one of its numbers begins with a zero.")
    message = b"message 1535"
    signature = ecdsa.sign(PRIVATE_KEY, message)
    assert signature[32] == 0
    verify(PUBLIC, message, signature)
    verify(PUBLIC, message, signature[:32] + signature[33:], NOT_AUTHENTIC)


def make():
    FILE.clear()
    of_other_standards()
    messages_and_signatures()
    public_keys()
    private_keys()
    a_zero_in_front()
    FILE.blank()
    return FILE.text()
