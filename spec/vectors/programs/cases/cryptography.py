# SPDX-License-Identifier: MIT OR Apache-2.0
"""Makes 02-cryptography.txt: the borrowed algorithms, chapter 2, sections 1.1 and 3.3."""

import random

from cases import published
from cases.vector_file import VectorFile, flipped, from_hex, in_hex
from model import aes_ccm, hkdf, p256
from model.refusals import Refused

FILE = VectorFile("""
Test vectors for the borrowed algorithms: chapter 2 of the specification,
section 1.1. README.md in this folder explains the notation. One case per line:

  hkdf SALT SECRET INFO SIZE = BYTES             HKDF with SHA-256
  seal KEY NONCE AAD PLAINTEXT = BYTES           AES-CCM-16-64-128
  unseal KEY NONCE AAD CIPHERTEXT = is BYTES     the plaintext
  unseal ... = refused not-authentic
  digest BYTES = BYTES                           SHA-256
  chain SALT SECRET INFO INFO SIZE = BYTES       HKDF, with one more secret in between
  pair RANDOM = PUBLIC                           P-256: a key pair
  encapsulate PUBLIC RANDOM = CIPHERTEXT BYTES   P-256: the answer to a public key
  decapsulate RANDOM CIPHERTEXT = BYTES          P-256: the same secret from that answer

The last line gives the number of cases.
""")
NOT_A_KEY = "refused not-a-key"

# The key pairs of draft-ietf-lake-edhoc-psk-11, Appendix B.
X = from_hex("09972dfef1eaab926ec96e8005fed29f70ffbf4e361c3a061a7acdb5170c10e5")
G_X = from_hex("7ec68102940602aab548539bf42a35992d957249eb7f1888406d178a04c912db")
Y = from_hex("1e1c8f2df1aa7110b39f33ba5ea8dccf31411eb33d4f9a094cf65192d335a7a3")
G_Y = from_hex("ed156a6243e0afec9efbaabce8429d5ad5e4e1c432f76a6ede8f79247bb97d83")


# One line of the file each


def case(command, words, result, stated=None):
    words = [in_hex(word) if isinstance(word, bytes) else str(word) for word in words]
    FILE.case(" ".join([command, *words]), result, stated)


def derive(salt, secret, info, size, stated=None):
    result = hkdf.expand(hkdf.extract(salt, secret), info, size)
    case("hkdf", (salt, secret, info, size), in_hex(result), stated)


def derive_twice(salt, secret, first_info, second_info, size):
    between = hkdf.expand(hkdf.extract(salt, secret), first_info, hkdf.HASH_SIZE)
    result = hkdf.expand(between, second_info, size)
    case("chain", (salt, secret, first_info, second_info, size), in_hex(result))


def digest(data, stated):
    case("digest", (data,), in_hex(hkdf.digest(data)), stated)


def seal(key, nonce, associated, plaintext, stated=None):
    result = aes_ccm.seal(key, nonce, associated, plaintext)
    case("seal", (key, nonce, associated, plaintext), in_hex(result), stated)
    return result


def unseal(key, nonce, associated, ciphertext, stated="refused not-authentic"):
    try:
        result = f"is {in_hex(aes_ccm.unseal(key, nonce, associated, ciphertext))}"
    except Refused as refusal:
        result = f"refused {refusal}"
    case("unseal", (key, nonce, associated, ciphertext), result, stated)


def pair(private_key, stated=None):
    is_key = p256.is_private_key(private_key)
    result = in_hex(p256.public_key(private_key)) if is_key else NOT_A_KEY
    case("pair", (private_key,), result, stated)


def encapsulate(public_key, private_key, stated=None):
    result = NOT_A_KEY
    if p256.point_with(public_key) and p256.is_private_key(private_key):
        secret = p256.shared_secret(private_key, public_key)
        result = f"{in_hex(p256.public_key(private_key))} {in_hex(from_shared(secret))}"
    case("encapsulate", (public_key, private_key), result, stated)


def decapsulate(private_key, ciphertext, stated=None):
    result = NOT_A_KEY
    if p256.point_with(ciphertext):
        result = in_hex(from_shared(p256.shared_secret(private_key, ciphertext)))
    case("decapsulate", (private_key, ciphertext), result, stated)


def from_shared(secret):
    """What a line shows of a shared secret, because no implementation gives that away."""
    return hkdf.expand(hkdf.extract(b"", secret), b"", hkdf.HASH_SIZE)


# The cases


def derivations():
    FILE.section("RFC 5869, Appendix A: the three cases with SHA-256.")
    secret = b"\x0b" * 22
    derive(
        bytes(range(0x0D)), secret, bytes(range(0xF0, 0xFA)), 42,
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
    )  # fmt: skip
    derive(
        bytes(range(0x60, 0xB0)), bytes(range(0x50)), bytes(range(0xB0, 0x100)), 82,
        "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
        "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
        "cc30c58179ec3e87c14c01d5c1f3434f1d87",
    )  # fmt: skip
    derive(
        b"", secret, b"", 42,
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
    )  # fmt: skip

    FILE.section("RFC 8613, Appendix C.1 to C.3: the keys and the Common IV of three contexts.")
    secret, first_salt = bytes(range(0x01, 0x11)), from_hex("9e7ca92223786340")
    for salt, info, size, stated in (
        (first_salt, "8540f60a634b657910", 16, "f0910ed7295e6ad4b54fc793154302ff"),
        (first_salt, "854101f60a634b657910", 16, "ffb14e093c94c9cac9471648b4f98710"),
        (first_salt, "8540f60a6249560d", 13, "4622d4dd6d944168eefb54987c"),
        (b"", "854100f60a634b657910", 16, "321b26943253c7ffb6003b0b64d74041"),
        (b"", "854101f60a634b657910", 16, "e57b5635815177cd679ab4bcec9d7dda"),
        (b"", "8540f60a6249560d", 13, "be35ae297d2dace910c52e99f9"),
        (first_salt, "85404837cbf3210017a2d30a634b657910", 16, "af2a1300a5e95788b356336eeecd2b92"),
        (
            first_salt,
            "8541014837cbf3210017a2d30a634b657910",
            16,
            "e39a0c7c77b43f03b4b39ab9a268699f",
        ),
        (first_salt, "85404837cbf3210017a2d30a6249560d", 13, "2ca58fb85ff1b81c0b7181b85e"),
    ):
        derive(salt, secret, from_hex(info), size, stated)


def cipher():
    FILE.section("RFC 3610, section 8: the cases with a tag of 8 bytes.")
    cases = published.read("rfc3610.txt")
    for _, *words, ciphertext in cases:
        seal(*map(from_hex, words), ciphertext)
    FILE.section("NIST, CCM test vectors, file VTT128.rsp: the cases with a tag of 8 bytes.")
    for _, *words, ciphertext in published.read("nist-ccm-vtt128.txt"):
        seal(*map(from_hex, words), ciphertext)

    FILE.section("The first case of RFC 3610, opened, and with one bit changed in each part.")
    key, nonce, associated, plaintext, sealed = map(from_hex, cases[0][1:])
    unseal(key, nonce, associated, sealed, f"is {in_hex(plaintext)}")
    first, last = (0, 0x80), (-1, 0x01)
    for place in (first, last):
        unseal(flipped(key, *place), nonce, associated, sealed)
    for place in (first, last):
        unseal(key, flipped(nonce, *place), associated, sealed)
    for place in (first, last):
        unseal(key, nonce, flipped(associated, *place), sealed)
    for other in (b"", associated + b"\x00"):
        unseal(key, nonce, other, sealed)
    tag = len(plaintext)  # where it begins
    for place in (first, (tag - 1, 0x01), (tag, 0x80), last):
        unseal(key, nonce, associated, flipped(sealed, *place))
    for other in (sealed[:-1], sealed + b"\x00", sealed[1:]):
        unseal(key, nonce, associated, other)

    FILE.section(
        "Nothing to encrypt, nothing to authenticate, neither; a ciphertext shorter than its tag."
    )
    for some, text in ((associated, b""), (b"", plaintext), (b"", b"")):
        unseal(key, nonce, some, seal(key, nonce, some, text), f"is {in_hex(text)}")
    for size in (0, 1, 7):
        unseal(key, nonce, associated, bytes(size))

    FILE.section("Sizes around the block of the cipher, 16 bytes, for both parts.")
    for size in (1, 15, 16, 17, 32, 33):
        seal(key, nonce, b"", bytes(range(size)))
    for size in (1, 13, 14, 15, 16, 29, 30, 31, 32):  # its size stands in front, in two bytes
        seal(key, nonce, bytes(range(size)), b"\x01")


def secrets_from_secrets():
    FILE.section("From here on: a digest, and secrets made out of secrets.")
    FILE.section(
        "FIPS 180-4: the examples that NIST has published for SHA-256, and nothing at all."
    )
    digest(b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    digest(
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    )
    digest(b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

    FILE.section(
        "Two steps of a derivation: the first one as in RFC 5869, Appendix A.1, then once more."
    )
    secret = b"\x0b" * 22
    derive_twice(bytes(range(0x0D)), secret, bytes(range(0xF0, 0xFA)), b"", 42)
    derive_twice(b"", secret, b"", b"\x01", 1)
    derive_twice(b"\xaa" * 80, b"\x0b", b"\xff" * 70, b"\x00" * 64, 255)


def key_exchange():
    FILE.section(
        "The keys of draft-ietf-lake-edhoc-psk-11, Appendix B: both pairs, and the exchange from "
        "both ends."
    )
    pair(X, in_hex(G_X))
    pair(Y, in_hex(G_Y))
    encapsulate(G_X, Y)
    decapsulate(X, G_Y)

    FILE.section("""
Random bytes that are no private key: 0, the order of the curve and above, and wrong sizes.
The smallest and the largest key are good.
""")
    for number in (0, p256.ORDER, p256.ORDER + 1, 2**256 - 1):
        pair(as_bytes(number), NOT_A_KEY)
        encapsulate(G_X, as_bytes(number), NOT_A_KEY)
    pair(as_bytes(1), in_hex(as_bytes(p256.BASE[0])))
    pair(as_bytes(p256.ORDER - 1), in_hex(as_bytes(p256.BASE[0])))
    for wrong_size in (b"", X[:31], X + b"\x00"):
        pair(wrong_size, NOT_A_KEY)

    FILE.section("""
Public keys that are none: the prime of the curve and above, no point with this x, wrong sizes.
The first one is in RFC 9529, section 4.2.2, the second in section 4.2.3, and the third one in
section 4.2.6 is a byte short. The point with x = 0 is on the curve, and p + 5 is not the point 5.
""")
    for public_key, stated in (
        (from_hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"), NOT_A_KEY),
        (from_hex("a04e73601df544a70ba7ea1e57030f7d4b4eb7f673924e58d54ca77a5e7d4d4a"), NOT_A_KEY),
        (from_hex("d9697725d23a688b12d1c7e0108a08c9f71a85a09c20814976ab21122248fc"), NOT_A_KEY),
        (b"", NOT_A_KEY),
        (X + b"\x00", NOT_A_KEY),
        (as_bytes(0), None),
        (as_bytes(p256.PRIME - 1), NOT_A_KEY),
        (as_bytes(p256.PRIME + 5), NOT_A_KEY),
        (as_bytes(5), None),
        (as_bytes(2**256 - 1), NOT_A_KEY),
        (as_bytes(1), NOT_A_KEY),
    ):
        encapsulate(public_key, Y, stated)
        decapsulate(X, public_key, stated)

    FILE.section("Random values as public keys. About half of them are none.")
    source = random.Random("nona p-256")
    for _ in range(24):
        some = source.randbytes(p256.SIZE)
        private_key = as_bytes(source.randrange(1, p256.ORDER))
        decapsulate(private_key, some, None if p256.point_with(some) else NOT_A_KEY)

    FILE.section("""
Wycheproof (C2SP, Apache-2.0), ecdh_secp256r1_ecpoint_test.json: every case that can be told by
the x-coordinate alone. What stands here is derived from the shared secret that it states.
""")
    for _, private_key, public_key, secret in published.read("wycheproof-ecdh-secp256r1.txt"):
        is_key = secret != "invalid"
        stated = in_hex(from_shared(from_hex(secret))) if is_key else NOT_A_KEY
        decapsulate(from_hex(private_key), from_hex(public_key), stated)


def as_bytes(number):
    return number.to_bytes(p256.SIZE, "big")


def make():
    FILE.clear()
    derivations()
    cipher()
    secrets_from_secrets()
    key_exchange()
    FILE.section("The number of cases above.")
    return FILE.text()
