# SPDX-License-Identifier: MIT OR Apache-2.0
"""Writes spec/vectors/01-signatures.txt. README.md in this folder says where the data come from."""

import base64
import json
import pathlib
import sys

import model
import p256
import strict

HEAD = """\
# Test vectors for the borrowed signatures: chapter 1 of the specification, section 1.4.
# README.md in this folder explains the notation. One case per line:
#
#   verify PUBLIC MESSAGE SIGNATURE = ok        the signature belongs to this message and this key
#   verify PUBLIC MESSAGE SIGNATURE = refused NAME
#   signing-key RANDOM = PUBLIC                 the public key that belongs to these bytes
#
# The keys are published here on purpose and must never be used on a real node.
# The last line gives the number of cases, so that a reader notices a lost one.
"""

# RFC 6979, Appendix A.2.5: the key, and its signature of "sample" with SHA-256. The key of RFC
# 8392, Appendix A.2.3.
KEY_6979 = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721"
SIGNED_6979 = (
    "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
    "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
)
KEY_8392 = "6c1382765aec5358f117733d281c1c7bdc39884d04a45a1e6c67c858bc206c19"
SIGNED_8392 = (
    "d28443a10126a104524173796d6d657472696345434453413235365850a70175636f61703a2f2f61732e6578616d70"
    "6c652e636f6d02656572696b77037818636f61703a2f2f6c696768742e6578616d706c652e636f6d041a5612aeb005"
    "1a5610d9f0061a5610d9f007420b7158405427c1ff28d23fbad1f29c4c7c6a555e601d6fa29f9179bc3d7438bacaca"
    "5acd08c8d4d4f96131680c429a01f85951ecee743a52b9b63632c57209120e1c9e30"
)


def verdict(public, message, signature):
    if p256.decode(public) is None:
        return "refused bad-key"
    return "ok" if p256.verify(public, message, signature) else "refused not-authentic"


def shown(data):
    return data.hex() or "-"


class File:
    def __init__(self):
        self.lines, self.cases, self.wrong = [HEAD], 0, []

    def section(self, title):
        self.lines.append(f"\n# {title}")

    def case(self, question, expected, found):
        if expected != found:
            self.wrong.append(f"{question}\n  stated: {expected}\n  found: {found}")
        self.lines.append(f"{question} = {found}")
        self.cases += 1

    def verify(self, public, message, signature, expected):
        question = f"verify {shown(public)} {shown(message)} {shown(signature)}"
        self.case(question, expected, verdict(public, message, signature))

    def signing_key(self, secret, expected):
        public = p256.public_key(secret)
        found = public.hex() if public else "refused not-a-key"
        self.case(f"signing-key {shown(secret)}", expected or found, found)

    def text(self):
        assert not self.wrong, "\n".join(self.wrong)
        return "\n".join(self.lines).replace("\n\n\n", "\n\n") + f"\n\ncases {self.cases}\n"


def add_cose_examples(file, folder):
    """Every signature with ES256 on P-256 in them. The files also state what it covers, so they
    check signed_bytes in model.py."""
    for path in sorted(folder.rglob("*.json")):
        example = json.loads(path.read_text())
        what, stated = example["input"], example["intermediates"]
        has_one = "sign0" in what
        signers = [what["sign0"]] if has_one else what["sign"]["signers"]
        stated = [stated] if has_one else stated["signers"]
        # The tag has one byte or two, or somebody has left it out.
        encoded = bytes.fromhex(example["output"]["cbor"])
        encoded = encoded[{0xD2: 1, 0xD8: 2}.get(encoded[0], 0) :]
        body, _, payload, rest = strict.read(encoded).value
        for number, signer in enumerate(signers):
            if (signer.get("alg") or signer["protected"]["alg"]) != "ES256":
                continue
            assert signer["key"]["crv"] == "P-256"
            coordinates = [signer["key"][part] + "=" for part in "xy"]
            public = b"\x04" + b"".join(map(base64.urlsafe_b64decode, coordinates))
            message = bytes.fromhex(stated[number]["ToBeSign_hex"])
            external = bytes.fromhex(signer.get("external", what.get("sign", {}).get("external", "")))
            # COSE writes an empty header as no bytes at all in what is signed.
            header = b"" if body.value == b"\xa0" else body.value
            if has_one:
                signature = rest.value
                built = strict.write(["Signature1", header, external, payload.value])
            else:
                own, _, signature = (part.value for part in rest.value[number].value)
                built = model.signed_bytes(header, own, payload.value)
                if external:
                    built = strict.write(["Signature", header, own, external, payload.value])
            assert built == message, path
            file.verify(public, message, signature, "ok")


def make_signatures(data):
    """The whole text of 01-signatures.txt."""
    file = File()

    file.section("RFC 6979, Appendix A.2.5: P-256 with SHA-256.")
    secret = bytes.fromhex(KEY_6979)
    public = p256.public_key(secret)
    file.signing_key(secret, public.hex())
    assert p256.sign(secret, b"sample").hex() == SIGNED_6979
    for message in (b"sample", b"test"):
        file.verify(public, message, p256.sign(secret, message), "ok")

    file.section("RFC 8392, Appendix A.3: the signed CWT. The message is what its signature covers.")
    secret = bytes.fromhex(KEY_8392)
    public = p256.public_key(secret)
    file.signing_key(secret, public.hex())
    parts = strict.read(bytes.fromhex(SIGNED_8392)[1:]).value
    message = strict.write(["Signature1", parts[0].value, b"", parts[2].value])
    file.verify(public, message, parts[3].value, "ok")

    file.section("The examples of the COSE working group with ES256 on P-256, those of RFC 8152 among them.")
    add_cose_examples(file, data / "cose-wg")

    file.section("Wycheproof: ecdsa_secp256r1_sha256_p1363, every case.")
    cases = json.loads((data / "ecdsa_secp256r1_sha256_p1363_test.json").read_text())
    for group in cases["testGroups"]:
        public = bytes.fromhex(group["publicKey"]["uncompressed"])
        for case in group["tests"]:
            expected = {"valid": "ok", "invalid": "refused not-authentic"}[case["result"]]
            message, signature = bytes.fromhex(case["msg"]), bytes.fromhex(case["sig"])
            file.verify(public, message, signature, expected)

    secret = b"\x11" * 32
    public, x, y = p256.public_key(secret), *(p256.public_key(secret)[i : i + 32] for i in (1, 33))
    good = p256.sign(secret, b"a message")
    file.section("Messages of other sizes, and the second signature that anybody can make.")
    for size in (0, 1, 55, 56, 63, 64, 65, 3000):
        message = bytes(size)
        file.verify(public, message, p256.sign(secret, message), "ok")
    file.verify(public, b"a message", good, "ok")
    file.verify(public, b"a message", p256.other_signature(good), "ok")
    file.verify(public, b"a messagf", good, "refused not-authentic")

    file.section("Signatures of the wrong size or with a number that is out of range.")
    zero, order = bytes(32), p256.N.to_bytes(32, "big")
    for wrong in (b"", good[:32], good[:63], good + b"\0", b"\0" + good, zero + good, good[32:] + good[:32]):
        file.verify(public, b"a message", wrong, "refused not-authentic")
    for wrong in (zero + good[32:], good[:32] + zero, order + good[32:], good[:32] + order, zero + zero, b"\xff" * 64):
        file.verify(public, b"a message", wrong, "refused not-authentic")

    file.section("Public keys that are none.")
    p, one = p256.P, (1).to_bytes(32, "big")
    # The point with x = 5 has a second name for each of its coordinates below 2^256 if they are small.
    small_x = next(v for v in range(200) if pow(v**3 - 3 * v + p256.B, (p - 1) // 2, p) == 1)
    root = pow(small_x**3 - 3 * small_x + p256.B, (p + 1) // 4, p)
    small = p256.encode((small_x, root))
    assert p256.decode(small)
    file.verify(small, b"a message", good, "refused not-authentic")
    for wrong in (
        b"\x04" + (p + small_x).to_bytes(32, "big") + small[33:],
        b"\x04" + x + one,
        b"\x04" + y + x,
        b"\x04" + zero + zero,
        b"\x04" + x + p.to_bytes(32, "big"),
        b"\x04" + p.to_bytes(32, "big") + y,
        b"\x04" + b"\xff" * 64,
        b"\x04" + x + (p256.number_of(y) ^ 1).to_bytes(32, "big"),
        bytes([2 + y[-1] % 2]) + x,
        bytes([6 + y[-1] % 2]) + x + y,
        bytes([2]) + x + y,
        b"\0" + x + y,
        b"\0",
        x + y,
        public[:-1],
        public + b"\0",
        b"",
    ):
        file.verify(wrong, b"a message", good, "refused bad-key")
    minus = b"\x04" + x + (p - p256.number_of(y)).to_bytes(32, "big")
    file.verify(minus, b"a message", good, "refused not-authentic")

    file.section("What makes a private key: 32 bytes, from 1 to the order of the curve minus 1.")
    for number in (1, 2, p256.N - 1):
        file.signing_key(number.to_bytes(32, "big"), None)
    file.signing_key(secret, public.hex())
    for wrong in (zero, order, (p256.N + 1).to_bytes(32, "big"), b"\xff" * 32, b"", b"\x11" * 31, b"\x11" * 33):
        file.signing_key(wrong, "refused not-a-key")

    return file.text()


def main():
    text = make_signatures(pathlib.Path(sys.argv[1]))
    (pathlib.Path(__file__).resolve().parents[2] / "01-signatures.txt").write_text(text)
    print("01-signatures.txt", text.split()[-1])


if __name__ == "__main__":
    main()
