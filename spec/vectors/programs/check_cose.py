#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Lets two COSE libraries of other people open the sealed admissions of chapter 5.

    pip install pycose==1.1.0 cwt==4.0.0
    python3 spec/vectors/programs/check_cose.py

It makes no vectors and does not run in CI, because it needs these two.

Both have to open every message that the computer seals in 05-joining.txt, and to refuse all those
that a node refuses as `not-authentic` or `bad-key`. Nobody asks them about what a node refuses as
`malformed`. COSE allows more than chapter 5 does.
"""

import pathlib
import sys

sys.dont_write_bytecode = True

import cbor2
import cwt
from pycose.keys import EC2Key
from pycose.keys.curves import P256
from pycose.messages import EncMessage

from model import p256

VECTORS = pathlib.Path(__file__).resolve().parents[1]
COSE_ENCRYPT = 96  # the tag that says so
ECDH_ES = -25
ONE_TIME_KEY = -1


def point_of(private_key):
    """Both coordinates of its public key."""
    point = p256.multiply(int.from_bytes(private_key, "big"), p256.BASE)
    return [number.to_bytes(32, "big") for number in point]


def with_pycose(private_key, digest, parts):
    content, header, text, [[recipient, its_header, nothing]] = parts
    message = [content, dict(header), text, [[recipient, dict(its_header), nothing]]]
    message = EncMessage.from_cose_obj(message, True)
    message.external_aad = digest
    x, y = point_of(private_key)
    [receiver] = message.recipients
    receiver.key = EC2Key(crv=P256, x=x, y=y, d=private_key)
    return message.decrypt(receiver)


def with_cwt(private_key, digest, parts):
    """This one wants both coordinates of the one-time key."""
    content, header, text, [[recipient, its_header, nothing]] = parts
    key = its_header[ONE_TIME_KEY]
    _, y = p256.point_with(key[-2]) or (None, 0)
    whole = {**key, -3: y.to_bytes(32, "big")}
    message = [content, header, text, [[recipient, {ONE_TIME_KEY: whole}, nothing]]]
    x, y = point_of(private_key)
    own = cwt.COSEKey.new({1: 2, -1: 1, -2: x, -3: y, -4: private_key, 3: ECDH_ES, 4: [7]})
    return cwt.COSE.new(verify_kid=False).decode(
        cbor2.dumps(cbor2.CBORTag(COSE_ENCRYPT, message)),
        keys=[own],
        external_aad=digest,
        context={"alg": "AES-CCM-16-64-128"},
    )


def cases():
    """The private key of the node, the digest, the message, and what was sealed, or None if the
    message has to be refused."""
    lines = (VECTORS / "05-joining.txt").read_text().splitlines()
    lines = [line.split(" ") for line in lines if line and not line.startswith("#")]
    places = {"open": 1, "draws": 2}  # where a private key of the node stands
    drawn = [in_bytes(words[places[words[0]]]) for words in lines if words[0] in places]
    private_keys = {p256.public_key(one): one for one in filter(p256.is_private_key, drawn)}
    for command, *words in lines:
        if command == "seal":
            fresh_key, digest, _, _, text, _, message = map(in_bytes, words)
            yield private_keys[fresh_key], digest, message, text
        elif command == "open" and words[-1] in ("not-authentic", "bad-key"):
            yield *map(in_bytes, words[:3]), None


def in_bytes(word):
    return bytes.fromhex(word) if word not in ("-", "=") else b""


def main():
    found = {}
    for private_key, digest, message, text in cases():
        parts = cbor2.loads(message)[1]
        for name, opens in (("pycose", with_pycose), ("cwt", with_cwt)):
            try:
                opened = opens(private_key, digest, parts)
            except Exception:  # each has names of its own for a refusal
                opened = None
            what = "opened" if text is not None else "refused"
            is_right = opened == text
            found[name, what, is_right] = found.get((name, what, is_right), 0) + 1
            if not is_right:
                print(f"{name}: {message.hex()}\n  this had to be {what}")
    for (name, what, is_right), count in sorted(found.items()):
        print(f"{name}: {count} {what}{'' if is_right else ', BUT WRONG'}")
    return not all(is_right for _, _, is_right in found)


if __name__ == "__main__":
    sys.exit(main())
