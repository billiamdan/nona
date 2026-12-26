# SPDX-License-Identifier: MIT OR Apache-2.0
"""Lets Nona's credentials meet two implementations of COSE by other people.

The two sides of Nona come from the same hands and could share a mistake. These two know nothing
about Nona:

- python-cwt (MIT, https://github.com/dajiaji/python-cwt)
- pycose (BSD-3-Clause, https://github.com/TimothyClaeys/pycose). It does not know the number -9 for
  ECDSA on P-256 yet, so this script tells it that this is what it calls ES256.

In each round there is a new realm with one or two root keys, a Head with one or two keys for its
records, and an Extension or a Client. Nona's Rust side makes the credentials, and both libraries have
to find every signature right and read the same claims. Then each library makes the same credentials,
and both sides of Nona have to accept them. In the end one bit is changed somewhere, and nobody may
accept the result.

This runs by hand, not in CI, because neither is a dependency of Nona:

    cmake -S firmware/core -B build/firmware-core && cmake --build build/firmware-core
    cargo build --release -p nona-credential --example credential_judge
    pip install cwt==4.0.0 pycose==1.1.0
    python3 firmware/core/tests/credential_outside.py [--rounds 200] [--seed 1]
"""

import argparse
import pathlib
import random
import subprocess
import sys

import cbor2
import cwt
from cryptography.hazmat.primitives.asymmetric import ec
from pycose.algorithms import CoseAlgorithm, Es256
from pycose.headers import Algorithm
from pycose.keys import EC2Key
from pycose.keys.curves import P256
from pycose.messages import SignMessage
from pycose.messages.signer import CoseSignature

ROOT = pathlib.Path(__file__).resolve().parents[3]
RUST = ROOT / "target/release/examples/credential_judge"
C = ROOT / "build/firmware-core/session_judge"
KIND = "application/x.nona.credential"
TAG = b"\xd8\x62"  # COSE_Sign, which stands in front of a record everywhere but in Nona


@CoseAlgorithm.register_attribute()
class Esp256(Es256):
    identifier = -9
    fullname = "ESP256"


class Judge:
    """One side of Nona, asked line by line."""

    def __init__(self, program):
        self.process = subprocess.Popen(
            [program], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1
        )

    def ask(self, line):
        self.process.stdin.write(line + "\n")
        self.process.stdin.flush()
        return self.process.stdout.readline().rstrip("\n")


class Pair:
    """A key pair, in the forms that everybody wants to have."""

    def __init__(self, rnd):
        self.secret = rnd.randbytes(31).rjust(32, b"\1")
        numbers = ec.derive_private_key(int.from_bytes(self.secret, "big"), ec.SECP256R1())
        point = numbers.public_key().public_numbers()
        self.x, self.y = (value.to_bytes(32, "big") for value in (point.x, point.y))
        self.public = b"\4" + self.x + self.y
        self.key = {1: 2, 3: -9, -1: 1, -2: self.x, -3: self.y}
        self.for_cwt = cwt.COSEKey.new({1: 2, 3: -9, -1: 1, -2: self.x, -3: self.y, -4: self.secret})
        self.for_pycose = EC2Key(crv=P256, x=self.x, y=self.y, d=self.secret)


def encode(value):
    """In the strict form of Nona, which cbor2 does not have for the order of keys."""
    if isinstance(value, dict):
        entries = sorted((encode(k), encode(v)) for k, v in value.items())
        head = bytearray(cbor2.dumps(len(value)))
        head[0] |= 5 << 5
        return bytes(head) + b"".join(k + v for k, v in entries)
    if isinstance(value, list):
        head = bytearray(cbor2.dumps(len(value)))
        head[0] |= 4 << 5
        return bytes(head) + b"".join(map(encode, value))
    return cbor2.dumps(value)


# What the two libraries say to a record


def ask_cwt(record, pairs):
    """The payload, if every signature is right."""
    payload = None
    for number, pair in enumerate(pairs):
        # It is content if one signature fits one of the keys, so each gets a record of its own.
        parts = cbor2.loads(record)
        parts[3] = [parts[3][number]]
        payload = cwt.COSE.new().decode(cbor2.CBORTag(98, parts), pair.for_cwt)
    return payload


def ask_pycose(record, pairs):
    # Its own decoder wants a tag, and does not get along with version 6 of cbor2 there.
    message = SignMessage.from_cose_obj(cbor2.loads(record), allow_unknown_attributes=True)
    if len(message.signers) != len(pairs):
        raise ValueError("another number of signatures")
    for signer, pair in zip(message.signers, pairs):
        signer.key = pair.for_pycose
        if not signer.verify_signature():
            raise ValueError("a signature is wrong")
    return message.payload


# How the two libraries make one


def make_with_cwt(payload, pairs):
    signers = [cwt.Signer.new(pair.for_cwt, {1: -9}, {}) for pair in pairs]
    made = cwt.COSE.new().encode_and_sign(payload, protected={16: KIND}, unprotected={}, signers=signers)
    assert made.startswith(TAG)
    return made[len(TAG) :]


def make_with_pycose(payload, pairs):
    signers = [CoseSignature(phdr={Algorithm: Esp256}, key=pair.for_pycose) for pair in pairs]
    message = SignMessage(phdr={16: KIND}, uhdr={}, payload=payload, signers=signers)
    return message.encode(tag=False)


LIBRARIES = {
    "python-cwt": (ask_cwt, make_with_cwt),
    "pycose": (ask_pycose, make_with_pycose),
}


class World:
    """A realm, its Head and another node."""

    def __init__(self, rnd):
        self.roots = [Pair(rnd) for _ in range(rnd.choice((1, 1, 2)))]
        self.head, self.node = Pair(rnd), Pair(rnd)
        self.records = [Pair(rnd) for _ in range(rnd.choice((1, 1, 2)))]
        self.epoch = rnd.choice((0, 1, 23, 24, 255, 256, 65536, 2**32 - 1))
        sizes = (0, 1, 4, 22, 23, 31)
        tags = {rnd.choice("az09") + "".join(rnd.choices("bcxy18-", k=rnd.choice(sizes))) for _ in range(3)}
        self.tags = sorted(tags, key=lambda tag: (len(tag), tag))[: rnd.randrange(4)]
        self.end = rnd.choice((None, 1, 1_800_000_000, 2**40, 2**63 - 1))

    def claims_of_head(self, realm):
        about = {1: realm, 2: 1, 3: dict.fromkeys(self.tags, True), 4: self.epoch}
        about[5] = [pair.key for pair in self.records]
        return encode({8: {1: self.head.key}, -65537: about})

    def claims_of_node(self, realm, signer):
        about = {1: realm, 2: 2 if self.end is None else 3, 3: dict.fromkeys(self.tags, True), 6: signer}
        claims = {8: {1: self.node.key}, -65537: about}
        return encode(claims if self.end is None else claims | {4: self.end})


def round_trip(rnd, rust, c, counts):
    world = World(rnd)

    def made(line):
        answer = rust.ask(line)
        assert not answer.startswith("refused"), (line, answer)
        return bytes.fromhex(answer)

    def words(pairs, attribute):
        return "".join(getattr(pair, attribute).hex() for pair in pairs)

    def random_for(pairs):
        return rnd.randbytes(32 * len(pairs)).hex()

    root = made(f"make-root {' '.join(pair.public.hex() for pair in world.roots)}")
    realm = rust.ask(f"root {root.hex()}").removeprefix("is ")
    signer = rust.ask(f"id {encode(world.head.key).hex()}")
    tags = ",".join(world.tags) or "-"
    head = made(
        f"make-head {words(world.roots, 'secret')} {random_for(world.roots)} {realm} "
        f"{world.head.public.hex()} {tags} {world.epoch} {words(world.records, 'public')}"
    )
    start = f"{words(world.records, 'secret')} {random_for(world.records)} {realm} {world.node.public.hex()} {tags} {signer}"
    if world.end is None:
        node = made(f"make-extension {start}")
    else:
        node = made(f"make-client {start} {world.end}")
    claims = [
        (world.claims_of_head(bytes.fromhex(realm)), world.roots, head),
        (world.claims_of_node(bytes.fromhex(realm), bytes.fromhex(signer)), world.records, node),
    ]
    time = "none" if world.end is None else world.end - 1

    def ask_nona(head, node):
        answers = {
            side.ask(f"check-admitted {root.hex()} {world.epoch} - {time} {head.hex()} {node.hex()}")
            for side in (rust, c)
        }
        assert len(answers) == 1, answers
        return answers.pop()

    right = ask_nona(head, node)
    assert right.startswith("is "), right
    for name, (ask, make) in LIBRARIES.items():
        for payload, pairs, record in claims:
            assert ask(record, pairs) == payload, name
        others = [make(payload, pairs) for payload, pairs, _ in claims]
        assert ask_nona(*others) == right, (name, ask_nona(*others))
        counts[name] = counts.get(name, 0) + 1

    # One bit, anywhere.
    for which in (0, 1):
        payload, pairs, record = claims[which]
        changed = bytearray(record)
        bit = rnd.randrange(8 * len(record))
        changed[bit // 8] ^= 1 << bit % 8
        records = [bytes(changed) if which == i else claims[i][2] for i in (0, 1)]
        assert ask_nona(*records).startswith("refused"), (which, bit)
        for name, (ask, _) in LIBRARIES.items():
            try:
                accepted = ask(bytes(changed), pairs) == payload
            except Exception:  # each has errors of its own for this
                accepted = False
            # Some bits are not covered by any signature. Where COSE lets them be anything, a library
            # reads past them, and Nona does not.
            counts[f"{name} reads past a change"] = counts.get(f"{name} reads past a change", 0) + accepted
        counts["changed"] = counts.get("changed", 0) + 1


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--rounds", type=int, default=200)
    parser.add_argument("--seed", type=int, default=1)
    wanted = parser.parse_args()
    for program in (RUST, C):
        if not program.exists():
            sys.exit(f"{program} is not there. The beginning of this file says how to build it")
    rust, c, counts = Judge(RUST), Judge(C), {}
    for number in range(wanted.rounds):
        round_trip(random.Random(f"{wanted.seed}/{number}"), rust, c, counts)
    print(counts)


if __name__ == "__main__":
    main()
