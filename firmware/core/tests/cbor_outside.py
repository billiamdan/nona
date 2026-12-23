# SPDX-License-Identifier: MIT OR Apache-2.0
"""Asks libraries by other people about the strict form of CBOR.

The two implementations of Nona come from the same hands and could share a
mistake. Two libraries that know nothing about Nona's rules give a second
opinion. It has to agree with cbor_judge on the verdict and on the value.

- dcbor, in Rust (BSD-2-Clause-Patent, https://crates.io/crates/dcbor), checks
  every rule by itself, the order of map keys included.
- cbor2, in Python (MIT, https://github.com/agronholm/cbor2), accepts more. A
  message is in the strict form if cbor2 can decode all of it, if only the
  permitted types come out, and if encoding the result again gives the same
  bytes. The order of map keys is put in by this script, so on that rule cbor2
  gives no opinion.

This runs by hand, not in CI, because neither is a dependency of Nona. Build
the C core first:

    cmake -S firmware/core -B build/firmware-core && cmake --build build/firmware-core

For dcbor, in a folder outside this repository:

    cargo new dcbor-judge && cd dcbor-judge && cargo add dcbor@=0.25.2
    cp <repository>/firmware/core/tests/cbor_outside_dcbor.rs src/main.rs
    cargo build --release
    python3 <repository>/firmware/core/tests/cbor_outside.py --dcbor target/release/dcbor-judge

For cbor2:

    pip install cbor2==5.9.0
    python3 firmware/core/tests/cbor_outside.py
"""

import argparse
import functools
import io
import multiprocessing
import pathlib
import random
import subprocess
import sys

try:
    import cbor2
except ImportError:  # not needed to ask dcbor
    cbor2 = None

ROOT = pathlib.Path(__file__).resolve().parents[3]
JUDGE = ROOT / "build/firmware-core/cbor_judge"
VECTORS = ROOT / "spec/vectors/00-encoding.txt"


def head(major, number):
    """The head of an array or a map, made from an integer that cbor2 encoded."""
    encoded = bytearray(cbor2.dumps(number))
    encoded[0] |= major << 5
    return bytes(encoded)


def encode(value):
    if type(value) is list:
        return head(4, len(value)) + b"".join(map(encode, value))
    if type(value) is dict:
        entries = sorted((encode(k), encode(v)) for k, v in value.items())
        return head(5, len(value)) + b"".join(k + v for k, v in entries)
    return cbor2.dumps(value)


def permitted(value, level=1):
    if type(value) is int:
        return -(2**63) <= value < 2**63
    if type(value) is list:
        return level <= 16 and all(permitted(v, level + 1) for v in value)
    if type(value) is dict:
        return level <= 16 and all(
            type(k) in (int, str) and permitted(k) and permitted(v, level + 1)
            for k, v in value.items()
        )
    return type(value) in (bytes, str, bool, type(None))


def notation(value):
    """The value as spec/vectors/README.md writes it."""
    if value is None:
        return "null"
    if type(value) is bool:
        return str(value).lower()
    if type(value) is bytes:
        return f"h'{value.hex()}'"
    if type(value) is list:
        return "[" + ", ".join(map(notation, value)) + "]"
    if type(value) is dict:
        return "{" + ", ".join(f"{notation(k)}: {notation(v)}" for k, v in value.items()) + "}"
    if type(value) is str:
        units = value.encode("utf-16-be")
        text = ""
        for i in range(0, len(units), 2):
            unit = units[i] << 8 | units[i + 1]
            if unit in (0x22, 0x5C):
                text += "\\" + chr(unit)
            else:
                text += chr(unit) if 0x20 <= unit <= 0x7E else f"\\u{unit:04x}"
        return f'"{text}"'
    return str(value)


def ask(program, messages):
    """Gives the messages to a program, one per line, and returns its answers."""
    lines = "".join(f"item {m.hex() or '-'}\n" for m in messages)
    done = subprocess.run([program], input=lines, capture_output=True, text=True, check=True)
    return done.stdout.splitlines()


def ask_cbor2(message):
    """The value of the message, or None if it is not in the strict form."""
    stream = io.BytesIO(message)
    try:
        value = cbor2.CBORDecoder(stream).decode()
    except Exception:  # whatever cbor2 raises for bytes that it cannot decode
        return None
    # Outside the "try", so that a mistake in this script does not look like an opinion.
    if stream.read(1) or not permitted(value) or encode(value) != message:
        return None
    return notation(value)


def compare(dcbor, messages):
    """Returns how many messages are strict, how many are not, how many were
    left out, and every disagreement."""
    answers = ask(dcbor, messages) if dcbor else map(ask_cbor2, messages)
    strict = other = left_out = 0
    differences = []
    for message, verdict, answer in zip(messages, ask(JUDGE, messages), answers, strict=True):
        if answer == "not-nfc":  # a rule about text that dcbor has and Nona does not
            left_out += 1
        elif answer in (None, "no"):
            other += 1
            if not verdict.startswith("refused "):
                differences.append(f"{message.hex()}: Nona {verdict}, the other no")
        else:
            strict += 1
            if verdict != "is " + answer:
                differences.append(f"{message.hex()}: Nona {verdict}, the other {answer}")
    return strict, other, left_out, differences


def beginning_with(dcbor, first):
    """All messages of one to three bytes that begin with this byte."""
    pairs = [bytes([a, b]) for a in range(256) for b in range(256)]
    ends = [b"", *(bytes([b]) for b in range(256)), *pairs]
    return compare(dcbor, [bytes([first]) + end for end in ends])


def damaged(dcbor, job):
    """Messages from the vectors, joined, nested and damaged at random."""
    seed, count = job
    source = random.Random(seed)
    seeds = [
        bytes.fromhex(line.split(" ")[1])
        for line in VECTORS.read_text().splitlines()
        if line.startswith("item ") and " - " not in line and len(line) < 400
    ]
    messages = []
    while len(messages) < count:
        parts = [source.choice(seeds) for _ in range(source.choice((1, 1, 1, 2, 3)))]
        message = bytearray(b"".join(parts))
        if source.random() < 0.6:
            message[:0] = source.choice((b"", bytes([0x80 + len(parts)])))  # an array of them
        for _ in range(source.choice((0, 0, 1, 1, 2, 3))):
            at = source.randrange(len(message) + 1)
            byte = source.randrange(256)
            match source.randrange(4):
                case 0:
                    message.insert(at, byte)
                case 1:
                    del message[at : at + 1]
                case 2:
                    message[at : at + 1] = bytes([byte])
                case _:
                    del message[at:]
        messages.append(bytes(message))
    return compare(dcbor, messages)


def report(title, results):
    counts = [0, 0, 0]
    differences = []
    for *more, found in results:
        counts = [a + b for a, b in zip(counts, more)]
        differences += found
    strict, other, left_out = counts
    print(f"{title}: {strict} strict, {other} not, {left_out} left out", end="; ")
    print(f"{len(differences)} differences")
    for difference in differences[:10]:
        print("  " + difference[:300])
    return not differences


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dcbor", metavar="PROGRAM", help="ask dcbor through this program")
    parser.add_argument("--messages", type=int, default=300_000, help="how many random ones")
    parser.add_argument("--seed", type=int, default=1, help="which random ones")
    options = parser.parse_args()
    if not options.dcbor and cbor2 is None:
        sys.exit("cbor2 is not installed; see the top of this file")

    jobs = [(f"{options.seed}.{i}", options.messages // 50) for i in range(50)]
    print("asking", options.dcbor or f"cbor2 from {cbor2.__file__}")
    with multiprocessing.Pool() as pool:
        ask_short = functools.partial(beginning_with, options.dcbor)
        ask_random = functools.partial(damaged, options.dcbor)
        short = report("every message of 1 to 3 bytes", pool.imap(ask_short, range(256)))
        rest = report("random messages", pool.imap(ask_random, jobs))
    sys.exit(0 if short and rest else 1)
