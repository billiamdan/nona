#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Makes the test vectors in spec/vectors, or checks that they are what this would make.

    python3 spec/vectors/programs/make.py [--check] [FILE ...]

A FILE is the name of one of them, such as 02-oscore.txt. Without a name it is all of them. With
--check nothing is written: every file is compared with what its program makes, to the last byte.
Then this exits with 1 if one is different, or if there is a file without a program.

It always exits with 1 if a program states another result than the model computes. Such a file is
not written. One of the two is wrong, and the specification says which one.

This needs Python 3.9 or later and nothing else. README.md in this folder says what is where, and
how to add a file.
"""

import argparse
import importlib
import itertools
import pathlib
import sys
import traceback

sys.dont_write_bytecode = True  # an old one could be taken after a quick change

from cases.vector_file import Disagreement

VECTORS = pathlib.Path(__file__).resolve().parents[1]

# Every file and its module in the folder cases.
FILES = {
    "00-encoding.txt": "encoding",
    "01-signatures.txt": "signatures",
    "01-credentials.txt": "credentials",
    "01-making.txt": "making",
    "02-cryptography.txt": "cryptography",
    "02-coap.txt": "coap",
    "02-oscore.txt": "oscore",
    "02-datagrams.txt": "datagrams",
    "02-blocks.txt": "blocks",
    "02-transport.txt": "transport",
    "02-edhoc.txt": "edhoc",
    "02-handshake.txt": "handshake",
    "03-node.txt": "node",
    "03-head.txt": "head",
    "04-descriptors.txt": "descriptors",
    "05-joining.txt": "joining",
}

# What else belongs in the folder of the vectors.
NO_VECTORS = {"README.md", "programs"}


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("files", nargs="*", metavar="FILE")
    parser.add_argument("--check", action="store_true", help="write nothing, and compare")
    options = parser.parse_args()
    for path in map(pathlib.Path, options.files):
        # A path has to lead to this folder, and not to that of another working copy.
        if path.name != str(path) and path.resolve().parent != VECTORS:
            parser.error(f"{path} is not in {VECTORS}")
    names = [pathlib.Path(name).name for name in options.files]
    unknown = [name for name in names if name not in FILES]
    if unknown:
        parser.error(f"there is no program for {', '.join(unknown)}")

    all_well = True
    for name in names or FILES:
        try:
            made = importlib.import_module(f"cases.{FILES[name]}").make().encode()
        except (Disagreement, AssertionError):
            print(f"{name}: THE MODEL DISAGREES with what is stated\n{traceback.format_exc()}")
            all_well = False
            continue
        cases = made.split()[-1].decode()
        print(f"{name}: {cases} cases,", end=" ")
        path = VECTORS / name
        there = path.read_bytes() if path.exists() else b""
        if there == made:
            print("as it is there")
        elif options.check:
            print("NOT THE SAME as the file,", first_difference(there, made))
            all_well = False
        else:
            path.write_bytes(made)
            print("written")

    if options.check and not names:
        for path in sorted(VECTORS.iterdir()):
            is_hidden = path.name.startswith(".")
            if not is_hidden and path.name not in NO_VECTORS.union(FILES):
                print(f"{path.name}: THERE IS NO PROGRAM that makes this file")
                all_well = False
    return 0 if all_well else 1


def first_difference(there, made):
    """Where the file and what was made are different for the first time, and what stands there."""
    lines = itertools.zip_longest(there.split(b"\n"), made.split(b"\n"))
    number, pair = next((n, pair) for n, pair in enumerate(lines, 1) if pair[0] != pair[1])
    if None in pair:
        return f"line {number}: only the {'program' if pair[0] is None else 'file'} has it"
    letters = itertools.zip_longest(*pair)
    column = next(n for n, (one, other) in enumerate(letters) if one != other)
    begin = max(column - 40, 0)
    shown = [line[begin : column + 60].decode(errors="backslashreplace") for line in pair]
    place = f"line {number}, character {column + 1}"
    return f"{place}:\n  file:    {shown[0]!r}\n  program: {shown[1]!r}"


if __name__ == "__main__":
    sys.exit(main())
