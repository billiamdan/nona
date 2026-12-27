#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Asks the CDDL tool of the author of CDDL about what stands in the vectors of chapters 1, 3 and 4.

    gem install cddl
    python3 spec/vectors/programs/check_cddl.py [--jobs JOBS] [CHAPTER ...]

It makes no vectors and does not run in CI, because it needs that tool.

The CDDL file of each chapter has to allow exactly those roots, keys, credentials, descriptors and
payloads that have the right form by the model. Some rules cannot be said in CDDL, so nothing is
expected here about them. In chapter 1: that no key stands there twice, how many tags there can be,
and how long something can be. In chapter 4: those that section 4 lists behind the table, and the
registries. Whatever is not in the strict form of chapter 0 is left out, for the same reason.
"""

import argparse
import concurrent.futures
import os
import pathlib
import re
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

from model import cbor, coap, credential, descriptor
from model.forms import is_int
from model.refusals import Refused, Unreadable

SPEC = pathlib.Path(__file__).resolve().parents[2]
FILES = {
    "1": "01-credentials.cddl",
    "3": "03-node-interface.cddl",
    "4": "04-descriptor.cddl",
}


def questions(file):
    """The words of each case in this file."""
    for line in (SPEC / "vectors" / file).read_text().splitlines():
        question, _, result = line.partition(" = ")
        yield question.split(" "), result.split(" ")


# Chapter 1

KINDS = {"root": "root", "id": "key", "check-head": "credential", "check-admitted": "credential"}


def of_chapter_1():
    """Each root, key and credential of the file, and whether it has the right form."""
    for words, _ in questions("01-credentials.txt"):
        for word in words[5:] if words[0] == "check-admitted" else words[-1:]:
            if words[0] in KINDS and word != "-":
                kind, data = KINDS[words[0]], bytes.fromhex(word)
                if is_strict(kind, data):
                    yield kind, data, has_form(kind, data)


def is_strict(kind, data):
    """Whether it is, and also everything that is packed in it."""
    try:
        parts = cbor.read_item(data)
        if kind == "credential" and type(parts) is list and len(parts) == 4:
            signatures = parts[3] if type(parts[3]) is list else []
            headers = [one[0] for one in signatures if type(one) is list and one]
            for packed in (parts[0], parts[2], *headers):
                if type(packed) is bytes:
                    cbor.read_item(packed)
    except Refused:
        return False
    return True


def has_form(kind, data):
    try:
        if kind == "root":
            return credential.is_list_of_keys(cbor.read_item(data))
        if kind == "key":
            return credential.is_key(cbor.read_item(data))
        if kind == "descriptor":
            descriptor.read(data)
            return True
        record = credential.read_record(data)
        credential.read_claims(record.payload)
        algorithms = {algorithm for _, algorithm, _ in record.signatures}
        return record.kind == credential.KIND and algorithms == {credential.ESP256}
    except Refused:
        return False


# Chapter 3


def is_value(item):
    return type(item) in (bool, int, str, bytes)


def is_command(item):
    return type(item) is list and 1 <= len(item) <= 4 and all(map(is_value, item))


def is_answer(item):
    return type(item) is list and is_command([True if one is None else one for one in item])


def is_event_state(item):
    if type(item) is not list or not item or not is_int(item[0], 0, descriptor.HIGHEST_64):
        return False
    if item[0] == 0:
        return len(item) == 1
    values = item[2:]
    is_right = len(item) >= 2 and is_int(item[1], 0, descriptor.HIGHEST_64)
    return is_right and (not values or is_answer(values))


def is_reason(item):
    return is_int(item, 1, 65535)


PAYLOADS = {
    "command": is_command,
    "answer": is_answer,
    "event-state": is_event_state,
    "reason": is_reason,
}


def of_chapter_3():
    """Each payload of the two files, and whether it can be each of these."""
    for file in ("03-node.txt", "03-head.txt"):
        for words, results in questions(file):
            for word in (*words[2:], *results):
                if not re.fullmatch(r"(?:[0-9a-f]{2}){2,}", word):
                    continue
                try:
                    payload = coap.read_message(bytes.fromhex(word)).payload
                    item = cbor.read_item(payload)
                except (Refused, Unreadable):
                    continue
                for kind, can_be in PAYLOADS.items():
                    yield kind, payload, can_be(item)


# Chapter 4

# The tool tries the capabilities in every order, so with nine of them it would never end.
MOST_CAPABILITIES = 3


def of_chapter_4():
    """Each descriptor of the file, and whether it has the right form."""
    for words, _ in questions("04-descriptors.txt"):
        if words[0] == "descriptor":
            data = bytes.fromhex(words[1]) if words[1] != "-" else b""
            if is_strict("descriptor", data):
                for part in parts_of(data):
                    yield "descriptor", part, has_form("descriptor", part)


def parts_of(data):
    """The descriptor itself, or one for each capability if there are too many."""
    whole = cbor.read_item(data)
    capabilities = whole.get(2) if type(whole) is dict else None
    if type(capabilities) is not dict or len(capabilities) <= MOST_CAPABILITIES:
        return [data]
    return [cbor.write({**whole, 2: {number: one}}) for number, one in capabilities.items()]


def leave_out_what_no_cddl_can_say():
    credential.are_all_different = lambda keys: True
    credential.MOST_TAGS = 1024
    descriptor.is_in_order = lambda lowest, highest: True
    descriptor.is_short_enough = lambda pause, holds: True
    descriptor.has_right_step = lambda step, values: True
    descriptor.can_be_shown = lambda about, capabilities: True
    descriptor.keeps_to_the_registry = lambda capability, capabilities: True
    descriptor.MOST_BYTES = 10_000


def ask(schema, file):
    """Whether the tool finds that the file fits. None if it finds no end: with eight descriptions of
    data in one capability it does not, and takes more and more memory."""
    environment = {**os.environ, "CDDL_UNUSED_OK": "1"}
    command = ["cddl", schema, "vv", file]
    try:
        done = subprocess.run(
            command, env=environment, capture_output=True, text=True, check=False, timeout=30
        )
    except subprocess.TimeoutExpired:
        return None
    answer = re.search(r"^ann: (true|false)$", done.stderr, re.MULTILINE)
    if not answer:
        sys.exit(f"The tool gives no answer:\n{done.stderr[-2000:]}")
    return answer[1] == "true"


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("chapters", nargs="*", metavar="CHAPTER", help="1, 3 or 4; all if none")
    parser.add_argument("--jobs", type=int, default=os.cpu_count(), help="how many at once")
    wanted = parser.parse_args()
    leave_out_what_no_cddl_can_say()
    of = {"1": of_chapter_1, "3": of_chapter_3, "4": of_chapter_4}
    unknown = set(wanted.chapters) - set(of)
    if unknown:
        parser.error(f"there is no file for chapter {' '.join(sorted(unknown))}")

    # Each question once, with what the model says.
    asked = {
        (chapter, kind, data): is_right
        for chapter in wanted.chapters or of
        for kind, data, is_right in of[chapter]()
    }
    with tempfile.TemporaryDirectory() as folder:
        folder = pathlib.Path(folder)
        for chapter, kind, _ in asked:
            text = (SPEC / FILES[chapter]).read_text()
            (folder / f"{kind}.cddl").write_text(f"start = {kind}\n{text}")
        for number, (_, _, data) in enumerate(asked):
            (folder / f"{number}.cbor").write_bytes(data)
        with concurrent.futures.ThreadPoolExecutor(wanted.jobs) as pool:
            kinds = [kind for _, kind, _ in asked]
            answers = pool.map(
                lambda number: ask(folder / f"{kinds[number]}.cddl", folder / f"{number}.cbor"),
                range(len(asked)),
            )
            wrong = without = 0
            for ((_, kind, data), is_right), answer in zip(asked.items(), answers):
                if answer is None:
                    without += 1
                    print(f"{kind} {data.hex()}\n  by the model {is_right}, no answer in time")
                elif answer != is_right:
                    wrong += 1
                    print(f"{kind} {data.hex()}\n  by the model {is_right}, by the file {answer}")
    right = sum(asked.values())
    print(f"{len(asked)} asked, {right} have the right form, {wrong} differ, {without} open")
    return wrong > 0


if __name__ == "__main__":
    sys.exit(main())
