# SPDX-License-Identifier: MIT OR Apache-2.0
"""Asks the CDDL tool of the author of CDDL about every root, key and credential in 01-credentials.txt.

    gem install cddl
    python3 check_cddl.py [--jobs JOBS]

The file spec/01-credentials.cddl has to allow exactly those that have the right form by model.py.
Three rules cannot be said in CDDL, so nothing is expected here about them: that no key stands there
twice, how many tags there can be, and how long something can be. Whatever is not in the strict form
of chapter 0 is left out, for the same reason.
"""

import argparse
import concurrent.futures
import os
import pathlib
import re
import subprocess
import sys
import tempfile

import model
import strict

SPEC = pathlib.Path(__file__).resolve().parents[3]
KINDS = {"root": "root", "id": "key", "check-head": "credential", "check-admitted": "credential"}


def questions():
    """Each root, key and credential of the file once."""
    found = {}
    for line in (SPEC / "vectors/01-credentials.txt").read_text().splitlines():
        words = line.partition(" = ")[0].split(" ")
        for word in words[5:] if words[0] == "check-admitted" else words[-1:]:
            if words[0] in KINDS and word != "-":
                found[KINDS[words[0]], bytes.fromhex(word)] = None
    return list(found)


def is_strict(kind, data):
    """Whether it is, and also everything that is packed in it."""
    try:
        item = strict.read(data)
        parts = item.value
        if kind == "credential" and type(parts) is list and len(parts) == 4:
            signatures = parts[3].value if type(parts[3].value) is list else []
            headers = [s.value[0] for s in signatures if type(s.value) is list and s.value]
            for packed in (parts[0], parts[2], *headers):
                if type(packed.value) is bytes:
                    strict.read(packed.value)
    except strict.NotStrict:
        return False
    return True


def has_form(kind, data):
    try:
        if kind == "root":
            return model.is_list_of_keys(strict.read(data))
        if kind == "key":
            return model.is_key(strict.read(data))
        record = model.read_record(data)
        model.read_claims(record.payload.value)
        algorithms = {algorithm for _, algorithm, _ in record.signatures}
        return record.kind == model.KIND and algorithms == {-9}
    except model.Refused:
        return False


def ask(schema, file):
    """Whether the tool finds that the file fits."""
    environment = {**os.environ, "CDDL_UNUSED_OK": "1"}
    command = ["cddl", schema, "vv", file]
    done = subprocess.run(command, env=environment, capture_output=True, text=True, check=False)
    answer = re.search(r"^ann: (true|false)$", done.stderr, re.MULTILINE)
    if not answer:
        sys.exit(f"The tool gives no answer:\n{done.stderr[-2000:]}")
    return answer[1] == "true"


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("--jobs", type=int, default=os.cpu_count(), help="how many at the same time")
    jobs = parser.parse_args().jobs
    model.are_all_different = lambda keys: True
    model.MOST_TAGS = 1024

    asked = [(kind, data) for kind, data in questions() if is_strict(kind, data)]
    expected = [has_form(kind, data) for kind, data in asked]
    with tempfile.TemporaryDirectory() as folder:
        folder = pathlib.Path(folder)
        text = (SPEC / "01-credentials.cddl").read_text()
        for kind in set(KINDS.values()):
            (folder / f"{kind}.cddl").write_text(f"start = {kind}\n{text}")
        for number, (_, data) in enumerate(asked):
            (folder / f"{number}.cbor").write_bytes(data)
        with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
            answers = pool.map(
                lambda number: ask(folder / f"{asked[number][0]}.cddl", folder / f"{number}.cbor"),
                range(len(asked)),
            )
            wrong = 0
            for (kind, data), right, answer in zip(asked, expected, answers):
                if answer != right:
                    wrong += 1
                    print(f"{kind} {data.hex()}\n  has the right form: {right}, allowed by the file: {answer}")
    print(f"{len(asked)} asked, {sum(expected)} of them have the right form, {wrong} differ")
    return wrong > 0


if __name__ == "__main__":
    sys.exit(main())
