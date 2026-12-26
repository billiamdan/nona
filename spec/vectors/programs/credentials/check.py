# SPDX-License-Identifier: MIT OR Apache-2.0
"""Reads lines in the notation of the vectors, with their results, and says where model.py differs.

    python3 check.py < ../../01-credentials.txt
"""

import sys

import model
import p256
import strict
from make_credentials import show


def unhex(word):
    return b"" if word == "-" else bytes.fromhex(word)


def trust_of(root, epoch, withdrawn, time="none"):
    ids = unhex(withdrawn)
    ids = tuple(ids[i : i + 32] for i in range(0, len(ids), 32))
    return model.Trust(model.read_root(unhex(root)), int(epoch), ids, None if time == "none" else int(time))


def answer(question):
    command, *words = question.split(" ")
    if command == "check-head":
        return show(model.check_head(trust_of(*words[:3]), unhex(words[3])))
    if command == "check-admitted":
        return show(model.check_admitted(trust_of(*words[:4]), unhex(words[4]), unhex(words[5])))
    if command == "root":
        return f"is {model.read_root(unhex(words[0])).realm.hex()}"
    if command == "id":
        key = model.parse(unhex(words[0]), "malformed")
        model.need(model.is_key(key), "malformed")
        model.need(model.is_point(key), "bad-key")
        return model.digest(key.encoded).hex()
    if command == "key":
        public = unhex(words[0])
        model.need(p256.decode(public) is not None, "bad-key")
        return strict.write({1: 2, 3: -9, -1: 1, -2: public[1:33], -3: public[33:]}).hex()
    if command == "session-credential":
        model.need(len(unhex(words[1])) <= 8, "bad-content")
        return model.session_credential(*map(unhex, words)).hex()
    raise ValueError(question)


def main():
    lines = different = 0
    for line in sys.stdin:
        if " = " not in line or line.startswith("#"):
            continue
        question, stated = line.rstrip("\n").split(" = ")
        try:
            found = answer(question)
        except model.Refused as refusal:
            found = f"refused {refusal}"
        lines += 1
        if found != stated:
            different += 1
            print(f"{question}\n  stated: {stated}\n  model:  {found}")
    print(f"{lines} lines, {different} differ")
    return different > 0 or lines == 0


if __name__ == "__main__":
    sys.exit(main())
