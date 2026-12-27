# SPDX-License-Identifier: MIT OR Apache-2.0
"""Lets Nona shake hands with EDHOC implementations by other people.

The two implementations of Nona come from the same hands and could share a mistake. Here each
of them makes a new key together with a node by someone else, in either role.

- lakers, in Rust (BSD-3-Clause, https://github.com/lake-rs/lakers)
- libedhoc, in C (MIT, https://github.com/kamil-kielbasa/libedhoc)

Every handshake has other keys, names, credentials and IDs. Both ends have to get the same keys
out of it. Then somebody changes a message on the way, or the two do not share the same key
after all, and no handshake may succeed.

If both folders are named, the two also shake hands with each other, without Nona. That shows
whether they are fit to judge Nona: two partners that do not agree could not both be right.

This runs by hand, not in CI, because neither is a dependency of Nona. Build the C core first:

    cmake -S firmware/core -B build/firmware-core && cmake --build build/firmware-core

For lakers, in a folder outside this repository. The variable keeps rustup from installing the
version of Rust that lakers asks for:

    git clone https://github.com/lake-rs/lakers && cd lakers && git checkout 86c5075
    mkdir lib/examples
    cp <repository>/firmware/core/tests/edhoc_outside_lakers.rs lib/examples/nona.rs
    RUSTUP_TOOLCHAIN=1.99.1 cargo build --release -p lakers --example nona \\
        --no-default-features --features \\
        "lakers-crypto/rustcrypto, test-ead-none, lakers-shared/max_connid_encoded_len_24"
    python3 <repository>/firmware/core/tests/edhoc_outside.py --lakers .

For libedhoc, also outside. This script compiles it, together with the cryptography that the
build of the C core has fetched:

    git clone https://github.com/kamil-kielbasa/libedhoc && cd libedhoc && git checkout 0363bd3
    git submodule update --init externals/zcbor
    python3 <repository>/firmware/core/tests/edhoc_outside.py --libedhoc .

The programs around the two libraries, edhoc_outside_lakers.rs and edhoc_outside_libedhoc.c, read
lines and answer each with one:

    share NAME KEY CREDENTIAL_I CREDENTIAL_R    what the node shares with the other one
    begin ID                                    message 1
    1 MESSAGE ID                                message 2, as an answer to message 1
    2 MESSAGE                                   message 3
    3 MESSAGE                                   message 4
    4 MESSAGE                                   ok
    export LABEL SIZE                           secret bytes from the finished handshake

An answer that begins with "no" means that the node has refused the message.
"""

import argparse
import concurrent.futures
import json
import pathlib
import random
import re
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[3]
BUILD = ROOT / "build/firmware-core"
HERE = pathlib.Path(__file__).resolve().parent
# The labels of what the two nodes take out of a handshake, and how many bytes. Each library has
# another rule for the labels that nobody has assigned yet.
EXPORTS = ((0, 16), (1, 8), (2, 32), (3, 2))
ONE_MORE = {"lakers": (22, 100), "libedhoc": (32768, 100)}


def build_libedhoc(folder):
    """Compiles libedhoc and the program around it, unless that has been done."""
    program = folder / "nona"
    source = HERE / "edhoc_outside_libedhoc.c"
    if program.exists() and program.stat().st_mtime > source.stat().st_mtime:
        return program
    values = {
        "ENABLE": 1, "KEY_ID_LEN": 4, "MAX_NR_OF_CIPHER_SUITES": 3, "MAX_NR_OF_METHODS": 4,
        "MAX_LEN_OF_CONN_ID": 7, "MAX_LEN_OF_KEM_ENCAPSULATION_KEY": 32,
        "MAX_LEN_OF_KEM_CIPHERTEXT": 32, "MAX_LEN_OF_MAC": 64, "MAX_NR_OF_EAD_TOKENS": 3,
        "MAX_LEN_OF_CRED_KEY_ID": 32, "MAX_NR_OF_CERTS_IN_X509_CHAIN": 2,
        "CIPHER_SUITE_2_ENABLE": 1,
    }  # fmt: skip
    config = (folder / "cmake/edhoc_config.h.in").read_text()
    config = re.sub(r"@CONFIG_LIBEDHOC_(\w+)@", lambda m: str(values.get(m[1], 0)), config)
    (folder / "edhoc_config.h").write_text(config)
    # With all that this library has, and not only with what Nona uses.
    crypto = BUILD / "_deps/tf_psa_crypto-src"
    options = ["-DENABLE_PROGRAMS=OFF", "-DENABLE_TESTING=OFF", "-DCMAKE_BUILD_TYPE=Release"]
    commands = (
        ["cmake", "-S", crypto, "-B", folder / "crypto", *options],
        ["cmake", "--build", folder / "crypto", "--parallel"],
    )
    for command in commands:
        subprocess.run([str(word) for word in command], check=True, capture_output=True)
    includes = [folder, folder / "include", folder / "library/internal"]
    includes += [folder / "library/cipher_suites/cipher_suite_2"]
    includes += [folder / "externals/zcbor/include", *(folder / "backends").glob("*/include")]
    includes += [crypto / "include", crypto / "drivers/builtin/include"]
    sources = [source, *(folder / "library/core").rglob("*.c")]
    sources += [*(folder / "library/cipher_suites").glob("*.c")]
    sources += [*(folder / "library/cipher_suites/cipher_suite_2").glob("*.c")]
    sources += [*(folder / "backends/cbor/src").glob("*.c")]
    sources += [*(folder / "externals/zcbor/src").glob("*.c")]
    command = ["cc", "-std=gnu11", "-O1", "-DZCBOR_CANONICAL"]
    command += [f"-I{include}" for include in includes]
    command += [str(source) for source in sources]
    library = folder / "crypto/core/libtfpsacrypto.a"
    subprocess.run([*command, str(library), "-o", str(program)], check=True)
    return program


def build_nona():
    """Builds the Rust side and returns its program.

    Two `cargo run` at the same time would each put that program in its place anew, and macOS
    ends one that is replaced while it starts.
    """
    command = ["cargo", "build", "--quiet", "--release", "--package", "nona-edhoc"]
    command += ["--example", "edhoc_judge", "--message-format", "json"]
    built = subprocess.run(command, check=True, cwd=ROOT, stdout=subprocess.PIPE, text=True)
    programs = [json.loads(line).get("executable") for line in built.stdout.splitlines()]
    return next(program for program in programs if program)


class Program:
    """A program that answers every line with one line."""

    def __init__(self, path):
        self.process = subprocess.Popen(
            [path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
        )

    def ask(self, *words):
        self.process.stdin.write(" ".join(map(str, words)) + "\n")
        self.process.stdin.flush()
        answer = self.process.stdout.readline().rstrip("\n")
        if self.process.poll() is not None or not answer:
            raise SystemExit(f"{self.process.args} has ended at: {' '.join(map(str, words))}")
        return answer


class Refused(Exception):
    """A node did not take a message."""


class Nona:
    """A node of Nona, C or Rust, behind the notation of 02-edhoc.txt."""

    name = "Nona"

    def __init__(self, program, rnd):
        self.program, self.rnd = program, rnd

    def ask(self, command, *words):
        answer = self.program.ask(command, "n", *words)
        if answer.startswith("refused"):
            raise Refused(f"Nona, {command}: {answer}")
        return answer.removeprefix("wants ").removeprefix("names ")

    def share(self, *shared):
        self.shared = shared

    def begin(self, own_id):
        return self.ask("begin", own_id, show(self.rnd.randbytes(32)))

    def message_1(self, message, own_id):
        self.ask("message-1", message)
        return self.ask("answer-1", own_id, show(self.rnd.randbytes(32)))

    def message_2(self, message):
        self.ask("message-2", message)
        return self.ask("answer-2", *self.shared)

    def message_3(self, message):
        self.ask("message-3", message)
        self.ask("accept-3", *self.shared)
        return self.ask("answer-3")

    def message_4(self, message):
        self.ask("message-4", message)

    def export(self, label, size):
        return self.ask("export", label, "-", size)


class Other:
    """A node by someone else, behind the lines described above."""

    def __init__(self, name, program):
        self.name, self.program = name, program

    def ask(self, *words):
        answer = self.program.ask(*words)
        if answer.startswith("no"):
            raise Refused(f"{self.name}, {words[0]}: {answer}")
        return answer

    def share(self, *shared):
        self.ask("share", *shared)

    def begin(self, own_id):
        return self.ask("begin", own_id)

    def message_1(self, message, own_id):
        return self.ask("1", message, own_id)

    def message_2(self, message):
        return self.ask("2", message)

    def message_3(self, message):
        return self.ask("3", message)

    def message_4(self, message):
        self.ask("4", message)

    def export(self, label, size):
        return self.ask("export", label, size)


def show(data):
    return data.hex() or "-"


def credential(rnd, who):
    """A set of claims as in the examples of the draft: a name, and that of the key."""
    text = f"{who}-" + "x" * rnd.choice((0, 3, 20, 60))
    head = bytes([0x60 | len(text)]) if len(text) < 24 else bytes([0x78, len(text)])
    named = b"\x08\xa1\x01\xa2\x01\x04\x02\x42" + rnd.randbytes(2)
    return b"\xa2\x02" + head + text.encode() + named


def random_id(rnd, but=None):
    """Any ID, unless it happens to be a whole number of several bytes in CBOR."""
    while True:
        own_id = rnd.randbytes(rnd.choice((1, 1, 1, 2, 2, 3, 5, 7)))
        long_number = len(own_id) > 1 and own_id[0] & 0xDF in range(0x18, 0x1C)
        if own_id != but and not long_number:
            return own_id


def shake_hands(rnd, first, second, exports, change=0, wrong=False):
    """One whole handshake. change is the number of a message to which something happens."""
    shared = [
        show(rnd.randbytes(rnd.choice((1, 2, 2, 8)))),
        show(rnd.randbytes(rnd.choice((16, 24, 32)))),
        show(credential(rnd, "i")),
        show(credential(rnd, "r")),
    ]
    first.share(*shared)
    if wrong:
        which = rnd.randrange(1, 4)
        shared[which] = show(changed(rnd, bytes.fromhex(shared[which]), range(-2, 0)))
    second.share(*shared)

    def hand_over(number, message):
        if number != change:
            return message
        # The public keys stay as they are. lakers ends at one that is not on the curve
        # (library_audit.md), and this script with it. The test vectors have such keys for Nona.
        raw = bytes.fromhex(message)
        places = {1: range(36, len(raw)), 2: range(34, len(raw))}
        return show(changed(rnd, raw, places.get(number, range(1, len(raw)))))

    one = random_id(rnd)
    other = random_id(rnd, but=one)
    message = second.message_1(hand_over(1, first.begin(show(one))), show(other))
    message = first.message_2(hand_over(2, message))
    message = second.message_3(hand_over(3, message))
    first.message_4(hand_over(4, message))
    return [(first.export(*what), second.export(*what)) for what in exports]


def changed(rnd, message, places):
    """The same with one bit turned round, in one of these places."""
    message, at = bytearray(message), rnd.choice(places)
    message[at] ^= 1 << rnd.randrange(8)
    return bytes(message)


def check(title, one, other, exports, rnd, rounds):
    """Returns what to say about the two, and whether everything went as it has to."""
    began, good, refused, wrong = time.monotonic(), 0, 0, []
    for number in range(rounds):
        pair = (one, other) if number % 2 == 0 else (other, one)
        who = f"{pair[0].name} begins"
        try:
            keys = shake_hands(rnd, *pair, exports)
        except Refused as refusal:
            wrong.append(f"{who}, and somebody refuses: {refusal}")
            continue
        if all(first == second for first, second in keys):
            good += 1
        else:
            wrong.append(f"{who}, and the keys differ: {keys}")
        # Now with something wrong. Nobody may end up with a finished handshake.
        change = number // 2 % 5
        try:
            shake_hands(rnd, *pair, (), change=change, wrong=change == 0)
            what = f"message {change} was changed" if change else "the two share something else"
            wrong.append(f"{who}, {what}, and nobody has noticed")
        except Refused:
            refused += 1
    said = (
        f"{title}: {good} of {rounds} handshakes, {refused} of {rounds} bad ones refused "
        f"({time.monotonic() - began:.0f} s)"
    )
    return "\n    ".join([said, *wrong[:5]]), not wrong


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("--lakers", type=pathlib.Path, help="the folder of lakers")
    parser.add_argument("--libedhoc", type=pathlib.Path, help="the folder of libedhoc")
    parser.add_argument("--rounds", type=int, default=1000, help="for each pair of programs")
    parser.add_argument("--seed", type=int, default=1)
    wanted = parser.parse_args()
    others = {}
    if wanted.lakers:
        others["lakers"] = wanted.lakers.resolve() / "target/release/examples/nona"
    if wanted.libedhoc:
        others["libedhoc"] = build_libedhoc(wanted.libedhoc.resolve())
    if not others:
        parser.error("name the folder of at least one of the two")

    nonas = {"C": str(BUILD / "session_judge"), "Rust": build_nona()}
    # Each pair has programs of its own, so they can run at the same time.
    checks = []
    with concurrent.futures.ThreadPoolExecutor() as pool:
        for language, nona_program in nonas.items():
            for name, program in others.items():
                rnd = random.Random(f"{wanted.seed} {language} {name}")
                nona, other = Nona(Program(nona_program), rnd), Other(name, Program(str(program)))
                title, exports = f"Nona in {language} and {name}", (*EXPORTS, ONE_MORE[name])
                checks.append(pool.submit(check, title, nona, other, exports, rnd, wanted.rounds))
        if len(others) == 2:
            rnd = random.Random(f"{wanted.seed} without Nona")
            pair = [Other(name, Program(str(program))) for name, program in others.items()]
            title = " and ".join(others)
            checks.append(pool.submit(check, title, *pair, EXPORTS, rnd, wanted.rounds))
    all_well = True
    for done in checks:
        said, well = done.result()
        print(said)
        all_well &= well
    return 0 if all_well else 1


if __name__ == "__main__":
    sys.exit(main())
