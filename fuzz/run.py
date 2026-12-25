#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Lets a fuzzer look for inputs on which Nona's code fails, or on which Rust and C differ.

    python3 fuzz/run.py [--seconds 60] [--jobs 3] [TARGET ...]

The targets are

    messages   bytes as they may arrive: CBOR, CoAP, blocks, and each message of a handshake
    edhoc      the random stories of crates/nona-edhoc
    handshake  those of crates/nona-handshake
    oscore     those of crates/nona-oscore
    transport  those of crates/nona-peer

In a story the fuzzer makes every choice that is random in the tests: what somebody sends, what
is changed on the way, when the power fails. Both implementations run in the same process. An
input is a find if one of them panics or crashes, if a sanitizer reports something in C, if a
claim in the tests is wrong, or if the two do not give the same answer. Then this exits with 1
and names the file with the input. To run it once more:

    python3 fuzz/run.py --input FILE TARGET

What the fuzzer has learned stays in build/fuzz/corpus, and the next run goes on with it. It
needs clang, which is the C compiler of macOS. This runs by hand, not in CI (ADR-0036).
"""

import argparse
import os
import pathlib
import random
import re
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
BUILD = ROOT / "build/fuzz"
VECTORS = ROOT / "spec/vectors"
TARGETS = ("messages", "edhoc", "handshake", "oscore", "transport")


def run(*command, **more):
    done = subprocess.run([str(word) for word in command], capture_output=True, text=True, **more)
    if done.returncode != 0:
        sys.exit(f"{command[0]} has failed:\n{(done.stdout + done.stderr)[-4000:]}")
    return done.stdout


def build():
    """Compiles both sides so that the fuzzer sees what an input reaches."""
    core = BUILD / "core"
    run("cmake", "-S", ROOT / "firmware/core", "-B", core, "-DNONA_FUZZ=ON",
        "-DCMAKE_C_COMPILER=clang", "-DCMAKE_C_FLAGS=-O1")  # fmt: skip
    run("cmake", "--build", core, "--parallel", "--target", "nona_answers", "nona_port_psa",
        "nona_core", "tfpsacrypto")  # fmt: skip
    host = re.search(r"^host: (.*)$", run("rustc", "-vV", cwd=ROOT), re.M)[1]
    environment = os.environ | {
        "NONA_FUZZ_CORE": str(core),
        "RUSTC_WRAPPER": str(ROOT / "fuzz/rustc.sh"),
        # The sanitizers are among the libraries that the linker adds by itself.
        "RUSTFLAGS": "--cfg fuzzing -Cdefault-linker-libraries=yes",
        "CXX": "clang++",
    }
    run("cargo", "build", "--release", "--manifest-path", ROOT / "fuzz/Cargo.toml",
        "--target", host, "--target-dir", BUILD / "rust", env=environment, cwd=ROOT)  # fmt: skip
    return BUILD / "rust" / host / "release"


def seeds(target):
    """Something to begin with: messages of the test vectors, or any choices."""
    rnd = random.Random(target)
    choices = [rnd.randbytes(rnd.choice((100, 300, 1000))) for _ in range(40)]
    if target != "messages":
        yield from choices
        return
    yield from (bytes([32]) + some for some in choices)
    kinds = {"item": 0, "sequence": 1, "message": 4, "datagram": 6}
    kinds |= {f"message-{number}": 7 + number for number in range(1, 5)}
    for file in sorted(VECTORS.glob("*.txt")):
        for line in file.read_text().splitlines():
            words = line.split(" = ")[0].split(" ")
            if words[0] in kinds and re.fullmatch(r"(?:[0-9a-f]{2})+", words[-1]):
                yield bytes([kinds[words[0]]]) + bytes.fromhex(words[-1])
            elif words[0] in ("head-receive", "node-receive"):
                datagram = bytes.fromhex(words[4])
                yield from (bytes([16 + number]) + datagram for number in range(4))


def fuzz(folder, target, seconds, jobs):
    """Starts the fuzzer for one target."""
    corpus, finds = BUILD / "corpus" / target, BUILD / "finds" / target
    for place in (corpus, finds):
        place.mkdir(parents=True, exist_ok=True)
    if not any(corpus.iterdir()):
        for number, seed in enumerate(seeds(target)):
            (corpus / f"seed-{number}").write_bytes(seed)
    command = [folder / target, corpus, f"-max_total_time={seconds}", f"-fork={jobs}"]
    command += ["-max_len=4096", "-timeout=20", "-rss_limit_mb=4096", "-print_final_stats=1"]
    command += [f"-artifact_prefix={finds}/"]
    log = (BUILD / f"{target}.log").open("w")
    return subprocess.Popen([str(word) for word in command], stdout=log, stderr=log, cwd=ROOT)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("targets", nargs="*", metavar="TARGET", help="all of them if there is none")
    parser.add_argument("--seconds", type=int, default=60, help="for each target")
    parser.add_argument("--jobs", type=int, default=3, help="processes for each target")
    parser.add_argument("--input", type=pathlib.Path, help="run this file once more")
    wanted = parser.parse_args()
    targets = wanted.targets or TARGETS
    unknown = set(targets) - set(TARGETS)
    if unknown:
        parser.error(f"there is no target {' '.join(sorted(unknown))}")

    folder = build()
    if wanted.input:
        return subprocess.run([folder / targets[0], wanted.input], check=False).returncode
    began, all_well = time.monotonic(), True
    running = {target: fuzz(folder, target, wanted.seconds, wanted.jobs) for target in targets}
    for target, process in running.items():
        process.wait()
        # The exit code of several processes together can be 0 although one of them has found
        # something. The log says it for certain.
        log = (BUILD / f"{target}.log").read_text(errors="replace")
        steps = re.findall(r"^#(\d+): cov: (\d+) ft: (\d+)", log, re.M)
        runs, reached, _ = steps[-1] if steps else ("0", "0", "0")
        well = "INFO: exiting: 0 " in log and "ERROR" not in log and int(runs) > 0
        all_well &= well
        print(f"{target:10} {int(runs):>10,} inputs, {reached} places reached", end="")
        found = re.search(r"Test unit written to (\S+)", log)
        where = found[1] if found else BUILD / f"{target}.log"
        print("" if well else f"  A FIND, see {where}")
    print("Nothing found" if all_well else "SOMETHING FOUND", f"({time.monotonic() - began:.0f} s)")
    return 0 if all_well else 1


if __name__ == "__main__":
    sys.exit(main())
