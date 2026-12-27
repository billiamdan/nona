#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Lets a fuzzer look for inputs on which Nona's code fails, or on which Rust and C differ.

    python3 fuzz/run.py [--seconds 60] [--jobs 3] [TARGET ...]

The targets are

    messages     bytes as they may arrive: CBOR, CoAP, blocks, and each message of a handshake
    capabilities descriptors, requests to a node and its answers as they may arrive, and the random
                 stories of crates/nona-capability
    credentials  roots, keys and credentials as they may arrive, and the random questions of
                 crates/nona-credential
    edhoc        the random stories of crates/nona-edhoc
    handshake    those of crates/nona-handshake
    oscore       those of crates/nona-oscore
    transport    those of crates/nona-peer

In a story the fuzzer makes every choice that is random in the tests: what somebody sends, what
is changed on the way, when the power fails. Both implementations run in the same process. An
input is a find if one of them panics or crashes, if a sanitizer reports something in C, if a
claim in the tests is wrong, if the two do not give the same answer, or if it takes more than 20
seconds or 4 GB of memory. Then this exits with 1 and names the file with the input. To run it once
more:

    python3 fuzz/run.py --input FILE TARGET

These files stay in build/fuzz/finds, and every run begins with those that are there. So a find is
not lost if a run is interrupted, and it counts until the fault is gone. If the computer has slept
during a run, the inputs that were being tried count as too slow. The next run finds out that they
are not.

What the fuzzer has learned stays in build/fuzz/corpus, and the next run goes on with it. But at
first it tries again whatever is there, and that counts as part of the time. If nothing was learned
yet, "messages" begins with the test vectors and needs about a minute for them. So give its first
run some minutes, or hardly anything new is tried. The others begin with a few random choices.

This needs clang, which is the C compiler of macOS. It runs by hand, not in CI (ADR-0036).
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
TARGETS = (
    "messages", "capabilities", "credentials", "edhoc", "handshake", "oscore", "transport",
)  # fmt: skip
LIMITS = ("-timeout=20", "-rss_limit_mb=4096")  # for one input: seconds, and megabytes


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
    if target == "credentials":
        yield from (bytes([4]) + some for some in choices)
        kinds = {"root": 0, "id": 1, "check-head": 2, "check-admitted": 3}
        for line in (VECTORS / "01-credentials.txt").read_text().splitlines():
            words = line.split(" = ")[0].split(" ")
            if words[0] in kinds and re.fullmatch(r"(?:[0-9a-f]{2})+", words[-1]):
                yield bytes([kinds[words[0]]]) + bytes.fromhex(words[-1])
        return
    if target == "capabilities":
        yield from (bytes([kind]) + some for kind in (3, 4) for some in choices)
        for file in ("04-descriptors.txt", "03-head.txt"):
            for line in (VECTORS / file).read_text().splitlines():
                words = line.split(" ")
                kinds = {"descriptor": (0, 1), "asks": (1, -1), "hears": (2, 4)}
                kind, place = kinds.get(words[0], (0, 0))
                if place and re.fullmatch(r"(?:[0-9a-f]{2}){1,500}", words[place]):
                    yield bytes([kind]) + bytes.fromhex(words[place])
        return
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
        for number, seed in enumerate(dict.fromkeys(seeds(target))):
            (corpus / f"seed-{number}").write_bytes(seed)
    command = [folder / target, corpus, f"-max_total_time={seconds}", f"-fork={jobs}", *LIMITS]
    # With several processes, libFuzzer goes on after an input that is over one of the limits,
    # unless it is told not to. The third is when it writes a file about a slow one.
    command += ["-ignore_timeouts=0", "-ignore_ooms=0", "-report_slow_units=20"]
    command += ["-max_len=4096", "-print_final_stats=1", f"-artifact_prefix={finds}/"]
    log = (BUILD / f"{target}.log").open("w")
    return subprocess.Popen([str(word) for word in command], stdout=log, stderr=log, cwd=ROOT)


def files_of(target):
    """What libFuzzer has written for inputs that failed, in this run or in an earlier one."""
    return sorted((BUILD / "finds" / target).glob("[!.]*"))


def try_again(folder, target, file, **more):
    """Runs the input in this file once more. The result is not 0 if it is a find."""
    return subprocess.run([folder / target, *LIMITS, file], check=False, **more).returncode


def report(target, finds, seconds, is_interrupted):
    """Prints what came of a run, and returns whether all is well."""
    log = BUILD / f"{target}.log"
    text = log.read_text(errors="replace")
    steps = re.findall(r"^#(\d+): cov: (\d+)", text, re.M)
    inputs, reached = map(int, steps[-1]) if steps else (0, 0)
    first = re.search(r" time: (\d+)s job: 1 ", text)  # when it was through with something new
    old, is_well, note = int(first[1]) if first else 0, False, ""
    if finds:
        note = f"A FIND, see {' '.join(map(str, finds))}"
    elif is_interrupted:
        note = "INTERRUPTED"
    elif inputs == 0 or "INFO: exiting: 0 " not in text or "ERROR" in text:
        note = f"IT HAS FAILED, see {log}"
    else:
        is_well = True
        if old > seconds / 2:
            note = f"(but {old} s of that went into what was there already)"
    print(f"{target:12} {inputs:>10,} inputs, {reached} places reached  {note}".rstrip())
    return is_well


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("targets", nargs="*", metavar="TARGET", help="all of them if there is none")
    parser.add_argument(
        "--seconds", type=int, default=60, help="for each target, with what is there already"
    )
    parser.add_argument("--jobs", type=int, default=3, help="processes for each target")
    parser.add_argument("--input", type=pathlib.Path, help="run this file once more")
    wanted = parser.parse_args()
    targets = wanted.targets or TARGETS
    unknown = set(targets) - set(TARGETS)
    if unknown:
        parser.error(f"there is no target {' '.join(sorted(unknown))}")

    folder = build()
    if wanted.input:
        return try_again(folder, targets[0], wanted.input)
    # First comes what earlier runs have left. If one of them was interrupted, nobody has heard of
    # it, and the fuzzer does not try it again by itself.
    left = {target: files_of(target) for target in targets}
    finds = {
        target: {file for file in files if try_again(folder, target, file, capture_output=True)}
        for target, files in left.items()
    }
    began, is_interrupted = time.time(), False
    running = {target: fuzz(folder, target, wanted.seconds, wanted.jobs) for target in left}
    for process in running.values():
        try:
            process.wait()
        except KeyboardInterrupt:
            is_interrupted = True
            for each in running.values():
                each.terminate()
            process.wait()
    # The files decide what is a find. Neither the exit code nor the log is enough: what is there at
    # the beginning is tried without a word about an input that fails, and so are the last ones when
    # the time is over. The name of a file comes from its content, so only the time shows that it
    # was written now.
    for target in left:
        finds[target] |= {f for f in files_of(target) if f.stat().st_mtime >= began - 1}
    results = [report(t, sorted(finds[t]), wanted.seconds, is_interrupted) for t in left]
    over = [file for target in left for file in left[target] if file not in finds[target]]
    if over:
        print("Left from an earlier run, and no find any more:", *over)
    print("Nothing found" if all(results) else "NOT ALL IS WELL", f"({time.time() - began:.0f} s)")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
