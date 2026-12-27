#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Proves with Kani what the files named proofs.rs claim about the crates.

    python3 crates/prove.py [PROOF ...]

Without a name it proves everything. A name can also be a part of one, such as
context::proofs or a_request_arrives. Six proofs run at the same time, or as many
as --jobs says.

Exits with 0 only if every claim holds and everything marked with kani::cover! can
happen, so that no claim is true only because nothing happens.
"""

import argparse
import json
import os
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
CRATES = (
    "nona-capability", "nona-cbor", "nona-coap", "nona-credential", "nona-crypto", "nona-edhoc",
    "nona-handshake", "nona-oscore", "nona-peer",
)  # fmt: skip
TESTED_WITH = "0.69.0"


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("proofs", nargs="*", metavar="PROOF")
    parser.add_argument(
        "--jobs", type=int, default=min(6, os.cpu_count() or 1), help="how many at the same time"
    )
    wanted = parser.parse_args()

    with tempfile.TemporaryDirectory() as folder:
        report = pathlib.Path(folder) / "report.json"
        command = ["cargo", "kani", "--output-format", "terse", "--jobs", str(wanted.jobs)]
        command += ["-Z", "export-json", "--export-json", str(report)]
        command += [part for crate in CRATES for part in ("-p", crate)]
        command += [part for name in wanted.proofs for part in ("--harness", name)]
        done = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=False)
        if not report.exists():
            print((done.stderr + done.stdout).strip()[-4000:])
            return 1
        answer = json.loads(report.read_text())

    version = answer["tools"]["kani"]
    print(f"Kani {version}" + ("" if version == TESTED_WITH else f", tested with {TESTED_WITH}"))
    unknown = answer["harness_selection"]["unmatched_filters"]
    if unknown:
        print("There is no such proof:", *unknown)
        return 1
    all_well = done.returncode == 0 and bool(answer["harnesses"])
    answer["harnesses"].sort(key=lambda proof: (proof["crate_name"], proof["name"]))
    for proof in answer["harnesses"]:
        checks, covers = proof["checks"], proof["covers"]
        hold = checks["success"] + len(checks["unreachable"])
        reached = len(covers["satisfied"])
        well = proof["outcome"].get("verdict") == "SUCCESS" and reached == covers["total"]
        all_well = all_well and well
        name = f"{proof['crate_name']}: {proof['name'].replace('proofs::', '')}"
        print(
            f"{name:46} {hold} of {checks['total']}, {reached} of {covers['total']} reached,",
            f"{proof['resources']['verification_time_s']:.1f} s" + ("" if well else "  NOT PROVED"),
        )
        for claim in proof["failed_properties"]:
            print(f"    {claim['description']} ({claim['file']}:{claim['line']})")
    print("Every claim holds" if all_well else "NOT PROVED", f"({answer['wall_time_s']:.0f} s)")
    return 0 if all_well else 1


if __name__ == "__main__":
    sys.exit(main())
