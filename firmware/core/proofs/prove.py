#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Proves with CBMC what the C files in this folder claim about the firmware core.

    python3 firmware/core/proofs/prove.py [STEP ...]

Without a name it proves every step. A name is one such as cbor or cbor:put. Each
step runs three times: for computers with 64-bit and with 32-bit addresses, and once
more to show that the places marked with REACHED can be reached.

Exits with 0 only if every claim holds and every such place is reached, so that no
claim is true only because nothing happens.
"""

import argparse
import dataclasses
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

CORE = pathlib.Path(__file__).resolve().parent.parent
TESTED_WITH = "6.11.0"
MOST_SECONDS = 1800


@dataclasses.dataclass(frozen=True)
class Loop:
    """What makes it needless to count the turns of a loop. CBMC proves all of it."""

    always: tuple[str, ...]  # true whenever a turn begins, and at the end
    changes: str  # nothing else is changed
    shrinks: str  # gets smaller with every turn, so that the loop ends
    names: dict[str, str]  # what CBMC calls the variables


@dataclasses.dataclass(frozen=True)
class Step:
    name: str
    models: tuple[str, ...] = ()  # functions replaced by what they promise
    loops: bool = False  # whether it needs the loops described below ...
    written_out: tuple[str, ...] = ()  # ... and these are written out before that
    other_turns: str = ""  # for loops that end sooner here, or later
    solver: str = "cadical"


@dataclasses.dataclass(frozen=True, eq=False)
class Proof:
    name: str  # that of its file
    steps: tuple[Step, ...]
    sources: tuple[str, ...] = ()
    turns: int = 1  # the most turns of any loop that is counted. CBMC proves that, too
    loops: dict[str, Loop] = dataclasses.field(default_factory=dict)


def each_level(condition: str) -> str:
    """The condition for every array and map that is open in a check of CBOR."""
    return " && ".join(
        f"({level} >= walk.depth || ({condition.replace('LEVEL', f'walk.levels[{level}]')}))"
        for level in range(16)
    )


# Where a list of options begins, and its size, when the search in it begins.
FIRST = "__CPROVER_loop_entry(options.left.data)"
SIZE = "__CPROVER_loop_entry(options.left.size)"


def about_a_peer(name: str, solver: str = "minisat2", as_it_is: str = "") -> Step:
    """One call in a conversation. All its loops but these look at two places."""
    own = ("same_address", "same_token", "has_tag", "copy_with_echo", "send_message")
    others = ("read", "read_datagram", "find")
    return Step(
        name,
        models=(
            *(f for f in own if f != as_it_is),
            *(f"nona_coap_{f}" for f in others),
        ),
        other_turns="model_same_address.0:24,model_same_token.0:9,token_of.0:9,token_of.1:9"
        ",silence_after.0:5,step_silence_after.0:5,asks_to_stop.0:4,is_id_and_number.0:9"
        ",memcmp.0:9,address_at.0:4,send_message.0:4,next_place.0:4",
        solver=solver,
    )


PROOFS = (
    Proof(
        name="cbor",
        turns=17,
        steps=(
            Step("read_head"),
            Step("is_utf8", loops=True),
            Step("check_next", models=("read_head", "is_utf8"), solver="minisat2"),
            Step(
                "check_one",
                models=("check_next",),
                loops=True,
                written_out=("model_check_next.0",),
            ),
            Step("read_item", models=("check_one",)),
            Step("read_sequence", models=("check_one",), loops=True),
            Step("next", models=("check_one",)),
            Step("get"),
            Step("get_content"),
            Step("put"),
            Step("finish", models=("check_one",)),
            Step("finish_sequence", models=("check_one",), loops=True),
            Step("there_and_back", models=("is_utf8",), other_turns="check_one.0:2,check_next.0:1"),
        ),
        loops={
            "is_utf8.0": Loop(
                always=("at <= size", "at >= __CPROVER_loop_entry(at)", "more <= 3"),
                changes="at, more, low, high",
                shrinks="more",
                names={
                    "size": "size",
                    "at": "1::at",
                    "more": "1::1::more",
                    "low": "1::1::low",
                    "high": "1::1::high",
                },
            ),
            "is_utf8.1": Loop(
                always=("at <= size",),
                changes="at",
                shrinks="size - at",
                names={"size": "size", "at": "1::at"},
            ),
            "check_one.0": Loop(
                always=(
                    "walk.at <= size",
                    "walk.depth <= 16",
                    "(walk.depth == 0 || walk.levels[walk.depth - 1].left > 0)",
                    each_level("LEVEL.key <= LEVEL.key_end && LEVEL.key_end <= size"),
                ),
                changes="walk",
                shrinks="size - walk.at",
                names={"size": "size", "walk": "1::walk"},
            ),
            "nona_cbor_read_sequence.0": Loop(
                always=("at <= size",),
                changes="at",
                shrinks="size - at",
                names={"size": "size", "at": "1::1::at"},
            ),
        },
    ),
    Proof(
        name="coap",
        sources=("src/coap.c",),
        turns=9,
        steps=(
            Step("read", loops=True),
            Step("read_options", loops=True),
            Step("next"),
            Step("find", loops=True),
            Step("begin"),
            Step("put_option"),
            Step("put_payload"),
            Step("put_payload_space"),
            Step("finish", loops=True),
            Step("there_and_back"),
            Step("read_datagram", loops=True),
            Step("put_header"),
            Step("write_empty"),
            Step("unknown_critical", loops=True, written_out=("is_among.0",)),
        ),
        loops={
            "read_rest.0": Loop(
                always=("at >= start", "at <= encoded.size"),
                changes="at, option",
                shrinks="encoded.size - at",
                names={
                    "encoded": "encoded",
                    "start": "start",
                    "at": "1::at",
                    "option": "1::option",
                },
            ),
            "nona_coap_read_options.0": Loop(
                always=("at <= encoded.size",),
                changes="at, option",
                shrinks="encoded.size - at",
                names={"encoded": "encoded", "at": "1::at", "option": "1::option"},
            ),
            "nona_coap_find.0": Loop(
                always=(
                    # What is left is the end of the whole list.
                    f"__CPROVER_same_object(options.left.data, {FIRST})",
                    f"options.left.size <= {SIZE}",
                    "(unsigned long)options.left.data + options.left.size"
                    f" == (unsigned long){FIRST} + {SIZE}",
                    # Every option takes at least one byte.
                    f"found <= {SIZE}",
                    f"found + options.left.size <= {SIZE}",
                    # The value is one that has been passed, or nothing has been found.
                    "(found > 0 || value->data == __CPROVER_loop_entry(value->data))",
                    f"(found == 0 || (__CPROVER_same_object(value->data, {FIRST})"
                    f" && value->size <= {SIZE}"
                    f" && (unsigned long)value->data >= (unsigned long){FIRST}"
                    " && (unsigned long)value->data + value->size"
                    " <= (unsigned long)options.left.data))",
                ),
                changes="options, option, found, *value",
                shrinks="options.left.size",
                names={
                    "options": "options",
                    "value": "value",
                    "found": "1::found",
                    "option": "1::option",
                },
            ),
            "nona_coap_unknown_critical.0": Loop(
                always=(
                    f"__CPROVER_same_object(options.left.data, {FIRST})",
                    f"options.left.size <= {SIZE}",
                    "(unsigned long)options.left.data + options.left.size"
                    f" == (unsigned long){FIRST} + {SIZE}",
                ),
                changes="options, option",
                shrinks="options.left.size",
                names={"options": "options", "option": "1::option"},
            ),
        },
    ),
    Proof(
        name="block",
        sources=("src/block.c",),
        turns=9,
        steps=(
            Step("read"),
            Step("there_and_back"),
            Step("cut"),
            Step("after"),
            Step("body"),
            Step("whole_body"),
            Step("answer"),
        ),
    ),
    Proof(
        name="replay",
        sources=("src/oscore.c", "src/crypto.c"),
        turns=34,
        steps=(
            Step("verify_request"),
            Step("is_stated_in"),
            Step("verify_response"),
            Step("protect_request"),
            Step("protect_response"),
            Step("challenge"),
            Step("first_start"),
            Step("restart"),
            Step("other_node"),
            Step("reserve"),
            Step("write"),
            Step("stored"),
            Step("has_numbers"),
        ),
    ),
    Proof(
        name="peer",
        sources=("src/coap.c",),
        turns=3,
        steps=(
            about_a_peer("start"),
            about_a_peer("stop"),
            about_a_peer("replace_key"),
            about_a_peer("stored"),
            about_a_peer("set_address"),
            about_a_peer("ask"),
            about_a_peer("give_up"),
            about_a_peer("answer"),
            about_a_peer("tell"),
            about_a_peer("forget"),
            about_a_peer("silence_after", solver="cadical"),
            about_a_peer("receive"),
            about_a_peer("is_for"),
            about_a_peer("receive_empty"),
            about_a_peer("receive_request"),
            about_a_peer("receive_copy"),
            about_a_peer("receive_answer"),
            about_a_peer("send_message", as_it_is="send_message"),
            about_a_peer("poll_asked"),
            about_a_peer("poll_not_asked"),
            Step(
                "copy_with_echo",
                models=tuple(
                    f"nona_coap_{f}" for f in ("next", "begin", "put_option", "put_payload", "finish")
                ),
                loops=True,
            ),
            Step("same_address", other_turns="memcmp.0:24,model_same_address.0:24"),
            Step("same_token", other_turns="memcmp.0:9,model_same_token.0:9,step_same_token.0:9"),
            Step("has_tag", other_turns="memcmp.0:9,step_has_tag.0:9"),
        ),
        loops={
            "copy_with_echo.0": Loop(
                always=(
                    "(is_there ? written.echoes == 1 : written.echoes == 0)",
                    "written.others == options_read",
                    "written.number <= request.options.number",
                    "(is_there || written.number <= 252)",
                    "written.is_begun && !written.has_payload && !written.is_finished",
                ),
                changes="request.options, option, is_there, options_read, written",
                shrinks="request.options.left.size",
                names={
                    "request": "request",
                    "option": "1::option",
                    "is_there": "1::is_there",
                },
            ),
        },
    ),
)


class Broken(Exception):
    """A tool has failed, or the proof does not fit the code any more."""


def run(*command: object) -> str:
    done = subprocess.run(
        [str(part) for part in command],
        cwd=CORE,
        capture_output=True,
        text=True,
        timeout=MOST_SECONDS,
        check=False,
    )
    if done.returncode not in (0, 10):  # 10: CBMC has refuted a claim
        words = (done.stderr + done.stdout).strip()[-2000:]
        raise Broken(f"{command[0]} ended with {done.returncode}:\n{words}")
    return done.stdout


def describe_loops(proof: Proof) -> str:
    functions: dict[str, list[dict[str, str]]] = {}
    for place, loop in proof.loops.items():
        function, number = place.split(".")
        functions.setdefault(function, []).append(
            {
                "loop_id": number,
                "invariants": " && ".join(loop.always),
                "assigns": loop.changes,
                "decreases": loop.shrinks,
                "symbol_map": ";".join(
                    f"{short},{function}::{long}" for short, long in loop.names.items()
                ),
            }
        )
    return json.dumps(
        {"functions": [{name: loops} for name, loops in functions.items()], "output": "OUTPUT"}
    )


@dataclasses.dataclass
class Result:
    claims: int
    wrong: list[str]
    seconds: float


def prove(proof: Proof, step: Step, bits: int, find_the_way: bool, folder: pathlib.Path) -> Result:
    began = time.monotonic()
    name = f"{proof.name}-{step.name}-{bits}{'-way' if find_the_way else ''}"
    program = folder / f"{name}.goto"
    entry = f"step_{step.name}"
    run(
        "goto-cc", "-std=c11", f"-m{bits}", *(["-DFIND_THE_WAY"] if find_the_way else []),
        "-Iinclude", "--function", entry, "-o", program, f"proofs/{proof.name}.c", *proof.sources,
    )  # fmt: skip
    if step.models:
        replaced = [part for f in step.models for part in ("--replace-calls", f"{f}:model_{f}")]
        run("goto-instrument", *replaced, program, program)
    if step.written_out:
        turns = ",".join(f"{loop}:{proof.turns}" for loop in step.written_out)
        run("goto-instrument", "--unwindset", turns, "--unwinding-assertions", program, program)
    if step.loops:
        described = folder / f"{name}.json"
        described.write_text(describe_loops(proof))
        run("goto-instrument", "--dfcc", entry, "--apply-loop-contracts",
            "--loop-contracts-file", described, program, program)  # fmt: skip
    run("goto-instrument", "--drop-unused-functions", program, program)
    checks = (
        ["--no-standard-checks"]
        if find_the_way
        else ["--unsigned-overflow-check", "--pointer-overflow-check", "--conversion-check"]
    )
    answer = json.loads(
        run(
            "cbmc", program, "--json-ui", "--unwind", proof.turns, "--unwinding-assertions",
            *(["--unwindset", step.other_turns] if step.other_turns else []),
            "--object-bits", 10, "--slice-formula", "--sat-solver", step.solver, *checks,
        )  # fmt: skip
    )
    claims = next((part["result"] for part in answer if "result" in part), [])
    if find_the_way:
        claims = [claim for claim in claims if claim["description"].startswith("reached: ")]
    if not claims:
        raise Broken(f"{name} claims nothing")
    wanted = "FAILURE" if find_the_way else "SUCCESS"
    wrong = [describe(claim) for claim in claims if claim["status"] != wanted]
    return Result(len(claims), wrong, time.monotonic() - began)


def describe(claim: dict) -> str:
    place = claim.get("sourceLocation", {})
    return f"{claim['description']} ({place.get('file', '')}:{place.get('line', '')})"


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("steps", nargs="*", metavar="STEP")
    parser.add_argument(
        "--jobs", type=int, default=os.cpu_count(), help="how many at the same time"
    )
    wanted = parser.parse_args()

    version = run("cbmc", "--version").split()[0]
    print(f"CBMC {version}" + ("" if version == TESTED_WITH else f", tested with {TESTED_WITH}"))
    names = {
        (proof, step): (proof.name, f"{proof.name}:{step.name}")
        for proof in PROOFS
        for step in proof.steps
    }
    unknown = set(wanted.steps) - {name for both in names.values() for name in both}
    if unknown:
        print("There is no such step:", *sorted(unknown))
        return 1
    chosen = [
        key for key, both in names.items() if not wanted.steps or set(both) & set(wanted.steps)
    ]

    began, all_well = time.monotonic(), True
    with tempfile.TemporaryDirectory() as folder, ThreadPoolExecutor(wanted.jobs) as pool:
        kinds = {"64-bit": (64, False), "32-bit": (32, False), "reached": (64, True)}
        runs = {
            key: [pool.submit(prove, *key, *kind, pathlib.Path(folder)) for kind in kinds.values()]
            for key in chosen
        }
        for (proof, step), parts in runs.items():
            words, wrong = [], []
            for kind, part in zip(kinds, parts):
                try:
                    result = part.result()
                except (Broken, subprocess.TimeoutExpired) as error:
                    words.append(f"{kind}: no result")
                    wrong.append(f"{kind}: {error}")
                    continue
                well = result.claims - len(result.wrong)
                words.append(f"{kind}: {well} of {result.claims} in {result.seconds:.1f} s")
                wrong += [f"{kind}: {line}" for line in result.wrong]
            print(f"{proof.name + ':' + step.name:26}", ", ".join(words), flush=True)
            for line in wrong:
                print("    " + line.replace("\n", "\n    "))
            all_well = all_well and not wrong
    print("Every claim holds" if all_well else "NOT PROVED", f"({time.monotonic() - began:.0f} s)")
    return 0 if all_well else 1


if __name__ == "__main__":
    sys.exit(main())
