#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Proves with CBMC what the C files in this folder claim about the firmware core.

    python3 firmware/core/proofs/prove.py [STEP ...]

Without a name it proves every step. A name is one such as cbor or cbor:put. Each
step runs three times: for computers with 64-bit and with 32-bit addresses, and once
more to show that the places marked with REACHED can be reached.

Six steps run at the same time, because some of them need many gigabytes of memory.
With --jobs it can be another number.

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
        ",memcmp.0:9,address_at.0:4,send_message.0:4,next_place.0:4,is_named_here.0:9",
        solver=solver,
    )


def is_the_end_of(items: str) -> tuple[str, ...]:
    """What is left of these items ends where all of them end."""
    first = f"__CPROVER_loop_entry({items}.data)"
    size = f"__CPROVER_loop_entry({items}.size)"
    return (
        f"__CPROVER_same_object({items}.data, {first})",
        f"{items}.size <= {size}",
        f"(unsigned long){items}.data + {items}.size == (unsigned long){first} + {size}",
    )


def about_a_handshake(name: str) -> Step:
    """One call in a handshake. The parts with a loop of their own are proved by themselves."""
    parts = ("read_data", "read_suites", "apply_keystream", "same")
    return Step(name, models=parts, solver="minisat2")


def about_an_exchange(name: str, more_turns: str = "", solver: str = "minisat2") -> Step:
    """One call of a node or of a Head, which has two places and two nodes."""
    of_coap = ("read_datagram", "find", "unknown_critical")
    return Step(
        name,
        models=(
            *("is_path", "write_datagram", "spread", "take_step", "address_at", "same_address"),
            *(f"nona_coap_{f}" for f in of_coap),
        ),
        other_turns="memcmp.0:33,model_same_address.0:24,send_request.0:7,send_request.1:4"
        ",take_result.0:5,find_key.0:5,receive_1.0:4,leave_out_copies.0:6,leave_out_copies.1:7"
        ",list_places.0:4,is_among.0:7,pass_turn.0:7,begin_turns.0:7,first_place.0:7"
        ",note_caller.0:4,send_call.0:4,head_holds.0:4,check_places.0:4,step_node_poll.0:4"
        ",check_whether_called.0:7,check_whether_called.1:4,check_whether_called.2:4"
        ",check_whether_called.3:4,check_pace.0:7,receive_at_head.0:4,receive_at_head.1:4"
        ",begin_head_with.2:4"
        ",check_in_vain.0:7,is_in_vain.0:7,led_nowhere.0:7,node_holds.0:7,step_node_stored.0:7"
        ",check_call.0:4,check_call.1:4,check_call.2:4" + more_turns,
        solver=solver,
    )


def about_a_node(name: str, solver: str = "cadical") -> Step:
    """One call of a node that is asked something, or that has something to report."""
    of_coap = ("find", "unknown_critical")
    return Step(
        name,
        models=(
            *("path_of", "number_in", "read_command", "finish_with", "give_descriptor", "time_since"),
            *(f"nona_coap_{f}" for f in of_coap),
        ),
        other_turns="is_new.0:9,demand_proof.0:9",
        solver=solver,
    )


def about_places(name: str, more_turns: str) -> Step:
    """A part of a node that looks at all six places at which its Head may be."""
    return Step(
        name,
        other_turns="leave_out_copies.0:6,leave_out_copies.1:7,list_places.0:4,is_among.0:7"
        ",pass_turn.0:7,begin_turns.0:7,first_place.0:7," + more_turns,
    )


# What takes an item apart in src/record.c. Each of these is proved by itself.
PARTS_OF_A_RECORD = ("next_bytes", "next_is_empty_map", "read_header")

# The loops that go through the 32 bytes of an ID.
OF_AN_ID = "memcmp.0:33,check_accepted.0:33"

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
        name="record",
        turns=4,
        steps=(
            Step("next_entry_is"),
            Step("next_coordinate"),
            Step("next_bytes"),
            Step("next_is_empty_map"),
            Step("read_header"),
            Step("cose_key_read", models=("next_entry_is", "next_coordinate")),
            Step("cose_key_check"),
            Step("cose_key_write"),
            Step("is_among", models=("memcmp",), loops=True),
            Step("cose_keys_are", models=("is_among", "nona_cose_key_read"), loops=True),
            Step(
                "cose_keys_check",
                models=("nona_cose_key_read", "nona_cose_key_check"),
                loops=True,
            ),
            Step("next_signature", models=PARTS_OF_A_RECORD),
            Step("read_parts", models=PARTS_OF_A_RECORD),
            Step(
                "record_read",
                models=("next_signature", "read_parts"),
                loops=True,
                other_turns="strlen.0:30,memcmp.0:30",
            ),
            Step("next_pair", models=("next_signature", "nona_cose_key_read")),
            Step(
                "record_verify",
                models=("next_pair", "verify_one"),
                other_turns="nona_record_verify.0:14,nona_record_verify.1:3",
            ),
            Step("verify_one"),
        ),
        loops={
            "is_among.0": Loop(
                always=(*is_the_end_of("items"), "!is_one_bad"),
                changes="items, other, is_one_bad, items_left",
                shrinks="items.size",
                names={"items": "items", "other": "1::other"},
            ),
            "nona_cose_keys_are.0": Loop(
                always=(*is_the_end_of("keys"), "!is_one_bad", "looked_until == keys.data"),
                changes="keys, item, key, is_one_bad, items_left, looked_until",
                shrinks="keys.size",
                names={"keys": "keys", "item": "1::item", "key": "1::key"},
            ),
            "nona_cose_keys_check.0": Loop(
                always=(
                    *is_the_end_of("keys"),
                    "(status != 0 || (!is_one_bad && checked_until == keys.data))",
                    "looked_until == keys.data",
                ),
                changes="keys, item, key, status, is_one_bad, items_left, looked_until, checked_until",
                shrinks="keys.size",
                names={
                    "keys": "keys",
                    "status": "1::status",
                    "item": "1::item",
                    "key": "1::key",
                },
            ),
            "nona_record_read.0": Loop(
                always=is_the_end_of("signatures"),
                changes="signatures, signature, items_left",
                shrinks="signatures.size",
                names={"signatures": "1::signatures", "signature": "1::signature"},
            ),
        },
    ),
    Proof(
        name="credential",
        turns=4,
        steps=(
            Step("next_entry"),
            Step("next_number", models=("next_entry",)),
            Step("next_id", models=("next_entry",)),
            Step("next_map", models=("next_entry",)),
            Step("is_tag", other_turns="is_tag.0:33"),
            Step("next_tag"),
            Step(
                "are_tags",
                models=("nona_credential_next_tag", "is_tag"),
                other_turns="are_tags.0:10",
            ),
            Step("are_other_keys", models=("memcmp",), loops=True),
            Step("read_head", models=("next_number", "next_entry", "are_other_keys")),
            Step(
                "read_claims",
                models=(
                    *("next_entry", "next_number", "next_id", "next_map"),
                    *("are_tags", "read_head"),
                ),
            ),
            Step("check_head", models=("read_claims",), other_turns=OF_AN_ID),
            Step("check_admitted", models=("read_claims",), other_turns=OF_AN_ID),
            Step("both", models=("check",)),
            Step("id_of_key", other_turns=OF_AN_ID),
            Step("root_read", other_turns=OF_AN_ID),
            Step("session_credential", other_turns="nona_session_credential.0:33"),
        ),
        loops={
            "are_other_keys.0": Loop(
                always=(*is_the_end_of("keys"), "!is_one_the_same"),
                changes="keys, item, is_one_the_same, items_left",
                shrinks="keys.size",
                names={"keys": "keys", "item": "1::item"},
            ),
        },
    ),
    Proof(
        name="descriptor",
        turns=5,
        steps=(
            Step("is_data"),
            Step("look_at"),
            Step("is_capability"),
            Step("is_table", models=("is_capability",)),
            Step("is_right_table", models=("is_capability",)),
            Step("put_capability"),
            Step("write", models=("is_table", "put_capability")),
        ),
    ),
    Proof(
        name="node",
        sources=("src/coap.c", "src/reason.c", "src/block.c"),
        turns=5,
        steps=(
            Step("start", other_turns="nona_crypto_digest.0:33"),
            about_a_node("serve_get", solver="minisat2"),
            about_a_node("serve_command"),
            about_a_node("poll", solver="minisat2"),
            about_a_node("report"),
            about_a_node("happened"),
            about_a_node("report_at"),
            about_a_node("unfollow"),
            Step("is_allowed"),
            Step("time_since"),
            Step("read_command", other_turns="count_items.0:6"),
            Step("finish_with"),
            Step("path_of", models=("nona_coap_next",), loops=True),
            Step("number_in"),
            Step("shortest"),
            about_a_node("proof"),
            Step(
                "give_descriptor",
                models=("nona_coap_find", "nona_block_read", "nona_block_cut"),
                other_turns="nona_block_write.0:8",
            ),
        ),
        loops={
            "path_of.0": Loop(
                always=(
                    "path.count == (found.count < 3 ? found.count : 3)",
                    "(found.count < 1 || (path.segments[0].data == found.segments[0].data"
                    " && path.segments[0].size == found.segments[0].size))",
                    "(found.count < 2 || (path.segments[1].data == found.segments[1].data"
                    " && path.segments[1].size == found.segments[1].size))",
                    *is_the_end_of("options.left"),
                ),
                changes="options, option, path, found",
                shrinks="options.left.size",
                names={"options": "options", "option": "1::option", "path": "1::path"},
            ),
        },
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
            Step("wear"),
        ),
    ),
    Proof(
        name="edhoc",
        turns=10,
        steps=(
            about_a_handshake("begin"),
            about_a_handshake("receive_1"),
            about_a_handshake("answer_1"),
            about_a_handshake("receive_2"),
            about_a_handshake("answer_2"),
            about_a_handshake("receive_3"),
            about_a_handshake("accept_3"),
            about_a_handshake("answer_3"),
            about_a_handshake("receive_4"),
            about_a_handshake("export"),
            about_a_handshake("stop"),
            about_a_handshake("put_short"),
            Step("read_data", loops=True),
            Step("read_suites", loops=True),
            Step("apply_keystream", other_turns="apply_keystream.0:129"),
        ),
        loops={
            "read_data.0": Loop(
                always=is_the_end_of("items"),
                changes="items, item, may_have_value, *is_critical",
                shrinks="items.size",
                names={
                    "items": "items",
                    "is_critical": "is_critical",
                    "item": "1::item",
                    "may_have_value": "1::may_have_value",
                },
            ),
            "read_suites.0": Loop(
                always=(
                    *is_the_end_of("list"),
                    "count <= __CPROVER_loop_entry(list.size)",
                    "count + list.size <= __CPROVER_loop_entry(list.size)",
                ),
                changes="list, item, suite, count, is_before, is_last",
                shrinks="list.size",
                names={
                    "item": "item",
                    "suite": "1::suite",
                    "list": "1::list",
                    "count": "1::count",
                    "is_before": "1::is_before",
                    "is_last": "1::is_last",
                },
            ),
        },
    ),
    Proof(
        name="handshake",
        sources=("src/coap.c",),
        turns=3,
        steps=(
            about_an_exchange("node_start"),
            about_an_exchange("node_stop"),
            about_an_exchange("node_set_address"),
            about_an_exchange("node_asked"),
            about_an_exchange("node_begin"),
            about_an_exchange("node_receive_request", solver="cadical"),
            about_an_exchange("node_receive_answer", solver="cadical"),
            about_an_exchange("node_stored"),
            about_an_exchange("node_poll"),
            about_an_exchange("head_start"),
            about_an_exchange("head_stop"),
            about_an_exchange("head_add"),
            about_an_exchange("head_remove"),
            about_an_exchange("head_set_address"),
            about_an_exchange("head_look_at", solver="cadical"),
            about_an_exchange("hear_of_lost_session"),
            about_an_exchange("head_receive_1", solver="cadical"),
            about_an_exchange("head_receive_3"),
            about_an_exchange("head_refuse_3"),
            about_an_exchange(
                "choose_place",
                ",choose_place.0:5" + "".join(f",step_choose_place.{i}:5" for i in range(4)),
            ),
            about_an_exchange("find_key", ",step_find_key.0:5"),
            about_an_exchange("is_taken"),
            about_an_exchange("head_stored"),
            about_an_exchange("head_poll"),
            Step("write_datagram", models=("nona_coap_finish",), other_turns="strlen.0:12"),
            Step("spread"),
            about_places("address_at", "step_address_at.0:7"),
            about_places("send_request", "send_request.0:8,send_request.1:4,next_place.0:7"),
            about_places("leave_out_copies", "step_leave_out_copies.0:7,step_leave_out_copies.1:7"),
            about_places(
                "turns",
                "step_turns.0:7,step_turns.1:7,step_turns.2:7,step_turns.3:7,place_behind.0:7",
            ),
            about_places("first_place", "step_first_place.0:7,step_first_place.1:7"),
            Step("is_path", models=("nona_coap_next", "strlen", "memcmp"), loops=True),
        ),
        loops={
            "is_path.0": Loop(
                always=(*is_the_end_of("options.left"), "segments <= 2"),
                changes="options, option, segments",
                shrinks="options.left.size",
                names={
                    "options": "options",
                    "option": "1::option",
                    "segments": "1::segments",
                },
            ),
        },
    ),
    Proof(
        name="purposes",
        sources=("src/cbor.c",),
        turns=10,
        steps=(
            Step("labels"),
            Step("write_info", models=("nona_cbor_finish_sequence",)),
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
            about_a_peer("came_from"),
            about_a_peer("ask"),
            about_a_peer("give_up"),
            about_a_peer("answer"),
            about_a_peer("tell"),
            about_a_peer("forget"),
            about_a_peer("silence_after", solver="cadical"),
            about_a_peer("receive"),
            about_a_peer("is_for"),
            about_a_peer("get_health"),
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
        "--jobs", type=int, default=min(6, os.cpu_count() or 1), help="how many at the same time"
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
