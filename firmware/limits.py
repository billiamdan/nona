#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Holds Nona's own C code for the ESP32-S3 against limits for flash, memory and stack.

    cmake -S firmware/core -B build/firmware-core
    python3 firmware/limits.py

The first line fetches the headers of the borrowed library, if they are not there yet. The second
one compiles the core, the port to that library and the program around the core with the compiler
of the chip, and links all of it but the part of a Head. Then it looks at this:

    flash             code and constants
    static memory     what this code keeps for itself
    memory of a node  what the program of a board hands to it, one nona_extension
    stack             the deepest chain of calls. The compiler writes down how much each function
                      takes and whom it calls
    calls to outside  each of them has to be on a list, and malloc is not on it

It is also an error if nobody can say how deep the stack will get: if a function takes more while it
runs, if it can call itself, or if there is a call through a pointer and it does not say below where
that leads.

This is only about Nona's own code, and only about files that end in .c. What the borrowed library,
the C library, the platform and the functions of a board need comes on top, memory from the heap as
well. ADR-0043 proposes limits for this code and the borrowed cryptography together. What is
measured on the chip is compared with those, and not here.

Exits with 0 only if everything is within its limit. If somebody needs more, they raise the limit
in the same commit and say why in its message.
"""

import collections
import os
import pathlib
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

ROOT = pathlib.Path(__file__).resolve().parents[1]

# In bytes: what it was on 29 December 2026, and about a tenth more.
LIMITS = {
    "flash": 50_000,  # 45,337
    "static memory": 0,  # none
    "memory of a node": 14_000,  # 12,856, for 16 capabilities and a descriptor of 1,024 bytes
    # 2,480. The faults that ci.yml plants take 3,136. That has to stay more than this limit.
    "stack": 2_700,
}

# The compiler of ESP-IDF v6.1.1, in the place where its installer puts it. With another one the
# numbers are others. CI fetches the same one (.github/workflows/ci.yml).
COMPILER = "esp-15.2.0_20251204"
TOOLS = pathlib.Path(os.environ.get("IDF_TOOLS_PATH") or pathlib.Path.home() / ".espressif")
TOOL = f"{TOOLS}/tools/xtensa-esp-elf/{COMPILER}/xtensa-esp-elf/bin/xtensa-esp32s3-elf-"

# How ESP-IDF calls it for this chip if everything is compiled for size (ADR-0043, point 4), with
# the warnings of firmware/core/CMakeLists.txt.
SETTINGS = """
    -std=c11 -Os -freorder-blocks -mno-target-align -mlongcalls -ffunction-sections -fdata-sections
    -fno-builtin-memcpy -fno-builtin-memset -fno-builtin-bzero -fstrict-volatile-bitfields
    -fno-jump-tables -fno-tree-switch-conversion -fzero-init-padding-bits=all -fno-malloc-dce
    -Wall -Wextra -Wpedantic -Wconversion -Wimplicit-fallthrough -Werror
    -DESP_PLATFORM -Ifirmware/core/include -Ifirmware/extension/include
""".split()

# Every C file below firmware/ belongs to a node, also one in a new folder. Only these do not: the
# tests and proofs, the program that measures, and what a build or an editor has left behind.
NOT_A_NODE = re.compile(
    r"firmware/(core/proofs|core/tests|measure)/.*|.*/(\w*judge|test_\w+)\.c"
    r"|.*/(build|managed_components|\.[^/]*)(/.*)?"
)
# These need a platform, so they cannot be compiled here. NOBODY COUNTS WHAT STANDS IN THEM.
PLATFORMS = re.compile(r"firmware/(boards|ports/posix)/.*")
PORT = "firmware/ports/psa/"

# Whatever the others show is counted, because a platform or a board can use it. Only the part of a
# Head is not. In C there is one for the tests alone.
ONLY_A_HEAD = re.compile(
    r"nona_head_handshakes_\w+|nona_crypto_encapsulate"
    r"|nona_edhoc_(receive_1|answer_1|receive_3|accept_3|answer_3|name_in)"
)

# What this code may call outside of itself: four functions of the C library, and three that the
# compiler adds for numbers of 64 bits. NOTHING THAT TAKES MEMORY FROM THE HEAP BELONGS HERE.
OUTSIDE = {"memcmp", "memcpy", "memset", "strlen", "__lshrdi3", "__udivdi3", "__umoddi3"}
# And of the borrowed library, but only the port. What happens in there is not seen here.
BORROWED = {
    "mbedtls_pk_free", "mbedtls_pk_get_psa_attributes", "mbedtls_pk_import_into_psa",
    "mbedtls_pk_init", "mbedtls_pk_parse_public_key", "mbedtls_platform_zeroize",
    "psa_aead_decrypt", "psa_aead_encrypt", "psa_crypto_init", "psa_destroy_key",
    "psa_export_public_key", "psa_hash_abort", "psa_hash_finish", "psa_hash_setup",
    "psa_hash_update", "psa_import_key", "psa_key_agreement", "psa_key_derivation_abort",
    "psa_key_derivation_input_bytes", "psa_key_derivation_input_key",
    "psa_key_derivation_output_bytes", "psa_key_derivation_output_key",
    "psa_key_derivation_setup", "psa_verify_hash",
}  # fmt: skip
# The pointers that lead to the platform (nona_surroundings) and to the board (nona_board).
POINTERS = {"now", "random", "send", "store", "load", "erase", "read", "write", "invoke"}
# Those that lead to functions of this code: the file that calls and the name of the pointer, and
# all functions behind it. A function that only its own file sees has the name of that file in
# front. If the same pointer leads outside in another file, set() says so there. If a library calls
# a function, this program does not see the call. Then any file and name will do, but no name that
# stands in POINTERS.
POINTERS_TO_OWN = {
    ("firmware/core/src/oscore.c", "passes"): {
        "firmware/core/src/oscore.c:may_be_inside",
        "firmware/core/src/oscore.c:may_be_outside",
    },
}


def files(ending, wanted):
    """The files below firmware/ with this ending of which wanted is true."""
    found = ROOT.glob(f"firmware/**/*{ending}")
    paths = sorted(path.relative_to(ROOT).as_posix() for path in found)
    return [path for path in paths if not NOT_A_NODE.fullmatch(path) and wanted(path)]


def run(tool, *words, **more):
    command = [TOOL + tool, *map(str, words)]
    done = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=False, **more)
    if done.returncode != 0:
        sys.exit(f"{tool} has failed:\n{(done.stdout + done.stderr).strip()}")
    return done.stdout


def compile_all(folder):
    """Compiles every file. Beside what comes of it lie the assembly (.s) and the calls (.ci)."""
    if not pathlib.Path(TOOL + "gcc").exists():
        place = TOOL.replace(str(pathlib.Path.home()), "~")
        sys.exit(f"There is no {place}gcc. It comes with ESP-IDF v6.1.1")
    cache = ROOT / "build/firmware-core/CMakeCache.txt"
    library = cache.exists() and re.search(
        r"^TF-PSA-Crypto_SOURCE_DIR:STATIC=(.+)$", cache.read_text(), re.M
    )
    if not library:
        sys.exit("Before this, run: cmake -S firmware/core -B build/firmware-core")
    headers = [
        "-isystem", f"{library[1]}/include",
        "-isystem", f"{library[1]}/drivers/builtin/include",
        f'-DTF_PSA_CRYPTO_CONFIG_FILE="{ROOT}/firmware/ports/psa/crypto_config.h"',
    ]  # fmt: skip

    def compile_one(source):
        assembly = folder / (source.replace("/", "-")[: -len(".c")] + ".s")
        more = headers if source.startswith(PORT) else []
        run("gcc", *SETTINGS, *more, "-fcallgraph-info=su", "-S", source, "-o", assembly)
        run("gcc", *SETTINGS, "-c", assembly, "-o", assembly.with_suffix(".o"))
        return assembly.with_suffix(".o")

    sources = files(".c", lambda path: not PLATFORMS.fullmatch(path))
    with ThreadPoolExecutor() as pool:
        return dict(zip(sources, pool.map(compile_one, sources)))


def symbols(file, *which):
    """The names in a compiled file, each with the letter that nm has for its kind."""
    lines = run("nm", "--format=posix", *which, file).splitlines()
    return [tuple(line.split()[:2]) for line in lines]


def sizes(file):
    """How many bytes something takes in the flash, and in static memory."""
    code, values, zeros = map(int, run("size", file).splitlines()[1].split()[:3])
    return code + values, values + zeros


def read_frames(made, wrong):
    """How much stack each function takes. The compiler has written that beside each file."""
    frames = {}
    for source, file in made.items():
        text = file.with_suffix(".ci").read_text()
        # Of two functions that do the same, the compiler can make one, with a second name.
        second = r'^node: \{ title: "([^"]+)" label: "[^"]*" shape : triangle \}$'
        here = dict.fromkeys(re.findall(second, text, re.M), 0)
        for name, size, kind in re.findall(
            r'^node: \{ title: "([^"]+)" label: "[^"]*\\n(\d+) bytes \(([^)]*)\)" \}$', text, re.M
        ):
            here[name] = int(size)
            if kind != "static":
                wrong.append(f"{name} takes more stack while it runs")
        known = {name.split(":")[-1] for name in here}
        for name, kind in symbols(file):
            if kind in "TtW" and name not in known:
                wrong.append(f"Nobody knows how much stack {name} in {source} takes")
                here[name] = 0
        frames |= here
    return frames


def pointer_at(place):
    """The file and the name of the pointer in a call, such as now in node->around.now(...)."""
    file, row, column = place.rsplit(":", 2)
    lines = (ROOT / file).read_bytes().split(b"\n") if (ROOT / file).is_file() else []
    text = b"\n".join(lines[int(row) - 1 :])[int(column) - 1 :]  # the compiler counts bytes
    name = re.match(r"[(*]*[\w.>\[\]\s-]*?(\w+)\)*\(", text.decode("utf-8", "replace"))
    return file, name and name[1]


def read_calls(made, wrong):
    """Who calls whom, as the compiler has written it beside each file."""
    calls, pointers = collections.defaultdict(set), set()
    for file in made.values():
        for caller, called, place in re.findall(
            r'^edge: \{ sourcename: "([^"]+)" targetname: "([^"]+)"(?: label: "([^"]+)")? \}$',
            file.with_suffix(".ci").read_text(), re.M,
        ):  # fmt: skip
            if called != "__indirect_call":
                calls[caller].add(called)
            elif place:  # it is a call through a pointer
                pointer = pointer_at(place)
                pointers.add(pointer)
                calls[caller].update(POINTERS_TO_OWN.get(pointer, ()))
                if pointer[1] is None:
                    wrong.append(
                        f"{place} calls through a pointer, and its name cannot be read there. "
                        "Write it as in node->around.now(...)"
                    )
                elif pointer not in POINTERS_TO_OWN and pointer[1] not in POINTERS:
                    wrong.append(
                        f"{place} calls {pointer[1]} through a pointer. Say in POINTERS or in "
                        "POINTERS_TO_OWN where that leads"
                    )
            # Without a place it is a call to the C library that the compiler has added, to copy a
            # structure for example. The name is in the table of the file, as an undefined one.
    for file, name in set(POINTERS_TO_OWN) - pointers:
        if name in POINTERS:
            wrong.append(f"{file} does not call {name}, and POINTERS_TO_OWN says so")
    # A pointer to the platform or the board that leads to this code in one file can do so in every
    # other one that calls it.
    for file, name in pointers - set(POINTERS_TO_OWN):
        if name in POINTERS & {name for _, name in POINTERS_TO_OWN}:
            wrong.append(
                f"{file} calls {name} as well. Say in POINTERS_TO_OWN where that leads. If it is "
                "outside, set() says so"
            )
    return calls


def read_addresses(made, frames):
    """The functions whose address somebody uses, and which can be called through a pointer."""
    used = set()
    for source, file in made.items():
        text = file.with_suffix(".s").read_text()
        lines = re.findall(r"^\s*\.(?:literal|word|long|4byte)\s.*$", text, re.M)
        names = set(re.findall(r"[\w$]+", " ".join(lines)))
        used |= names | {f"{source}:{name}" for name in names}
    # A board or a platform can hand over a function of this code, too, also with a macro from a
    # header. Their files are not compiled here, so this looks in the text, without comments and
    # quotes, for names that are not called there.
    unread = re.compile(r"""/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])+'""", re.S)
    for path in files(".[ch]", lambda path: path.endswith(".h") or PLATFORMS.fullmatch(path)):
        text = (ROOT / path).read_text(encoding="utf-8", errors="replace")
        used |= set(re.findall(r"\b\w+\b(?!\s*\()", unread.sub(" ", text)))
    return used & set(frames)


def deepest(name, frames, calls, known, wrong, above=()):
    """How much stack a function takes with whatever it calls, and the way down."""
    if name in above:
        wrong.append(f"{name} can call itself")
        return 0, ()
    if name not in known:
        ways = [
            deepest(called, frames, calls, known, wrong, (*above, name))
            for called in sorted(calls[name])
            if called in frames
        ]
        size, way = max(ways, default=(0, ()))
        known[name] = frames[name] + size, (f"{name.split(':')[-1]} {frames[name]}", *way)
    return known[name]


def look_at(folder):
    """Compiles and links everything. Returns the numbers, the deepest chain, and what is wrong."""
    wrong, found, known = [], {}, {}
    made = compile_all(folder)
    shown = {
        name
        for file in made.values()
        for name, _ in symbols(file, "--defined-only", "--extern-only")
    }
    for source, file in made.items():
        allowed = OUTSIDE | BORROWED if source.startswith(PORT) else OUTSIDE
        for name, kind in symbols(file):
            if kind in "WwVv":
                wrong.append(f"{name} in {source} is weak. Nobody can say what will be behind it")
            elif kind == "U" and name not in shown | allowed:
                wrong.append(f"{source} uses {name}, and that is not on the list")

    # The linker keeps these and whatever they need. What is outside stays open.
    roots = sorted(name for name in shown if not ONLY_A_HEAD.fullmatch(name))
    node = folder / "node"
    run("gcc", "-nostdlib", "-Wl,--gc-sections,--unresolved-symbols=ignore-all",
        f"-Wl,--entry={roots[0]}", *(f"-Wl,--undefined={name}" for name in roots),
        *made.values(), "-o", node)  # fmt: skip
    found["flash"], found["static memory"] = sizes(node)
    run("gcc", *SETTINGS, "-x", "c", "-c", "-", "-o", folder / "memory.o",
        input='#include "nona/extension.h"\nnona_extension node;\n')  # fmt: skip
    found["memory of a node"] = sizes(folder / "memory.o")[1]

    frames, calls = read_frames(made, wrong), read_calls(made, wrong)
    used, said = read_addresses(made, frames), set().union(*POINTERS_TO_OWN.values())
    # The platform or a library can call a function behind a pointer, too. So the way down can
    # begin there as well.
    found["stack"], way = max(
        deepest(name, frames, calls, known, wrong)
        for name in sorted({*roots, *said})
        if name in frames
    )
    for name in sorted(used - said):
        wrong.append(f"{name} can be called through a pointer. Say so in POINTERS_TO_OWN")
    for name in sorted(said - used):
        wrong.append(f"{name} is in POINTERS_TO_OWN, and no pointer leads there")
    # If the linker has kept a function that is not among the calls, they have a gap. A second name
    # for a function takes no stack of its own.
    seen = collections.Counter(name.split(":")[-1] for name in known)
    kept = collections.Counter(name for name, kind in symbols(node) if kind in "TtW")
    second = {name.split(":")[-1] for name, size in frames.items() if size == 0}
    for name in sorted(set(kept - seen) - second):
        wrong.append(f"{name} is in a node, and nobody is seen to call it")
    return found, way, wrong


def main():
    with tempfile.TemporaryDirectory() as folder:
        found, way, wrong = look_at(pathlib.Path(folder))
    print(f"Nona's own C code on an ESP32-S3, compiled for size with {COMPILER}:")
    for what, limit in LIMITS.items():
        print(f"    {what:16} {found[what]:7,} bytes of {limit:7,}")
        if found[what] > limit:
            wrong.append(f"{what} is over its limit by {found[what] - limit:,}")
    print("The deepest chain of calls:", " > ".join(way))
    for line in dict.fromkeys(wrong):
        print("WRONG:", line)
    if wrong:
        print("NOT WITHIN THE LIMITS. They stand in firmware/limits.py, and so do the lists")
        return 1
    print("Everything is within the limits")
    return 0


if __name__ == "__main__":
    sys.exit(main())
