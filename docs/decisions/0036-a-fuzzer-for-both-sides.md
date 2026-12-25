# ADR-0036: libFuzzer looks for inputs on which one side fails or the two differ

**Status:** Accepted (the tool), Proposed (the method) · **Date:** 2026-12-24 · **Decided by:** the owner chose `libfuzzer-sys` and nothing else; the method is proposed by the assistant and awaits the owner's review

[ADR-0026](0026-own-protocol-libraries.md) demands fuzzing with both sides compared. Until now random messages did that. This record adds a fuzzer that watches which code each input reaches. What came out is in [quality-bar.md](../quality-bar.md).

## Context

- **Random messages seldom get far.** Most are refused by the first check. A fuzzer keeps an input that has reached something new, and goes on from there.
- **The usual tool for Rust needs more than a package:** `cargo-fuzz` is a program to install, and it asks for a nightly compiler. The library below it, `libfuzzer-sys`, needs neither. It brings the source of libFuzzer, which belongs to the LLVM project, and compiles it with clang.
- **Nona has two implementations of everything.** So a difference between them is worth as much as a crash.

## Decision

1. **The tool is `libfuzzer-sys` 0.4.13** (MIT or Apache-2.0, and NCSA for libFuzzer itself). Nothing is installed.
2. **It stays apart from what a node runs.** The folder `fuzz/` is a workspace of its own with its own lock file. Neither the workspace of the Head nor the build of the node core knows about it.
3. **Both sides run in one process.** The C side is built with its sanitizers. An input is a find if Rust panics, if a sanitizer reports something in C, if a claim of the tests is wrong, if the two sides give different answers, or if they take more than 20 seconds or 4 GB of memory. The files that libFuzzer writes for these inputs decide that. Its exit code and its log can miss one, above all if it is among those with which a run begins. Every run first tries again what earlier ones have left, so a find counts until the fault is gone.
4. **The fuzzer writes the bytes that arrive, and it makes the choices in the random stories.** For a reader the first is enough. But a message with a wrong tag is refused, however it was found, so nobody gets far into a conversation by changing bytes. In the stories the tests hold the keys. There the fuzzer decides who sends what, what is changed on the way, when the power fails and how long somebody waits. The stories are those that the comparison in CI uses.
5. **It watches Nona's code and not the borrowed cryptography.** Otherwise it would collect inputs that take another way through a multiplication.
6. **It runs by hand,** with [fuzz/run.py](../../fuzz/run.py), after a change in what it covers. What it has learned stays in the build folder. A find becomes a vector or a test before the fault is corrected.

## Alternatives considered

| Option | Why not |
|---|---|
| `cargo-fuzz`, with a nightly compiler | The owner preferred not to install anything. It would add comfort and no other fuzzer |
| AFL++ or honggfuzz | Programs to install, too. Both are good, and what is written here could move to them |
| A fuzzer for each side alone | It finds crashes and misses the case where both go on, but not in the same way |
| Run it in CI | A run of a minute finds little, and a long one costs more than it gives at this size. The comparison with random stories does run there |

## Consequences

- **It needs clang,** which is the C compiler of macOS. On Linux clang has to be there next to GCC.
- **Coverage comes from flags of the Rust compiler that are not promised to stay.** A new version of the compiler can break this. Then only the fuzzer is affected.
- **A fuzzer shows that something was not found in the time that it had.** It is no proof. The [proofs](0032-proofs-of-the-protocol-code.md) say what holds for every input.

## Revisit when

More people work on this code, or it is watched by a service that fuzzes open projects all the time. Or the compiler drops the flags.

Evidence: the source of `libfuzzer-sys` 0.4.13, LLVM's documentation of libFuzzer and of its coverage, and the runs described in the quality bar.
