# ADR-0025: One repository; layout, toolchains and checks

**Status:** Accepted (the version numbers), Proposed (the rest) · **Date:** 2026-12-12, the version numbers accepted 2026-12-27 · **Decided by:** the owner decided which version numbers there are after the exit demo of Phase 0 ("Only the programs"); the rest is proposed by the assistant and awaits the owner's review

> **Note, 23 December 2026.** Five crates joined the layout: `nona-cbor` ([ADR-0029](0029-one-strict-encoding.md)), `nona-coap`, `nona-crypto`, `nona-oscore`, and `nona-testkit`, which only tests use. So did `firmware/ports/psa`. The first dependencies arrived with them ([ADR-0030](0030-symmetric-cryptography.md)); building the C tests for the first time downloads one. A fifth check joined the four below, with a CI job of its own: `cargo test --workspace -- --ignored` compares the Rust side with the C side. The proofs of [ADR-0032](0032-proofs-of-the-protocol-code.md) run by hand.
>
> **Note, 24 December 2026.** The crate `nona-peer` joined them, and `firmware/ports/posix` ([ADR-0033](0033-how-nona-uses-coap.md)). So did the crates `nona-edhoc` and `nona-handshake` ([ADR-0034](0034-how-nona-uses-edhoc.md)), and the folder `fuzz/`, a workspace of its own that nothing else needs ([ADR-0036](0036-a-fuzzer-for-both-sides.md)).
>
> **Note, 26 December 2026.** The crate `nona-credential` joined them ([ADR-0037](0037-how-nona-uses-credentials.md)). The folder `spec/vectors/programs` joined the layout, with the programs in Python that make the test vectors. With it came a sixth check, `python3 spec/vectors/programs/make.py --check`, and a CI job of its own ([ADR-0039](0039-the-programs-behind-the-test-vectors.md)). Later that day the crate `nona-capability` came, with the descriptor of a node and what a Head asks it ([ADR-0040](0040-how-a-node-describes-itself.md), [ADR-0041](0041-how-a-node-is-asked.md)).
>
> **Note, 27 December 2026.** The programs came, and with them two crates: `nona-clock` ([ADR-0044](0044-the-clock-of-a-head.md)), the only one that may have `unsafe` code, and `nona-local`, which holds what `nona` and `nonad` share on one computer ([ADR-0045](0045-how-nona-talks-to-nonad.md), [ADR-0046](0046-the-files-of-a-head.md)). In the firmware there are `extension`, the program around the core that is the same on every board, and the first board, `boards/simulated` ([ADR-0048](0048-how-nonad-works.md)). The fifth check also plays the exit demo of Phase 0.
>
> **Note, 27 December 2026.** The exit demo works. Until then all packages were at 0.0.0. The owner was asked which numbers Nona should have from now on, and chose "Only the programs": these become 0.1.0. The protocol stays at version 0, which means that nothing is promised yet. It goes up with the first real device. All crates share one number, so the libraries have it too, and the C core and the fuzzer get the same.
>
> **Note, 27 December 2026.** The folder `firmware/measure` joined the layout: a program that measures the core on an ESP32-S3 ([ADR-0043](0043-limits-of-the-session-profiles.md)). It needs ESP-IDF, so none of the checks builds it. ESP-IDF v6.1.1 is on the development machine since that day.
>
> **Note, 29 December 2026.** What version 1 of the protocol promises is decided: the number of a version never stands for two different things, and a Head speaks only the newest version ([ADR-0050](0050-the-first-real-node.md)). The same record allows the compiler for the chip in CI.
>
> **Note, 29 December 2026.** A seventh check joined the others, with a CI job of its own: `python3 firmware/limits.py` holds Nona's own C code for the ESP32-S3 against limits for flash, memory and stack ([quality bar](../quality-bar.md#the-limits-for-the-chip)). Of ESP-IDF it needs only the compiler.
>
> **Note, 2 January 2027.** The folder `attacker` joined the layout. It holds a single file in Python, which plays an attacker in the network between a Head and its nodes ([ADR-0056](0056-a-head-listens-at-one-stated-address.md)). No node runs it. The fifth check plays it against the real programs, so that check needs Python 3.9 or later now, as the sixth one does.

## Context

The project has a specification and two implementations in two languages that must change together ([ADR-0015](0015-rust-head-c-firmware.md)). The skeleton was created on 12 December 2026 on a machine with Rust 1.99.1, CMake and a C compiler, and without ESP-IDF or Zephyr.

## Decision

**Layout.** One repository:

| Path | Holds |
|---|---|
| `spec/` | The specification and its test vectors |
| `crates/nona-proto` | A library: wire types and constants for the Rust side |
| `crates/nona-head` | The Head daemon; its binary is `nonad` |
| `crates/nona-cli` | The command-line tool; its binary is `nona` |
| `firmware/core`, `firmware/ports`, `firmware/boards` | The C node core, its platform ports and the boards ([ADR-0016](0016-firmware-foundation.md)) |
| `docs/`, `reports/`, `research_notes/` | Design documents, decision records and the research |

**Rust.** One workspace. The toolchain is pinned in `rust-toolchain.toml` (1.99.1), the edition is 2024, and `Cargo.lock` is committed. `unsafe` is forbidden in every crate, missing documentation is a warning, and CI treats Clippy warnings as errors. A new crate is added when a boundary is real, not ahead of it.

**C.** CMake 3.20 or later and C11 without extensions. The core builds with `-Wall -Wextra -Wpedantic -Wconversion -Werror`. On the host, tests run under AddressSanitizer and UndefinedBehaviorSanitizer by default.

**Checks.** The same four on a developer's machine and in CI (GitHub Actions, two jobs): `cargo fmt --all --check`, `cargo clippy` with warnings denied, `cargo test`, and the CMake build of the core with its tests.

**Dependencies.** The skeleton has none. Each arrives with the phase that needs it and is recorded with its version and licence ([ADR-0013](0013-licence.md)).

**Versions.** Packages are at 0.0.0 until the exit demo of Phase 0. The protocol version is 0, declared once on each side and kept equal by a test.

**Git.** The repository on GitHub was created with the SHA-256 object format, and the local repository matches it.

## Alternatives considered

| Option | Why not |
|---|---|
| Separate repositories for the specification, the Head and the firmware | A change to the wire would span three repositories and three histories |
| Link the C core into a Rust crate for tests | It would need `unsafe` bindings. The two are tested against each other as separate processes instead |
| One build tool over both languages | Cargo and CMake each do their part; a third tool is not needed yet |

## Consequences

- A change to the protocol can touch the specification, the vectors and both implementations in one commit.
- Tools that support only SHA-1 repositories cannot clone this one.
- CI needs `actions/checkout` v6.0.3 or later, the first release that can check out a SHA-256 repository. The first run, on 12 December 2026, used v5 and stopped at checkout; the workflow now uses v7.
- The firmware for a microcontroller will need its own job in CI once ESP-IDF is in use.

## Revisit when

The workspace grows a boundary that deserves its own crate, the microcontroller build arrives, or the first CI run fails for a reason of layout.
