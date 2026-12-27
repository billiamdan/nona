# ADR-0025: One repository; layout, toolchains and checks

**Status:** Proposed · **Date:** 2026-12-12 · **Decided by:** proposed by the assistant; awaits the owner's review

> **Note, 23 December 2026.** Five crates joined the layout: `nona-cbor` ([ADR-0029](0029-one-strict-encoding.md)), `nona-coap`, `nona-crypto`, `nona-oscore`, and `nona-testkit`, which only tests use. So did `firmware/ports/psa`. The first dependencies arrived with them ([ADR-0030](0030-symmetric-cryptography.md)); building the C tests for the first time downloads one. A fifth check joined the four below, with a CI job of its own: `cargo test --workspace -- --ignored` compares the Rust side with the C side. The proofs of [ADR-0032](0032-proofs-of-the-protocol-code.md) run by hand.
>
> **Note, 24 December 2026.** The crate `nona-peer` joined them, and `firmware/ports/posix` ([ADR-0033](0033-how-nona-uses-coap.md)). So did the crates `nona-edhoc` and `nona-handshake` ([ADR-0034](0034-how-nona-uses-edhoc.md)), and the folder `fuzz/`, a workspace of its own that nothing else needs ([ADR-0036](0036-a-fuzzer-for-both-sides.md)).
>
> **Note, 26 December 2026.** The crate `nona-credential` joined them ([ADR-0037](0037-how-nona-uses-credentials.md)). The folder `spec/vectors/programs` joined the layout, with the programs in Python that make the test vectors. With it came a sixth check, `python3 spec/vectors/programs/make.py --check`, and a CI job of its own ([ADR-0039](0039-the-programs-behind-the-test-vectors.md)). Later that day the crate `nona-capability` came, with the descriptor of a node and what a Head asks it ([ADR-0040](0040-how-a-node-describes-itself.md), [ADR-0041](0041-how-a-node-is-asked.md)).
>
> **Note, 27 December 2026.** The folder `firmware/measure` joined the layout: a program that measures the core on an ESP32-S3 ([ADR-0043](0043-limits-of-the-session-profiles.md)). It needs ESP-IDF, so none of the checks builds it. ESP-IDF v6.1.1 is on the development machine since that day.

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
