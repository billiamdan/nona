# ADR-0026: Nona writes its own protocol libraries and borrows every cryptographic primitive

**Status:** Accepted · **Date:** 2026-12-22, accepted 2026-12-23 · **Decided by:** the owner, on a proposal by the assistant after the owner asked whether Nona can build these libraries better

> **Note, 26 December 2026.** "Borrowed, always" has one exception, which the owner has confirmed. The [programs that make the test vectors](../../spec/vectors/programs/README.md) have AES, AES-CCM and P-256 of their own, and may get the signatures on P-256 as well. They protect nothing, every key in them is published, and nothing outside that folder may use them ([ADR-0039](0039-the-programs-behind-the-test-vectors.md), point 5).

This amends [ADR-0014](0014-protocol-strategy.md): the standards stay, and the libraries that implement them become ours. It also changed one working agreement in `CLAUDE.md`, which had asked for maintained libraries for handshakes and encodings as well as for ciphers.

## Context

ADR-0014 called the libraries the main risk. The owner answered that implementation time is not a limit and quality is. An [audit](../../research_notes/Own%20protocol%20libraries%20and%20post-quantum/library_audit.md) then read and tested the candidates:

- **No candidate has everything Nona needs:** a post-quantum path, the pre-shared-key method at its current draft, tested replay state, and more than one maintainer.
- **The faults sit in small, testable code.** All three C libraries for OSCORE had their replay state wrong at some point. A model test of about 60 lines found one of those faults in seconds.
- **lakers, the Rust handshake library, stops the program when a stranger sends a malformed key,** and fixes every key at 32 bytes, which rules out ML-KEM without reworking it.
- **The cryptographic primitives are in a different state.** mlkem-native and mldsa-native come with machine-checked proofs and run in widely used products. Nothing written here would match that.

## Decision

**What is borrowed, written and tested against:**

| Part | Choice |
|---|---|
| Ciphers, hashes, P-256, ML-KEM, ML-DSA, random numbers | **Borrowed, always.** On the node: the platform's Mbed TLS with its hardware support, mlkem-native, mldsa-native. On the Head: a maintained Rust library, chosen in spike S1 |
| CBOR (the strict subset the specification allows) | **Written**, in C and in Rust |
| OSCORE | **Written**, in C and in Rust |
| EDHOC, only the methods Nona uses ([ADR-0027](0027-post-quantum-sessions.md)) | **Written**, in C and in Rust |
| CoAP, only the features Nona uses | **Written**, in C and in Rust |
| lakers, libedhoc, uoscore-uedhoc, liboscore, libcoap | **Test partners in CI.** Never linked into a Nona binary |

**How ours are built:**

- **No input or output inside.** Bytes in, bytes out. The caller owns sockets, clocks, storage and random numbers, so every state can be reached in a test.
- **Sizes come from the suite,** never from a constant. Key exchange has the shape of a key encapsulation mechanism, so P-256, ML-KEM and a combination of both fit the same interface.
- **Private keys are handles.** A public key has to be validated before its type allows it to be used. Secrets are wiped and cannot be printed.
- **Nothing a peer sends can stop the program.** No allocation in C. No panic and no `unsafe` in Rust.
- **State is written before it is used.** A restart at any moment must not repeat a sequence number or accept an old message.
- **No Nona concept inside,** so that others can use the libraries and look at them.

**The quality bar.** Every row but the last has to pass before the first real node relies on this code (Phase 1). The last one has to pass before Phase 7:

| Check | What it catches |
|---|---|
| The published vectors: RFC 8613, the pre-shared-key draft, RFC 9529 where it applies | Misreading the standard |
| Handshakes and messages against two implementations by other people, in both roles | A misreading that our two sides share |
| Model tests of all state: replay window, sequence numbers, a restart at every step | The fault found in all three C libraries |
| Hostile vectors: keys off the curve, wrong lengths, wrong order, truncation | The fault found in lakers |
| Fuzzing of every parser and of the handshake, the same inputs to C and Rust, verdicts compared | Parser faults, and places where the specification is ambiguous |
| Bounded proofs: CBMC for the C code, Kani for the Rust code | Undefined behaviour, overflow, panics |
| Code size, stack and "no allocation" measured in CI | Slow growth |
| A review by an outside specialist, before the perimeter faces the internet | What we cannot see ourselves |

**The order:** CBOR and OSCORE, then CoAP, then the handshake. OSCORE comes first because its standard has been stable since 2019, it has official vectors, and a quantum computer does not affect it.

**What we find in other projects is reported to them,** privately when it affects security, and only when the owner agrees to each report.

## Alternatives considered

| Option | Why not |
|---|---|
| Use the libraries as they are | The faults above. No candidate covers both sides, and on the Rust side there is no post-quantum path |
| Adopt libedhoc on the node and contribute to it | **The strongest alternative.** It has the right shape, tests and fuzzing. One person carries it, it follows older drafts, and it is about 37 KB of code for more than Nona needs. It stays the fallback for the node |
| Fork a library | All of the upkeep and none of the original authors' help |
| Write the primitives too | Constant-time arithmetic with proofs is specialist work that already exists under a permissive licence |
| One implementation, used from both sides | It would end the two independent implementations of [ADR-0015](0015-rust-head-c-firmware.md) and bring `unsafe` code into the Head |

## Consequences

- The protocol fits Nona exactly, small and with the post-quantum shape from the start. Security fixes for it become our duty for as long as Nona lives.
- **On the first day nobody else has used this code.** The quality bar replaces that experience as well as tests can, and not completely.
- **Both sides will be written by the same hands,** with the same assistant, so they can share a mistake. Our two sides agreeing with each other proves little. Agreement with other people's implementations is the evidence that counts.
- Bounded proofs cover what they are asked to cover. The surrounding code still needs the other rows.
- Development gains tools: the test partners, a fuzzer, CBMC and Kani. Each arrives with the step that needs it, after the owner's go-ahead.

## Revisit when

Ours have not passed the bar by the exit of Phase 1; then libedhoc takes the node's side. Or a library appears that has several maintainers, follows the finished standards and would pass the same bar.

Evidence: [library audit](../../research_notes/Own%20protocol%20libraries%20and%20post-quantum/library_audit.md).
