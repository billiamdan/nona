# ADR-0015: A Rust Head and C firmware, with the specification as the contract

**Status:** Accepted · **Date:** 2026-12-12 · **Decided by:** the owner, in the design questions

## Context

The research recommended Rust for the Head's trusted core, because the parts it would borrow are Rust libraries: the policy engine, the EDHOC library, the overlay transport. For the node it recommended a shared Rust core, and named a C core as the fallback, because building Rust for the Xtensa processors in the owned M5Stack boards had not been verified.

The owner was offered "Rust everywhere" as the recommended option and chose a Rust Head with C firmware.

## Decision

- **The Head is written in Rust. The Extension firmware is written in C.**
- **The specification is the contract.** There are two independent implementations of the protocol from the first day. Neither is the reference. A change to the wire starts in [spec/](../../spec/README.md) with test vectors, and CI runs both implementations against the same vectors.
- **The end-to-end test is the two talking to each other:** the C core built for the host, as a simulated node, and the Rust Head, as separate processes over UDP. They are not linked together.
- **Rust:** a pinned stable toolchain, edition 2024, and `unsafe` forbidden in the workspace's crates.
- **C:** C11, no dynamic allocation in the core, warnings as errors, sanitizers on the host. Parsers of untrusted input (CBOR, CoAP, frames) are to be fuzzed on the host.

## Alternatives considered

| Option | Why not |
|---|---|
| Rust everywhere | One implementation of the wire types, and memory safety on the node. It needs the Rust toolchain for Xtensa, which was unverified, and Espressif's Rust radio support was at release-candidate stage. The owner chose otherwise |
| C or C++ everywhere | The Head's borrowed parts are Rust, and the side that faces the internet should be memory-safe |
| A Python Head, as in the earlier design | Every borrowed part would be reached through bindings or a subprocess |
| Go | Not researched |

## Consequences

- C is the language every microcontroller SDK speaks. ESP-IDF and Zephyr host the core with no bindings, and the report's open check on Rust for Xtensa no longer arises.
- The protocol is written twice. The two sides play different roles (the node initiates and mostly serves; the Head responds and mostly requests), so less is duplicated than it seems, and the second implementation proves the specification is complete.
- Memory safety on the node rests on discipline and tools, not on the language. That is why the core forbids dynamic allocation and why its parsers get sanitizers and fuzzing.
- A third party who wants to write a node in another language needs exactly what this split forces us to produce: a specification and vectors.

## Revisit when

Defects in the C core become the main source of security bugs, or Rust support for the target chips matures enough that a Rust node core is worth adding as a further implementation.

Evidence: [report](../../reports/Secure%20perimeter%20protocol%20and%20stack%20options.md), section "Rust carries the trusted core while models, speech and bridges stay replaceable"; [Head node notes](../../research_notes/Secure%20perimeter%20protocol%20and%20stack%20options/head_node_ai_policy_and_coordination.md), section 7.
