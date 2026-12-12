# ADR-0013: Permissive licence: MIT or Apache-2.0 for code, CC BY 4.0 for the specification and documents

**Status:** Accepted (permissive open source) · Proposed (how it is applied to the C code) · **Date:** 2026-12-12 · **Decided by:** the owner, in the design questions; application proposed by the assistant

## Context

The repository on GitHub is public and had no licence, which means nobody else may legally use the code. The owner was asked and chose permissive open source. The option as it was put: Apache-2.0 for code, the dual MIT and Apache-2.0 licence if the code is Rust, and CC BY 4.0 for the specification.

The owner then chose a Rust Head and C firmware ([ADR-0015](0015-rust-head-c-firmware.md)), so the code base is in both languages and the wording leaves a choice for the C part.

## Decision

- **All code in this repository, Rust and C, is licensed under "MIT OR Apache-2.0"**, at the user's option. The texts are in `LICENSE-MIT` and `LICENSE-APACHE`, and every source file starts with the line `SPDX-License-Identifier: MIT OR Apache-2.0`.
- **The specification, the documents, the reports and the research notes are licensed under CC BY 4.0** (`LICENSE-DOCS.md`). Anyone may implement the specification.
- **The copyright line is "The Nona Authors".**
- **Contributions come in under the same terms.** There is no contributor agreement.
- **Anything linked into our binaries must be permissively licensed** (MIT, Apache-2.0, BSD, ISC and the like). Software under a copyleft licence may run beside a Head as a separate process, such as a Zigbee bridge, and is never linked.
- **Each new dependency is recorded with its licence** when it is added.

Why the dual licence for C as well: one rule for the whole repository is simpler to apply and to explain; the main C candidate, uOSCORE-uEDHOC, is itself licensed under both; Apache-2.0 brings a patent grant, and the MIT option keeps the code usable by projects that cannot take Apache-2.0.

Licences of the candidates named so far, as read on 12 December 2026: uOSCORE-uEDHOC (Apache-2.0 and MIT), libcoap (simplified BSD), lakers (BSD 3-Clause), Cedar (Apache-2.0).

## Alternatives considered

| Option | Why not |
|---|---|
| Apache-2.0 only for the C code | The literal reading of the option. It works; it gives two rules for one repository |
| Apache-2.0 only for everything | Departs from the convention of the Rust ecosystem that the option named |
| MIT only | No patent grant |
| A copyleft licence | The owner chose permissive |
| A public-domain dedication for the specification | CC BY 4.0 keeps attribution and is what the owner chose |

## Consequences

- Anyone may build products on Nona, closed ones included.
- A dependency under a copyleft licence cannot be linked, which rules out some libraries.
- The choice for the C code is open for the owner's review ([open questions](../open-questions.md), item 10). Changing it later needs the agreement of everyone who has contributed by then.

## Revisit when

The owner prefers Apache-2.0 only for the firmware, and in any case before the first outside contribution is merged.
