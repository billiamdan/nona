# The Nona specification

**Status (12 December 2026):** an outline. No chapter is written. Protocol version 0 means that nothing is stable.

This folder is the contract between the implementations: the Rust Head in [crates/](../crates/) and the C firmware in [firmware/](../firmware/README.md). Neither is the reference. A change to anything that crosses a wire or is signed starts here, with test vectors, and then reaches both ([ADR-0015](../docs/decisions/0015-rust-head-c-firmware.md)).

## What the specification is

A thin layer over IETF standards ([ADR-0014](../docs/decisions/0014-protocol-strategy.md)). It profiles them, which means it says which options are used, and it defines the eight things the standards do not: the realm credential, grants, onboarding, the lease, the rule table, the descriptor, the link contract and the gates' records. It defines no cipher, no handshake and no encoding.

## Planned chapters

| # | Chapter | Defines | First needed in |
|---|---|---|---|
| 0 | Conventions | Notation, encoding rules, identifiers, versioning, error reporting | Phase 0 |
| 1 | Credentials | The claims of a realm credential; the chain from root to Head to node; epochs; withdrawal | Phase 0 |
| 2 | Session | The EDHOC and OSCORE profile `nona-0`; who initiates; state across sleep | Phase 0 |
| 3 | Node interface | The CoAP resources of a node and their payloads | Phase 0 |
| 4 | Descriptor | Properties, actions, events, risk tiers, instance facts; the registry of semantic types | Phase 0 |
| 5 | Onboarding | The ceremony's messages over any byte pipe; reset | Phase 1 |
| 6 | Lease | The lease record; renewal, handover, takeover | Phase 2 |
| 7 | Rule table | The rule format, its limits, its versioning and signature | Phase 2 |
| 8 | Update | The manifest; confirmation and rollback | Phase 2 |
| 9 | Links | Frames, fragmentation, relaying; one section per link | Phase 3 |
| 10 | Between Heads | The event log, its replication, the withdrawal set | Phase 6 |
| 11 | Grants | The grant record; presentation and evaluation between realms | Phase 7 |
| 12 | Audit | The records the action gate and the egress gate write | Phase 5 |

## Conventions

- **Schemas are CDDL** (RFC 8610), one `.cddl` file beside each chapter. Prose explains; the CDDL and the vectors decide.
- **Everything on the wire is CBOR** (RFC 8949) with small integer keys. Anything that is signed or hashed uses the deterministic encoding of RFC 8949, section 4.2.
- **Every chapter ships with test vectors** in [vectors/](vectors/README.md), negative cases included.
- **Version.** One number, carried where both sides can see it before they commit to anything. It is 0 until the first milestone is demonstrated, and it is declared in exactly two places that a test keeps equal: `PROTOCOL_VERSION` in `crates/nona-proto/src/lib.rs` and `NONA_PROTOCOL_VERSION` in `firmware/core/include/nona/nona.h`.
- **Words of requirement** (must, must not, should, may) carry the meanings of RFC 2119 and RFC 8174.

## Standards the specification builds on

| Standard | Used for |
|---|---|
| RFC 7252 | CoAP, the request and response protocol of a node |
| RFC 7641 | Observe: following a property or the event stream |
| RFC 7959 | Block-wise transfer: files, rule tables, firmware images |
| RFC 8613 | OSCORE: protection of every message, end to end |
| RFC 9528 | EDHOC: the handshake that sets up a session |
| RFC 9668 | Using EDHOC with CoAP and OSCORE |
| RFC 9529 | Traces of EDHOC: the first vectors to reproduce |
| RFC 8949, RFC 8610 | CBOR and CDDL |
| RFC 9052, RFC 9053 | COSE: signatures on credentials and records |
| RFC 8392, RFC 8747 | CBOR Web Tokens and their proof-of-possession keys: the credential format |
| RFC 9880 | SDF: the vocabulary of properties, actions and events |

Candidates not yet adopted: ACE (RFC 9200) and AIF (RFC 9237) for grants, SCHC (RFC 8724, RFC 8824) for header compression on narrow links, and the SUIT manifest for updates once it is published.

## Licence

The specification is licensed under CC BY 4.0 ([LICENSE-DOCS.md](../LICENSE-DOCS.md)). Anyone may implement it.
