# The Nona specification

**Status (2 January 2027):** an outline, and these parts are written: the encoding, in [chapter 0](00-conventions.md); signed records and credentials, in [chapter 1](01-credentials.md); the protection of messages, their transport and the handshake, in [chapter 2](02-session.md); how a node is asked, in [chapter 3](03-node-interface.md); how it describes itself, in [chapter 4](04-descriptor.md); and how it joins and is reset, in [chapter 5](05-joining.md). Protocol version 0 means that nothing is stable.

This folder is the contract between the implementations: the Rust Head in [crates/](../crates/) and the C firmware in [firmware/](../firmware/README.md). Neither is the reference. A change to anything that crosses a wire or is signed starts here, with test vectors, and then reaches both ([ADR-0015](../docs/decisions/0015-rust-head-c-firmware.md)).

## What the specification is

A thin layer over IETF standards ([ADR-0014](../docs/decisions/0014-protocol-strategy.md)). It profiles them, which means it says which options are used, and it defines the eight things the standards do not: the realm credential, grants, onboarding, the lease, the rule table, the descriptor, the link contract and the gates' records. It defines no cipher and no handshake, and its encoding is a strict subset of CBOR.

## Planned chapters

| # | Chapter | Defines | First needed in |
|---|---|---|---|
| 0 | [Conventions](00-conventions.md) | The encoding, errors, and where a node states its version (written) | Phase 0 |
| 1 | [Credentials](01-credentials.md) | Signed records in general; the names of realms and nodes; what a credential says; the chain from root to Head to node; epochs; withdrawal (all written). The second signature with ML-DSA-65 | Phase 0 |
| 2 | [Session](02-session.md) | The protection of messages with OSCORE, and what a node does after a restart (written); their transport with CoAP: repeating, following, large bodies (written); the EDHOC profile `nona-0`, the shared key and its replacement, who begins a handshake and when (written); the profile `nona-1`; state across sleep | Phase 0 |
| 3 | [Node interface](03-node-interface.md) | The resources of a node and their payloads; when it reports something; commands that have to prove that they are new; when a Head begins anew with a node (written, as far as Phases 0 and 1 need it) | Phase 0 |
| 4 | [Descriptor](04-descriptor.md) | Properties, actions, events, risk tiers, facts about the node; the registry of semantic types; what a Head does with another descriptor (written, as far as Phases 0 and 1 need it) | Phase 0 |
| 5 | [Joining and reset](05-joining.md) | How a node joins over the USB cable, and how it is reset (written, as far as Phase 1 needs it). Without a cable | Phase 1 |
| 6 | Lease | The lease record; renewal, handover, takeover | Phase 2 |
| 7 | Rule table | The rule format, its limits, its versioning and signature | Phase 2 |
| 8 | Update | The manifest; confirmation and rollback | Phase 2 |
| 9 | Links | Frames, fragmentation, relaying; one section per link | Phase 3 |
| 10 | Between Heads | The event log, its replication, the withdrawal set | Phase 6 |
| 11 | Grants | The grant record; presentation and evaluation between realms | Phase 7 |
| 12 | Audit | The records the action gate and the egress gate write | Phase 5 |

## Conventions

- **The terms** are those of the [architecture](../docs/architecture.md#2-vocabulary).
- **Schemas are CDDL** (RFC 8610), one `.cddl` file beside each chapter. Prose explains; the CDDL and the vectors decide.
- **Every message body, record and signed structure is CBOR** (RFC 8949) in one strict form, with integers as map keys, or text where the key is a word itself, such as a tag. A reader refuses any other form ([chapter 0](00-conventions.md), [ADR-0029](../docs/decisions/0029-one-strict-encoding.md)).
- **Every key and signature names its algorithm,** no format fixes a length, and a signed record has room for more than one signature. How much a reader takes at most is up to the version. The reader knows how many there have to be ([chapter 1](01-credentials.md), [ADR-0028](../docs/decisions/0028-two-signatures-on-long-lived-records.md)).
- **Every chapter ships with test vectors** in [vectors/](vectors/README.md), negative cases included, and with the [programs](vectors/programs/README.md) that make them ([ADR-0039](../docs/decisions/0039-the-programs-behind-the-test-vectors.md)).
- **Version.** One number, which a node states in its descriptor ([chapter 0](00-conventions.md), section 3). It is 0 now, and goes up with the first real device, in Phase 1 of the [roadmap](../docs/roadmap.md). The owner decided that on 27 December 2026 ([ADR-0025](../docs/decisions/0025-repository-layout.md)). In the code it is declared in exactly two places that a test keeps equal: `PROTOCOL_VERSION` in `crates/nona-proto/src/lib.rs` and `NONA_PROTOCOL_VERSION` in `firmware/core/include/nona/nona.h`. It also stands in [04-descriptor.cddl](04-descriptor.cddl) and in the [model](vectors/programs/model/descriptor.py) behind the vectors.
- **Words of requirement** (must, must not, should, may) carry the meanings of RFC 2119 and RFC 8174.

## Standards the specification builds on

| Standard | Used for |
|---|---|
| RFC 7252 | CoAP, the request and response protocol of a node |
| RFC 8132 | FETCH, PATCH and iPATCH, three more methods of CoAP |
| RFC 7641 | Observe: following a property or an event |
| RFC 7959 | Block-wise transfer: files, rule tables, firmware images |
| RFC 8613 | OSCORE: protection of every message, end to end |
| RFC 9175 | The Echo option: proof that a request is new, after a restart and for commands that can do harm |
| RFC 9528 | EDHOC: the handshake that sets up a session |
| RFC 9668 | Using EDHOC with CoAP and OSCORE |
| RFC 9529 | Traces of EDHOC, for the parts that every method shares |
| RFC 8949, RFC 8742, RFC 8610 | CBOR, sequences of CBOR items, and CDDL |
| RFC 9052, RFC 9053 | COSE: signatures on credentials and records, and the seal of an admission |
| RFC 9864, RFC 9596 | COSE: the number of an algorithm that also names the curve, and the parameter that says of which kind a record is |
| RFC 6979 | The one-time number in a signature |
| RFC 8392, RFC 8747 | CBOR Web Tokens and their proof-of-possession keys: the credential format |
| RFC 9880 | SDF: the vocabulary of properties, actions and events |
| RFC 8428, RFC 8798 | SenML: the units |
| RFC 4648 | The characters of the short hash of a descriptor |

Drafts it follows, as decided in [ADR-0027](../docs/decisions/0027-post-quantum-sessions.md): EDHOC with a pre-shared key (draft-ietf-lake-edhoc-psk, with its own test vectors) and the post-quantum suites for EDHOC (draft-ietf-lake-pqsuites). From a third one it takes the limits of a key (draft-ietf-core-oscore-key-limits, [ADR-0031](../docs/decisions/0031-how-nona-uses-oscore.md)).

Candidates not yet adopted: ACE (RFC 9200) and AIF (RFC 9237) for grants, SCHC (RFC 8724, RFC 8824) for header compression on narrow links, and the SUIT manifest for updates once it is published.

## Licence

The specification is licensed under CC BY 4.0 ([LICENSE-DOCS.md](../LICENSE-DOCS.md)). Anyone may implement it.
