# ADR-0029: One strict form of CBOR for everything, and readers refuse the rest

**Status:** Proposed · **Date:** 2026-12-23 · **Decided by:** proposed by the assistant while building the first step of [ADR-0026](0026-own-protocol-libraries.md); awaits the owner's review

## Context

CBOR lets one value be written in several ways. The number 3 has five integer encodings and more as a big number, and a map can list its entries in any order. That freedom is a risk here, for three reasons:

- **Signatures and hashes cover bytes.** If one meaning has several encodings, two records can say the same and still differ. Pinned descriptors, the registry and replay checks would have to deal with that.
- **Two implementations read the same bytes** ([ADR-0015](0015-rust-head-c-firmware.md)). Where the rules leave room, one side accepts what the other refuses, and an attacker can stand in the gap.
- **The node is small.** Every variant it must understand costs code and tests.

EDHOC, which Nona uses for its handshake, already demands the deterministic encoding of RFC 8949, section 4.2.1, and lets an implementation refuse everything else.

## Decision

- **Everything uses one strict form:** the deterministic encoding of RFC 8949, section 4.2.1. This holds for messages, stored records and whatever is signed. [Chapter 0](../../spec/00-conventions.md) of the specification defines it.
- **The values are few:** integers that fit in signed 64 bits, byte strings, text, arrays, maps with integers or text as keys, `true`, `false` and `null`. Arrays and maps nest at most 16 levels deep.
- **No floating-point numbers and no tags.** A quantity is an integer that counts a decimal part of its unit, and the descriptor states which part ([ADR-0018](0018-capability-descriptors.md)). What a record is follows from its place, not from a tag.
- **A reader checks the whole message before it uses any part, and refuses all of it if one rule is broken.** There is no lenient mode.
- **A refusal has a name, and both sides must give the same one.** That makes a difference between the two readers visible in a test long before it matters.
- **A writer cannot hand out anything else.** A finished message passes the reader's own check first.
- **The two readers are built differently on purpose.** The Rust one calls itself for nested items; the C one keeps a small stack of its own. A mistake in one approach is less likely to be repeated in the other.
- **The code is a small library on each side,** `crates/nona-cbor` and `nona/cbor.h`. It allocates nothing, depends on nothing and knows nothing about Nona.

## Alternatives considered

| Option | Why not |
|---|---|
| Write strictly, read leniently | The usual advice for open systems. Here both ends follow one specification, and leniency would only hide faults and leave room for an attacker |
| The full deterministic encoding, with floating-point numbers and tags | Floating-point numbers bring three sizes, rounding, NaN and negative zero to every comparison in a rule or a policy, and Cedar, the proposed policy engine, has no such type. No planned record needs a tag |
| dCBOR, a stricter profile with numeric reduction | An individual draft, not a working-group document. It still includes floating-point numbers |
| The older order of map keys, shorter ones first (RFC 8949, section 4.2.3) | EDHOC uses the current order of section 4.2.1. Some libraries still sort the older way, so the difference is among the test vectors |
| Decimal fractions (CBOR tag 4) | One quantity could be written with different exponents, so it would need yet another rule |
| No limit on nesting | A hostile message of a few hundred bytes could exhaust a node's stack |

## Consequences

- One value has one encoding, so comparing, hashing and signing bytes is the same as comparing, hashing and signing values. Text is the exception: two Unicode spellings of a word remain two values.
- A sensor's driver has to choose a scale. A signed 64-bit integer holds any quantity a home can measure, at any useful resolution.
- **Records from other systems may be refused although they are valid CBOR.** The bridge that brings them in must write them anew. A standard that insists on a tag, as the update manifest SUIT may, needs an exception at that one place.
- Raising the limit of 16 levels later would need a new protocol version, because older nodes would refuse deeper messages.
- CBOR libraries in other languages can read everything Nona writes.

## Revisit when

A standard Nona adopts requires a tag or a floating-point number, or a real descriptor shows that integers with a scale are a burden.

Evidence: RFC 8949, section 4.2.1; RFC 9528, sections 1.4 and 9.8; draft-ietf-cbor-serialization-13, whose "deterministic serialization" and "checking decoder" this follows. The state of the code against the quality bar is in [quality-bar.md](../quality-bar.md).
