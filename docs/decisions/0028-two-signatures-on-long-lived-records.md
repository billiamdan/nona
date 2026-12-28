# ADR-0028: Records that outlive a session can carry two signatures, one classical and one post-quantum

**Status:** Accepted · **Date:** 2026-12-22, accepted 2026-12-23 · **Decided by:** the owner, on a proposal by the assistant after the owner named post-quantum protection a likely requirement

> **Note, 26 December 2026.** The format is written ([chapter 1](../../spec/01-credentials.md), [ADR-0037](0037-how-nona-uses-credentials.md)). A reader demands one signature for each key that has to sign a record of this kind, and for a credential those are all keys of the signer. So none can be left out unnoticed. The name of a realm covers all of its root keys. So the second root key cannot be added to a realm that has one: it has to be there when the realm is made. The format fixes no length, but a reader of today takes at most 1,024 bytes, and that rises with the second key.

> **Note, 27 December 2026.** The owner decided to build ML-DSA-65 at the beginning of Phase 2, before the rest of that phase, and to look once more at what a root signs with before it is built ([ADR-0049](0049-nothing-rests-on-an-elliptic-curve-alone.md), [open question 69](../open-questions.md#for-the-owner-to-decide)). That record also proposes that one signature is enough only for a lease and a rule table, and only if they come under a session with the Head that has signed them, or over the cable together with the root.

This amends the signature format of [ADR-0017](0017-credentials-and-revocation.md) and [ADR-0023](0023-firmware-update.md), which name ES256 only.

## Context

A signature cannot be broken after the fact the way recorded traffic can. The danger is a forged one, once a large quantum computer exists. The records that matter are the ones a device goes on trusting for years: the realm's root key, the credentials of Heads, and firmware. A device in a wall that knows only a classical root key can never be moved safely to a new one after that day.

ML-DSA has been part of COSE since 2026 (RFC 9964). Germany's BSI recommends post-quantum signatures only beside a classical one, except for signatures based on hashes, and strongly recommends that the update mechanism itself be covered. Espressif shows ML-DSA-65 verifying in about 22 ms. A signature takes 3,309 bytes and a public key 1,952.

## Decision

- **The format allows several signatures from the first chapter of the specification.** Signed records use COSE_Sign. Every key and signature names its algorithm, and no length is fixed.
- **A realm root is two key pairs from the day it is created:** ES256 and ML-DSA-65. A node stores both public keys at onboarding.
- **Both signatures are required** on the credentials of Heads and on firmware manifests. If either fails, the record is refused.
- **One classical signature is enough for now** on leases, rule tables and other records that expire or travel inside a session, which is protected already.
- **Timing.** The format arrives with Phase 0. The second root key arrives before a real root key is placed on a real device. Firmware manifests carry both signatures from the first update over the air (Phase 2).

## Alternatives considered

| Option | Why not |
|---|---|
| ES256 now, a second algorithm when it is demanded | Cheap today. Every device in the field would then have to accept a new root on the word of the old one |
| ML-DSA alone | One young algorithm with nothing behind it |
| Hash-based signatures for firmware (LMS, SLH-DSA) | They may stand alone, and the verifier is small. LMS breaks if the signer ever repeats a state, and SLH-DSA signatures are larger. Still open for a locked bootloader |
| ML-DSA-44 | About 900 bytes smaller. It is not on BSI's list |

## Consequences

- A Head's credential grows from a few hundred bytes to between 5 and 7 KB, because it carries the Head's own post-quantum keys as well as the signatures. It crosses a link once and is named by reference afterwards. On LoRa even once is slow, so nodes should receive it over the cable or Wi-Fi.
- The node gains about 17 KB of code and needs at least 10 KB of stack while it verifies.
- Two keys have to be kept and recovered where there was one. This belongs to the open question about the root key ([open questions](../open-questions.md), item 1).
- The boot stage of the chip still checks its own classical signature. Only the hardened profile is concerned ([ADR-0022](0022-node-key-protection.md)).

## Revisit when

The root-key question is answered, or a standard combined signature for COSE is published.

Evidence: [post-quantum notes](../../research_notes/Own%20protocol%20libraries%20and%20post-quantum/post_quantum.md).
