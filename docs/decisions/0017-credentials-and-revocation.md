# ADR-0017: Credentials are signed CBOR claims; revocation by registry, epochs and short lifetimes

**Status:** Proposed · **Date:** 2026-12-12 · **Decided by:** proposed by the assistant from the research; awaits the owner's review

> **Note, 23 December 2026.** [ADR-0028](0028-two-signatures-on-long-lived-records.md) amends the signature format of this record.
>
> **Note, 26 December 2026.** [ADR-0037](0037-how-nona-uses-credentials.md) says how this is done, and changes three things. Only the credential of a Head has an epoch. The subject has no claim, because the name of a node follows from its key. And ES256 has the newer number −9 (ESP256), which stands for the same computation. It also corrects one sentence below: a node that hears only from a withdrawn Head is not saved by the end of its lease, because that Head can go on renewing it.

## Context

Every node needs its own identity that can be scoped and withdrawn ([ADR-0004](0004-realms-and-grants.md), [ADR-0008](0008-threats-in-scope.md)). Matter has the best model found: a household root, a certificate per node bound to a key made on the node, and group tags. Its certificates and stack are tied to Matter. X.509 is large for narrow links and needs a heavy parser; its CBOR encoding is still a draft. EDHOC accepts CBOR Web Tokens as credentials, which keeps the whole node on one codec.

A microcontroller has no trustworthy clock, so a node cannot judge "not after" dates. Distributed revocation lists are heavy; Matter itself only gained them recently.

## Decision

- **Format.** A credential is a CBOR Web Token (RFC 8392) signed with COSE (ES256). It binds the holder's public key through the confirmation claim of RFC 8747. Its claims name the realm, the subject, the role (Head, Extension, Client), a set of group tags, and an epoch.
- **Chain.** The realm root signs each Head's credential. A Head signs the credentials of the Extensions and Clients it admits. The chain is never deeper.
- **Keys.** Every key pair is generated on the device that uses it, and the private key never leaves. An Extension holds one key, for sessions. A Head holds two: one for sessions and one for signing records (credentials, leases, rule tables, grants, manifests).
- **What an Extension checks.** That a Head's credential is signed by the root public key it stored at onboarding, and that its epoch is not below the highest the node has seen. A node keeps that floor and only raises it.
- **What a Head checks.** An Extension's credential against the realm's registry, which the realm's Heads share. A Client's credential also against its lifetime, which is short because Heads have clocks.
- **Revocation.**
  - An Extension or a Client is withdrawn by a registry change. Withdrawals replicate between Heads as a set that only grows, so a Head that was offline cannot restore a withdrawn right.
  - A Head is withdrawn by raising the realm's epoch and re-issuing the other Heads' credentials. A node learns the new floor from the first good Head it meets.
- **No certificate format is used**, neither X.509 nor its CBOR encoding while that is a draft.

## Alternatives considered

| Option | Why not |
|---|---|
| X.509 certificates | Large on narrow links; a heavy parser on the node |
| CBOR-encoded X.509 (C509) | Still an Internet-Draft |
| Raw public keys with a registry and no signature chain | A Head could not admit a node while the others are unreachable, and a node could not tell a real Head from a stranger |
| Biscuit or UCAN tokens as credentials | Not suited to a microcontroller; a second policy language |
| Certificate revocation lists | Need distribution and a clock on the verifier |

## Consequences

- One codec (CBOR) and one curve (P-256) serve the session and the credentials.
- A node that only ever hears from a withdrawn Head never learns the new epoch. Its lease expiring, and a good Head taking it over, is what ends that state ([ADR-0005](0005-home-head-and-leases.md)).
- The root key signs rarely, so it can stay off the always-on machines. Where it lives and how it is recovered is not decided ([open questions](../open-questions.md), item 1).
- The claim set, the identifiers and the encoding are the first chapter of the specification.

## Revisit when

The root-key question is answered (it may change who signs what), or CBOR-encoded certificates become an RFC and bring tooling worth having.

Evidence: [report](../../reports/Secure%20perimeter%20protocol%20and%20stack%20options.md), section "Identity belongs to the node, and the household root signs it"; [perimeter and transport notes](../../research_notes/Secure%20perimeter%20protocol%20and%20stack%20options/perimeter_security_and_transport.md), sections 1 and 6; RFC 9528, section 3.5, on CBOR Web Tokens as EDHOC credentials.
