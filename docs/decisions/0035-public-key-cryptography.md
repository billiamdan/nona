# ADR-0035: RustCrypto on the Head and Mbed TLS on the node supply P-256

**Status:** Accepted (the library on the Head), Proposed (the interface) · **Date:** 2026-12-24 · **Decided by:** the owner, on a proposal by the assistant

> **Note, 26 December 2026.** The same package signs on the Head now. [ADR-0038](0038-signatures-on-the-head.md) has looked at it again for that, as this record asks.

> **Note, 27 December 2026.** The project behind the package `p256` advises since 4 December against P-256 for new applications. That is about the curve and not about the package. The owner decided to keep P-256 beside the new methods ([ADR-0049](0049-nothing-rests-on-an-elliptic-curve-alone.md)).

This fills in the next row of [ADR-0026](0026-own-protocol-libraries.md) after [ADR-0030](0030-symmetric-cryptography.md). The library for ML-KEM and that for signatures are still to be chosen.

## Context

- The handshake of `nona-0` needs a key exchange on the curve P-256. On the node, TF-PSA-Crypto is there already and has it.
- On the Head it is a new dependency. ADR-0026 left the choice to spike S1, which has not run. The Head needs no measurement on a board for it.
- **EDHOC sends only the x-coordinate of a public key.** A library has to find the point to it and check that there is one. Neither ring nor graviola offers that.

Two candidates were left. Both got the same 4,368 keys on 24 December 2026: 350 that fit from the Wycheproof project, the edges of the field and 4,000 random ones. 2,060 of them had to be refused. Both were right every time and gave the same bytes.

| | `p256` from RustCrypto | `aws-lc-rs` from Amazon |
|---|---|---|
| Written in | Rust. No `unsafe` in the package itself | C and assembly, with a Rust interface |
| Examined by others | Never audited, as its own page says | The multiplication comes from a library with machine-checked proofs |
| New packages | 16 small ones | 9, one of them with 68 MB of C and assembly |
| Time for one exchange with its key pair | 0.12 ms | 0.03 ms |
| Also has | Nothing that is needed here | ML-KEM-768, but not AES-CCM |

## Decision

- **The Head uses `p256` 0.14.0 from RustCrypto** (Apache-2.0 or MIT), the project that supplies its ciphers. It keeps C code out of the process that everybody on the network can talk to.
- **The node uses TF-PSA-Crypto,** through the PSA interface. That takes whole points only, so the port has the library's own key parser find the point. Nona computes nothing on the curve by itself.
- **The interface has the shape of a key encapsulation mechanism:** a key pair for the node that begins, one call that answers a public key, and one that takes that answer. A later profile with ML-KEM-768 fits in without a change above it.
- **A received public key has a type of its own,** which only the check hands out. Without it nothing can be computed.
- **Random numbers come from the caller,** so that a test can use those of a published vector. They are the private key, so nobody may keep a copy. Whoever hands them to a handshake gets them back wiped ([ADR-0034](0034-how-nona-uses-edhoc.md)).

## Alternatives considered

| Option | Why not |
|---|---|
| `aws-lc-rs` | **The strongest alternative,** because of its proofs. It would put a large C library into the Head, which [ADR-0030](0030-symmetric-cryptography.md) avoided for the ciphers, and RustCrypto would stay beside it. If it is chosen for ML-KEM in step 7, P-256 can move there, and only `nona-crypto` changes |
| ring, graviola | They take whole points only |
| Find the point with code of our own | It is arithmetic on the curve, and that is borrowed |

## Consequences

- **What an unaudited package can do wrong is limited here.** Each private key serves one handshake. The one that answers uses its key once. The one that begins uses its key for every message 2 that it can read, until one of them leads on. So somebody who sees message 1 can measure as many answers as fit into a minute and a half. After that the key is gone. Before the same package signs anything with a key that lasts, this has to be looked at again.
- CI compares it with TF-PSA-Crypto on random keys, good and bad ones, and gives both the published cases.
- `subtle`, one of the new packages, is under the BSD-3-Clause licence, which is permissive ([ADR-0013](0013-licence.md)).
- The package `crypto-bigint` below it had an advisory in October 2026 (RUSTSEC-2026-0387: times that depended on secrets). The version locked here has the correction.

## Revisit when

A library is chosen for ML-KEM (step 7) or for signatures (step 8), or an advisory appears.

Evidence: the packages' own documentation and sources, the advisory database of RustSec as of 23 December 2026, and the test cases of [Wycheproof](https://github.com/C2SP/wycheproof).
