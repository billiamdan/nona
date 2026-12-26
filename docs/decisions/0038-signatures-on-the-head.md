# ADR-0038: RustCrypto signs on the Head, with extra random bytes and a check of its own work

**Status:** Accepted (the library), Proposed (the interface) · **Date:** 2026-12-26 · **Decided by:** the owner, on a proposal by the assistant

This fills in the next row of [ADR-0026](0026-own-protocol-libraries.md) after [ADR-0030](0030-symmetric-cryptography.md) and [ADR-0035](0035-public-key-cryptography.md). The library for ML-KEM and ML-DSA is still to be chosen.

## Context

- **The root and the Heads sign credentials** ([ADR-0037](0037-how-nona-uses-credentials.md)) with ECDSA on P-256. On the node TF-PSA-Crypto checks signatures already.
- **These keys last for years.** ADR-0035 chose `p256` from RustCrypto for the key exchange, where a private key lives for one handshake, and asked to look again before the same package signs anything.
- **ECDSA is unforgiving.** Every signature needs a number that nobody can guess. If a few bits of it leak each time, some thousands of signatures give away the private key. If one comes twice, two are enough.

**The candidates** on 26 December 2026:

| | `ecdsa` 0.17.1 with `p256` 0.14.0, from RustCrypto | `aws-lc-rs` 1.20.0 from Amazon |
|---|---|---|
| Written in | Rust | C and assembly, with a Rust interface |
| New packages | 3 small ones: `ecdsa`, `rfc6979`, `signature` | 9, one of them with 68 MB of C and assembly |
| Licence | MIT or Apache-2.0 | ISC, Apache-2.0 and others, all permissive |
| Examined by others | Never audited, as its own page says | The multiplication and the inversion on P-256 have machine-checked proofs |
| Advisories in 2026 | One about signatures, for the curve P-521 only (RUSTSEC-2026-0662). 0.17.1 is the corrected version. Three about times that depended on secrets, in packages below it ([ADR-0030](0030-symmetric-cryptography.md), [ADR-0035](0035-public-key-cryptography.md)). All are corrected in the versions locked here | Five, about certificates, revocation lists, signed messages in the form PKCS #7 and the timing of AES-CCM. None about ECDSA. All are corrected |
| 262 cases of Wycheproof | All right | All right |
| 21,200 random signatures of each, checked by the other | All right | All right |
| Time to sign, and to check | 0.09 ms, 0.09 ms | 0.01 ms, 0.02 ms |
| Random numbers | From the caller | Its own. A test cannot repeat a signature |

**Does the time tell something about the secret?** Both packages are written so that the program takes the same steps for every secret. On newer ARM processors that is not enough. They can need a different time for different values, unless a switch for data-independent timing is set (DIT). Neither of the two sets it by default.

## Decision

- **The Head signs and checks with `ecdsa` 0.17.1 and `p256`.** They come from the project that supplies its ciphers, and keep C code out of the process that everybody on the network can talk to.
- **The one-time number comes from the private key, from what is signed, and from 32 random bytes** (RFC 6979 with the additional data of its section 3.6). If the random numbers are bad, it is still a different one for every record. If they are good, the same record is never signed in the same way twice, so nobody can average over a repeated measurement or compare a disturbed computation with an undisturbed one.
- **Every signature is checked before it is given out.** One that was computed wrongly can give away the private key.
- **Only `nona-crypto` names the package.** If a reason appears, the library can be changed there and nowhere else.
- **The random bytes come from the caller,** as for the key exchange, so that tests can repeat what was published.
- **In C there is no signing yet.** The node checks signatures, and can compute the public key that belongs to its private one.

## Alternatives considered

| Option | Why not |
|---|---|
| `aws-lc-rs` | **The strongest alternative,** because of its proofs. It would put a large C library into the Head and need a C compiler for every build. If it is chosen for ML-DSA, signatures can move there, too |
| `libcrux-ecdsa` | Rust that was translated from verified code. It is at version 0.0.12, and in November 2026 it leaked bits of the one-time number itself, in a part that was not verified (RUSTSEC-2026-0625) |
| `graviola` | Verified assembly from the same source as Amazon's. It runs on newer processors only, and not on a Raspberry Pi 4 |
| `ring` | Its last release was in March 2025 |
| Random numbers alone, without RFC 6979 | One bad random number would give away the key |
| RFC 6979 alone | The same record signed twice is the same computation twice, which helps whoever can measure or disturb it |

## Consequences

- **A never audited package now holds keys that last.** What speaks for it are the published cases, the comparison with TF-PSA-Crypto on random keys in CI, and that on the development machine the number of instructions did not depend on the one-time number. What limits the damage: the root signs a few times in its life and can do so on a computer without a network, and a Head signs when somebody admits a node.
- **That changes as soon as a Head signs something regularly:** leases and rule tables from Phase 2 on (chapters 6 and 7), the next credentials of Clients, and the entries of its event log (chapter 10). All of them are signed with the same key. Then somebody can cause signatures and measure them. Before that, a Head on an ARM processor should set the switch. This crate cannot do it, because it contains no `unsafe` code. It is an [open question](../open-questions.md#to-find-out).
- **A signing key is wiped when it is dropped, but not every copy of it.** The library hands it over by value. After making one and dropping it, four copies were still on the stack on the development machine. So the owner's program should sign in a process that ends right after that.
- Signing takes 0.2 ms on the development machine, the check included.

## Revisit when

An advisory appears for one of these packages, a library is chosen for ML-DSA, or a Head is about to sign something regularly, or something that strangers can ask for.

Evidence: the packages' own documentation and sources, the advisory database of RustSec as of 24 December 2026, the test cases of [Wycheproof](https://github.com/C2SP/wycheproof), and a comparison of the two on the development machine, an M5 Pro.
