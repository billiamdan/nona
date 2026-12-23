# Audit of the protocol libraries

**Date:** 22 December 2026. Evidence for [ADR-0026](../../docs/decisions/0026-own-protocol-libraries.md). The question was whether the EDHOC, OSCORE and CoAP libraries Nona meant to use are good enough, or whether it should write its own.

## How it was done

- Each library was cloned on the day. The code that handles a peer's input and the session's state was read, with the issue tracker, the releases and the published advisories.
- Each C library was compiled for the ESP32-S3 (gcc 8.4.0, `-Os`) to measure code size.
- Three checks were run on the development machine: a malformed public key sent to lakers, a model test of the replay window for two OSCORE libraries, and a comparison of the pre-shared-key messages of lakers and libedhoc.
- **Not done:** a full review of any library, and any measurement of time or memory on a board. An absence of findings below means "not found in this pass".

## The candidates

| Library | Provides | Language | Licence | Commit read | Who writes it |
|---|---|---|---|---|---|
| [lakers](https://github.com/lake-rs/lakers) | EDHOC | Rust | BSD-3-Clause | `86c5075`, 15 December 2026 | A group around Inria; 210 commits in 12 months |
| [libedhoc](https://github.com/kamil-kielbasa/libedhoc) | EDHOC | C | MIT | `0363bd3`, 25 September 2026 (v2.3.3) | One main author: 71 of 82 commits |
| [uoscore-uedhoc](https://github.com/eriptic/uoscore-uedhoc) | OSCORE and EDHOC | C | Apache-2.0 and MIT | `83e52d0`, December 2026 | A small group; active in December 2026 |
| [liboscore](https://gitlab.com/oscore/liboscore) | OSCORE | C, with a Rust wrapper | BSD-3-Clause | `c1117e2` | A small group |
| [libcoap](https://github.com/obgm/libcoap) | CoAP and OSCORE | C | BSD-style | `4c912647`, December 2026 | About 50 authors; fuzzed in OSS-Fuzz |
| [coapcore](https://github.com/ariel-os/ariel-os) | CoAP server security, built on lakers and liboscore | Rust | MIT or Apache-2.0 | `00b3173`, 18 December 2026 | The Ariel OS project; server side only |
| [coap-lite](https://github.com/martindisch/coap-lite) | CoAP messages | Rust | MIT or Apache-2.0 | not read | No release since May 2025 |

libedhoc was missing from the first research round. It is the closest to what Nona needs.

## What was found

**lakers.** More alive than [ADR-0014](../../docs/decisions/0014-protocol-strategy.md) says. The release on crates.io is from February 2025 and has static-key authentication; the unreleased main branch has methods 0, 3 and 4 and machine-checked proofs that several modules cannot panic. Its tests carry all four messages of the pre-shared-key draft's current version, 11.

- It has cipher suite 2 only, and its data types fix every key at 32 bytes. An ML-KEM-768 key has 1,184. Post-quantum support would mean reworking its core types.
- **A malformed key stops the program.** The first handshake message carries a P-256 x-coordinate, and about half of all 32-byte values are not on the curve. Of 16 arbitrary values, 8 made the responder panic. The sender needs no credential. The project has known since 2023 ([issue 93](https://github.com/lake-rs/lakers/issues/93)); two fixes are open and unmerged.
- No key wiping and no fuzzing were found by search.

**libedhoc.** The best design of the group. Key exchange is modelled as a key encapsulation mechanism, private keys are only ever handles, and secrets are wiped. It has all five methods, the vectors of RFC 9529, seven fuzz targets and an experimental ML-KEM-512 suite.

- One person carries it. It follows older drafts: pre-shared keys at version 08 (now 11) and post-quantum suites at version 00 (now 02).
- Its pre-shared-key handshake still matches lakers. The example messages of versions 08 and 11 differ only because the examples name the key differently. Given the example values of version 08, lakers produces exactly the messages that libedhoc's tests expect. A live handshake between the two has not been run.
- It covers far more than Nona needs: about 11,600 lines of C without its cipher suites.

**uoscore-uedhoc.** Small and complete for the classical suites. It has no pre-shared-key method and no post-quantum suite, and its handshake calls block until the peer answers.

- **Every release from v2.0.0 to v3.2.0 accepts replayed requests** once sequence numbers pass 255, because only the first byte of the number is recorded. Fixed on the main branch on 4 November 2026 (commit `c9e2622`). No release contains the fix.
- A one-byte write past a buffer, reachable by an authenticated peer, was open on the day (pull request 117).

**liboscore.** The smallest and cleanest OSCORE code. Its replay code carries the comment "This definitely needs a unit test". The model test below found a defect there.

**libcoap.** The most used and most examined, and by far the largest. 19 entries in the national vulnerability database, among them four in its OSCORE code. That number also shows that people look. lakers, libedhoc, uoscore-uedhoc and liboscore have no entry, which more likely means that few have looked.

**coapcore.** Covers only the server side and builds on the released lakers and on liboscore, so it inherits both. Its documentation warns that debug logs may show key material.

## The same hundred lines, wrong three times

OSCORE's protection against replay is a small piece of state: the highest number seen and a window of recent ones. All three C libraries had it wrong at some point.

| Library | Defect | Effect | State on 22 December 2026 |
|---|---|---|---|
| uoscore-uedhoc | Records only the first byte of the sequence number | Replayed requests are accepted | Fixed on the main branch, not in a release |
| libcoap | Moves the window before checking that the message is genuine, and restored it incompletely | One forged message can make a peer's real ones be refused | Fixed in October 2026 (commit `537d06f5`), not in a release |
| liboscore | Shifts a 32-bit value by 32, which C leaves undefined | A genuine message is refused after a jump of exactly that size | Present. Not found in its issue tracker |

The model test remembers every number accepted and compares each verdict with that list. It took about 60 lines and ran 12 million messages through each library in seconds:

| Code under test | Replays accepted | Genuine recent messages refused |
|---|---|---|
| uoscore-uedhoc, called as in the releases | 1,681,912 | 0 |
| uoscore-uedhoc, called as on the main branch | 0 | 0 |
| liboscore | 0 | 55,551 |
| liboscore with the shift corrected (one line) | 0 | 0 |

The compiler's undefined-behaviour sanitizer confirms the liboscore defect ("shift exponent 32 is too large for 32-bit type"). The first row reproduces the released behaviour by passing the first byte of the number, as the release's code does.

The lesson is not that these authors are careless. It is that this code is small enough to be tested completely, and nobody had done it.

## Code size on the ESP32-S3

Bytes of code, compiled for size. "Linked" counts only what is reachable from the entry points a node would call.

| Part | Code | Measured as |
|---|---|---|
| OSCORE, liboscore | 7,269 | linked, without cryptography and CoAP |
| OSCORE, uoscore | 13,498 | linked, without cryptography |
| EDHOC, uedhoc | 24,247 | linked, without cryptography |
| EDHOC, libedhoc with its CBOR code | 37,180 | linked, without cryptography and cipher suites |
| ML-KEM-512 / ML-KEM-768, mlkem-native | 13,292 / 13,073 | whole library |
| ML-DSA-44 / ML-DSA-65, mldsa-native, reduced memory | 17,802 / 17,313 | whole library |

## What this supports

- **For writing the protocol layer:** the parts are small, their standards are public and have test vectors, and no candidate has all of: a post-quantum path, a pre-shared-key method at the current draft, tested replay state, and more than one maintainer.
- **For never writing the primitives:** [mlkem-native](https://github.com/pq-code-package/mlkem-native) and [mldsa-native](https://github.com/pq-code-package/mldsa-native) (version 2.1.0 of both, November 2026; Apache-2.0, ISC or MIT) have machine-checked proofs of memory safety and are used in AWS-LC and liboqs. Nothing written here would match that.
- **For keeping the others as test partners:** they were written by other people from the same standards, so agreeing with them is evidence that our two sides agreeing with each other is not.
- **Proofs have edges.** The library libcrux is formally verified, and a 2026 paper lists thirteen vulnerabilities in it and its sister library, nine of them in the unverified code around the proofs. A proof covers what it covers.

## Sources

The repositories linked above, read on 22 December 2026. "Verification Theatre", [ePrint 2026/192](https://eprint.iacr.org/2026/192). RFC 8613, section 7.4, for the replay window.
