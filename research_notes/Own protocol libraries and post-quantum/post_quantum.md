# Post-quantum: what exists, what it costs, who asks for it

**Date:** 22 December 2026. Evidence for [ADR-0027](../../docs/decisions/0027-post-quantum-sessions.md) and [ADR-0028](../../docs/decisions/0028-two-signatures-on-long-lived-records.md). The drafts and guidelines were read in their original text unless a line says otherwise.

## What a large quantum computer would break

| Part of Nona | Today | Broken? | When it matters |
|---|---|---|---|
| Message protection (OSCORE) | AES-128, SHA-256 | No | It stays as it is |
| Key exchange in the handshake | P-256 | Yes, and for traffic recorded earlier | From the first day anything private crosses a path that someone can record |
| Proving who is who in the handshake | P-256 keys | Yes, but only live, once such a computer exists | Before that day |
| Signatures on credentials, records and firmware | ES256 | Yes, by forging new ones | Before that day. Slow to change on devices in the field |

## The standards

| Document | State | What it gives |
|---|---|---|
| FIPS 203 and 204 | Final | ML-KEM (key exchange) and ML-DSA (signatures) |
| RFC 9964 | Published, 2026 | ML-DSA in COSE, the signature format Nona uses |
| [EDHOC with a pre-shared key](https://datatracker.ietf.org/doc/draft-ietf-lake-edhoc-psk/), version 11 | Working group finished; publication requested | Method 4, with test vectors and resumption keys |
| [Post-quantum suites for EDHOC](https://datatracker.ietf.org/doc/draft-ietf-lake-pqsuites/), version 02 | Working-group draft | ML-KEM in the existing message fields. Suites with ML-KEM-512 or ML-KEM-1024. None with ML-KEM-768 and no hybrid; it says hybrids could be registered later |
| [KEM authentication for EDHOC](https://datatracker.ietf.org/doc/draft-ietf-lake-authkem-edhoc/), version 01 | Working-group draft, early | Authentication with static ML-KEM keys, no signatures, five messages |
| [Concrete hybrid KEMs](https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/), version 04 | Research-group draft | Ready combinations such as P-256 with ML-KEM-768 |

The working group is renaming EDHOC to LAKE. RFC 9528 keeps its number, and these notes keep the old name.

## Which handshake has a post-quantum future

| EDHOC method | How the sides authenticate | Post-quantum path |
|---|---|---|
| 0 | Signatures | Yes: ML-KEM and ML-DSA |
| 1, 2 | One signature, one static Diffie-Hellman key | No |
| **3** | **Static Diffie-Hellman keys. The profile proposed in ADR-0014** | **No** |
| 4 | A pre-shared key | Yes. The shared key already resists; an ML-KEM suite adds forward secrecy |
| 5 (number suggested) | Static ML-KEM keys | Yes, by design |

The suites draft says it plainly: methods that need a Diffie-Hellman key exchange for authentication cannot be used with ML-KEM. The profile chosen on 12 December is the one method family with no way forward.

**What a pre-shared key does and does not give.** With ordinary P-256 beside it, recorded traffic stays secret and both sides stay authenticated even against a quantum computer, as long as the shared key stays secret. What is lost is forward secrecy: someone who records traffic, later steals the shared key and has a quantum computer can read the past. A [formal analysis](https://sancy.iut.uca.fr/~lafourcade/PAPERS/PDF/Formal_Verification_of_EDHOC_PSK__A_Symbolic_Approach_with_SAPIC.pdf) of version 06 of the draft reaches the same result.

**A key that is replaced after every handshake narrows that loss.** The draft can derive a new shared key from each finished handshake. If both sides erase the old one, a thief finds only the newest key, and it does not lead back to the earlier ones. This is our reading of the key schedule. It holds only if the first key is erased too. It needs an outside check.

**Shared keys are bound to a hash function.** The draft allows a key only with suites that use the hash it was made for. A key from a suite based on SHAKE256 cannot be used later with suite 2, which uses SHA-256.

## What each option costs on the link

Computed by [handshake_cost.py](handshake_cost.py) from the message layouts in the documents above. The first three rows reproduce published sizes. Assumed: one-byte identifiers, credentials named by reference, and 6 bytes of link header per frame.

| Handshake | Bytes | ESP-NOW frames (250-byte / 1,470-byte) | LoRa, spreading factor 7: time on air | Wait under a 1 % duty cycle |
|---|---|---|---|---|
| Static Diffie-Hellman, P-256 (ADR-0014) | 101 | 3 / 3 | 0.3 s | 0.2 min |
| Signatures, P-256 | 216 | 3 / 3 | 0.4 s | 0.4 min |
| **Pre-shared key, P-256** | **92** | **4 / 4** | **0.3 s** | **0.2 min** |
| Pre-shared key, ML-KEM-512 | 1,614 | 10 / 4 | 2.7 s | 2.3 min |
| **Pre-shared key, P-256 and ML-KEM-768 together** | **2,448** | **13 / 4** | **4.0 s** | **3.5 min** |
| KEM authentication, ML-KEM-512 | 3,207 | 17 / 5 | 5.3 s | 4.5 min |
| KEM authentication, ML-KEM-768 | 4,551 | 21 / 5 | 7.4 s | 6.3 min |
| Signatures, ML-KEM-512 and ML-DSA-44 | 6,445 | 29 / 6 | 10.4 s | 8.7 min |
| Signatures, ML-KEM-768 and ML-DSA-65 | 8,927 | 38 / 8 | 14.4 s | 12.1 min |

"Wait" is for the side that sends more. At spreading factor 12, the slowest, the same hybrid handshake takes two minutes on air and well over an hour of waiting. Current ESP-IDF allows ESP-NOW frames of 1,470 bytes between nodes that both support them; the older limit is 250.

## What it costs on the chip

- **Time is not the problem.** Espressif's [sample output](https://github.com/espressif/esp-pqc) at 240 MHz shows ML-KEM-768 at 5 to 6 ms per operation, ML-DSA-65 verifying in 22 ms and signing in 129 ms on average (32 to 519 ms). It does not name the chip. A classical handshake takes 290 to 400 ms on an ESP32 by a C library's own benchmark. Espressif calls its component experimental.
- **Memory needs a plan.** The largest single stack frame, compiled for the ESP32-S3, is 13,168 bytes for ML-KEM-768 and 8,304 for ML-KEM-512. ML-DSA-65 with reduced memory needs 10,288 to verify and 11,584 to sign. The 16 KB of RAM that ADR-0014 allowed for the whole session layer is too tight for a post-quantum handshake.
- **Code:** about 13 KB for ML-KEM and 17 KB for ML-DSA.
- Nothing has been run on the owned boards yet. Spike S1 does that.

## Who asks for it, and when

| Source | Key exchange | Signatures |
|---|---|---|
| [NIST IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf), final, October 2026 (US federal use) | P-256 deprecated after 2030, disallowed after 2035. Most sensitive systems by the end of 2030 | The same, with the most sensitive systems by the end of 2031 |
| [BSI TR-02102-1](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf?__blob=publicationFile), version 2026-01 (Germany, a recommendation) | Classical alone only until the end of 2031, or 2030 for very high protection | Classical alone only until the end of 2035 |
| [EU roadmap](https://digital-strategy.ec.europa.eu/en/policies/post-quantum-cryptography), June 2025 (for Member States) | High-risk uses by the end of 2030 | No separate date on the page read |

- **They disagree on parameters, and one choice satisfies both.** NIST recommends ML-KEM-768 by default. BSI recommends ML-KEM-768 or ML-KEM-1024, and only in combination with a classical key exchange. P-256 with ML-KEM-768 fits both. ML-KEM-512, which the small EDHOC suites use, fits NIST's lowest category and is not on BSI's list.
- **For signatures** BSI lists ML-DSA-65 and ML-DSA-87, together with a classical signature. Hash-based signatures may stand alone.
- BSI strongly recommends that a product meant to live beyond 2030 can be upgraded, and that the update mechanism itself uses post-quantum signatures.
- No obligation was found that applies to a private household. The text of the EU's Cyber Resilience Act was not checked for this.

## What is still uncertain

- No proof was found for EDHOC with ML-KEM. The suites draft leaves it for future work. The Noise framework has one for its post-quantum variant ([ePrint 2022/539](https://eprint.iacr.org/2022/539)), which keeps Noise worth having as the fallback.
- Apart from the pre-shared-key draft, the drafts will still change.
- Published ESP32-S3 timings were not found.
