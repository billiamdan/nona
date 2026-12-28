# ADR-0030: RustCrypto on the Head and Mbed TLS on the node supply the symmetric cryptography

**Status:** Accepted (the libraries), Proposed (the interface and the upkeep) · **Date:** 2026-12-23 · **Decided by:** the owner ("Add them"), on a proposal by the assistant

> **Note, 27 December 2026.** Spike S1 has measured the cipher and the hash on an ESP32-S3 ([ADR-0043](0043-limits-of-the-session-profiles.md)). To protect a short message takes about a quarter of a millisecond there. Before a node gets a real key, it has to be clear that AES takes the same time for every key on its chip ([open question 64](../open-questions.md#to-find-out)).
>
> **Note, 29 December 2026.** [ADR-0050](0050-the-first-real-node.md) proposes that the exit demo of Phase 1 does not wait for that, because its realm is thrown away. It has to be clear before a realm that is to last.

This fills in one row of [ADR-0026](0026-own-protocol-libraries.md), which borrows every cryptographic primitive and left the Rust library open. The libraries for P-256, ML-KEM and signatures are still to be chosen in spike S1.

## Context

- **OSCORE is the first part that needs cryptography:** the cipher AES-CCM-16-64-128, which RFC 8613 makes mandatory, and key derivation with HKDF and SHA-256. It needs no random numbers and no public keys.
- **On the Rust side the choice is narrow.** aws-lc-rs and ring, the two libraries that most products use, do not offer AES-CCM. RustCrypto does, in pure Rust.
- **On the node the choice is made by the platform.** ESP-IDF v6.1.1 contains Mbed TLS 4.1.1 and connects it to the chip's hardware for AES and SHA. It is used through the PSA interface, an open standard that other chip vendors offer too.

## Decision

**The libraries:**

| Side | Library | Version | Licence | Used for |
|---|---|---|---|---|
| Rust | `aes`, `ccm` | 0.9.4, 0.6.1 | MIT or Apache-2.0 | The cipher |
| Rust | `hkdf`, `sha2` | 0.13.0, 0.11.3 | MIT or Apache-2.0 | Key derivation |
| Rust | `zeroize` | 1.9.2 | MIT or Apache-2.0 | Wiping keys |
| C, tests on the host | TF-PSA-Crypto, the cryptographic half of Mbed TLS 4 | 1.1.2 | Apache-2.0 (or GPL-2.0-or-later; Nona uses it under Apache-2.0) | Both |
| C, on the chip | The copy that ESP-IDF brings | ESP-IDF's | The same | Both |

The Rust packages come from one project, RustCrypto. Together with what they need in turn they are 21 packages, all under MIT or Apache-2.0. `Cargo.lock` holds the exact versions and their checksums. The C library is fetched by CMake when the tests are built, and its checksum is in the build file. Neither is copied into this repository.

**One place on each side names a library:** the crate `nona-crypto` in Rust, and `firmware/ports/psa/` in C, which implements the interface `nona/crypto.h` of the node core. Everything else, the core included, sees only that interface. It follows four rules:

- **Keys go in or are made inside, and never come out.** In C a key is a number that stands for it; the bytes stay in the library.
- **A key can do one thing:** protect messages, or open them.
- **Sizes and limits are asked of the algorithm,** not written down where they are used.
- **Input and output never share memory.** The PSA standard allows it, but ESP-IDF builds Mbed TLS in a mode in which it is not supported. The tests on the host would have passed and the chip would have been left to chance.

**Upkeep.** A pinned version moves when a security release appears for it, in a change of its own. TF-PSA-Crypto 1.1 is a long-term branch, maintained until March 2029. Nothing watches for such releases automatically yet.

## Alternatives considered

| Option | Why not |
|---|---|
| aws-lc-rs or ring on the Head | No AES-CCM. They stay candidates for other primitives |
| OpenSSL through the `openssl` package | It has AES-CCM and more eyes on it. It also brings a large C library and foreign-function code into the Head |
| wolfSSL on the node | Its open licence is the GPL ([ADR-0013](0013-licence.md) asks for a permissive one), and ESP-IDF does not bring it |
| The chip vendor's AES functions directly | They would tie the core to one vendor ([ADR-0016](0016-firmware-foundation.md)) |
| Another cipher, for which more audited libraries exist | AES-CCM is the one every OSCORE implementation has to support, and it is part of the cipher suite chosen in [ADR-0027](0027-post-quantum-sessions.md). Its 8-byte tag also saves air time on LoRa |

## Consequences

- **The `ccm` package has never been audited;** its own page says so. The evidence for it here is indirect: every case that NIST and Google's Wycheproof project have published for keys of 128 bits, and a test that lets it and Mbed TLS protect the same random messages and compares every byte ([quality bar](../quality-bar.md)).
- **Wiping is as good as the libraries allow.** The key objects are wiped when they are dropped. `hkdf` leaves copies of derived keys on the stack that nobody outside can reach to wipe.
- Building the C tests for the first time needs the internet, for a download of 4.5 MB.
- **The chip gets its fixes from Espressif.** ESP-IDF v6.1.1 carries Mbed TLS 4.1.1. Version 4.1.2 of 16 November 2026 closes side channels in AES and in P-256. Which ESP-IDF release brings it has to be checked before Phase 1.
- Known weaknesses of two packages deep in the Rust tree, `ctutils` and `cmov` (RUSTSEC-2026-0385 and RUSTSEC-2026-0003), are fixed in the versions locked here.

## Revisit when

An advisory appears for one of these libraries. aws-lc-rs gains AES-CCM. Or spike S1 picks a library for the other primitives that covers these too.
