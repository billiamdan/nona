# Firmware

The Extension node firmware, written in C ([ADR-0015](../docs/decisions/0015-rust-head-c-firmware.md)). It is a portable core library plus a thin layer for each platform and each board ([ADR-0016](../docs/decisions/0016-firmware-foundation.md)).

| Folder | What it holds | State on 23 December 2026 |
|---|---|---|
| [core/](core/) | The node core: session, credentials, descriptor, lease, rule interpreter, link contract. C11, no platform headers. Builds and runs its tests on the host. | The encoding, [nona/cbor.h](core/include/nona/cbor.h); CoAP messages, [nona/coap.h](core/include/nona/coap.h); their protection with OSCORE, [nona/oscore.h](core/include/nona/oscore.h); what the core asks of a cryptographic library, [nona/crypto.h](core/include/nona/crypto.h). The protocol version constant |
| [ports/](ports/README.md) | One folder per host platform: `posix` (the simulated node), `esp-idf`, later `zephyr`. And `psa`, which they share | `psa`: the cryptography, borrowed from Mbed TLS |
| [boards/](boards/README.md) | One folder per board: pins, drivers and the board's descriptor | Empty |

## Rules for the core

- No header of a chip vendor, a radio or an operating system. Everything the core needs from its host (time, randomness, storage, keys, links) comes through a platform interface that a port implements. So far that interface has one part, the ciphers and keys of [nona/crypto.h](core/include/nona/crypto.h). The rest arrives with the first port in Phase 0.
- No dynamic allocation. Buffers are static or handed in by the caller.
- Warnings are errors. On the host the tests run under AddressSanitizer and UndefinedBehaviorSanitizer, and anything that those find fails the test.
- The core implements the specification in [spec/](../spec/README.md) and is checked against the test vectors in [spec/vectors/](../spec/vectors/README.md), the same files the Rust side is checked against.

## Build and test on the host

```bash
cmake -S firmware/core -B build/firmware-core
cmake --build build/firmware-core
ctest --test-dir build/firmware-core --output-on-failure
```

The first command downloads TF-PSA-Crypto, the cryptographic half of Mbed TLS, and compares its checksum ([ADR-0030](../docs/decisions/0030-symmetric-cryptography.md)). To build without the internet, unpack that version somewhere and pass `-DFETCHCONTENT_SOURCE_DIR_TF_PSA_CRYPTO=<folder>`. Pass `-DNONA_SANITIZE=OFF` to build without the sanitizers.

The build also makes two small programs that do on the C side whatever they are asked, one line at a time: `cbor_judge` for the encoding and `session_judge` for the rest. Other tests talk to them:

- `cargo test --workspace -- --ignored` compares the C side with the Rust side. CI runs it.
- [core/tests/cbor_outside.py](core/tests/cbor_outside.py) and [core/tests/oscore_outside.py](core/tests/oscore_outside.py) compare the C side with implementations by other people. They run by hand.

The folder [core/proofs/](core/proofs/) holds proofs for CBMC: that the code never leaves its memory, whatever the size of a message, and that no number is used twice and no request accepted twice ([ADR-0032](../docs/decisions/0032-proofs-of-the-protocol-code.md)). They run by hand, on the source as it is, and need nothing that the build makes:

```bash
python3 firmware/core/proofs/prove.py
```

How far each part has been checked is in [docs/quality-bar.md](../docs/quality-bar.md).

## What is not here yet

Nothing in this folder runs on a microcontroller. ESP-IDF is not installed on the development machine; installing it is the first step of spike S1 and of Phase 1 in the [roadmap](../docs/roadmap.md).
