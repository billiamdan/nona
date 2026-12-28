# Firmware

The Extension node firmware, written in C ([ADR-0015](../docs/decisions/0015-rust-head-c-firmware.md)). It is a portable core library plus a thin layer for each platform and each board ([ADR-0016](../docs/decisions/0016-firmware-foundation.md)).

| Folder | What it holds | State on 27 December 2026 |
|---|---|---|
| [core/](core/) | The node core: session, credentials, descriptor, lease, rule interpreter, link contract. C11, no platform headers. Builds and runs its tests on the host. | The encoding, [nona/cbor.h](core/include/nona/cbor.h); CoAP messages and datagrams, [nona/coap.h](core/include/nona/coap.h); large bodies in blocks, [nona/block.h](core/include/nona/block.h); the protection of messages with OSCORE, [nona/oscore.h](core/include/nona/oscore.h); the conversation with one other node, [nona/peer.h](core/include/nona/peer.h); the handshake, [nona/edhoc.h](core/include/nona/edhoc.h), and what is around it, [nona/handshake.h](core/include/nona/handshake.h); signed records, [nona/record.h](core/include/nona/record.h), and the credentials that say what a node is, [nona/credential.h](core/include/nona/credential.h); what a node offers, [nona/descriptor.h](core/include/nona/descriptor.h), how it answers requests and when it reports something, [nona/node.h](core/include/nona/node.h), and why it refuses something, [nona/reason.h](core/include/nona/reason.h); what the core asks of a cryptographic library, [nona/crypto.h](core/include/nona/crypto.h). The protocol version constant |
| [extension/](extension/) | The program around the core that is the same on every board: it keeps a session, answers the Head, reports what changes, and stores its records. C11, no platform headers. It gets a clock, random numbers, a storage and a way to send as functions | [nona/extension.h](extension/include/nona/extension.h). The simulated node uses it ([ADR-0048](../docs/decisions/0048-how-nonad-works.md)) |
| [ports/](ports/README.md) | One folder per host platform: `posix` (the simulated node), `esp-idf`, later `zephyr`. And `psa`, which they share | `psa`: the cryptography, borrowed from Mbed TLS. `posix`: UDP, time, random numbers and small files that survive a loss of power, on a development machine, and the input of a node for the tests |
| [boards/](boards/README.md) | One folder per board: pins, drivers and the board's descriptor | `simulated`: a program on a computer, with a temperature and a relay |
| [measure/](measure/README.md) | No part of the firmware: a program that measures what a session costs on an ESP32-S3 ([ADR-0043](../docs/decisions/0043-limits-of-the-session-profiles.md)) | Used once, for spike S1 |

## Rules for the core

- No header of a chip vendor, a radio or an operating system. Everything the core needs from its host (time, randomness, storage, keys, links) comes through a platform interface that a port implements. So far that interface has one part, the ciphers and keys of [nona/crypto.h](core/include/nona/crypto.h). Datagrams, the time, random numbers and what has to be stored need none: whoever calls [nona/peer.h](core/include/nona/peer.h) and [nona/handshake.h](core/include/nona/handshake.h) hands them over. In a node that is [extension/](extension/), which gets them from the port.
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

The build also makes two small programs that do on the C side whatever they are asked, one line at a time: `cbor_judge` for the encoding and `session_judge` for the rest. A third one, `coap_node`, is a node on the network: it answers over UDP on this machine, and asks what it is told to. Its key is set by hand, or comes from a handshake, as a node or as a Head. Then there is `simulated-node`, the node of [the demo](../docs/demo.md), and `node_judge`, the same node without a computer around it: a test plays its clock, its network and its storage. Other tests talk to them:

- `cargo test --workspace -- --ignored` compares the C side with the Rust side, lets the two talk to each other over UDP, and plays the demo. CI runs it.
- [core/tests/cbor_outside.py](core/tests/cbor_outside.py), [core/tests/oscore_outside.py](core/tests/oscore_outside.py), [core/tests/coap_outside.py](core/tests/coap_outside.py), [core/tests/edhoc_outside.py](core/tests/edhoc_outside.py) and [core/tests/credential_outside.py](core/tests/credential_outside.py) compare the C side with implementations by other people, the last three also the Rust side. They run by hand.

The folder [core/proofs/](core/proofs/) holds proofs for CBMC: that the code never leaves its memory, whatever the size of a message; that no number is used twice and no request accepted twice; that a conversation keeps to its times and limits; that no old shared key goes before the node has the next one; that a credential is accepted only if it has passed every check; and that a board is never asked to do what its descriptor does not allow ([ADR-0032](../docs/decisions/0032-proofs-of-the-protocol-code.md)). They run by hand, on the source as it is, and need nothing that the build makes:

```bash
python3 firmware/core/proofs/prove.py
```

Six steps run at the same time, and with `--jobs` another number. All of them take about half an hour and more than 30 GB of memory.

How far each part has been checked is in [docs/quality-bar.md](../docs/quality-bar.md).

## Limits for the chip

```bash
python3 firmware/limits.py
```

This compiles the core, the port to the borrowed cryptography and the program around the core for the ESP32-S3, and compares them with limits for flash, memory and stack. It also fails if this code uses a function from outside that is not on a short list. `malloc` is not on it. It needs the compiler of ESP-IDF v6.1.1, and the folder that `cmake -S firmware/core -B build/firmware-core` makes. CI runs it with every change. [The quality bar](../docs/quality-bar.md#the-limits-for-the-chip) says what it counts and what it does not see.

## What is not here yet

There is no firmware for a microcontroller yet. The core and its cryptography have run on an ESP32-S3, in the program that [measures](measure/README.md) them. The ESP-IDF port and the first board with a chip come with Phase 1 of the [roadmap](../docs/roadmap.md).
