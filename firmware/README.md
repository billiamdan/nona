# Firmware

The Extension node firmware, written in C ([ADR-0015](../docs/decisions/0015-rust-head-c-firmware.md)). It is a portable core library plus a thin layer for each platform and each board ([ADR-0016](../docs/decisions/0016-firmware-foundation.md)).

| Folder | What it holds | State on 12 December 2026 |
|---|---|---|
| [core/](core/) | The node core: session, credentials, descriptor, lease, rule interpreter, link contract. C11, no platform headers. Builds and runs its tests on the host. | The protocol version constant and one test |
| [ports/](ports/README.md) | One folder per host platform: `posix` (the simulated node), `esp-idf`, later `zephyr` | Empty |
| [boards/](boards/README.md) | One folder per board: pins, drivers and the board's descriptor | Empty |

## Rules for the core

- No header of a chip vendor, a radio or an operating system. Everything the core needs from its host (time, randomness, storage, keys, links) comes through a platform interface that a port implements. That interface is not written yet; it arrives with the first port in Phase 0.
- No dynamic allocation. Buffers are static or handed in by the caller.
- Warnings are errors. On the host the tests run under AddressSanitizer and UndefinedBehaviorSanitizer.
- The core implements the specification in [spec/](../spec/README.md) and is checked against the test vectors in [spec/vectors/](../spec/vectors/README.md), the same files the Rust side is checked against.

## Build and test on the host

```bash
cmake -S firmware/core -B build/firmware-core
cmake --build build/firmware-core
ctest --test-dir build/firmware-core --output-on-failure
```

Pass `-DNONA_SANITIZE=OFF` to the first command to build without the sanitizers.

## What is not here yet

Nothing in this folder runs on a microcontroller. ESP-IDF is not installed on the development machine; installing it is the first step of spike S1 and of Phase 1 in the [roadmap](../docs/roadmap.md).
