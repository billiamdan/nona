# ADR-0016: The node core is a portable C library; ESP-IDF hosts it first, Zephyr second

**Status:** Proposed · **Date:** 2026-12-12 · **Decided by:** proposed by the assistant from the research; awaits the owner's review

> **Note, 27 December 2026.** ESP-IDF v6.1.1 is installed, and spike S1 has run the core on an ESP32-S3 without a change. Its cryptography is reached through the PSA interface, as this record hoped ([ADR-0043](0043-limits-of-the-session-profiles.md)).

## Context

An Extension is not tied to one hardware architecture, and work starts on ESP32 boards from M5Stack. The firmware decision is easier once the node's protocol logic is treated as a library and not as a firmware: session, credentials, descriptor, lease, rule interpreter and link contract are portable code, and a firmware is whatever hosts that library on a given chip.

The research compared the foundations:

| Foundation | Reach | Weak point |
|---|---|---|
| ESP-IDF 6 | The whole ESP32 family; Wi-Fi, Bluetooth, ESP-NOW; two-slot updates, secure boot, provisioning | Espressif chips only |
| Zephyr | Nordic, Raspberry Pi, ST and Espressif chips | It has a board definition for the StickS3 and none for the Cardputer family; ESP-NOW under it is unconfirmed |
| Arduino on ESP32 | Many libraries | Carried by a community fork with tooling friction |
| MicroPython, UIFlow2 | Fast prototyping | Not a base for security-critical code |
| ESPHome | Hundreds of drivers | Configured at compile time; its API rests on a shared key |

## Decision

- **The node core is a C11 library in `firmware/core/`.** It includes no header of a chip vendor, a radio or an operating system, allocates no memory dynamically, and makes no assumption about threads: the host calls it with events and it returns.
- **A platform interface separates the core from its host.** A port implements it: time and timers, randomness, persistent storage, key storage, link adapters. Cryptography is reached through the PSA Crypto interface where the host offers it, which ESP-IDF 6 does; spike S1 confirms that the chosen libraries can use it.
- **Ports live in `firmware/ports/`:** `posix` first, which makes the core a simulated node on a development machine; `esp-idf` as the first microcontroller host; `zephyr` second, on a board that is not from Espressif, to prove the core is portable.
- **Boards live in `firmware/boards/`:** pins, drivers and the board's descriptor. First `m5stack-sticks3`, then `m5stack-cardputer-adv`.
- **A board carries only the drivers its current phase needs.**

## Alternatives considered

| Option | Why not |
|---|---|
| Write the firmware directly against ESP-IDF | The first port to another chip would be a rewrite |
| Zephyr first | The Cardputer has no board definition, and ESP-NOW is unconfirmed there. ESP-IDF is the shorter road to the first node |
| ESPHome as the base | Its nodes are configured at compile time and its security model is a shared key |
| Arduino | Tooling friction, and no advantage for a library that avoids platform headers anyway |

## Consequences

- Hardware independence becomes concrete: porting means writing a port, and the POSIX port proves the boundary from Phase 0.
- The platform interface must be designed with at least two hosts in mind before the second exists.
- The reference firmware has few drivers. Wrapping the core as an ESPHome component, to bring ESPHome's drivers inside the perimeter, is a possible later step that has not been tested.
- ESP-IDF is not installed on the development machine yet. Its version is pinned and recorded when it is.

## Revisit when

The Zephyr port shows that the platform interface leaks assumptions from ESP-IDF, or a needed chip family is served by neither host.

Evidence: [report](../../reports/Secure%20perimeter%20protocol%20and%20stack%20options.md), section "The node core is a library, and ESP-IDF 6 is its first host"; [Extension node notes](../../research_notes/Secure%20perimeter%20protocol%20and%20stack%20options/extension_node_messaging_and_firmware.md), section 3.
