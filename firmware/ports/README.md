# Ports

One folder per host platform. A port implements the platform interface the [core](../core/) asks for (time and timers, randomness, key storage, persistent storage, link adapters) and nothing else. A port holds no protocol logic.

| Port | Purpose | Arrives in |
|---|---|---|
| [psa](psa/) | The cryptography of the core, [nona/crypto.h](../core/include/nona/crypto.h), over the PSA Crypto API. Every platform with that API can use it: ESP-IDF, Zephyr, and the tests on a development machine | Exists |
| [posix](posix/) | Runs the core as a process on a development machine: the simulated Extension node used by tests and by the walking skeleton | Exists as far as step 4 of the session layer needs it: UDP on this machine, the time, random numbers, and one stored number. It also reads the standard input line by line. The core does not ask for that, but the node of the tests is told there what to do. The rest comes with the walking skeleton in Phase 0 |
| `esp-idf` | The first microcontroller host, for the ESP32 family | Phase 1 (spike S1 uses it first) |
| `zephyr` | The second host, to prove the core on a chip that is not from Espressif | Later |

See the [roadmap](../../docs/roadmap.md).
