# Ports

One folder per host platform. A port implements the platform interface the [core](../core/) asks for (time and timers, randomness, key storage, persistent storage, link adapters) and nothing else. A port holds no protocol logic.

| Port | Purpose | Arrives in |
|---|---|---|
| `posix` | Runs the core as a process on a development machine: the simulated Extension node used by tests and by the walking skeleton | Phase 0 |
| `esp-idf` | The first microcontroller host, for the ESP32 family | Phase 1 (spike S1 uses it first) |
| `zephyr` | The second host, to prove the core on a chip that is not from Espressif | Later |

None exists yet. See the [roadmap](../../docs/roadmap.md).
