# Ports

One folder per host platform. A port implements the platform interface the [core](../core/) asks for (time and timers, randomness, key storage, persistent storage, link adapters) and nothing else. A port holds no protocol logic.

So far the core asks for one part of that, the ciphers and keys of [nona/crypto.h](../core/include/nona/crypto.h). Datagrams, the time, random numbers and what has to be stored are handed over by the program that calls the core, and that program gets them from the port.

Some rules only a port can keep, because the core does not see what they are about:

- What was sent to a multicast or a broadcast address is dropped ([chapter 2](../../spec/02-session.md), section 2.2). The `posix` port listens at 127.0.0.1 only, where neither arrives.
- An answer leaves from the address at which the request has arrived (section 3.7).
- A write is reported as done only when it survives a loss of power, and as failed only when nothing of it can arrive any more (section 3.6). The same goes for the credentials of Heads ([chapter 1](../../spec/01-credentials.md), section 4.3).

| Port | Purpose | Arrives in |
|---|---|---|
| [psa](psa/) | The cryptography of the core over the PSA Crypto API. For one step of the key exchange it also needs the key parser of Mbed TLS ([ADR-0035](../../docs/decisions/0035-public-key-cryptography.md)). Every platform that has both can use it, among them ESP-IDF and the tests on a development machine | Exists |
| [posix](posix/) | Runs the core as a process on a development machine: the simulated Extension node used by tests and by the walking skeleton | Exists as far as the tests with other nodes need it: UDP on this machine, the time, random numbers, and small files that survive a loss of power, for the shared keys, a session and its numbers. It also reads the standard input line by line. The core does not ask for that, but the node of the tests is told there what to do. The rest comes with the walking skeleton in Phase 0 |
| `esp-idf` | The first microcontroller host, for the ESP32 family. Spike S1 needed only `psa`, which works with ESP-IDF as it is ([measure](../measure/README.md)) | Phase 1 |
| `zephyr` | The second host, to prove the core on a chip that is not from Espressif | Later |

See the [roadmap](../../docs/roadmap.md).
