# Ports

One folder per host platform. A port implements the platform interface the [core](../core/) asks for (time and timers, randomness, key storage, persistent storage, link adapters) and nothing else. A port holds no protocol logic.

So far the core asks for one part of that, the ciphers and keys of [nona/crypto.h](../core/include/nona/crypto.h). Datagrams, the time, random numbers and what has to be stored are handed over by the program that calls the core, and that program gets them from the port.

Some rules only a port can keep, because the core does not see what they are about:

- What was sent to a multicast or a broadcast address is dropped ([chapter 2](../../spec/02-session.md), section 2.2). The `posix` port listens at a single address, where neither arrives.
- What claims to come from 0.0.0.0, 255.255.255.255, a multicast address or the port 0 is dropped as well, because no single node can be there. And nothing is sent to an address that stands for many.
- Sending never waits. If nobody answers at an address, a system can keep the datagrams for it for some seconds, and wait once it has too many. So somebody who forges senders could stop the node.
- An answer leaves from the address at which the request has arrived (section 3.7).
- A write is reported as done only when it survives a loss of power, and as failed only when nothing of it can arrive any more (section 3.6). The same goes for the credentials of Heads ([chapter 1](../../spec/01-credentials.md), section 4.3).

| Port | Purpose | Arrives in |
|---|---|---|
| [psa](psa/) | The cryptography of the core over the PSA Crypto API. For one step of the key exchange it also needs the key parser of Mbed TLS ([ADR-0035](../../docs/decisions/0035-public-key-cryptography.md)). Every platform that has both can use it, among them ESP-IDF and the tests on a development machine | Exists |
| [posix](posix/) | Runs the core as a process on a development machine: the simulated node of the demo, and the nodes of the tests | Exists: UDP over IPv4, a clock that goes on while the computer sleeps, random numbers, and small files that survive a loss of power, in a folder that only this user can open and only one program at a time can use. It also reads the standard input line by line. The core does not ask for that, but these nodes are told there what to do |
| `esp-idf` | The first microcontroller host, for the ESP32 family. Spike S1 needed only `psa`, which works with ESP-IDF as it is ([measure](../measure/README.md)) | Phase 1 |
| `zephyr` | The second host, to prove the core on a chip that is not from Espressif | Later |

See the [roadmap](../../docs/roadmap.md).
