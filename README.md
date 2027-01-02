# Nona

Software for assembling a secure, lean and extendable smart environment. A few **Head** nodes run local AI, hold context and policy and hand out tasks. Many **Extension** nodes on cheap controllers operate sensors, actuators and radio channels. One **secure perimeter** spans them, and it is made of keys, not of networks: two households with their own networks can share one perimeter, or a scoped part of one.

**Status (27 December 2026):** designed, and Phase 0 of the [roadmap](docs/roadmap.md) has shown its demo: a Head, a simulated node and a command-line tool work together on one computer. [Try it](docs/demo.md), it takes ten minutes. Below the programs are these pieces, each specified once and written twice, in Rust and in C: one strict form of CBOR; OSCORE, which protects every message from end to end; CoAP over UDP, with which two nodes ask each other, answer, and follow what changes; EDHOC, the handshake in which two nodes make a fresh key out of one that they share; the signed credentials that say what a node is; and the descriptor in which a node says what it offers, with the requests that a Head makes from it. There is no firmware for a device yet, but the C side has run on an ESP32-S3 to be [measured](docs/decisions/0043-limits-of-the-session-profiles.md). The [quality bar](docs/quality-bar.md) says how far each piece has been checked.

## Principles

1. **Security at the endpoints.** Every node has its own key and credential. A LAN, a radio gateway, a cable and an internet relay are all just paths, and none is trusted. One exception is proposed: the USB cable while a node joins ([ADR-0050](docs/decisions/0050-the-first-real-node.md)).
2. **A site stands alone.** Nothing needs a vendor cloud, an account or a subscription to operate, and each site keeps working with every outside link down.
3. **Hardware-agnostic.** The protocol and the node core assume nothing about the chip, the radio or the operating system. ESP32 boards from M5Stack are only the first targets.
4. **The model proposes, the gate decides.** Manual control, schedules and rules never depend on a model. A model's request passes the same deterministic policy gate as everyone else's.
5. **One exit.** Every request that leaves the perimeter goes through a Head, under policy, and is recorded.
6. **Borrow the primitives, design the perimeter.** Handshakes, ciphers and encodings are IETF standards. Nona adds the thin layer that makes them one system.
7. **The specification is the product.** Two independent implementations, a Rust Head and C firmware, are checked against the same test vectors.
8. **Lean, and written down.** One thin end-to-end slice at a time, each ending in a demo. Every decision has a record.

## The stack in brief

| Layer | Choice | Status |
|---|---|---|
| Node interface | CoAP with Observe and block-wise transfer; CBOR payloads specified in CDDL | Accepted strategy |
| Session | EDHOC handshake, OSCORE message protection, end to end between a node and its Head | Accepted strategy; a spike on the ESP32-S3 has shown that it fits |
| Credentials | Signed CBOR claims (CWT, COSE) under a root key per household | Proposed |
| Links | Wi-Fi and IP first; ESP-NOW or Bluetooth, LoRa, serial, RS-485 and CAN behind one link contract; gateways relay what they cannot read | Accepted set |
| Capabilities | One compact descriptor per node (properties, actions, events) without any text in it, compiled by the Head into model tools, policy schema and rule vocabulary | Proposed |
| Policy | Cedar, in process, in front of every request; risk tiers; confirmation by an authenticated person | Proposed |
| Head | Rust: the daemon `nonad` and the command-line tool `nona`; models run beside it as replaceable services | Accepted language |
| Extension | C: a portable core library, hosted first by ESP-IDF, later by Zephyr | Accepted language |
| Between sites | Head to Head only: a direct address, a relay the owner hosts, or a Tor onion service | Accepted set |
| Bought devices | None at first, then Zigbee through a bridge on a Head | Accepted |

## Repository layout

| Path | What it holds |
|---|---|
| [spec/](spec/README.md) | The protocol specification and its test vectors: the contract between the implementations. With them are the [programs](spec/vectors/programs/README.md) that make the vectors |
| [crates/](crates/) | The Rust workspace: `nona-cbor` (the encoding), `nona-coap` (messages), `nona-crypto` (the borrowed cryptography), `nona-oscore` (the protection of messages), `nona-peer` (the conversation with another node), `nona-edhoc` and `nona-handshake` (how two nodes come to a key), `nona-credential` (signed records and what a node is), `nona-capability` (what a node offers, and how a Head asks for it), `nona-proto` (wire types), `nona-head` (the daemon `nonad`), `nona-cli` (the tool `nona`), and what those two need of the computer: `nona-local` and `nona-clock` |
| [firmware/](firmware/README.md) | The C firmware: portable `core`, the program around it in `extension`, platform `ports`, `boards`, and `measure`, a program that measures the core on a chip |
| [attacker/](attacker/attacker.py) | A program that plays an attacker in the network between a Head and its nodes: it records, searches, and sends everything again. No part of what a node runs |
| [fuzz/](fuzz/run.py) | A fuzzer that gives the same input to both sides. No part of what a node runs |
| [docs/](docs/) | Brief, architecture, threat model, roadmap, decision records, open questions |
| [reports/](reports/), [research_notes/](research_notes/README.md) | The research behind the decisions |

## Build and test

You need the Rust toolchain named in `rust-toolchain.toml`, a C compiler and CMake, and Python 3.9 or later for the first line and the last one. The ciphers are borrowed: Cargo fetches those of the Rust side from RustCrypto, and CMake fetches those of the C side from Mbed TLS, in the versions pinned here ([ADR-0030](docs/decisions/0030-symmetric-cryptography.md), [ADR-0035](docs/decisions/0035-public-key-cryptography.md), [ADR-0038](docs/decisions/0038-signatures-on-the-head.md)). So the first build needs the internet.

```bash
python3 spec/vectors/programs/make.py --check
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cmake -S firmware/core -B build/firmware-core && cmake --build build/firmware-core && ctest --test-dir build/firmware-core --output-on-failure
cargo test --workspace -- --ignored
```

The first line makes the test vectors once more and compares them with the files ([ADR-0039](docs/decisions/0039-the-programs-behind-the-test-vectors.md)). The last line gives the same messages to the Rust side and to the C side and compares what they say. Then a node and a Head, each from one of the two sides, talk to each other over UDP, from a shared key to a followed value. And it plays [the demo](docs/demo.md) with the real programs, and an attacker who sends all of it again. It needs the C core, which the line before it builds.

CI also compiles the C code for the ESP32-S3 and compares it with limits for flash, memory and stack. That takes the compiler of the chip, and [firmware/README.md](firmware/README.md#limits-for-the-chip) says how.

Two scripts prove what tests can only try: [firmware/core/proofs/prove.py](firmware/core/proofs/prove.py) for the C code, with CBMC, and [crates/prove.py](crates/prove.py) for the Rust code, with Kani. Nobody needs these tools to build Nona ([ADR-0032](docs/decisions/0032-proofs-of-the-protocol-code.md)). A third script, [fuzz/run.py](fuzz/run.py), looks for inputs on which one side fails or the two differ ([ADR-0036](docs/decisions/0036-a-fuzzer-for-both-sides.md)).

## Documents

| Document | What it answers |
|---|---|
| [docs/demo.md](docs/demo.md) | How to see all of it work on one computer |
| [docs/project-brief.md](docs/project-brief.md) | What is being built, and what the owner decided up front |
| [docs/architecture.md](docs/architecture.md) | Vocabulary, protocol stack, trust model, flows, failure behaviour |
| [docs/threat-model.md](docs/threat-model.md) | Who attacks, what is protected, which control answers which threat |
| [docs/roadmap.md](docs/roadmap.md) | The phased plan with exit demos, and the spikes that test the risky choices |
| [docs/quality-bar.md](docs/quality-bar.md) | Which checks the session layer's code has to pass, and which it has passed |
| [docs/decisions/](docs/decisions/README.md) | Every decision, with context, alternatives and consequences |
| [docs/open-questions.md](docs/open-questions.md) | What is not decided or not known yet |
| [reports/Secure perimeter protocol and stack options.md](reports/Secure%20perimeter%20protocol%20and%20stack%20options.md) | The research report: what exists, what is worth designing, with sources |

## Licence

Code is licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. The specification, the documents and the research are licensed under [CC BY 4.0](LICENSE-DOCS.md). A few [test cases by other people](spec/vectors/programs/published/README.md) keep licences of their own. See [ADR-0013](docs/decisions/0013-licence.md).
