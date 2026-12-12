# Nona

Software for assembling a secure, lean and extendable smart environment. A few **Head** nodes run local AI, hold context and policy and hand out tasks. Many **Extension** nodes on cheap controllers operate sensors, actuators and radio channels. One **secure perimeter** spans them, and it is made of keys, not of networks: two households with their own networks can share one perimeter, or a scoped part of one.

**Status (12 December 2026):** restarted from scratch; designed, not built. The repository holds the decisions, a first architecture and a skeleton that builds and passes its tests. The next step is Phase 0 of the [roadmap](docs/roadmap.md).

## Principles

1. **Security at the endpoints.** Every node has its own key and credential. A LAN, a radio gateway, a cable and an internet relay are all just paths, and none is trusted.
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
| Session | EDHOC handshake, OSCORE message protection, end to end between a node and its Head | Accepted strategy; a spike on the ESP32-S3 must confirm it |
| Credentials | Signed CBOR claims (CWT, COSE) under a root key per household | Proposed |
| Links | Wi-Fi and IP first; ESP-NOW or Bluetooth, LoRa, serial, RS-485 and CAN behind one link contract; gateways relay what they cannot read | Accepted set |
| Capabilities | One compact descriptor per node (properties, actions, events), compiled by the Head into model tools, policy schema and rule vocabulary | Proposed |
| Policy | Cedar, in process, in front of every request; risk tiers; confirmation by an authenticated person | Proposed |
| Head | Rust: the daemon `nonad` and the command-line tool `nona`; models run beside it as replaceable services | Accepted language |
| Extension | C: a portable core library, hosted first by ESP-IDF, later by Zephyr | Accepted language |
| Between sites | Head to Head only: a direct address, a relay the owner hosts, or a Tor onion service | Accepted set |
| Bought devices | None at first, then Zigbee through a bridge on a Head | Accepted |

## Repository layout

| Path | What it holds |
|---|---|
| [spec/](spec/README.md) | The protocol specification and its test vectors: the contract between the implementations |
| [crates/](crates/) | The Rust workspace: `nona-proto` (wire types), `nona-head` (the daemon `nonad`), `nona-cli` (the tool `nona`) |
| [firmware/](firmware/README.md) | The C firmware: portable `core`, platform `ports`, `boards` |
| [docs/](docs/) | Brief, architecture, threat model, roadmap, decision records, open questions |
| [reports/](reports/), [research_notes/](research_notes/README.md) | The research behind the decisions |

## Build and test

The skeleton has no third-party dependencies. It needs the Rust toolchain named in `rust-toolchain.toml`, a C compiler and CMake.

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cmake -S firmware/core -B build/firmware-core && cmake --build build/firmware-core && ctest --test-dir build/firmware-core --output-on-failure
```

## Documents

| Document | What it answers |
|---|---|
| [docs/project-brief.md](docs/project-brief.md) | What is being built, and what the owner decided up front |
| [docs/architecture.md](docs/architecture.md) | Vocabulary, protocol stack, trust model, flows, failure behaviour |
| [docs/threat-model.md](docs/threat-model.md) | Who attacks, what is protected, which control answers which threat |
| [docs/roadmap.md](docs/roadmap.md) | The phased plan with exit demos, and the spikes that test the risky choices |
| [docs/decisions/](docs/decisions/README.md) | Every decision, with context, alternatives and consequences |
| [docs/open-questions.md](docs/open-questions.md) | What is not decided or not known yet |
| [reports/Secure perimeter protocol and stack options.md](reports/Secure%20perimeter%20protocol%20and%20stack%20options.md) | The research report: what exists, what is worth designing, with sources |

## Licence

Code is licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. The specification, the documents and the research are licensed under [CC BY 4.0](LICENSE-DOCS.md). See [ADR-0013](docs/decisions/0013-licence.md).
