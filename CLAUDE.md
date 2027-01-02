# Nona

Software for assembling a secure, lean and extendable smart environment. A few **Head** nodes run local AI, hold context and policy and hand out tasks. Many **Extension** nodes on cheap controllers operate sensors, actuators and radios. One **secure perimeter** spans them, across more than one network and more than one household. The Head is written in Rust, the Extension firmware in C, and the specification in `spec/` is the contract between the two.

## Working agreements

- **Record every decision.** Any choice that shapes the protocol, the stack, the hardware or the way of working gets a record in `docs/decisions/` (next free number, template in `docs/decisions/README.md`) and a row in that index. Change a decision by adding a record that supersedes the old one; do not rewrite the old one (ADR-0001).
- **Accepted and Proposed.** Accepted records are the owner's decisions: do not change course on one without asking. Proposed records are recommendations that await the owner's review: work proceeds on them, and they can change.
- **The specification comes first.** Anything that crosses a wire or is signed starts in `spec/` as CDDL with test vectors, then reaches both implementations. Neither implementation is the reference (ADR-0015).
- **Never invent cryptography.** Ciphers, hashes, key exchange, signatures and random numbers come from maintained libraries, always. Handshakes, message protection and encodings follow published standards exactly, in Nona's own code. No real node relies on that code before it passes the quality bar (ADR-0014, ADR-0026). Only the programs that make the test vectors have AES and P-256 of their own, which protect nothing and which nothing outside `spec/vectors/programs` may use (ADR-0039).
- **Security at the endpoints.** Every node has its own key. No shared network key, and no trust in a LAN, a gateway, a relay or a radio link (ADR-0008).
- **No vendor cloud to operate.** Nothing may need an outside account, subscription or service in order to run, and every site keeps working with its links to other sites and to the internet down (ADR-0011, ADR-0020).
- **Hardware-agnostic core.** `firmware/core/` includes no header of a chip vendor, a radio or an operating system. Platform code lives in `firmware/ports/`, board code in `firmware/boards/` (ADR-0016).
- **The model proposes, the gate decides.** Manual control, schedules and rules must work with every AI service stopped. A model's only output is a typed request that passes the same policy gate as everyone else's (ADR-0007).
- **One exit.** Every request that leaves the perimeter goes through a Head's egress gate. An Extension never talks to the internet (ADR-0011).
- **Lean order of work.** Follow `docs/roadmap.md`: one thin end-to-end slice at a time, each phase ending in its exit demo. Do not build, install or buy ahead of the current phase. A dependency arrives with the phase that needs it, under a permissive licence (ADR-0013).
- **A rule about the order of events goes into the models first.** `crates/nona-capability/tests/anew.rs` and `crates/nona-head/src/*/every_order.rs` try every order. Put a new event in without a new rule, and see whether they still find peace.
- **Keep the documents true.** When work changes a fact in `docs/` or `spec/`, update the document in the same change. Unknowns go in `docs/open-questions.md`.

## Checks

Run all of these before calling a change done. CI runs the same ones. The first line makes the test vectors once more and compares them with the files. The line with `--ignored` compares the Rust side with the C side and needs the C core that the line before it builds. The last line holds the C code for the chip against limits. It needs the compiler of ESP-IDF v6.1.1 and the folder that the line with `cmake` makes.

```bash
python3 spec/vectors/programs/make.py --check
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cmake -S firmware/core -B build/firmware-core && cmake --build build/firmware-core && ctest --test-dir build/firmware-core --output-on-failure
cargo test --workspace -- --ignored
python3 firmware/limits.py
```

After a change in the encoding, CoAP, OSCORE, the handshake, the credentials, the descriptor, the interface of a node or the interface to the cryptography, run the proofs as well (ADR-0032). CI does not run them. They need CBMC 6.11 and Kani 0.69. Six at a time (`--jobs 6`) take about half an hour and more than 30 GB of memory. What a proof claims has to change together with the code.

```bash
python3 firmware/core/proofs/prove.py
python3 crates/prove.py
```

## Where things are

- `spec/`: the protocol specification and its test vectors (the contract)
- `spec/vectors/programs`: the programs in Python that make the test vectors, a third version of the rules. No answer of the Rust or the C side goes into a vector, and nothing else may use the ciphers in it (ADR-0039)
- `crates/nona-cbor`: the strict CBOR encoding in Rust; its C counterpart is `nona/cbor.h` in `firmware/core`
- `crates/nona-coap`, `crates/nona-oscore`: CoAP messages, datagrams and blocks, and the protection of messages; in C `nona/coap.h`, `nona/block.h` and `nona/oscore.h`
- `crates/nona-peer`: the conversation with one other node: repeating, asking, following; in C `nona/peer.h`
- `crates/nona-edhoc`: the four messages of a handshake with a shared key; in C `nona/edhoc.h`
- `crates/nona-handshake`: how they travel, when a node begins, and how the shared key is replaced; in C `nona/handshake.h`
- `crates/nona-credential`: signed records and credentials: who signs what, and what a reader checks; in C `nona/record.h` and `nona/credential.h`
- `crates/nona-capability`: what a node offers and how a Head asks for it: descriptors, requests, answers, what is new about an event; in C `nona/descriptor.h`, `nona/node.h` and `nona/reason.h` for the other side
- `crates/nona-crypto`: the only crate that names a cryptographic library; in C that is `firmware/ports/psa`, behind `nona/crypto.h`
- `crates/nona-testkit`: helpers that only tests use, among them the comparison with the C side
- `firmware/core/proofs`, `proofs.rs` in the crates: the proofs for CBMC and Kani
- `fuzz/`: a fuzzer that watches both sides, a workspace of its own (ADR-0036)
- `crates/nona-proto`: wire types and constants shared by the Rust side, and the reasons for a refusal
- `crates/nona-head`: the Head daemon, `nonad`. What decides has no input or output and no clock. `tests/worlds.rs` runs it against the node in C
- `crates/nona-cli`: the command-line tool, `nona`. It alone has the root key. `tests/demo.rs` plays the demo
- `crates/nona-local`: what the two share on one computer: files that are replaced as a whole, and the messages between them
- `crates/nona-clock`: the clock of a Head, the only crate of the workspace with `unsafe` code (ADR-0044)
- `firmware/core`: the portable node core in C; `firmware/ports`, `firmware/boards`: platform and board code. `firmware/ports/posix` is for a development machine
- `firmware/extension`: the program around the core, the same on every board; `firmware/boards/simulated`: the simulated node
- `firmware/measure`: a program that measures the core on an ESP32-S3; no part of the firmware (ADR-0043)
- `attacker/attacker.py`: plays an attacker in the network between a Head and its nodes: records, searches, sends everything again. One file that needs only Python, so that it can go to another computer (ADR-0056)
- `firmware/limits.py`: holds Nona's own C code for the ESP32-S3 against limits for flash, memory and stack
- `docs/demo.md`: how to see all of it work
- `docs/project-brief.md`: what is being built and what the owner decided
- `docs/architecture.md`: vocabulary, protocol stack, trust model, flows, failure behaviour
- `docs/threat-model.md`: who attacks, what is protected, which control answers which threat
- `docs/roadmap.md`: the phased plan with exit demos and the spikes that test the risky choices
- `docs/quality-bar.md`: the checks Nona's own protocol code has to pass, and where each library stands
- `docs/decisions/`: decision records, indexed in its README
- `docs/open-questions.md`: what is not decided or not known yet
- `reports/`, `research_notes/`: the research behind the decisions
