# Nona

Software for assembling a secure, lean and extendable smart environment. A few **Head** nodes run local AI, hold context and policy and hand out tasks. Many **Extension** nodes on cheap controllers operate sensors, actuators and radios. One **secure perimeter** spans them, across more than one network and more than one household. The Head is written in Rust, the Extension firmware in C, and the specification in `spec/` is the contract between the two.

## Working agreements

- **Record every decision.** Any choice that shapes the protocol, the stack, the hardware or the way of working gets a record in `docs/decisions/` (next free number, template in `docs/decisions/README.md`) and a row in that index. Change a decision by adding a record that supersedes the old one; do not rewrite the old one (ADR-0001).
- **Accepted and Proposed.** Accepted records are the owner's decisions: do not change course on one without asking. Proposed records are recommendations that await the owner's review: work proceeds on them, and they can change.
- **The specification comes first.** Anything that crosses a wire or is signed starts in `spec/` as CDDL with test vectors, then reaches both implementations. Neither implementation is the reference (ADR-0015).
- **Never invent cryptography.** Handshakes, ciphers, signatures and encodings come from published standards and maintained libraries. Nona designs the thin layer above them (ADR-0014).
- **Security at the endpoints.** Every node has its own key. No shared network key, and no trust in a LAN, a gateway, a relay or a radio link (ADR-0008).
- **No vendor cloud to operate.** Nothing may need an outside account, subscription or service in order to run, and every site keeps working with its links to other sites and to the internet down (ADR-0011, ADR-0020).
- **Hardware-agnostic core.** `firmware/core/` includes no header of a chip vendor, a radio or an operating system. Platform code lives in `firmware/ports/`, board code in `firmware/boards/` (ADR-0016).
- **The model proposes, the gate decides.** Manual control, schedules and rules must work with every AI service stopped. A model's only output is a typed request that passes the same policy gate as everyone else's (ADR-0007).
- **One exit.** Every request that leaves the perimeter goes through a Head's egress gate. An Extension never talks to the internet (ADR-0011).
- **Lean order of work.** Follow `docs/roadmap.md`: one thin end-to-end slice at a time, each phase ending in its exit demo. Do not build, install or buy ahead of the current phase. A dependency arrives with the phase that needs it, under a permissive licence (ADR-0013).
- **Keep the documents true.** When work changes a fact in `docs/` or `spec/`, update the document in the same change. Unknowns go in `docs/open-questions.md`.

## Checks

Run all of these before calling a change done. CI runs the same ones.

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cmake -S firmware/core -B build/firmware-core && cmake --build build/firmware-core && ctest --test-dir build/firmware-core --output-on-failure
```

## Where things are

- `spec/`: the protocol specification and its test vectors (the contract)
- `crates/nona-proto`: wire types and constants shared by the Rust side
- `crates/nona-head`: the Head daemon, `nonad`
- `crates/nona-cli`: the command-line tool, `nona`
- `firmware/core`: the portable node core in C; `firmware/ports`, `firmware/boards`: platform and board code
- `docs/project-brief.md`: what is being built and what the owner decided
- `docs/architecture.md`: vocabulary, protocol stack, trust model, flows, failure behaviour
- `docs/threat-model.md`: who attacks, what is protected, which control answers which threat
- `docs/roadmap.md`: the phased plan with exit demos and the spikes that test the risky choices
- `docs/decisions/`: decision records, indexed in its README
- `docs/open-questions.md`: what is not decided or not known yet
- `reports/`, `research_notes/`: the research behind the decisions
