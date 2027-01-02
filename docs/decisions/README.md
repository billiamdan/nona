# Decision records

One short record per decision. Why this practice exists: [ADR-0001](0001-record-decisions.md).

- **Accepted** records were decided by the owner: in the restart request, in the design questions of 12 December 2026, or later by accepting a proposal.
- **Proposed** records are recommendations that follow from those decisions and from the research. Work proceeds on them, and they await the owner's review.
- Many records are both: the owner decided the principle and the mechanics are proposed. The status column says which part is which.

Numbering restarted at 0001 on 12 December 2026. The records 0000 to 0023 of the earlier single-apartment design were removed; [ADR-0002](0002-restart-as-a-perimeter-project.md) says what became of each. A number is given when work on it begins, so others can be missing for a while.

## The owner's decisions

| # | Decision | Status |
|---|---|---|
| [0001](0001-record-decisions.md) | Record every decision as a short Markdown record | Accepted |
| [0002](0002-restart-as-a-perimeter-project.md) | Restart as a perimeter project; what was kept and what was removed | Accepted |
| [0003](0003-node-roles-and-vocabulary.md) | Node roles and vocabulary: Head, Extension, Client, realm, site, perimeter | Accepted (the owner's three terms and eleven more), Proposed (the other seven) |
| [0004](0004-realms-and-grants.md) | Each household is a realm with its own root key; realms join by grants | Accepted (the model), Proposed (the mechanics) |
| [0005](0005-home-head-and-leases.md) | Each Extension has one home Head, held by a lease the node enforces | Accepted (one home Head), Proposed (the lease) |
| [0006](0006-extension-autonomy.md) | Extensions run a signed rule table; programs come later | Accepted (rules first), Proposed (the format) |
| [0007](0007-ai-proposes-gate-decides.md) | The AI proposes, a deterministic gate decides | Accepted (the principle), Proposed (the mechanics) |
| [0008](0008-threats-in-scope.md) | Four attackers are in scope | Accepted |
| [0009](0009-links.md) | Four classes of link behind one link contract | Accepted (the set), Proposed (the contract and the order) |
| [0010](0010-control-and-files-first.md) | Control messages and files first; live media later | Accepted. That a microphone or a camera can be described now is superseded by 0040 |
| [0011](0011-egress-through-a-head.md) | Everything that leaves the perimeter goes through a Head, under policy | Accepted (the four classes), Proposed (the mechanics) |
| [0012](0012-interoperability-order.md) | No bought devices at first, then Zigbee through a bridge | Accepted (the order), Proposed (the bridge) |
| [0013](0013-licence.md) | Permissive licence: MIT or Apache-2.0 for code, CC BY 4.0 for the specification and documents | Accepted (permissive), Proposed (how it is applied to the C code) |
| [0014](0014-protocol-strategy.md) | IETF building blocks with a thin Nona layer | Accepted (the strategy). Its libraries and profile are superseded by 0026 and 0027 |
| [0015](0015-rust-head-c-firmware.md) | A Rust Head and C firmware, with the specification as the contract | Accepted |
| [0020](0020-inter-site-connectivity.md) | Only Heads join sites, over three carriers the owner controls | Accepted (the carriers), Proposed (the mechanics) |
| [0024](0024-human-interfaces.md) | A command-line tool first, then a web app served by a Head | Accepted (the order), Proposed (the mechanics) |
| [0025](0025-repository-layout.md) | One repository; layout, toolchains and checks | Accepted (the version numbers), Proposed (the rest) |
| [0026](0026-own-protocol-libraries.md) | Nona writes its own protocol libraries and borrows every cryptographic primitive. Amends 0014 | Accepted |
| [0027](0027-post-quantum-sessions.md) | Sessions start from a pre-shared key, and a hybrid post-quantum exchange joins in the same method. Replaces the profile in 0014 | Accepted. Its introduction by the home Head is superseded by 0037 |
| [0028](0028-two-signatures-on-long-lived-records.md) | Records that outlive a session can carry two signatures. Amends 0017 and 0023 | Accepted |
| [0030](0030-symmetric-cryptography.md) | RustCrypto on the Head and Mbed TLS on the node supply the symmetric cryptography | Accepted (the libraries), Proposed (the interface and the upkeep) |
| [0032](0032-proofs-of-the-protocol-code.md) | CBMC and Kani prove the code that runs, and the replay rules hold for every number | Accepted (the tools), Proposed (the method) |
| [0035](0035-public-key-cryptography.md) | RustCrypto on the Head and Mbed TLS on the node supply P-256 | Accepted (the library on the Head), Proposed (the interface) |
| [0036](0036-a-fuzzer-for-both-sides.md) | libFuzzer looks for inputs on which one side fails or the two differ | Accepted (the tool), Proposed (the method) |
| [0037](0037-how-nona-uses-credentials.md) | A node is named by its key, the reader decides which keys have to sign, and only the root states an epoch. Amends 0017 and 0027 | Accepted (a node gets to a second Head only by the full handshake), Proposed (the rest) |
| [0038](0038-signatures-on-the-head.md) | RustCrypto signs on the Head, with extra random bytes and a check of its own work | Accepted (the library), Proposed (the interface) |
| [0039](0039-the-programs-behind-the-test-vectors.md) | The programs behind the test vectors are in the repository, as a third version of the rules. Narrows 0026 for them | Accepted (their own ciphers and P-256), Proposed (the rest) |
| [0040](0040-how-a-node-describes-itself.md) | A descriptor contains numbers and no text, and only a changed offer needs the owner. Amends 0010 and 0018 | Accepted (the two words, when a node is set aside, and that a stream cannot be described yet), Proposed (the rest) |
| [0044](0044-the-clock-of-a-head.md) | The clock of a Head is a small crate of our own, with the only `unsafe` code | Accepted (a small crate of our own), Proposed (which clock on which system) |
| [0045](0045-how-nona-talks-to-nonad.md) | `nona` talks to `nonad` over a socket file that only the owner can open | Accepted (a socket file), Proposed (the messages) |
| [0046](0046-the-files-of-a-head.md) | A Head keeps its records in small files, and replaces each as a whole | Accepted (small files), Proposed (which ones, and how they are written) |
| [0047](0047-the-simulated-node-joins-through-a-pipe.md) | The simulated node joins through a pipe, and that is not the ceremony | Accepted (a pipe, as a stand-in), Proposed (what goes through it) |
| [0049](0049-nothing-rests-on-an-elliptic-curve-alone.md) | Nothing that is to last rests on an elliptic curve alone: `nona-1` and ML-DSA-65 come first in Phase 2. Amends 0027 and 0028 | Accepted (when the two come, that nothing rests on P-256 alone any more, and that it stays beside them), Proposed (the rest) |
| [0050](0050-the-first-real-node.md) | The first real node signs to join, a real key comes last, and version 1 promises little. Amends 0021 and 0042 | Accepted (seven points for Phase 1), Proposed (the rest) |
| [0051](0051-how-a-node-joins.md) | A node joins with three questions over the cable, what it gets is sealed, and one more try always helps. Amends 0021 | Accepted (that the node signs a fresh number, that a reset by hand is enough, and that the password and the first key are hidden), Proposed (the rest) |

## Proposed architecture

| # | Decision | Status |
|---|---|---|
| [0016](0016-firmware-foundation.md) | The node core is a portable C library; ESP-IDF hosts it first, Zephyr second | Proposed |
| [0017](0017-credentials-and-revocation.md) | Credentials are signed CBOR claims; revocation by registry, epochs and short lifetimes | Proposed |
| [0018](0018-capability-descriptors.md) | One capability descriptor per node, compiled by the Head | Proposed |
| [0019](0019-policy-engine.md) | Cedar is the policy engine, in process | Proposed |
| [0021](0021-onboarding.md) | One onboarding ceremony, over the USB cable first | Proposed |
| [0022](0022-node-key-protection.md) | Two key-protection profiles: development by default, hardened by choice | Proposed |
| [0023](0023-firmware-update.md) | Updates use the platform's two slots and are confirmed only after the session returns | Proposed |
| [0029](0029-one-strict-encoding.md) | One strict form of CBOR for everything, and readers refuse the rest | Proposed |
| [0031](0031-how-nona-uses-oscore.md) | Every message has its own number, a node accepts only rising ones, and a restart needs proof | Proposed |
| [0033](0033-how-nona-uses-coap.md) | One request at a time, one remembered request, and nothing unprotected decides anything | Proposed |
| [0034](0034-how-nona-uses-edhoc.md) | Only the node begins a handshake, the old key goes last, and a Head stores no session | Proposed |
| [0041](0041-how-a-node-is-asked.md) | Every request names the descriptor for which it was made, and a consequential command proves that it is new | Proposed |
| [0042](0042-errors-and-the-version.md) | An error is a number, and a node states its version in its descriptor | Proposed |
| [0043](0043-limits-of-the-session-profiles.md) | The IETF route holds, and both session profiles get limits from measurements, in place of the provisional ones in 0027 | Proposed |
| [0048](0048-how-nonad-works.md) | One thread of `nonad` decides, one gate looks at what somebody wants, and nothing is repeated without a proof | Proposed |
| [0056](0056-a-head-listens-at-one-stated-address.md) | A Head listens at the one address that its owner has stated, and a program plays the attacker there | Proposed |

## Adding a record

1. Copy the template below to `NNNN-short-title.md` with the next free number.
2. Add a row to one of the tables above.
3. If it replaces an older record, set that record's status to "Superseded by ADR-NNNN". Do not rewrite the older record.

```markdown
# ADR-NNNN: Title that states the decision

**Status:** Proposed · **Date:** YYYY-MM-DD · **Decided by:** who, and where

## Context

What forces are at play, and what was found out.

## Decision

What we do, stated so that someone could act on it.

## Alternatives considered

| Option | Why not |
|---|---|

## Consequences

What becomes easier, what becomes harder, what we now owe.

## Revisit when

The condition that should reopen this decision.

Evidence: links to research notes, measurements or sources.
```
