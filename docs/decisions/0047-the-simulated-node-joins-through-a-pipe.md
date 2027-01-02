# ADR-0047: The simulated node joins through a pipe, and that is not the ceremony

**Status:** Accepted (a pipe, as a stand-in), Proposed (what goes through it) · **Date:** 2026-12-27 · **Decided by:** the owner, in the question dialog of 27 December 2026; the rest is proposed by the assistant and awaits the owner's review

> **Note, 29 December 2026.** In the first trials of Phase 1 the M5Stack StickS3 may join in this way as well, but only with keys for one day ([ADR-0050](0050-the-first-real-node.md)).

> **Note, 2 January 2027.** The real ceremony has its chapter now ([ADR-0051](0051-how-a-node-joins.md)), which answers open questions 55 and 59. The way through the pipe goes when both programs follow that chapter, in step 8 of [Phase 1](../roadmap.md#phase-1-the-first-real-node).

The exit demo of Phase 0 needs a node that belongs to a realm. [ADR-0021](0021-onboarding.md) describes the ceremony by which real nodes join, over the USB cable. It has no chapter in the specification yet.

## Context

- **The ceremony comes with the first real node, in Phase 1.** Two of its questions are open: how a node proves that it has the private key of its name ([question 55](../open-questions.md#to-find-out)), and what happens to a node that is admitted already ([question 59](../open-questions.md#to-find-out)).
- **The rest of it can be shown now:** the owner sees who the node is and what it offers, the Head signs a credential for it, and the two get their first shared key.

## Decision

1. **`nona admit` starts the program of the node and talks to it through its input and output.** The node says its public key and its descriptor. The owner looks at them and agrees. The Head checks both, stores the node in its registry, and gives the credential and the first shared key. `nona` hands them over, and the node checks and stores them.
2. **`nona` says on the screen that this is not the ceremony,** each time.
3. **What goes through the pipe is no part of the specification.** The words are at the top of [pipe.rs](../../crates/nona-cli/src/pipe.rs). They go away when chapter 5 has the real ones.
4. **Until its first handshake the Head admits a node again and again,** and gives it the same key each time, because the last answer may have got lost. The node itself says no as soon as it has stored one. After that it has to be reset first, and is another node.

## Alternatives considered

| Option | Why not |
|---|---|
| First the chapter on onboarding | The two open questions need the cable and a real board. The demo would wait for them |
| `nona` makes the keys and the files of the node | Then it knows the private key of the node, and nothing of the ceremony is shown |
| Both programs have a fixed key for the demo | Nobody would have tried an admission |

## Consequences

- **The first shared key passes through `nona` once.** It is wiped after that. The first handshake replaces it.
- **Nothing here checks that the node has the private key of its name.** Between two programs of one user that does no harm. With a device it would.

## Revisit when

The chapter on onboarding is written, in Phase 1. Then this goes.
