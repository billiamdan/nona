# ADR-0005: Each Extension has one home Head, held by a lease the node enforces

**Status:** Accepted (one home Head per node) · Proposed (the lease) · **Date:** 2026-12-12 · **Decided by:** the owner, in the design questions; mechanics proposed by the assistant

> **Note, 26 December 2026.** A node whose home Head is withdrawn must not wait for the end of the lease ([chapter 1](../../spec/01-credentials.md), section 7). How a credential with a new epoch ends it is [open question 54](../open-questions.md#to-find-out).

## Context

A household has a few Heads. The owner was asked how they share the Extensions and chose one home Head per node, with the ability to hand a node over and to take it over when its Head fails.

The mainstream platforms show what to avoid. Apple's choice of the active home hub is hidden, and users report breakage when it changes. Home Assistant has no second instance that can take over. A consensus protocol is the textbook answer and the wrong tool here: Raft needs a majority, so a household with two Heads, or with a broken link between sites, would stop accepting changes.

## Decision

- **An Extension answers to exactly one Head at a time**, its home Head. Only the home Head holds a session with it and sends it requests. Every other Head, and every other realm under a grant, asks the home Head, whose gate decides.
- **The home Head holds a lease:** a signed record that names the node and the Head and carries an epoch number and a lifetime. The node stores it and counts the lifetime down on its own timer. The home Head renews it over the session.
- **Handover:** the current home signs a transfer that names the new home with the next epoch.
- **Takeover:** once the lease has run out by the node's own timer, the node accepts a session from another Head of its realm that presents a higher epoch. From then on it refuses the old Head. If two Heads try at once, the first to complete wins and the other is refused.
- **No consensus protocol.** Each node is the lock on its own ownership, so the Heads never have to agree among themselves in real time. They reconcile through the event log afterwards.
- **While no lease is valid**, the node runs its rule table ([ADR-0006](0006-extension-autonomy.md)).

## Alternatives considered

| Option | Why not |
|---|---|
| Every Head may command every node | Two gates can decide differently about the same node, and a node must judge between them |
| Raft or another consensus among Heads | Needs a majority; two Heads, or two sites with a cut link, would stall |
| A fixed primary Head with a standby | A hidden election by another name; and it has no answer for sites that are cut off from each other |
| No takeover: a node waits for its Head | A failed Head would strand its nodes until a person intervenes |

## Consequences

- The lease lifetime is the delay before a takeover. A short lifetime means frequent renewals; a long one means a long wait. The default is to be chosen in Phase 2.
- The epoch changes only at handover and takeover, so the node's flash is written rarely. Renewals live in memory.
- A Head can take a node over only if frames can reach it. A site that wants failover needs a second Head on site, or a path from another site to its nodes.
- A node needs a timer that keeps counting, not a clock.

## Revisit when

Phase 6 shows a case the lease handles badly: for example a Head that returns from a long absence with stale state, or two Heads that keep taking a node from each other.

Evidence: [report](../../reports/Secure%20perimeter%20protocol%20and%20stack%20options.md), section "A lease the node enforces replaces consensus among Heads"; [Head node notes](../../research_notes/Secure%20perimeter%20protocol%20and%20stack%20options/head_node_ai_policy_and_coordination.md), section 3.
