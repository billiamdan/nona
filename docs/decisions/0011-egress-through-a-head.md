# ADR-0011: Everything that leaves the perimeter goes through a Head, under policy

**Status:** Accepted (the four classes, through a Head, under policy) · Proposed (the mechanics) · **Date:** 2026-12-12 · **Decided by:** the owner, in the restart request and the design questions; mechanics proposed by the assistant

## Context

The owner made Heads responsible for requests that go outside the secure perimeter, and was asked which crossings to allow. The owner allowed all four that were offered: the owner's own remote access, cloud AI as a fallback, internet data lookups, and notifications and messaging.

This relaxes the earlier design, which allowed no cloud at all. The rule that remains is narrower and firmer: nothing may *need* an outside service in order to operate. An outside service adds reach or quality, and its absence must only remove that addition.

A model that can read private data, read untrusted content and send data out is the combination that makes prompt injection dangerous. The exit is therefore a security boundary, not a convenience.

## Decision

- **Extensions never talk to the internet.** The firmware has no code path for it.
- **One mediator on each Head, the egress gate, handles every crossing.** It denies by default and allows by class, under the same policy engine as the action gate ([ADR-0019](0019-policy-engine.md)).

| Class | What it is | Notes |
|---|---|---|
| Remote access | The owner's Client reaching a Head from outside | Over the same carriers as Head-to-Head traffic, with the Client's own credential ([ADR-0020](0020-inter-site-connectivity.md)) |
| Cloud AI as a fallback | A request to an outside model when no local model can serve it | Opt-in per kind of request; sensitive fields are held back |
| Data lookups | Weather, time, tariffs, software updates | Read-only requests to listed destinations |
| Notifications and messaging | Messages to people outside the perimeter | To listed recipients, with listed content classes |

- **Secrets for outside services live only on a Head**, and the egress gate attaches them. A model never holds one.
- **Data is classed before it leaves.** Policy says which classes may go to which destination. Redaction is treated as probabilistic: the most sensitive classes are blocked, not masked.
- **Every crossing leaves an audit entry** with its metadata and a hash of its payload, chained to the previous entry.
- **A site works with every outside link down.** No function inside a site may depend on a crossing.

## Alternatives considered

| Option | Why not |
|---|---|
| No egress at all, as in the earlier design | The owner wants remote access, a cloud fallback, lookups and notifications |
| Let each service on a Head reach out by itself | No single place to apply policy, hold secrets or keep the record |
| Let Extensions fetch their own data or updates | Every node would then be an exit and a way in |

## Consequences

- Every outside integration is written against the egress gate, which makes each one a little slower to build and all of them auditable.
- Classing data needs a vocabulary of data classes, tied to the descriptor's semantic types.
- Data that reaches a cloud model is outside the perimeter's control from then on. The policy must make that visible to the person who allows it.

## Revisit when

Phase 8 shows that classing and redaction cannot be made dependable enough for the cloud fallback. That class would then be restricted to data that needs no redaction.

Evidence: [report](../../reports/Secure%20perimeter%20protocol%20and%20stack%20options.md), section "The model proposes through typed tools and Cedar decides outside it"; [Head node notes](../../research_notes/Secure%20perimeter%20protocol%20and%20stack%20options/head_node_ai_policy_and_coordination.md), section 2; [remote access notes](../../research_notes/Local%20smart%20home%20stack%20options/app_remote_security.md), sections 3 and 5.
