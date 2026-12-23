# ADR-0019: Cedar is the policy engine, in process

**Status:** Proposed · **Date:** 2026-12-12 · **Decided by:** proposed by the assistant from the research; awaits the owner's review

## Context

The gate ([ADR-0007](0007-ai-proposes-gate-decides.md)) and the egress gate ([ADR-0011](0011-egress-through-a-head.md)) need one policy language that covers every principal: people, schedules, rules, models, other Heads and other realms.

Cedar is open source under Apache-2.0, written in Rust, validated against a schema and designed to be analysed by automated reasoning. A cloud vendor uses it for exactly this job: every tool call of an agent is checked by Cedar outside the agent, and the Cedar schema is generated from the tool manifest. In an open benchmark of policy languages Cedar passed every case of scale and of denial of service, though the authors warn against reading it as a ranking. No source gave its decision latency.

## Decision

- **Cedar evaluates every request, in the Head's process.** The crate is `cedar-policy` (version 4.15.0 on crates.io on 12 December 2026).
- **The mapping follows the descriptor** ([ADR-0018](0018-capability-descriptors.md)): each capability is an action, each argument a typed attribute, each node and group a resource. The schema is generated from the descriptors, never written by hand.
- **Principals** are a person, a schedule, a rule, a model acting for a person, a Head, and another realm under a grant.
- **Context** carries the risk tier, the time, and whether an authenticated person has confirmed. Only the gate sets the confirmation.
- **Cedar answers permit or forbid.** "Hold for confirmation" is the gate's own step: a request that would be permitted only with confirmation is put to a person and evaluated again.
- **Policies are records in the event log**, signed and replicated like the registry.
- **Spike S5** measures the decision time, on a small board as well, and generates a schema from a real descriptor.

## Alternatives considered

| Option | Why not |
|---|---|
| Open Policy Agent with Rego | A separate process in another language; it failed several cases in the benchmark cited |
| Biscuit's Datalog | Tied to its token format; it would be a second language if Biscuit were adopted for grants |
| Hand-written checks in code | They grow case by case, cannot be analysed, and are hard for an owner to read |
| An access-control list per node, as Matter has | Too coarse for arguments, tiers and context |

## Consequences

- One language and one evaluation path for local requests, AI requests, grants and egress.
- The owner has to be able to read and change policy. The app will need a form that produces Cedar for the common cases.
- Cedar is a dependency of the trusted core. If S5 shows it is too heavy for a core-only Head on a small board, a table matcher behind the same interface is the fallback.

## Revisit when

Spike S5 shows a decision cost that a small Head cannot bear, or the generated schema cannot express what descriptors need.

Evidence: [report](../../reports/Secure%20perimeter%20protocol%20and%20stack%20options.md), section "The model proposes through typed tools and Cedar decides outside it"; [Head node notes](../../research_notes/Secure%20perimeter%20protocol%20and%20stack%20options/head_node_ai_policy_and_coordination.md), section 2.
