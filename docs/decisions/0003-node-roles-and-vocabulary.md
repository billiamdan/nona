# ADR-0003: Node roles and vocabulary: Head, Extension, Client, realm, site, perimeter

**Status:** Accepted (Head, Extension, secure perimeter, and the eleven terms in the notes) · Proposed (the other seven) · **Date:** 2026-12-12, the eleven terms accepted 2026-12-26 · **Decided by:** the owner: Head, Extension and secure perimeter in the restart request, and eleven terms before the chapters that need them were written. The assistant has proposed these and the other seven

> **Note, 26 December 2026.** The owner was shown realm, site, Client, credential, epoch, tag, grant, carrier and gate with one line for each, and decided to keep them all. That answers open question 11 for these. They are in the [specification](../../spec/01-credentials.md) and in the code from now on. Capability, descriptor, home Head, lease, rule table, link, gateway, bridge and egress gate were not shown, and are still proposed.

> **Another note, 26 December 2026.** Before the chapters on the node interface and the descriptor were written, the owner was asked about capability and descriptor, and decided to keep both. Property, action and event are the words of SDF (RFC 9880) for the three kinds of capability ([ADR-0040](0040-how-a-node-describes-itself.md)).

## Context

The owner named two kinds of node, the Head and the Extension, and one idea, the secure perimeter. A protocol needs a few more words, and each word must mean one thing in the specification, the code and the app. The systems Nona borrows from each have their own vocabulary (Matter has fabrics and commissioners, OSCORE has endpoints and contexts), and mixing them would blur what Nona itself defines.

## Decision

Three roles:

| Role | Meaning |
|---|---|
| **Head** | Runs the deterministic core (registry, sessions, policy gate, leases, event log, egress gate) and, optionally, local AI |
| **Extension** | Runs on a cheap controller and operates sensors, actuators, motors and radio channels |
| **Client** | A person's device. It authenticates as that person, so that requests and confirmations come from someone identifiable |

Three scopes:

| Scope | Meaning |
|---|---|
| **Realm** | One trust domain: one root key and one owner. A household is the usual case, but a realm can be a single person or a workshop |
| **Site** | A physical place with its own network. A realm can span several sites |
| **Perimeter** | The nodes that can act on each other: a realm's own nodes plus the parts of other realms that grants open |

The remaining terms (grant, capability, descriptor, home Head, lease, rule table, link, gateway, carrier, bridge, gate, egress gate) are defined in the [architecture](../architecture.md#2-vocabulary).

## Alternatives considered

| Option | Why not |
|---|---|
| "Household" instead of "realm" | A trust domain is not always a household, and one household may want two |
| Matter's terms (fabric, commissioner, administrator) | They carry Matter's semantics, which Nona copies only in part |
| "Hub" and "satellite" | The words of the earlier design, where one hub was the centre. Several Heads are peers |
| "Domain" or "tenant" | "Domain" collides with DNS; "tenant" suggests a hosted service |
| No Client role: people act through a Head's local interface only | Confirmation by an authenticated person ([ADR-0007](0007-ai-proposes-gate-decides.md)) needs a person's own device to be a principal |

## Consequences

- The roles are already in the code: the `Role` type in `crates/nona-proto`.
- "Perimeter" has a precise meaning that depends on grants, so it can differ between two realms that share only part of their nodes.
- Renaming is cheap until the specification's first chapter is written, and expensive afterwards.

## Revisit when

The owner prefers other words ([open questions](../open-questions.md), item 11), before the first specification chapter.
