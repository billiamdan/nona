# ADR-0008: Four attackers are in scope

**Status:** Accepted · **Date:** 2026-12-12 · **Decided by:** the owner, in the design questions

> **Note, 29 December 2026.** [ADR-0050](0050-the-first-real-node.md) proposes one exception to the rule below that no link is trusted: the USB cable while a node joins.

> **Note, 2 January 2027.** There is no such exception. The owner has decided that the password of the Wi-Fi and the first shared key are hidden on the cable, and [ADR-0051](0051-how-a-node-joins.md) says how.

## Context

A protocol can only be called secure against a stated attacker. The owner was offered four and chose all of them.

## Decision

The design must resist these four, and the [threat model](../threat-model.md) maps each to its controls:

| Attacker | What follows for the design |
|---|---|
| **A hostile device on the LAN** | The local network is not trusted. No shared network key. Every session is mutually authenticated and encrypted end to end. A node that has not been admitted only waits |
| **An attacker on the internet** | Only Heads listen, and only to holders of a credential. Carriers and relays are untrusted. Egress is denied by default |
| **A stolen or opened node** | Every node has its own key and narrow rights. One credential is withdrawn at one Head. Stronger key protection is an opt-in profile ([ADR-0022](0022-node-key-protection.md)) |
| **A manipulated AI** | The gate sits outside the model ([ADR-0007](0007-ai-proposes-gate-decides.md)). Nodes supply no free text to a model. Everything that leaves passes the egress gate ([ADR-0011](0011-egress-through-a-head.md)) |

The rule that follows from all four: **security belongs to the endpoints.** A link, a gateway, a relay, a network and a model are never trusted.

## Alternatives considered

| Option | Why not |
|---|---|
| Trust the home network, as most local smart-home stacks do | One compromised device on it would then control the home, and a perimeter across households could not exist |
| Leave the stolen node out | Nodes sit in hallways, gardens and other people's homes |
| Leave the manipulated AI out until AI is built | The gate shapes the core from the first phase; adding it later would mean rebuilding the request path |

## Consequences

- The cost is paid early: credentials, sessions and the gate come before any feature.
- Some things stay outside the scope and are listed as such in the [threat model](../threat-model.md): laboratory attacks on hardware, jamming and flooding, traffic analysis, a malicious owner or insider Head, the supply chain, the security of bridged devices, and an attacker with a future quantum computer.

## Revisit when

A deployment puts nodes or Heads in a setting this list does not cover: a shared building, a public place, or a commercial site.
