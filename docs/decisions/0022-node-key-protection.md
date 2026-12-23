# ADR-0022: Two key-protection profiles: development by default, hardened by choice

**Status:** Proposed · **Date:** 2026-12-12 · **Decided by:** proposed by the assistant from the research; awaits the owner's review

## Context

A stolen or opened node is in scope ([ADR-0008](0008-threats-in-scope.md)). The obvious answer is to keep the node's key in hardware that will not release it. That cannot be a requirement, for three reasons the research found:

- **It is uneven across chips.** In Espressif's family, flash encryption is on every chip. The peripherals that seal a key exist on the S2, S3, C3, C5, C6, H2 and P4, not on the original ESP32, the C2 or the C61. A key manager exists only on the C5 and P4.
- **It is irreversible.** Enabling flash encryption burns one-time fuses, and Secure Boot v2 is a one-time step.
- **External secure elements are no clean escape.** Microchip marks the ATECC608B as not recommended for new designs and in November 2026 published an advisory on key extraction from misconfigured parts.

No source says in what state M5Stack ships its fuses.

## Decision

- **The development profile is the default.** The key is generated on the node and kept in its flash. No fuse is burnt. The node can be reflashed and reset freely.
- **The hardened profile is opt-in, per node, and irreversible.** It turns on secure boot and flash encryption and, where the chip has the peripheral, seals the key. The firmware never enables it by itself; a person does, knowingly.
- **The trust model carries the default.** A node's credential grants that node's narrow rights only, so an extracted key is answered by withdrawing one credential at one Head ([ADR-0017](0017-credentials-and-revocation.md)).
- **Spike S6 reads the fuse state of each owned board before anything else.** It reads and burns nothing.
- **No external secure element is required.**
- **The descriptor states which profile a node runs**, so that policy can treat an unhardened node in an exposed place differently.

## Alternatives considered

| Option | Why not |
|---|---|
| Require hardware key protection on every node | It would exclude chips, and it would make every development board a one-way decision |
| Require an external secure element | One more part on every node, and the common one is being retired after an advisory |
| Ignore key protection | A stolen node is in scope, and some nodes will sit where they can be taken |

## Consequences

- A node in the development profile gives up its key, its credential and its link settings to anyone who reads its flash.
- The hardened profile needs a per-chip procedure and a way to keep updating a node whose boot is locked. Neither is written yet.
- Nodes in exposed places should be hardened; nodes on a desk need not be.

## Revisit when

Spike S6 shows what the owned boards allow, or a first node has to be placed where it can be taken.

Evidence: [report](../../reports/Secure%20perimeter%20protocol%20and%20stack%20options.md), section "Identity belongs to the node, and the household root signs it"; [perimeter and transport notes](../../research_notes/Secure%20perimeter%20protocol%20and%20stack%20options/perimeter_security_and_transport.md), section 4.
