# ADR-0006: Extensions run a signed rule table; programs come later

**Status:** Accepted (local rules first, programs later) · Proposed (the format) · **Date:** 2026-12-12 · **Decided by:** the owner, in the design questions; format proposed by the assistant

## Context

An Extension must stay useful and safe when no Head is reachable. The owner chose local rules now and programs later.

Existing firmware offers three models. ESPHome compiles automations into the firmware, so each change is a rebuild and a full update. Tasmota accepts rules and scripts at run time. Shelly runs JavaScript on the device. Code on a node needs a sandbox, and the one study that measured interpreters on these chips found wasm3 at about 156 KB and eleven times slower than native code on an ESP32-C6, and WAMR at about 480 KB.

## Decision

- **The first tier is a rule table, not code.** It is a bounded list of entries, each a trigger, an optional condition and an action. Entries refer only to the node's own properties, actions and events as its descriptor names them ([ADR-0018](0018-capability-descriptors.md)), to timers, and to the state of the lease.
- **A fixed interpreter in the firmware evaluates the table.** Nothing executable is sent to a node, so there is nothing to sandbox.
- **The home Head signs the table**, binds it to the node and gives it a version number that only rises, so that an older table cannot be replayed. The gate checks a table before it is sent, which it can do because the table is written in the descriptor's vocabulary.
- **Fail-safe behaviour is a rule like any other**, for example: when the lease has been invalid for an hour, switch the heater off.
- **Programs in a sandbox are a later tier for larger chips.** The rule format reserves an entry type for them. The runtime is chosen when a use case needs it.
- **Rules that span two nodes wait.** They need authenticated messages between nodes with no Head involved, and the group mode of OSCORE that would carry them is not yet an RFC.

## Alternatives considered

| Option | Why not |
|---|---|
| Behaviour compiled into the firmware | Every change is a firmware update |
| A script language on the node from the start | Needs a sandbox, costs memory small chips lack, and widens what a compromised Head or a bug can do |
| No autonomy: a node only obeys | A failed Head or link would leave a heater on or a door unanswered |

## Consequences

- A node's offline behaviour is data that can be read, signed, checked against policy and audited.
- The table's limits (entries, timers, nesting) must be fixed in the specification, and they bound what can be expressed.
- Anything that needs arithmetic beyond comparisons, or state beyond a few timers, waits for the program tier.

## Revisit when

Phase 2 shows that common fail-safe or convenience behaviour cannot be expressed, or a node with enough memory needs logic the table cannot hold.

Evidence: [report](../../reports/Secure%20perimeter%20protocol%20and%20stack%20options.md), section "A signed rule table comes first, and sandboxed programs wait for larger chips"; [Extension node notes](../../research_notes/Secure%20perimeter%20protocol%20and%20stack%20options/extension_node_messaging_and_firmware.md), section 4.
