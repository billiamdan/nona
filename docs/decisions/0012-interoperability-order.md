# ADR-0012: No bought devices at first, then Zigbee through a bridge

**Status:** Accepted (the order) · Proposed (the bridge) · **Date:** 2026-12-12 · **Decided by:** the owner, in the design questions; bridge design proposed by the assistant

## Context

A perimeter of self-built nodes will still have to admit bought devices. At the owner's site anything that switches mains voltage is a bought, certified product ([project brief](../project-brief.md)), so such devices are permanent residents. The owner was asked which device families must work and chose none at first, then Zigbee devices.

## Decision

- **The first phases support Nona's own nodes only.** No bridge is built before the core, the links and the gate work.
- **Zigbee is the first bought-device family**, in Phase 9.
- **Bought devices enter through a bridge beside a Head.** A bridge is a separate process that speaks the foreign protocol and presents each device to the Head as capabilities, with a descriptor generated from what the device reports ([ADR-0018](0018-capability-descriptors.md)).
- **A bridged device has no perimeter identity.** It lives in the trust zone of the Head that owns the radio. Every command to it passes that Head's gate.
- **A bridged device cannot follow a handover** to a Head that lacks the same radio. The registry states this for each such device.
- **Candidate for the Zigbee bridge:** Zigbee2MQTT behind a local broker. It describes thousands of devices through one document per device, which maps well to descriptors. It is licensed under GPL-3.0 and runs as a separate process, so it is used, not linked ([ADR-0013](0013-licence.md)). The choice is confirmed when Phase 9 starts.
- **Matter, ESPHome nodes, MQTT devices and Home Assistant are not planned.** Each would be another bridge of the same shape.

## Alternatives considered

| Option | Why not |
|---|---|
| Bridges first, own nodes later | It would reproduce an existing smart-home hub and postpone what is new |
| A Zigbee radio on an Extension, with the Zigbee stack in our firmware | A large stack to carry and certify against thousands of devices; a bridge reuses years of device support |
| Matter first | Its devices need IPv6 and its own commissioning. The owner asked for Zigbee |

## Consequences

- Until Phase 9 the system controls only what the owner builds.
- The Zigbee network's own security (its network key, its joining procedure) is outside the perimeter's guarantees ([threat model](../threat-model.md)).
- A bridge and its broker are more software on the Head's machine, kept outside the trusted core.

## Revisit when

The owner needs a bought device earlier than Phase 9, or needs a family other than Zigbee.

Evidence: [report](../../reports/Secure%20perimeter%20protocol%20and%20stack%20options.md), section "Bought devices enter through bridges on a Head"; [platform notes](../../research_notes/Local%20smart%20home%20stack%20options/platform_landscape.md), section 5; [radio and controller notes](../../research_notes/Local%20smart%20home%20stack%20options/radio_mcu_sensors.md), section 7.
