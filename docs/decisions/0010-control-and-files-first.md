# ADR-0010: Control messages and files first; live media later

**Status:** Accepted · **Date:** 2026-12-12 · **Decided by:** the owner, in the design questions

> **Note, 27 December 2026.** [ADR-0040](0040-how-a-node-describes-itself.md), point 13, amends this record in one place. A capability kind is reserved for streams, but a node cannot describe a microphone or a camera with it yet: nobody has decided what a stream has to state, so a Head refuses a descriptor that has one. The owner decided to leave it at that until live audio and video are designed.

## Context

Head nodes run multimodal AI, so audio and video will matter eventually. Live media makes different demands from control: steady throughput, low delay, tolerance of loss. It does not fit the narrow links at all. Designing for it from the start would shape the session and the link contract around the hardest case before the simplest one works. The owner chose control and files first.

## Decision

- **The first versions carry two kinds of traffic:** control messages (properties, actions, events, leases, rules) and files (firmware images, rule tables, logs, and single captures such as a still image or a recorded clip).
- **Files move with CoAP's block-wise transfer** over the same session as control.
- **Live audio and video are a later design.** They will run only on Wi-Fi-class links, and may use a channel beside the control session, keyed from it.
- **The descriptor reserves a capability kind for streams**, so that a microphone or a camera can be described now and served later ([ADR-0018](0018-capability-descriptors.md)).
- **Voice and cameras wait** for that design. This carries over the earlier decision that cameras come later.

## Alternatives considered

| Option | Why not |
|---|---|
| Design live media into the first protocol version | It would delay the first working node and bias every layer towards Wi-Fi |
| Never carry media; leave it to separate systems | Multimodal Heads need it, and a second system beside the perimeter would bypass the gate |

## Consequences

- The first demos are about control and safety, not voice.
- A node with a microphone can still record a clip and send it as a file, which is enough for the first AI experiments.
- The media design will have to show how a stream is authorised by the gate and keyed from the session without weakening either.

## Revisit when

The control path, the gate and at least two links work (after Phase 5), or a use case needs live audio sooner.

Evidence: [Extension node notes](../../research_notes/Secure%20perimeter%20protocol%20and%20stack%20options/extension_node_messaging_and_firmware.md), section 6.
