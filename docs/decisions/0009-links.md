# ADR-0009: Four classes of link behind one link contract

**Status:** Accepted (the set of links) · Proposed (the contract and the order) · **Date:** 2026-12-12 · **Decided by:** the owner, in the design questions; contract and order proposed by the assistant

> **Note, 2 January 2027.** Over the USB cable a node joins with lines of text and not by this contract ([ADR-0051](0051-how-a-node-joins.md)). USB serial as a link of its own comes in Phase 3.

## Context

Extensions are not tied to one hardware architecture, so the protocol cannot be shaped by one radio. The owner was asked which links belong in the first milestones and chose all four classes: Wi-Fi and IP; ESP-NOW or Bluetooth LE; LoRa and other sub-GHz radio; wired serial, RS-485 and CAN.

These differ by orders of magnitude. ESP-NOW carries 250 bytes per frame and exists only on Espressif chips. LoRa carries tens of bytes under a duty-cycle limit in the EU's 868 MHz band. A classic CAN frame carries eight bytes. Some links lose, repeat and reorder frames. None can be relied on for confidentiality: Meshtastic's channel encryption, for one, has no integrity protection.

## Decision

- **One link contract, one adapter per link.** The contract is the only thing the node core and the Head know about a link. An adapter implements a few operations: send a frame, receive a frame, report the largest frame, report whether the peer is reachable.
- **The contract assumes nothing.** Frames may be small, lost, repeated, reordered, delayed by seconds and read by anyone. Security comes from the session above ([ADR-0014](0014-protocol-strategy.md)).
- **Fragmentation is in the contract from its first version**, because a CoAP message will not always fit one frame.
- **On an IP link** a CoAP message travels in a UDP datagram, as the standard defines. **On any other link** the contract carries one CoAP message per frame.
- **A gateway is a node with a relay capability.** It forwards frames between its links and its own Head, sees addresses and ciphertext, and holds no key for the traffic it relays. One hop of relaying is supported at first.
- **Proposed order:** UDP over Wi-Fi (Phases 0 and 1), USB serial (Phase 1, for onboarding), ESP-NOW, LoRa, RS-485 or CAN (Phase 3), Bluetooth LE afterwards.
- **Narrow links carry control only.** Files and firmware need a link that can carry them; live media needs a Wi-Fi-class link ([ADR-0010](0010-control-and-files-first.md)).

## Alternatives considered

| Option | Why not |
|---|---|
| IP everywhere (6LoWPAN, Thread) | Not available on ESP-NOW, plain LoRa or a serial bus, and it puts a network stack on the smallest nodes |
| A separate protocol per radio | The session, the descriptor and the rules would be rebuilt for each |
| A broker protocol with a non-IP variant (MQTT-SN) | Its current version is still a draft, and a broker adds nothing a single home Head needs |
| Let gateways terminate the session | The gateway would read and could alter everything behind it |

## Consequences

- The contract has to be designed before the second link exists, with the narrowest link in mind.
- Whether a gateway relays frames or acts as a CoAP proxy that OSCORE passes through is open, and spike S3 decides it.
- Header compression for LoRa-class links (SCHC, RFC 8724 and RFC 8824) is a candidate, not a decision.
- LoRa and the wired buses each need a second device to be demonstrated ([open questions](../open-questions.md), item 5).

## Revisit when

Spike S3 shows that one contract cannot serve both a 250-byte radio and a LoRa link without a cost that either cannot bear.

Evidence: [report](../../reports/Secure%20perimeter%20protocol%20and%20stack%20options.md), section "Gateways relay ciphertext across ESP-NOW, Bluetooth, serial and LoRa"; [Extension node notes](../../research_notes/Secure%20perimeter%20protocol%20and%20stack%20options/extension_node_messaging_and_firmware.md), section 5; [radio and controller notes](../../research_notes/Local%20smart%20home%20stack%20options/radio_mcu_sensors.md), section 1.
