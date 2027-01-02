# Project brief

**Date:** 12 December 2026. This brief restates the owner's request and answers. The decision records in [decisions/](decisions/README.md) hold the reasoning.

## What is being built

Nona is software for assembling secure, lean and extendable smart environments. The first use is a smart home. The owner asked for three things, all independent of any particular hardware: a communication protocol, an architecture and a stack.

The owner's five points:

1. **Head nodes.** Nodes that run AI, predominantly local and multimodal.
2. **Extension nodes.** Many satellite devices on cheap controllers (ESP32 and the like) that operate sensors, motors, actuators and radio channels.
3. **What a Head is responsible for.** Context management, policies, distribution of tasks to the Extension nodes inside the secure perimeter, and requests that go outside the secure perimeter. A small household has only a few Heads.
4. **No fixed hardware.** An Extension node is not tied to one hardware architecture. Work starts on widely available ESP32 controllers such as the M5Stack devices.
5. **A perimeter wider than a network.** The secure perimeter is not limited to one local network. Two households, each with its own network and its own devices, can be integrated into a single structure.

## What the owner decided

Answers given on 12 December 2026. Each has a record.

| Question | Answer | Record |
|---|---|---|
| Who trusts whom across households | Each household keeps its own root key and administration. Joining is a mutual, scoped, revocable grant. One owner with two homes is the full-trust case of the same model. | [ADR-0004](decisions/0004-realms-and-grants.md) |
| How several Heads share the nodes | Each Extension node has one home Head. | [ADR-0005](decisions/0005-home-head-and-leases.md) |
| What a node does with no Head in reach | It runs local rules. Programs come later. | [ADR-0006](decisions/0006-extension-autonomy.md) |
| How much authority the AI has | The AI proposes, policy decides. | [ADR-0007](decisions/0007-ai-proposes-gate-decides.md) |
| Which attackers the design must resist | A hostile device on the LAN, an attacker on the internet, a stolen or opened node, a manipulated AI. | [ADR-0008](decisions/0008-threats-in-scope.md) |
| Which links belong in the first milestones | Wi-Fi and IP, ESP-NOW or Bluetooth LE, LoRa and other sub-GHz radio, wired serial, RS-485 and CAN. | [ADR-0009](decisions/0009-links.md) |
| What travels first | Control messages and files. Live audio and video come later. | [ADR-0010](decisions/0010-control-and-files-first.md) |
| What may cross the perimeter, through a Head and under policy | The owner's remote access, cloud AI as a fallback, internet data lookups, notifications and messaging. | [ADR-0011](decisions/0011-egress-through-a-head.md) |
| Which bought devices must work | None at first, then Zigbee devices. | [ADR-0012](decisions/0012-interoperability-order.md) |
| Licence | Permissive open source. | [ADR-0013](decisions/0013-licence.md) |
| Protocol strategy | IETF building blocks with a thin Nona layer on top. | [ADR-0014](decisions/0014-protocol-strategy.md) |
| Implementation languages | A Rust Head and C firmware. | [ADR-0015](decisions/0015-rust-head-c-firmware.md) |
| How sites find each other | A forwarded port or public IPv6, a relay on a server the owner rents, Tor onion services. No relay run by a third party. | [ADR-0020](decisions/0020-inter-site-connectivity.md) |
| First interface for people | A command-line tool, then a web app served by a Head. | [ADR-0024](decisions/0024-human-interfaces.md) |
| The old repository | Start again, keep a backup of the old history. | [ADR-0002](decisions/0002-restart-as-a-perimeter-project.md) |

## The first hardware

| Device | Chip | What it carries | First role |
|---|---|---|---|
| M5Stack StickS3 | ESP32-S3, 8 MB flash, 8 MB PSRAM | Small display, button, microphone, speaker, motion sensor, infrared transmitter and receiver, 250 mAh battery | The first real Extension node (Phase 1) |
| M5Stack Cardputer-Adv with the LoRa cap | ESP32-S3, 8 MB flash | Keyboard, display, microphone, speaker; SX1262 LoRa radio (868 to 923 MHz) and a satellite-positioning receiver on the cap | Gateway and long-range link (Phase 3) |

A Head runs on the development laptop until the owner chooses an always-on machine ([open questions](open-questions.md)). Hardware details: [radio and controller notes](../research_notes/Local%20smart%20home%20stack%20options/radio_mcu_sensors.md), section 4.

## Constraints of the owner's own site

These bind the owner's installation. They are not rules of the software.

- The first site is a rented apartment in the EU on 230 V. The installation must be fully reversible: no rewiring.
- Anything that switches mains voltage is a bought, certified product. Self-built hardware stays at low voltage.
- Sub-GHz radio follows the EU rules for the 868 MHz band, including its duty-cycle limits.

## Out of scope for the first version

Live audio and video, voice, cameras, programs that run on nodes, bridges to Matter, ESPHome or Home Assistant, and native phone apps. The [architecture](architecture.md#21-not-in-the-first-version) lists these with the reason for each.

## Added on 22 December 2026

The owner said that implementation time is not a limit and only the quality of the solution counts, that Nona may create its own libraries and framework where the existing ones are too young, and that post-quantum protection is a big plus because it will probably be required later. On 23 December the owner accepted the plan that answers this: [ADR-0026](decisions/0026-own-protocol-libraries.md), [ADR-0027](decisions/0027-post-quantum-sessions.md) and [ADR-0028](decisions/0028-two-signatures-on-long-lived-records.md).

## Added on 26 December 2026

Before the chapter on credentials was written, the owner was asked two things. Nine terms that the assistant had proposed stay as they are: realm, site, Client, credential, epoch, tag, grant, carrier and gate ([ADR-0003](decisions/0003-node-roles-and-vocabulary.md)). And the Head signs with the package of the RustCrypto project ([ADR-0038](decisions/0038-signatures-on-the-head.md)). When the chapter was written, a third question followed: how a node gets to a second Head later on. The owner chose the full handshake with credentials as the only way, and no introduction by the home Head ([ADR-0037](decisions/0037-how-nona-uses-credentials.md)).

Before the chapters on the node interface and the descriptor were written, the owner was asked two more things ([ADR-0040](decisions/0040-how-a-node-describes-itself.md)). The words capability and descriptor stay. And a node that shows another descriptor is set aside only if its offer has changed. If only its firmware is another one, its Head notes that and goes on.

## Added on 27 December 2026

The owner was asked about microphones and cameras. [ADR-0010](decisions/0010-control-and-files-first.md) had said that a node can describe them now, to be used later, but nobody has decided yet what such a stream has to state. The owner decided that its number is only reserved ([ADR-0040](decisions/0040-how-a-node-describes-itself.md)). Until live audio and video are designed, a node cannot tell its Head that it has a microphone, and the format changes when they come.

The owner was also asked when the two additions that do not depend on elliptic curves should be built, and what becomes of P-256 beside them ([ADR-0049](decisions/0049-nothing-rests-on-an-elliptic-curve-alone.md)). Both come first in Phase 2, before a realm that is to last. And P-256 stays as the second lock.

Before the programs were written, the owner was asked four things, and chose this:

- A Head takes its time from a small crate of our own, with one line of `unsafe` code, and not from another package ([ADR-0044](decisions/0044-the-clock-of-a-head.md)).
- `nona` talks to `nonad` over a socket file that only the owner can open ([ADR-0045](decisions/0045-how-nona-talks-to-nonad.md)).
- A Head stores what it knows in small files, and not in a database ([ADR-0046](decisions/0046-the-files-of-a-head.md)).
- In the demo the node joins through a pipe, as a stand-in for the ceremony over the cable ([ADR-0047](decisions/0047-the-simulated-node-joins-through-a-pipe.md)).

When the demo worked, the owner was asked which version numbers Nona should have from then on, and chose "Only the programs" ([ADR-0025](decisions/0025-repository-layout.md)). These become 0.1.0. The protocol stays at version 0, which means that nothing is promised yet. It goes up with the first real device.

## Added on 29 December 2026

Phase 0 was done, and the owner was asked about the first real device, the StickS3. The answers are in [ADR-0050](decisions/0050-the-first-real-node.md): the stick is there for trials, and a real key comes last. To join, it signs a number that the Head has never used before. A reset by hand is enough when a device changes its owner. The compiler for the chip may be used in CI. The trials run in the home network, and a second computer plays the attacker in the exit demo. Motion sensor and infrared follow after that. And version 1 of the protocol promises as little as possible.

## Added on 2 January 2027

Before the chapter on joining was published, the owner was asked whether the password of the Wi-Fi should be hidden on the USB cable when the stick joins, and chose "Hide both now": the password, and the first key that the stick shares with its Head ([ADR-0051](decisions/0051-how-a-node-joins.md)). The other two answers were to hide them later, or to give the sticks a Wi-Fi of their own.

## The first milestone

One simulated Extension node and one Head on a development machine. The command-line tool creates a household's root key, admits the node, reads one property and invokes one action through the policy gate, over an authenticated and encrypted session. The Rust and C sides pass the same test vectors. Details: Phase 0 of the [roadmap](roadmap.md).

This has worked since 27 December 2026. [The demo](demo.md) says how to try it.
