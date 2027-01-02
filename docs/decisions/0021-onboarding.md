# ADR-0021: One onboarding ceremony, over the USB cable first

**Status:** Proposed · **Date:** 2026-12-12 · **Decided by:** proposed by the assistant from the research; awaits the owner's review

> **Note, 23 December 2026.** Under [ADR-0027](0027-post-quantum-sessions.md), this ceremony also creates the key that the node and its Head share.

> **Note, 27 December 2026.** [ADR-0049](0049-nothing-rests-on-an-elliptic-curve-alone.md) proposes that a node on a slow link such as LoRa begins its first session over the cable, with `nona-1`, and not over the link of step 5.

> **Note, 29 December 2026.** The owner has decided two things about this ceremony ([ADR-0050](0050-the-first-real-node.md)). In step 2 the node also signs a number that the Head has never used before, and so shows that it has the private key. And a reset by hand is enough when a node changes its owner, which answers open question 2. The first shared key and the link settings cross the cable readable in Phase 1. So the messages are not the same for a radio, and chapter 5 of the specification will say what holds for the cable only.

> **Note, 2 January 2027.** [Chapter 5 of the specification](../../spec/05-joining.md) is written, and [ADR-0051](0051-how-a-node-joins.md) has the reasons. The messages are for the cable only. What the node gets is sealed, so the first shared key and the password do not cross the cable readable, as the note before this one says. The first lease and the first rule table come with their chapters, in Phase 2. A reset also clears the memory.

## Context

A blank node has to receive a credential, the settings of its link and its first rules, from an owner who is sure it is the right device. Existing ceremonies each deliver part of this. Matter starts from a printed passcode, runs a password-authenticated exchange, attests the device and issues its certificate. HomeKit does the same from an eight-digit code. ESP-IDF's provisioning offers such an exchange over Bluetooth or a temporary access point, for network settings. None hands a headless microcontroller a perimeter credential, its network settings and its first rules in one authenticated flow over whichever link is at hand.

For one developer the leanest authentic channel already exists: the USB cable used to flash the node.

## Decision

- **One ceremony, specified once for any byte pipe.** Its messages are the same whether they cross a cable, a radio or a tap.
- **The first implementation is the USB cable.** Physical possession of the node is the authentication.
- **The steps:**
  1. The node generates its key pair. The private key never leaves it.
  2. The node sends its public key and its descriptor.
  3. The owner sees what the node claims to be, names it, assigns its group tags and approves. The approval is recorded.
  4. The Head returns the node's credential, the realm's root public key, the Head's own credential, a first lease, the link settings and a first rule table.
  5. The node stores them, confirms, and starts a session over its operational link.
- **A node that has not been admitted does nothing except wait for the ceremony.** It joins no network and drives no output.
- **Reset is a physical action on the node.** It wipes the key, the credential and every setting and returns the node to the unadmitted state. The Head withdraws the old credential separately.
- **Onboarding without a cable comes later:** a password-authenticated exchange from a printed code, over Bluetooth, a temporary access point or a tap. The exchange already in ESP-IDF is the starting point on Espressif chips.

## Alternatives considered

| Option | Why not |
|---|---|
| A printed code and a password-authenticated exchange from the start | More to build before the first node works. The cable is already in the developer's hand |
| Trust on first use over Wi-Fi | A hostile device on the LAN, which is in scope, could admit itself or capture a fresh node |
| Flash the credential in at build time | The private key would exist outside the node, and every node would need its own build |
| Matter's commissioning | Tied to Matter's stack and to the alliance's attestation authorities |

## Consequences

- The first nodes can only be admitted by someone at the Head's machine with a cable. That is acceptable for development and inconvenient for a finished product.
- Link settings may include a Wi-Fi password, which a stolen node then exposes ([threat model](../threat-model.md)). Nodes on other links never receive it.
- Handing a node to a new owner is a reset followed by a new ceremony. Whether more is needed, such as proof that the previous owner released it, is open ([open questions](../open-questions.md), item 2).

## Revisit when

Nodes need to be admitted by someone other than the developer, or without a cable. That starts the second implementation.

Evidence: [report](../../reports/Secure%20perimeter%20protocol%20and%20stack%20options.md), section "Identity belongs to the node, and the household root signs it"; [perimeter and transport notes](../../research_notes/Secure%20perimeter%20protocol%20and%20stack%20options/perimeter_security_and_transport.md), section 5.
