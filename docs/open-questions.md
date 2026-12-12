# Open questions

**Date:** 12 December 2026. Questions leave this list when a decision record answers them.

## For the owner to decide

| # | Question | Why it matters | Needed by |
|---|---|---|---|
| 1 | **Where does a realm's root key live, and how is it recovered?** Options include an offline copy on paper, a hardware token, a split between two people, or a Head that is usually switched off. | A lost root key means no new Head can be admitted. A stolen one means the realm is no longer the owner's. This is the largest gap in the design. | Before Phase 1 puts a real key on a real device |
| 2 | **What happens when a node changes owner or is thrown away?** A reset followed by a new onboarding is the proposed minimum. | A sold or discarded node must not carry rights or secrets with it. | Phase 1 |
| 3 | **Which machine is the first always-on Head?** The development laptop serves until then. | It sets what local AI can run and whether a second, small Head makes sense. | Phase 4 |
| 4 | **Is the second site a real second household, or a second network at home?** And is the second realm a real person's? | Phase 7 needs both to be tested honestly. | Phase 7 |
| 5 | **What may be bought for Phase 3?** A second LoRa device to talk to the Cardputer's cap, and transceivers for RS-485 or CAN. | The LoRa and wired links cannot be shown with one device. | Phase 3 |
| 6 | **Who uses the system besides the owner?** Household members, guests, children. | It shapes the roles and the confirmation rules. | Phase 4 |
| 7 | **Which spoken languages matter?** The earlier design required English and Russian. Voice is now a later feature, and the requirement was not restated. | It decides the speech models. | When voice is planned |
| 8 | **Which carrier comes first at the owner's sites?** It depends on whether a site has public IPv6 or can forward a port, and whether renting a small server is acceptable. | Two sites behind restrictive routers need the relay or the onion service. | Phase 7 |
| 9 | **Which Zigbee coordinator?** | The bridge needs one. | Phase 9 |
| 10 | **Is the licence applied as intended?** All code, Rust and C, is under "MIT OR Apache-2.0". The owner's answer named Apache-2.0 for code and the dual licence "if Rust". | The C firmware could instead be Apache-2.0 only ([ADR-0013](decisions/0013-licence.md)). | Before the first outside contribution |
| 11 | **Are the proposed terms right?** Realm, Site, Client, Grant, Carrier, Gate and the others in the [architecture](architecture.md#2-vocabulary). | They will appear in the specification, the code and the app. | Before the specification's first chapter |
| 12 | **Is there appetite for the hardened profile on the owned boards?** It burns fuses that cannot be restored. | It decides whether a development board is ever converted. | After spike S6 |
| 13 | **Review of the Proposed records.** Eight records are wholly proposed and twelve more propose the mechanics of an accepted decision ([index](decisions/README.md)). | Work proceeds on them until the owner says otherwise. | Ongoing |

## To find out

| # | Question | How it gets answered |
|---|---|---|
| 14 | Do EDHOC and OSCORE interoperate between the Rust and C libraries, and what do they cost on an ESP32-S3? | Spike S1 |
| 15 | Which libraries? On the C side, uOSCORE-uEDHOC or libcoap with a separate EDHOC. On the Rust side, lakers (whose latest release on crates.io is dated February 2025) with an OSCORE and a CoAP crate. | Spike S1 |
| 16 | Should a gateway relay Nona frames, or act as a CoAP proxy that OSCORE passes through? | Spike S3 |
| 17 | What does the handshake cost in air time on LoRa, and which header compression is worth it? SCHC (RFC 8724, RFC 8824) is the candidate. | Spike S3 |
| 18 | Is the same session good enough between Heads for replication and files, or do Heads need a second, stream-oriented profile? | Spike S4 |
| 19 | Which Tor implementation serves the onion carrier: the Tor daemon as a separate process, or the Rust implementation? Tor was outside the research. | Spike S4 |
| 20 | Should grants reuse the IETF's authorization framework for constrained devices (ACE, RFC 9200, with the AIF scope format of RFC 9237)? It was outside the research. | When the grant chapter is specified |
| 21 | How does a browser hold a Client credential, and how does a Head serve TLS for a local name without warnings? | Phase 4 |
| 22 | How are keys renewed in a long session? A standard key-update procedure for OSCORE is still a draft. | Phase 2 |
| 23 | What is the fuse state of the owned boards as shipped? | Spike S6 |
| 24 | Does ESP-NOW work under Zephyr? What are the throughput and power draw of Bluetooth's periodic advertising with responses? | Before the Zephyr port and the Bluetooth adapter |
| 25 | When do the drafts this design shadows become RFCs: the group mode of OSCORE, the SUIT update manifest, CBOR-encoded certificates? | Re-examine in mid-2027, before any format is frozen |
| 26 | How accurate is local redaction of personal data? No independent evaluation was found. | Phase 8 |
