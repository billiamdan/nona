# Open questions

**Date:** 24 December 2026. Questions leave this list when a decision record answers them.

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
| 11 | **Are the proposed terms right?** Realm, Site, Client, Grant, Carrier, Gate and the others in the [architecture](architecture.md#2-vocabulary). | They will appear in the specification, the code and the app. The section on encoding uses none of them. | Before chapter 1 of the specification, on credentials |
| 12 | **Is there appetite for the hardened profile on the owned boards?** It burns fuses that cannot be restored. | It decides whether a development board is ever converted. | After spike S6 |
| 13 | **Review of the Proposed records.** Eleven records are wholly proposed and thirteen more propose the mechanics of an accepted decision ([index](decisions/README.md)). | Work proceeds on them until the owner says otherwise. | Ongoing |
| 28 | **Who reviews the session layer from outside, and may it cost money?** | Both sides are written by the same hands. | Before Phase 7 |

## To find out

| # | Question | How it gets answered |
|---|---|---|
| 14 | What do P-256, ML-KEM-768 and the session layer cost on an ESP32-S3 in time and memory? Code size is measured ([audit](../research_notes/Own%20protocol%20libraries%20and%20post-quantum/library_audit.md)); nothing has run on a board. | Spike S1 |
| 15 | Which maintained Rust library supplies the Head's public-key cryptography: P-256, ML-KEM and ML-DSA? For ciphers and key derivation it is RustCrypto ([ADR-0030](decisions/0030-symmetric-cryptography.md)), whose ML-KEM has had no independent audit. | Spike S1 |
| 16 | Should a gateway relay Nona frames, or act as a CoAP proxy that OSCORE passes through? | Spike S3 |
| 17 | What does the handshake cost in air time on LoRa, and which header compression is worth it? SCHC (RFC 8724, RFC 8824) is the candidate. | Spike S3 |
| 18 | Is the same session good enough between Heads for replication and files, or do Heads need a second, stream-oriented profile? | Spike S4 |
| 19 | Which Tor implementation serves the onion carrier: the Tor daemon as a separate process, or the Rust implementation? Tor was outside the research. | Spike S4 |
| 20 | Should grants reuse the IETF's authorization framework for constrained devices (ACE, RFC 9200, with the AIF scope format of RFC 9237)? It was outside the research. | When the grant chapter is specified |
| 21 | How does a browser hold a Client credential, and how does a Head serve TLS for a local name without warnings? | Phase 4 |
| 22 | How are keys renewed in a long session? A new handshake with the shared key costs 92 bytes and may be enough. A standard key-update procedure for OSCORE is still a draft. | Phase 2 |
| 23 | What is the fuse state of the owned boards as shipped? | Spike S6 |
| 24 | Does ESP-NOW work under Zephyr? What are the throughput and power draw of Bluetooth's periodic advertising with responses? | Before the Zephyr port and the Bluetooth adapter |
| 25 | When do the drafts this design shadows become RFCs: the group mode of OSCORE, the SUIT update manifest, CBOR-encoded certificates, and the post-quantum drafts for EDHOC? | Re-examine in mid-2027, before any format is frozen |
| 26 | How accurate is local redaction of personal data? No independent evaluation was found. | Phase 8 |
| 29 | Does replacing the shared key after every handshake protect old sessions from someone who later steals the current key and has a quantum computer? It follows from our reading of the draft. | The outside review |
| 30 | Will the EDHOC working group register a hybrid suite, or one with ML-KEM-768? Until then `nona-1` uses a private number. | Follow the draft; ask the group |
| 31 | Does a node that meets an unknown Head authenticate with ML-KEM keys or with signatures? | Before Phase 6, when the drafts are further along |
| 32 | How does a node notice that a command was held back and delivered late? The number of a message proves the order, not the age. A challenge before each such command would do, and so would a time limit, if nodes have a clock. A request that its sender has given up after a minute and a half can still arrive later, as long as no newer one has. The same holds for a notification: it can be old and still be the newest that has arrived. | When the node interface is specified, before Phase 1 |
| 33 | How do two nodes find out that one of them has lost the key? A refused message gets no answer, so the other one only sees silence: a request ends without an answer after 62 to 93 seconds, and a follow when the last state is out of date. | With the handshake, step 5 of the [session layer](roadmap.md#building-the-session-layer) |
| 34 | What keeps someone who sends 16,384 forged messages from wearing out one key after the other? The limit has to stay, so the answer lies in how the next key is agreed on. | With the handshake, step 5 |
| 35 | Which release of ESP-IDF brings Mbed TLS 4.1.2 or later? v6.1.1 carries 4.1.1, which lacks fixes against side channels in AES and P-256. | Before Phase 1 puts a real key on a real device |
| 36 | Which commands must not be carried out twice, and what prevents it? After a power cut a node cannot tell whether it acted on the last request. It could note such a command in flash before it acts, and the descriptor could say for which actions that is needed. | When the node interface is specified, before Phase 1 |
| 37 | How does a Head notice that it was restored from a backup or a snapshot? It must not use its old session keys again then. | When a Head stores its sessions, step 5 of the [session layer](roadmap.md#building-the-session-layer) |
| 38 | How often may a node report a value that changes all the time? Every notification uses up one of the million messages that a key is good for: one every second wears out a key in 12 days. The descriptor could give a shortest time and a smallest change for each property. | When the node interface is specified, before Phase 1 |
| 39 | How does a Head that was restarted find a node whose address has changed in the meantime? The old address may be stored, but nobody follows anything any more, so the node has no reason to send. It could renew its lease from time to time, or the Head could search on the local network. | With the first Extension node, in Phase 1 |
