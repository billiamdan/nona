# Roadmap

**Status (29 December 2026):** the owner accepted the plan for the session layer, decided the main points of Phase 1 ([ADR-0050](decisions/0050-the-first-real-node.md)), and decided that Phase 2 begins with `nona-1` and ML-DSA-65, before a realm that is to last ([ADR-0049](decisions/0049-nothing-rests-on-an-elliptic-curve-alone.md)); the rest is proposed. Phase 0 is done: its exit demo works, and spike S1 has its answers. Phase 1 has begun. The order is lean: one thin end-to-end slice at a time, each phase ending in a demo that either works or does not. Nothing is installed or bought ahead of the phase that needs it. Phases 0 to 3 are planned in detail; later phases are outlines that will be sharpened when they come up.

## Spikes

A spike is a short experiment that tests a choice the research could not confirm. The numbers follow the six checks in the [report](../reports/Secure%20perimeter%20protocol%20and%20stack%20options.md).

| Spike | Question | What it decides | Runs with |
|---|---|---|---|
| S1 | **Done on 27 December 2026.** How long do P-256 and ML-KEM-768 take on the StickS3, and how much memory at the peak? Do lakers and libedhoc complete the pre-shared-key handshake with each other? Does the session layer fit? | The IETF route holds, and limits for both session profiles are proposed ([ADR-0043](decisions/0043-limits-of-the-session-profiles.md)) | Phase 0 |
| S2 | Retired. It asked whether a Rust core builds for the Xtensa chips. The firmware is C ([ADR-0015](decisions/0015-rust-head-c-firmware.md)), so the question no longer arises. | | |
| S3 | Does a session hold through a gateway on ESP-NOW, with a fragmented message and a node that sleeps and resumes without a new handshake? What fits in a LoRa frame? | The link contract ([ADR-0009](decisions/0009-links.md)) | Phase 3 |
| S4 | Can two Heads behind home routers reach each other directly, through a relay the owner hosts, and through an onion service, including when only the relay path works? | The carrier implementations ([ADR-0020](decisions/0020-inter-site-connectivity.md)) | Phase 7 |
| S5 | What does a Cedar decision cost in process, and can its schema be generated from a real descriptor? | The policy engine ([ADR-0019](decisions/0019-policy-engine.md)) | Phase 5 |
| S6 | In what state are the security fuses of each owned M5Stack board? Read only, nothing is burnt. Those of the StickS3 are as from the factory ([notes](../research_notes/Session%20layer%20on%20the%20ESP32-S3/measurements.md)), the Cardputer-Adv is left. | The plan for the hardened profile ([ADR-0022](decisions/0022-node-key-protection.md)) | Phase 1 |

## Building the session layer

The session layer is Nona's own code in Rust and in C ([ADR-0026](decisions/0026-own-protocol-libraries.md), [ADR-0027](decisions/0027-post-quantum-sessions.md)). Every step ends in something that runs, and the next one starts when its check passes.

| Step | What is built | It is done when | Phase |
|---|---|---|---|
| 1 | Spike S1: measurements on the StickS3, and the test partners against each other | Its three questions are answered | 0 |
| 2 | The interface to the borrowed cryptography, and the strict CBOR subset | Both sides get the same bytes from their ciphers, and accept and refuse the same CBOR | 0 |
| 3 | OSCORE, with a key set by hand | It reproduces the vectors of RFC 8613, two other implementations understand it, and the replay state passes its model test and its proof, restarts included | 0 |
| 4 | The CoAP subset over UDP | libcoap's tools can read a property and follow it | 0 |
| 5 | The handshake with a pre-shared key, `nona-0` | It reproduces the draft's vectors, completes with lakers and libedhoc in both roles, refuses hostile keys on both sides, and survives fuzzing. This opens Phase 0's exit demo | 0 |
| 6 | The rest of the quality bar | Every row except the outside review passes | 1 |
| 7a | `nona-1` with ML-KEM-768, over UDP ([ADR-0049](decisions/0049-nothing-rests-on-an-elliptic-curve-alone.md)) | It completes over Wi-Fi within the memory limit, and a node set to `nona-1` refuses anything less | 2 |
| 7b | Splitting messages for links that cannot carry them in one piece | `nona-1` completes over the short frames of ESP-NOW | 3 |
| 8 | A node meets a Head it does not know: full handshake with credentials | A node accepts a second Head of its realm and refuses a stranger | 6 |
| 9 | Review by an outside specialist | Its findings are closed | Before 7 |

**Where it stands (29 December 2026).**

- **Step 1 is done:** a node computes for 0.26 seconds in a handshake of `nona-0`, or for 0.12 with better settings, and for `nona-1` the parts add up to 0.01 more. On top of firmware with Wi-Fi, the core and its cryptography take 51 KB of flash. lakers and libedhoc complete the handshake with each other. The provisional limits are kept, counted on top of Wi-Fi and without the stack, and [ADR-0043](decisions/0043-limits-of-the-session-profiles.md) proposes better ones.
- **Step 2 is done:** the encoding ([ADR-0029](decisions/0029-one-strict-encoding.md)) and the interface to the borrowed ciphers ([ADR-0030](decisions/0030-symmetric-cryptography.md)). Public keys joined that interface with step 5, and with them the check for hostile keys.
- **Step 3 is done:** OSCORE reproduces the vectors of RFC 8613, aiocoap and libcoap understand it, and its state passes the model test and its proof, restarts included ([ADR-0031](decisions/0031-how-nona-uses-oscore.md), [ADR-0032](decisions/0032-proofs-of-the-protocol-code.md)).
- **Step 4 is done:** libcoap's client reads and follows a property of a Nona node over UDP, and a Nona node does the same with libcoap's server, on both sides and with losses on the way ([ADR-0033](decisions/0033-how-nona-uses-coap.md)). The seven duties that the OSCORE library leaves to its caller are rules of the [specification](../spec/02-session.md#2-transport) now: one request at a time, the same bytes when something is repeated, a limit for challenges, patience for an answer, the value of a challenge in every request until one gets through, no harmful request twice, and an end to everything under a key that is replaced.
- **Step 5 is done:** two nodes that share a key make a session and the next shared key out of it, on both sides, with lakers and libedhoc in both roles ([ADR-0034](decisions/0034-how-nona-uses-edhoc.md), [ADR-0035](decisions/0035-public-key-cryptography.md)). The shared key is replaced so that a loss of power at any moment leaves the two with a key in common. A Head that has lost a session calls its nodes, and a key is replaced when half of it is used up. One conversation runs over UDP from the shared key to a followed value, also after either of the two was started again. A fuzzer gives the same input to both sides ([ADR-0036](decisions/0036-a-fuzzer-for-both-sides.md)).
- **Step 6 is done:** since 29 December 2026 CI checks the size and the stack of Nona's own C code for the ESP32-S3 against [limits](quality-bar.md#the-limits-for-the-chip), and that this code allocates nothing. That was the last open row but the outside review.
- **The node interface and the descriptor are done** ([chapters 3](../spec/03-node-interface.md) [and 4](../spec/04-descriptor.md) of the specification, [ADR-0040](decisions/0040-how-a-node-describes-itself.md), [ADR-0041](decisions/0041-how-a-node-is-asked.md), [ADR-0042](decisions/0042-errors-and-the-version.md)). A node has a table of what it offers, writes its descriptor from that, and checks every request by it before a function of its board is called. A Head reads the descriptor, turns a typed request into a message, and an answer into values. The parts of chapter 0 that were missing are written as well.
- **The programs are done:** `nonad`, `nona` and the simulated node ([ADR-0044](decisions/0044-the-clock-of-a-head.md) to [ADR-0048](decisions/0048-how-nonad-works.md)). They do what the specification leaves to them. A Head begins anew with a node at the right moments, a wish is good for ten seconds, a node with another offer waits for the owner, and what must not be lost is stored before anybody relies on it. The [quality bar](quality-bar.md#the-programs) says how that was checked.
- **Credentials are done, too.** They are no step of the session layer, but Phase 0 needed them: [chapter 1](../spec/01-credentials.md) of the specification, on both sides ([ADR-0037](decisions/0037-how-nona-uses-credentials.md), [ADR-0038](decisions/0038-signatures-on-the-head.md)). A Head makes them, both sides check them, and the vectors of a third version agree. The second signature is prepared and not built. It needs ML-DSA-65 on both sides **before the first realm that is to last**, because a realm cannot get a second root key later.
- **Installed on the development machine:** CBMC and Kani since 23 December 2026, and ESP-IDF v6.1.1 since 27 December. The [quality bar](quality-bar.md) lists what is still missing for each part.

## Phase 0: a walking skeleton on the development machine

**Goal:** one Head, one simulated Extension, one gated action, over a real session. No hardware.

- Write the first specification chapters with test vectors. Chapters 0 to 4 are done, as far as Phases 0 and 1 need them.
- Build the session layer, steps 1 to 5 above, on both sides.
- `nonad` is the Head of a realm, keeps a registry and an event log, and runs a first, hard-coded gate.
- The C core gets its platform interface and a POSIX port. Built for the host, it is the simulated node, reachable over UDP on localhost.
- `nona` creates the realm with its root key, admits the simulated node, reads a property and invokes an action.

**Exit demo:** `nona` reads a simulated temperature and toggles a simulated relay; the traffic on the loopback interface is unreadable; withdrawing the node's credential makes the next request fail; CI runs both implementations against the same vectors.

**Needs:** nothing to install and nothing to buy.

**What it has shown (27 December 2026).** The exit demo works, and [everybody can play it](demo.md) on one computer. CI plays it as well, from an empty folder to the request that is refused:

- `nona` makes a realm, and the Head and the simulated node are admitted to it. The root key stays with `nona`, and the key that the Head shares with the node is with these two only.
- It reads the temperature and toggles the relay, through the gate of the Head.
- Everything between the Head and the node is recorded on its way over the loopback interface. No question of the Head and nothing that stands in any of the files can be found in it, no name and no key. The same search finds all of it if it is not protected.
- Both are started again in the middle, and find each other within 20 seconds without help. If only the Head is started again, it can take a minute and a half.
- A node with other firmware goes on if it offers the same. If it offers something else, it gets nothing to do until the owner has approved that.
- After the withdrawal the next request fails, and every other one after that.

**What it has not shown.** The node of the demo is a program on a computer. Spike S1 has measured the core on a microcontroller, but there is no firmware for one yet. The way in which the node joins is a stand-in for the ceremony of Phase 1 ([ADR-0047](decisions/0047-the-simulated-node-joins-through-a-pipe.md)). And the root key lies in a file, so no realm that is to last may begin like this ([open question 1](open-questions.md#for-the-owner-to-decide)).

## Phase 1: the first real node

**Goal:** the StickS3 as an admitted Extension on Wi-Fi.

The owner has decided the main points ([ADR-0050](decisions/0050-the-first-real-node.md)). The steps and their order are proposed: the stick obeys early, with keys for one day, and the rules for joining are built beside that. Near the end the stick joins by these rules. Only then does it get a key that may stay longer than a day.

| Step | What is built | It is done when |
|---|---|---|
| 1 | **The trial of the stick was done on 29 December 2026** ([notes](../research_notes/Starts%20of%20the%20StickS3/trial.md)), because it fell silent once: 2,700 restarts, its power chip, its USB port. Spike S6 on the Cardputer-Adv is left | It is known how often the stick falls silent in these starts, and what brings it back if it does. The fuses of the Cardputer-Adv are read |
| 2 | **Done on 29 December 2026.** Limits for the chip in CI, step 6 of the session layer. CI plants both faults itself with every run | A planted `malloc` and a planted large array turn CI red |
| 3 | **Done on 2 January 2027, except for a trial between two computers** ([ADR-0056](decisions/0056-a-head-listens-at-one-stated-address.md)). The Head on a real network, and a program that plays the attacker: it records, searches, and sends everything again | `nonad` listens at the address that the owner has stated, and at no other. CI sends the traffic of the simulated node again, and nothing switches |
| 4 | The stick obeys for the first time: the ESP-IDF port, UDP over Wi-Fi, the light of the display and one button. It still joins in the simple way of Phase 0 ([ADR-0047](decisions/0047-the-simulated-node-joins-through-a-pipe.md)). With the radio on it is measured whether the memory for `nona-1` is there ([ADR-0049](decisions/0049-nothing-rests-on-an-elliptic-curve-alone.md)), and counted once more how often a start costs the stick its USB port ([notes](../research_notes/Starts%20of%20the%20StickS3/trial.md#what-this-trial-does-not-show)) | The cable is out, `nona` makes the display dark and hears the button. [Open questions 39, 44, 65 and 73](open-questions.md#to-find-out) have their answers |
| 5 | **Done on 2 January 2027.** [Chapter 5](../spec/05-joining.md) of the specification: how a node joins over the cable, how the password is hidden there, and how a node is reset. First a [model](../crates/nona-credential/tests/joining.rs) of every order of events, then the text, then test vectors ([ADR-0051](decisions/0051-how-a-node-joins.md)) | The model finds a fault as soon as one of the rules is left out |
| 6 | Both libraries speak chapter 5 | They pass the vectors, and the quality bar has a column for joining, in which every row but the review from outside is passed, as far as it can say something |
| 7 | A storage that loses nothing when the power fails and really erases, and the reset by hand | Nothing is lost if the power fails at any step of a write, or in thousands of restarts. Most of these go through the power chip, because no other restart cuts the supply ([notes](../research_notes/Starts%20of%20the%20StickS3/trial.md#the-power-chip)). After a reset no key and no password is left in the flash or in the memory. [Open questions 43 and 74](open-questions.md#to-find-out) have their answers |
| 8 | `nona admit` over the cable. The simulated node joins like that as well, and the stand-in of [ADR-0047](decisions/0047-the-simulated-node-joins-through-a-pipe.md) goes away | CI plays the exit demo without a stick |
| 9 | The stick joins by the real rules. It shows text and its battery level | It joins a hundred times with a restart at a random moment, and one more try always helps. The test vectors that the C side reads pass on the chip |
| 10 | Version 1 of the protocol, the guide, and a page that says how each condition before the first real key was shown | A node with version 0 is refused, and `nona` names both numbers |
| 11 | The exit demo. After it, motion sensor and infrared | The test vectors of version 1 pass on the chip, and every line of the guide was seen. After that `nona` shows what the motion sensor measures, and the stick sends and receives by infrared |

The steps at the stick come one after the other: 1, 4, 7, 9, 11. Another step can be done beside them, and so can spike S6, which needs the other board. But 2 and 3 have to be done before 4, 5 before 6 and 7, 6 before 8, 8 before 9, and all the others before 11. What the stick does at a start, at its cable and when the power fails is in the [notes on the trial](../research_notes/Starts%20of%20the%20StickS3/trial.md).

**Exit demo:** a blank stick is admitted over the cable, then controlled over Wi-Fi from `nona`; a second computer, whose network it is, records everything, finds no key, no command and no value in it, and switches nothing by sending it again; a reset returns the stick to the unadmitted state.

**Needs:** nothing to buy, and a second computer that can open a network. The realm of this phase is one for trying things out: it has a single root key and is thrown away. A realm that is to last needs `nona-1`, the second root key with ML-DSA-65 on both sides ([ADR-0028](decisions/0028-two-signatures-on-long-lived-records.md)), and a home for the root key ([open question 1](open-questions.md#for-the-owner-to-decide)). [ADR-0049](decisions/0049-nothing-rests-on-an-elliptic-curve-alone.md) lists the rest.

## Phase 2: autonomy and update

**Goal:** what is to last no longer rests on an elliptic curve alone, and the node is useful and safe with no Head.

First part, before everything else ([ADR-0049](decisions/0049-nothing-rests-on-an-elliptic-curve-alone.md)):

- The post-quantum profile `nona-1` over UDP, step 7a above.
- ML-DSA-65 on both sides, the second root key ([ADR-0028](decisions/0028-two-signatures-on-long-lived-records.md)), and a second key for records in every Head. Before that the owner decides once more what a root signs with ([open question 69](open-questions.md#for-the-owner-to-decide)).
- A second lock on what a node gets when it joins, with ML-KEM-768, and a second key of a node. That is proposed in [ADR-0051](decisions/0051-how-a-node-joins.md), points 13 and 14.

**Its demo:** that of Phase 1 once more, with all of them. In a test an attacker gets the private key to every public key on P-256, and can still read nothing, order nothing and forge nothing. With a copy of a shared key as well, the attacker learns nothing more after a handshake with `nona-1` to which they could only listen.

Second part:

- The lease, renewed over the session and enforced by the node ([ADR-0005](decisions/0005-home-head-and-leases.md)).
- The rule table and its interpreter ([ADR-0006](decisions/0006-extension-autonomy.md)).
- Firmware update with confirmation after the session returns ([ADR-0023](decisions/0023-firmware-update.md)), its manifest signed twice ([ADR-0028](decisions/0028-two-signatures-on-long-lived-records.md)).
- CI builds the firmware for the stick, with the rows for flash and stack of [ADR-0043](decisions/0043-limits-of-the-session-profiles.md), which count the borrowed cryptography as well. Until then these are looked at outside CI.
- After that the first realm that is to last. The root key needs its home by then ([open question 1](open-questions.md#for-the-owner-to-decide)), and [ADR-0049](decisions/0049-nothing-rests-on-an-elliptic-curve-alone.md) lists what else has to be true.

**Exit demo:** with `nonad` stopped, the stick keeps running a rule and fires its fail-safe rule when the lease runs out; an image that cannot reach the Head rolls itself back.

## Phase 3: more links

**Goal:** the same session over links that are not IP.

- The link contract with fragmentation, proven first over the USB serial link.
- ESP-NOW, with the Cardputer-Adv as gateway and the stick as a node that holds no Wi-Fi password.
- A sleeping node that resumes its session.
- `nona-1` over links that split its messages, step 7b above.
- LoRa on the Cardputer's cap, then RS-485 or CAN. Spike S3.

**Exit demo:** a node with no Wi-Fi settings is controlled through a gateway; a capture on the gateway shows only ciphertext; the node sleeps, wakes and continues without a new handshake.

**Needs:** a second LoRa device, and transceivers for the wired buses ([open questions](open-questions.md)).

## Phase 4: people and the web app

**Goal:** people other than the developer can use it.

- Clients as credentialed principals; roles for household members and guests.
- A web app served by a Head ([ADR-0024](decisions/0024-human-interfaces.md)): the controls generated from descriptors, the log, pending confirmations.

**Exit demo:** a phone controls the nodes from the app; a consequential action waits until a person confirms it on their own device.

## Phase 5: the AI proposes

**Goal:** plain-language requests, with the gate in charge.

- Cedar behind the gate, its schema generated from descriptors. Spike S5.
- Tools generated from descriptors; a deterministic matcher for ordinary commands; a local model behind an OpenAI-compatible endpoint for the rest.
- Risk tiers, confirmation, rate limits, the stop switch ([ADR-0007](decisions/0007-ai-proposes-gate-decides.md)).

**Exit demo:** a typed sentence becomes a request that the gate permits, denies or holds; a document with hidden instructions fails to cause an action the policy forbids; every AI service can be stopped without affecting manual control.

## Phase 6: a second Head

**Goal:** handover and takeover.

- Replication of the event log between two Heads of one realm.
- Handover of a node by its home Head, and takeover after the lease runs out. Both need the full handshake of step 8 above, if the node and its new Head share no key yet.
- Withdrawing a Head with the root key, and the messages that ask for the credential of a Head and carry it without a session ([chapter 1](../spec/01-credentials.md), section 5.2).

**Exit demo:** the home Head is unplugged; the second Head takes the node over when the lease expires; the first Head returns, the node refuses it, and the first Head learns from the log that it is no longer the node's home.

## Phase 7: a second site and a second realm

**Goal:** a perimeter wider than one network.

- The outside review of the session layer first, step 9 above.
- The three carriers ([ADR-0020](decisions/0020-inter-site-connectivity.md)). Spike S4. Nothing crosses them under a purely classical key exchange.
- Grants between realms ([ADR-0004](decisions/0004-realms-and-grants.md)).

**Exit demo:** a Head in realm B operates one granted capability in realm A; the grant is withdrawn and the next request fails; the carrier is cut and both sites keep working.

## Phase 8: egress

**Goal:** the four permitted crossings, each under policy.

- The egress gate: classes, redaction, audit ([ADR-0011](decisions/0011-egress-through-a-head.md)).
- The owner's remote access, a cloud model as fallback, data lookups, notifications.

**Exit demo:** the owner reaches the app from outside; a request falls back to a cloud model with the sensitive fields held back; the audit log shows every crossing.

## Phase 9: Zigbee devices

**Goal:** the first bought devices.

- A Zigbee bridge beside a Head ([ADR-0012](decisions/0012-interoperability-order.md)); descriptors generated from what the bridge reports.

**Exit demo:** a bought Zigbee switch appears as a capability and obeys the same gate.

**Needs:** a Zigbee coordinator and the first devices.

## Later

A Zephyr port on a board that is not from Espressif; onboarding without a cable; the hardened key profile; voice; cameras and other live media; programs in a sandbox on larger nodes; further bridges.
