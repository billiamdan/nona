# Architecture

**Status (27 December 2026):** a first design. The session layer up to the handshake with a shared key is built, and so are the credentials, the descriptor and the interface of a node. A Head, a tool for the owner and a simulated node use them on one computer ([the demo](demo.md)). Nothing else is built, and there is no firmware for a device yet. Statements that rest on the owner's decisions are settled. Statements marked *proposed* are recommendations under review, and the spikes in the [roadmap](roadmap.md) test the risky ones. Section 22 says which is which. The reasoning is in the [decision records](decisions/README.md).

## 1. The idea

Nona's perimeter is made of keys, not of networks. Every node holds its own key and a credential signed inside its owner's trust domain. Two nodes that need to talk authenticate each other and encrypt everything between them, whatever carries the bytes. A Wi-Fi network, a radio gateway, a cable and a relay on the internet are then only paths, and none of them is trusted. That is what lets one perimeter cover several networks, and lets two households join without merging their networks.

## 2. Vocabulary

"Head", "Extension" and "secure perimeter" are the owner's own terms. The owner has also accepted realm, site, Client, credential, epoch, tag, grant, carrier, gate, capability and descriptor. The others are proposed ([ADR-0003](decisions/0003-node-roles-and-vocabulary.md)).

| Term | Meaning |
|---|---|
| **Head** | A node that runs the deterministic core: registry, sessions, policy gate, leases, event log, egress gate. It may also run local AI. A household has a few. |
| **Extension** | A node on a cheap controller that operates sensors, actuators, motors and radio channels. |
| **Client** | A person's device (phone, laptop, wall panel). It authenticates as that person. |
| **Realm** | One trust domain: one root key and one owner, a person or a household. |
| **Credential** | The signed record that says what a node is in a realm. |
| **Tag** | A group to which a node belongs, such as `kitchen`. Policies refer to it. |
| **Epoch** | A number of the realm that only rises. Raising it shuts out a Head. |
| **Site** | A physical place with its own network. A realm can have several. |
| **Perimeter** | The nodes that can act on each other: a realm's own nodes, plus the parts of other realms that grants open. |
| **Grant** | A signed, scoped, expiring right that one realm gives another. |
| **Capability** | One property, action or event that a node offers. |
| **Descriptor** | A node's own description of its capabilities, as one compact record. |
| **Home Head** | The one Head an Extension currently answers to. |
| **Lease** | The signed, expiring record that says which Head is home. It has an epoch number of its own, which is not that of the realm. |
| **Rule table** | A signed, bounded list of rules that an Extension runs by itself. |
| **Link** | Anything that carries frames between two nodes: Wi-Fi, ESP-NOW, Bluetooth LE, LoRa, serial, RS-485, CAN. |
| **Gateway** | A node that relays frames between two links and cannot read them. |
| **Carrier** | A path between Heads at different sites: a direct address, a relay, an onion service. |
| **Bridge** | A service beside a Head that presents bought devices of another protocol as capabilities. |
| **Gate** | The deterministic policy check that every request passes before it reaches a node. |
| **Egress gate** | The single mediated exit for requests that leave the perimeter. |

## 3. The shape of a perimeter

```text
                Realm A (root key A)                            Realm B (root key B)
 +------------------- Site A1 --------------------+            +------- Site B1 -------+
 |                                                |            |                       |
 |  Client ---- Head A1 ==========================|== carrier =|=== Head B1            |
 |  (phone)      |  |  \                          |   grants   |      |                |
 |               |  |   bridge -- Zigbee devices  |  A->B B->A |   Extension           |
 |               |  |                             |            |                       |
 |               |  +-- Wi-Fi --- Extension       |            +-----------------------+
 |               |
 |               +----- Wi-Fi --- Extension (gateway) --- ESP-NOW --- Extension
 |                                        \
 |                                         +----- LoRa ----- Extension
 +------------------------------------------------+
        || carrier
 +---- Site A2 ----+
 |  Head A2        |
 |    |            |
 |  Extension      |
 +-----------------+
```

Realm A is one owner with two sites: its Heads share one root and trust each other fully. Realm B is another household. The two realms are joined by a grant in each direction, and each can withdraw its own. Only Heads and Clients cross between sites. An Extension never does.

## 4. Design rules

1. **Security belongs to the two endpoints.** An Extension and its home Head authenticate each other and protect every message between them. Nothing in the middle is trusted.
2. **An Extension answers to one Head.** Everyone else reaches it by asking that Head, so one gate sees every request.
3. **The core is deterministic.** Manual control, schedules and rules work with every AI service stopped. A model only proposes.
4. **One exit.** Whatever leaves the perimeter leaves through a Head's egress gate.
5. **A site stands alone.** Links to other sites and to the internet add reach. Nothing needs them to operate.
6. **Borrow the primitives, design the semantics.** Cryptography, encodings and transports are standards. Nona designs what ties them into a perimeter.
7. **The node core is a library.** Chips, radios and operating systems sit behind ports.
8. **The specification is the contract.** The Rust Head and the C firmware are both checked against it.

## 5. The protocol stack

The owner chose IETF building blocks with a thin Nona layer on top ([ADR-0014](decisions/0014-protocol-strategy.md)).

| Layer | Standard | What Nona adds |
|---|---|---|
| Capability model | The vocabulary of SDF (RFC 9880): properties, actions, events | The descriptor: one compact CBOR record per node without any text in it, with a risk tier on every command ([ADR-0040](decisions/0040-how-a-node-describes-itself.md), *proposed* for the most part) |
| Node interface | CoAP (RFC 7252), Observe (RFC 7641), block-wise transfer (RFC 7959), Echo (RFC 9175) | A fixed set of resources: descriptor, capabilities, lease, rules, update. Every request to a capability names the descriptor for which it was made ([ADR-0041](decisions/0041-how-a-node-is-asked.md), *proposed*) |
| Payloads | CBOR (RFC 8949), specified in CDDL (RFC 8610) | One strict form of it, which every reader enforces ([ADR-0029](decisions/0029-one-strict-encoding.md), *proposed*), and the message schemas |
| Message protection | OSCORE (RFC 8613) | A profile: the algorithms, rising numbers, and what a node does after a restart ([ADR-0031](decisions/0031-how-nona-uses-oscore.md), *proposed*) |
| Key establishment | EDHOC (RFC 9528) with its pre-shared-key method (a finished draft), over CoAP as in the RFC's Appendix A.2 | Two profiles: method, cipher suite, credential type. When a node begins, how the shared key is replaced, and how a Head calls its nodes ([ADR-0034](decisions/0034-how-nona-uses-edhoc.md), *proposed*) |
| Credentials and signed records | CBOR Web Tokens (RFC 8392) with proof-of-possession keys (RFC 8747), signed with COSE (RFC 9052, RFC 9053) | What a credential says and who signs it, names that follow from keys, and a reader who knows how many signatures there have to be ([ADR-0037](decisions/0037-how-nona-uses-credentials.md), *proposed*). Leases, rule tables, grants and update manifests as signed records |
| Transport | CoAP over UDP (RFC 7252) on IP links | One request at a time between two nodes, and nothing unprotected decides anything ([ADR-0033](decisions/0033-how-nona-uses-coap.md), *proposed*). The link contract for links that are not IP: frames, fragmentation, relaying |
| Links | Wi-Fi and Ethernet, ESP-NOW, Bluetooth LE, LoRa, serial, RS-485, CAN | One adapter per link |

There are two session profiles ([ADR-0027](decisions/0027-post-quantum-sessions.md)). Both use EDHOC with a pre-shared key, one key for each pair of node and Head:

- **`nona-0`** adds a P-256 exchange (cipher suite 2: AES-CCM-16-64-128, SHA-256). Its four messages take about 100 bytes, and 180 with CoAP around them, which fits every link in scope.
- **`nona-1`** adds P-256 and ML-KEM-768 together. It takes about 2.4 KB and keeps recorded traffic secret even from someone who later steals the shared key and can compute private keys on the curve, with a quantum computer or with a better method. It is meant for Wi-Fi, cables and the paths between Heads, and now and then for the narrow links. It comes at the beginning of Phase 2 ([ADR-0049](decisions/0049-nothing-rests-on-an-elliptic-curve-alone.md)).

The profile first proposed, with static Diffie-Hellman keys on both sides, has no way to become post-quantum. It was dropped before anything was built on it.

The code for CBOR, CoAP, OSCORE and EDHOC is Nona's own, in Rust and in C, because no existing library covers what is needed. It is held to a written [quality bar](quality-bar.md) and tested against other people's implementations. The cryptographic primitives are always borrowed ([ADR-0026](decisions/0026-own-protocol-libraries.md)): the ciphers, the key derivation, P-256 and the signatures come from RustCrypto on the Head and from Mbed TLS on the node ([ADR-0030](decisions/0030-symmetric-cryptography.md), [ADR-0035](decisions/0035-public-key-cryptography.md), [ADR-0038](decisions/0038-signatures-on-the-head.md)).

The recorded fallback is a Noise handshake with a Nona message layer. Everything above the session (credentials, descriptor, lease, rules, grants) is specified so that it does not depend on which handshake carries it.

## 6. What is borrowed and what is designed

Every standard in the table above is borrowed whole, and so are the cryptographic primitives, the policy language, NAT traversal, model serving, the update mechanism and the Zigbee stack. Eight things are designed, because no existing system supplies them together ([report](../reports/Secure%20perimeter%20protocol%20and%20stack%20options.md)):

| Design | What is new in it | Record |
|---|---|---|
| Realm credential | A transport-neutral credential for Heads, Extensions and Clients, with roles, tags and epochs | [ADR-0017](decisions/0017-credentials-and-revocation.md) |
| Grant between realms | A scoped, expiring right naming another realm, enforced only at the granting realm's Heads | [ADR-0004](decisions/0004-realms-and-grants.md) |
| Onboarding ceremony | One flow that gives a blank node its credential, its link settings and its first rules, over the USB cable first | [ADR-0021](decisions/0021-onboarding.md) |
| Home-Head lease and event log | Ownership the node itself enforces; handover and takeover without consensus | [ADR-0005](decisions/0005-home-head-and-leases.md) |
| Rule table | A signed, versioned, bounded rule format in the node's own vocabulary | [ADR-0006](decisions/0006-extension-autonomy.md) |
| Capability descriptor | One record compiled into model tools, a policy schema and the rule vocabulary | [ADR-0018](decisions/0018-capability-descriptors.md) |
| Link contract | Framing, fragmentation and relay rules that assume nothing of the link | [ADR-0009](decisions/0009-links.md) |
| Action gate and egress gate | Risk tiers, confirmation by an authenticated person, one mediated exit | [ADR-0007](decisions/0007-ai-proposes-gate-decides.md), [ADR-0011](decisions/0011-egress-through-a-head.md) |

## 7. Identity and trust

A realm is a root key pair. The root signs a credential for each Head. A Head signs a credential for each Extension and each Client it admits. The chain is never deeper than that. Every credential binds a public key that was generated on its own device to the realm, a role and a set of group tags, and that of a Head also to an epoch. Private keys never leave the device that made them. The rules are in [chapter 1](../spec/01-credentials.md) of the specification ([ADR-0037](decisions/0037-how-nona-uses-credentials.md), *proposed*).

- **Nobody hands out names.** The name of a node is a digest of its key, and that of a realm a digest of its root keys. Two Heads that cannot reach each other can both admit nodes, and a node that was reset is another node.
- **The reader knows how many signatures there have to be.** So nobody can take one away unnoticed when the root has a second key that does not rest on a curve ([ADR-0028](decisions/0028-two-signatures-on-long-lived-records.md)).
- **Heads can admit nodes by themselves**, so a site can grow while every other site is unreachable, and the root key can stay off the machines that are always on. Where the root key lives and how it is recovered is the most important open question.
- **An Extension verifies one thing:** that the Head talking to it holds a credential signed by the root it stored at onboarding, at an epoch no older than the newest it has seen.
- **A Head verifies an Extension** by its credential and by the set of withdrawn nodes in the registry, which it shares with the realm's other Heads. Withdrawing a node is a registry change. Withdrawals replicate as a set that only grows, so a Head that was offline cannot bring a withdrawn right back. A credential is worth as much as that of the Head which has signed it: if the Head is withdrawn, so are all credentials that it has signed. What becomes of its other records, such as rule tables, is up to their chapters.
- **Only the root key withdraws a Head,** by raising the epoch of the realm. All Heads that stay get new credentials, and each of them gets those of all the others, too. The credential of a Head proves itself, so anybody may bring it, also without a session. That is how the nodes of a withdrawn Head learn that they have to refuse it.
- **Extensions have no trustworthy clock.** On a node, validity is expressed in epochs and countdown timers. Heads have clocks and use short lifetimes for Clients.
- **Hardware key protection is a profile, not a requirement.** The default keeps the key in flash. A hardened profile with secure boot, flash encryption and a sealed key is opt-in and irreversible ([ADR-0022](decisions/0022-node-key-protection.md)). The trust model limits the damage either way: an extracted key carries one node's narrow rights and is withdrawn at one Head.

## 8. Sessions

A session is an OSCORE security context between an Extension and its home Head, set up by an EDHOC handshake.

- **The Extension starts it.** It knows where its Head is, and it may be asleep when the Head would want to call. After that, either side sends requests: OSCORE lets both ends act as client and server under one context.
- **It lasts until something is wrong with it.** The node makes another one when half of what a key can bear is used up, when the Head does not answer any more, or when its owner wants a new key every day. The old session works until the new one is there. Between two handshakes lies at least a minute, and after one that has failed more. As long as the session works, nothing that a stranger sends makes these waits shorter, so nobody can make a node do nothing else ([ADR-0034](decisions/0034-how-nona-uses-edhoc.md), *proposed*).
- **A Head keeps its sessions in memory only.** It calls a node as long as it doubts that the node has a session with it: after a restart, when a message gets no answer, and once in an hour or so when it has heard nothing. A call proves nothing, so a node asks something under the session first. If nothing comes back for 15 seconds, it begins a handshake.
- **The session ends at the Head.** A gateway in between relays ciphertext. OSCORE is built to pass through intermediaries.
- **A session outlives sleep and a loss of power.** Its key is in flash, and with it a number above all that the node has used. So the node goes on from there without a new handshake. It has forgotten which requests it has carried out, and acts on nothing until the other side has proved that a request is new. That costs one extra round trip, two writes to the flash, and one more for each Head whose credential it has stored ([ADR-0031](decisions/0031-how-nona-uses-oscore.md), [ADR-0034](decisions/0034-how-nona-uses-edhoc.md) and [ADR-0037](decisions/0037-how-nona-uses-credentials.md), *proposed*). It has also forgotten whatever else is not in the flash, such as whether it doubted its session and how long it wanted to wait before the next handshake. A battery node will have to keep more than that through a deep sleep, and how is an [open question](open-questions.md#to-find-out) for Phase 3. The keys that are in use are in the memory of the cryptographic library, which does not survive.
- **One request at a time.** Each node waits for the answer to its request before it sends the next one, so the other one has to remember a single request and a single answer. A message that is lost goes out again, the same byte for byte, and five times in all at most. An application can give up a request when something else is more urgent. Both can ask at the same time ([ADR-0033](decisions/0033-how-nona-uses-coap.md), *proposed*).
- **Whoever follows a value gets its latest state, not every state in between.** When nothing comes for longer than the last state holds, the follow is over, and whoever still wants it asks again. A restart of the other node, a lost message and a forged end of a follow all come down to that. In most cases a Head need not wait so long: a node that may have lost its followers asks its Head something, and then the Head follows everything anew ([ADR-0041](decisions/0041-how-a-node-is-asked.md), *proposed*).
- **A Head has one conversation with each node,** and each has a key of its own. What outside the protection tells them apart is the name that the Head has in each of them: a request from there states its sender, and an answer brings back a token that begins with that name.
- **It starts from a key that only the two share,** created at onboarding and replaced after every handshake. The first one crosses the cable sealed for this node (section 16). The Head keeps the old one until the node has shown that it has the new one, so a loss of power at any moment leaves them with a key in common. One stolen node exposes its own pair and nothing else. A node meets a further Head through a full handshake with credentials ([ADR-0027](decisions/0027-post-quantum-sessions.md)). Its home Head does not introduce it by making the first key of the two, because then it would know that key ([ADR-0037](decisions/0037-how-nona-uses-credentials.md)).
- **What a node may do is not part of the handshake.** The realm credential crosses the link at onboarding, and may change later. Both sides put only who they are into a handshake with a shared key: a small credential with the name of the node, which follows from its key, and that of the first shared key. It is never sent. A shared key is worth no more than the credentials behind it: when one of them is withdrawn or ends, so does the session.
- **The same session joins Heads and Clients to Heads**, over carriers and local networks, with the same credentials. Whether it is good enough for bulk synchronisation between Heads is something spike S4 checks.

## 9. Links and gateways

The link contract assumes nothing of what is below it: frames may be small, lost, repeated, reordered and readable by anyone. On an IP link a CoAP message travels in a UDP datagram of at most 1,152 bytes, and larger bodies in blocks. On any other link the contract carries one CoAP message per frame and fragments it when the link's frame is smaller. Every adapter implements the same few operations.

| Link | Frame it offers | Planned in |
|---|---|---|
| UDP over Wi-Fi or Ethernet | A datagram | Phase 0 (host), Phase 1 |
| USB serial | For onboarding lines of text ([chapter 5](../spec/05-joining.md)). As a link like the others a byte stream, framed by the adapter | Phase 1 (onboarding), Phase 3 (as a link) |
| ESP-NOW | 250 bytes, or 1,470 between nodes that both support the newer version | Phase 3 |
| LoRa | Tens of bytes, under a duty-cycle limit | Phase 3 |
| RS-485, CAN | A byte stream or very small frames | Phase 3 |
| Bluetooth LE | Depends on the mode | After Phase 3 |

A gateway is a node with a relay capability. It forwards frames between its links and its own Head, sees addresses and ciphertext, and holds no key for the traffic it relays. Live audio and video never use narrow links ([ADR-0010](decisions/0010-control-and-files-first.md)).

## 10. What a node offers

An Extension describes itself in one CBOR record, the descriptor ([chapter 4](../spec/04-descriptor.md), [ADR-0040](decisions/0040-how-a-node-describes-itself.md)): its properties (values that can be read, written or followed), actions (things it can do, with typed and ranged arguments) and events, each with a number, and a risk tier for every command. To that come facts about the node: the board, the digest of its firmware, its links, and how long it sleeps. What something is, a temperature or a switch, is a number from a table in the specification. The Head compiles each descriptor into four things: tools for a model, the schema the gate checks requests against, the vocabulary of that node's rule table, and the controls in the app.

The Head stores the descriptor when the node is admitted. If a node later shows another one, it depends on what is different. If it is only the digest of the firmware, the Head notes that and goes on. The owner decided this, because a node only claims which firmware it runs. If anything else is different, the node is set aside until the owner approves it, or until it shows the old one again.

A node exposes a small, fixed set of CoAP resources. The first four are specified in [chapter 3](../spec/03-node-interface.md); the others come with their chapters:

| Resource | Methods | Purpose |
|---|---|---|
| Descriptor | GET | The node's capabilities |
| Property | GET, PUT, Observe | Read, write or follow what belongs to one property |
| Action | POST | Invoke one action with arguments |
| Event | GET, Observe | How often one event has happened, how long ago the last one was, and what it had to say |
| Lease | GET, PUT | Read or renew the home Head's lease |
| Rules | GET, PUT | Read or replace the rule table |
| Update | PUT with block-wise transfer | Receive a firmware image and its manifest |

- **Every request to a capability names the descriptor for which it was made,** with the beginning of its hash in the path. So capability 3 of the old firmware is never taken for capability 3 of the new one.
- **A consequential command proves that it is new.** The node gives out a value, the Head brings it back, and after ten seconds it is worthless. So nobody can hold back "unlock" on its way from the Head to the node and deliver it at night. That costs one more way there and back. A light goes without it.
- **What nobody wants any more is not done.** A Head sends a command only within ten seconds after somebody has wanted it, and acts by itself only on a press of a button that is younger than that.
- **After a command the Head asks how things are.** Until the node has answered, it tells nobody how they were before.
- **The node decides when it reports,** with three numbers from its descriptor: a pause between two reports, a time after which there is one in any case, and a step below which a change does not count.
- **Both ends check every value by the descriptor.** An error is a number from a table, never text ([ADR-0042](decisions/0042-errors-and-the-version.md)).

A model never sees text that a node wrote. The Head generates tool names and descriptions from the descriptor's typed fields and from names the owner gave.

## 11. Home Head, lease, several Heads

Each Extension has exactly one home Head at a time ([ADR-0005](decisions/0005-home-head-and-leases.md)). The home Head holds a lease on the node: a signed record with an epoch number and a lifetime, renewed over the session. The node itself enforces it.

- **Handover.** The old home signs a transfer that names the new home with the next epoch.
- **Takeover.** When the lease has run out by the node's own timer, the node accepts another Head of its realm that presents a lease with a higher epoch, and from then on refuses the old one. The node is the lock on its own ownership, so the Heads never have to agree among themselves in real time and no consensus protocol is needed.
- **A home Head that is withdrawn** must lose its nodes as soon as another Head shows them its credential with the new epoch of the realm, and not only when the lease has run out. How is [open](open-questions.md) (item 54).
- **Reaching a node from elsewhere.** Any other Head, and any other realm under a grant, asks the home Head. The home Head's gate decides.

Heads of one realm share a signed, append-only event log: registry changes, policy, leases, withdrawals, requests and their outcomes. Each entry is signed by the Head that wrote it; the last writer wins per record. The log is also the audit trail.

## 12. Autonomy

A node with no Head in reach keeps working from its rule table ([ADR-0006](decisions/0006-extension-autonomy.md)): a bounded list of trigger, condition and action entries that refer only to the node's own capabilities, its timers and the state of its lease. A fixed interpreter in the firmware evaluates it; no code is shipped to the node. The home Head signs the table and numbers it so that an older table cannot be replayed, and the gate checks it before it is sent. Fail-safe behaviour is a rule like any other: a heater that switches off when its Head has been silent for an hour. Programs in a sandbox are a later tier for larger chips.

## 13. The gate and the AI

Every request to a node passes one gate, whoever makes it: a person through a Client, a schedule, a rule on the Head, a model acting for a person, another Head, another realm under a grant ([ADR-0007](decisions/0007-ai-proposes-gate-decides.md)). The gate evaluates policy written in Cedar ([ADR-0019](decisions/0019-policy-engine.md)) and answers permit, deny or hold for confirmation.

- **A model is one more principal, with the narrowest rights.** It runs as a separate process and holds no key. Its only output is a typed request built from the descriptors.
- **Confirmation comes from a person, on a separate channel.** The gate asks an authenticated Client and shows what will happen in words the Head generated. A model cannot assert its own approval.
- **Every command carries a risk tier,** which the descriptor of the node states. A policy can be stricter than that. The proposed default: a model may read and may do routine things, needs confirmation for consequential things, and can never do critical ones.
- **What a model writes for later is a proposal with its origin attached.** It never widens a permission.

## 14. Egress

Extensions never talk to the internet. Everything that leaves the perimeter goes through a Head's egress gate: denied by default, allowed by class under policy, and recorded ([ADR-0011](decisions/0011-egress-through-a-head.md)). The owner allowed four classes: the owner's own remote access, cloud AI as a fallback, internet data lookups, and notifications and messaging. Credentials for outside services live only on a Head, and the egress gate attaches them; a model never holds one. Each crossing leaves an audit entry with its metadata and a hash of its payload.

## 15. Several sites, several realms

Only Heads and Clients cross between sites, over carriers ([ADR-0020](decisions/0020-inter-site-connectivity.md)). The owner chose three: a direct address (a forwarded port or public IPv6), a relay on a server the owner rents, and Tor onion services. A carrier is as untrusted as any link, because the session between the two Heads is authenticated with realm credentials end to end.

One owner's sites share a root, so their Heads replicate one log and can take over each other's nodes when frames can reach them. Separate owners join by grants ([ADR-0004](decisions/0004-realms-and-grants.md)). A grant is signed inside realm A and names realm B, a set of nodes and capabilities, limits and an expiry. B's Head presents it to A's Head. A's Head checks the grant and A's own policy and, if both allow, performs the action itself. Extensions never see a foreign credential. Withdrawing a grant is a local act in the realm that gave it.

## 16. Onboarding, update, reset

- **Onboarding** ([ADR-0021](decisions/0021-onboarding.md), [chapter 5](../spec/05-joining.md)). One ceremony. The first implementation uses the USB cable, where physical possession is the authentication: the node generates its key, signs with it a random number that nobody could foresee and a fresh public key ([ADR-0051](decisions/0051-how-a-node-joins.md)), and shows its descriptor. The owner compares 16 digits of its ID and approves, and the Head returns the credential, its own credential, the realm's root public key, a key that the two share, and link settings. All of that is sealed to the fresh key, so nobody who listens at the cable can read it. The first lease and the first rule table join them in Phase 2. A node that has not been admitted does nothing except wait.
- **Update** ([ADR-0023](decisions/0023-firmware-update.md)). A signed manifest and an image arrive over the session. The platform's two-slot mechanism installs it. The node confirms the new image only after it has re-established its session with its home Head; otherwise it rolls back.
- **Reset.** A physical action wipes the key, the credential and everything else that the node has stored, and its memory, and returns it to the unadmitted state. Until the key from its first handshake is stored a node can be admitted again and again. After that only a reset makes it free ([ADR-0051](decisions/0051-how-a-node-joins.md)). Handing a node to another owner is a reset followed by onboarding. Before the onboarding the new owner writes the program anew, because a reset does not replace it. The old Head withdraws the old name, and need not release the node ([ADR-0050](decisions/0050-the-first-real-node.md)).

## 17. Inside a Head

```text
   people                      models                     bridges
   CLI, web app                (separate processes)       (separate processes)
        |                           |                          |
 +------v---------------------------v--------------------------v------+
 |                       nonad (Rust, one process)                    |
 |                                                                    |
 |   interfaces --> gate (policy) --> dispatcher --> sessions --> links
 |        ^              |    ^            |                          |
 |   tool builder      audit  |         leases, rules                 |
 |                            |                                       |
 |          registry and event log (signed, replicated)               |
 |                                                                    |
 |   egress gate --> outside services      carriers --> other Heads   |
 +--------------------------------------------------------------------+
```

Everything that holds a key or makes a decision is inside `nonad`. Models, speech services, bridges and the web interface's static files are replaceable processes around it, and they reach nodes only through the gate. A Head is defined by this core, not by its model, so a second Head can be a small board that runs the core alone.

So far there are the sessions over UDP, a first gate that is a function in the code, a registry and a log on one Head, and the command line. `nonad` listens at the one address that its owner has stated, and otherwise only on its own computer ([ADR-0056](decisions/0056-a-head-listens-at-one-stated-address.md), *proposed*). The owner's tool `nona` reaches `nonad` over a file that only the owner can open ([ADR-0045](decisions/0045-how-nona-talks-to-nonad.md)). [ADR-0048](decisions/0048-how-nonad-works.md) says how `nonad` works.

## 18. Inside an Extension

```text
 board    pins, drivers, the descriptor
 -----    -------------------------------------------------------------
 core     capabilities, rule interpreter, lease, session (EDHOC, OSCORE),
          CoAP, link contract                     portable C, no platform headers
 -----    -------------------------------------------------------------
 port     time, randomness, storage, keys, link adapters
 -----    -------------------------------------------------------------
 host     ESP-IDF first, Zephyr later; POSIX for the simulated node
```

The same core, built for a development machine with the POSIX port, is the simulated node that the tests and the first milestone use ([ADR-0016](decisions/0016-firmware-foundation.md)). Between the core and a board stands the program that calls the core, stores its records and answers the Head. It knows no platform either, so that every board can use it.

## 19. Flows

**A person switches a light.**

1. The person's Client authenticates to a Head with its credential and sends the request.
2. The gate evaluates it: this person, this action, this node. Permit.
3. If this Head is the node's home, it sends the action over the session. If not, it passes the request to the home Head, whose gate decides again.
4. The node checks that the session is valid, the lease is current and the request was made for its present descriptor, acts, and replies. A change of state reaches observers.
5. The Head records the request, the decision and the outcome in the event log.

**A model proposes.**

1. A person asks in plain language. Ordinary commands are matched by code, with no model.
2. Otherwise the model receives the tools the gate would not always deny, and the current state, injected by code.
3. The model emits one typed request.
4. The gate evaluates it for the principal "model acting for this person". It permits, denies, or holds and asks the person on their Client.
5. From there the flow is the one above.

**No Head in reach.**

1. The lease runs out by the node's own timer.
2. The node keeps evaluating its rule table. Fail-safe rules fire.
3. The node keeps trying its home Head and will accept another Head of its realm that presents a lease with a higher number.

**Another household uses a granted capability.**

1. B's Head connects to A's Head over a carrier. Each authenticates the other; A's Head knows B's root from the grant.
2. B's Head sends the request and names the grant.
3. A's gate checks the grant (scope, expiry, not withdrawn) and A's own policy.
4. A's Head performs the action as itself and returns the result. Both sides record it.

## 20. Failure behaviour

| What fails | What keeps working | What stops |
|---|---|---|
| The internet connection | Everything inside each site | Egress, and reaching other sites over carriers that need the internet |
| The carrier between two sites | Each site by itself | Requests across sites, grants in use, log replication until the carrier returns |
| A node's home Head | The node's rule table, fail-safe rules included. After the lease runs out, another Head of the realm takes over if frames can reach the node | Remote control of that node until takeover |
| A Head is started again | The rule tables. Every node makes a new session, most of them within 20 seconds. One that has just made another before needs up to a minute and a half | Remote control until then |
| The computer of a Head is without its address for a while, or gets another one | The rule tables | Remote control until the same address is back. If it is another one, the owner starts the Head again with that, and every node makes a new session. One that has got another address as well does not find its Head any more. So far only the simulated node can be told where that is, with `--head` ([open question 80](open-questions.md#to-find-out)) |
| A Head is brought back from a backup | The nodes that have made no handshake since the backup | The others have a newer shared key than the Head. Until step 8 of the [session layer](roadmap.md#building-the-session-layer) each of them has to be reset and admitted once more. The Head has also forgotten what was withdrawn since then |
| Every Head at a site | The rule tables of that site's nodes | Everything else at that site |
| The AI services | Manual control, schedules, rules, the app | Requests in plain language that code cannot match |
| A gateway | Nodes that have another path | Nodes behind it fall back to their rule tables |
| An Extension is stolen or opened | Everything else. Its credential is withdrawn at its Head | Nothing, apart from that node |
| A Head is compromised | Other realms, and the root key if it was kept elsewhere | Nothing, until the owner raises the epoch with the root key. After that its nodes get to another Head with which they share a key. The others have to be reset and admitted over the cable, until step 8 of the [session layer](roadmap.md#building-the-session-layer) exists |
| The root key is lost | The running system | Admitting and withdrawing Heads, and every change to one. Recovery is an open question |
| Power is lost during an update over a session | The previous firmware image | Nothing |
| A write over the cable is broken off | Every other node | That node, until somebody writes its program once more ([trial](../research_notes/Starts%20of%20the%20StickS3/trial.md#a-write-that-is-broken-off)) |

## 21. Not in the first version

| Left out | Why |
|---|---|
| Live audio and video, voice, cameras | Control and files come first ([ADR-0010](decisions/0010-control-and-files-first.md)) |
| Programs running on nodes | The rule table covers the first need; a sandbox costs memory that small chips lack |
| Rules that span two nodes with no Head | They need authenticated messages between nodes, and the group mode of OSCORE is not yet an RFC |
| Relaying through more than one gateway | One hop covers the first sites |
| Onboarding without a cable | Needs a password-authenticated exchange; the cable is enough to start |
| The hardened key profile | Irreversible on the chip; the owned devices are inspected first |
| Bridges to Matter, ESPHome and Home Assistant | Zigbee is the only bought-device family asked for ([ADR-0012](decisions/0012-interoperability-order.md)) |
| Native phone apps | A web app served by a Head comes first ([ADR-0024](decisions/0024-human-interfaces.md)) |
| A post-quantum exchange on every reconnection over LoRa | About 2.4 KB takes some seconds there at the fastest setting and about two hours at the slowest ([ADR-0049](decisions/0049-nothing-rests-on-an-elliptic-curve-alone.md)). It runs now and then instead; the everyday handshake rests on the shared key ([ADR-0027](decisions/0027-post-quantum-sessions.md)) |
| A Zephyr port | It is the second host, after ESP-IDF |

## 22. What is settled and what is proposed

**Settled by the owner:** the node roles; fourteen terms of the vocabulary; that a node is set aside only if its offer has changed, and not because of other firmware; that a node cannot describe a microphone or a camera until live media are designed; one root per household with grants between households; one home Head per Extension; local rules first; the AI proposes and policy decides; the four attackers in scope; the set of links; control and files before media; the four kinds of egress; Zigbee as the first bought-device family; a permissive licence; IETF building blocks with a thin Nona layer; Nona's own protocol libraries over borrowed cryptography; the session profiles `nona-0` and `nona-1`; the full handshake with credentials, and no introduction, between a node and a further Head; two signatures on long-lived records; that `nona-1` and the second signature come first in Phase 2, and that P-256 stays beside them; a Rust Head and C firmware; the three carriers; a command-line tool, then a web app; the version numbers of the programs and of the protocol, and how little version 1 promises; that a node signs to join, and that a reset is enough when it changes its owner; and for the first programs a clock of our own, a socket file between `nona` and `nonad`, small files as the storage of a Head, and a pipe as a stand-in for the onboarding of the simulated node.

**Proposed, awaiting review:** the other seven terms of the vocabulary; the strict form of CBOR; how Nona uses OSCORE, CoAP and EDHOC; the credential format and the epoch scheme; the mechanics of leases, rule tables, grants and onboarding; the descriptor's shape and the interface of a node; Cedar as the policy engine; the risk tiers and their defaults; ESP-IDF and Zephyr as hosts; the key-protection profiles; the update flow; the repository layout; how `nonad` works inside.

**Still to be tested:** a session through a gateway with fragmentation and sleep (spike S3); the carriers behind real home routers (S4); Cedar's cost in process (S5); the fuse state of the second board (S6). Spike S1 is done: on an ESP32-S3 a node computes for 0.12 to 0.26 seconds in a handshake of `nona-0`, and by its measured parts `nona-1` fits as well ([ADR-0043](decisions/0043-limits-of-the-session-profiles.md)). No radio was on, so one more run in Phase 1 is to show whether the memory for `nona-1` is there ([ADR-0049](decisions/0049-nothing-rests-on-an-elliptic-curve-alone.md)).
