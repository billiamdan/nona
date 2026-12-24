# Threat model

**Status (24 December 2026):** a first model, written before any code. The owner put four attackers in scope ([ADR-0008](decisions/0008-threats-in-scope.md)). The controls below are the design's answers; most are *proposed*, and only the strict encoding, the protection of messages and their transport are built and tested so far. Terms are defined in the [architecture](architecture.md#2-vocabulary).

## What is protected

| # | Asset | What must hold |
|---|---|---|
| 1 | Control of actuators | Nothing moves, heats, opens or switches without a request the gate permitted |
| 2 | Data about the household | Sensor readings, presence, habits and, later, audio and video stay inside the perimeter unless policy lets them out |
| 3 | Keys | The realm root, Head keys, node keys and Client keys stay on the devices that made them |
| 4 | Policy, registry, rule tables, firmware | Only the realm's Heads change them, and every change is signed and recorded |
| 5 | Basic function | Local control and fail-safe behaviour survive the loss of any outside link |
| 6 | Secrets for the outside | Wi-Fi passwords and keys for outside services are not learned by an attacker or a model |

## What is trusted and what is not

**Trusted:** the owner of a realm; the realm's Heads, each of which can command every node it is home to; the cryptographic primitives; the libraries that implement them, as far as pinned versions, shared test vectors and (later) fuzzing can justify; Nona's own protocol code, as far as the quality bar of [ADR-0026](decisions/0026-own-protocol-libraries.md) can justify.

**Not trusted:** any network, link, gateway, relay or carrier; any Extension beyond its own narrow rights; any model, and anything a model reads; another realm beyond the grant it holds; a bought device behind a bridge.

## The four attackers

### 1. A hostile device on the LAN

A compromised phone, television or guest laptop on the same network. It can listen, replay, inject, impersonate addresses, redirect traffic and scan every port.

| It tries to | The design answers with |
|---|---|
| Read traffic between a node and its Head | Every message is encrypted and integrity-protected end to end (OSCORE) |
| Replay or alter a command | Every message is authenticated and has a number, and a node accepts rising numbers only. After a restart it does nothing before the sender has proved that the request is new ([ADR-0031](decisions/0031-how-nona-uses-oscore.md), *proposed*) |
| Hold a command back and deliver it when it suits | The command is refused as soon as a newer one has arrived |
| Repeat a command that arrived, so that it is carried out twice | The number of a message shows that it has been here before. The node sends the same answer once more, and does nothing |
| Change what stands outside the protection of a command, and be quicker than the real one | The command is carried out once, and its answer goes to both. The header and the address of a copy decide nothing but where that copy gets its answer. The node knows what the token has to be and does not look at it |
| Make a node believe that its message has arrived, or that nobody wants it | An acknowledgement or a reset is not protected and proves nothing. A forged one costs a wait or a follow, which the other node notices by the silence ([ADR-0033](decisions/0033-how-nona-uses-coap.md), *proposed*) |
| Draw the connection to its own address by passing on messages | What is repeated goes to every address that a node knows of the other one: where the last messages came from, and the one that it was given. So the connection comes back by itself. A node that was given none can lose it to an attacker with two addresses, until the other node sends something new |
| Pose as a Head to a node, or as a node to a Head | Mutual authentication in every handshake (EDHOC) with a key that only the two share, or with credentials signed inside the realm. There is no shared network key to steal |
| Admit itself as a new node | Onboarding needs the USB cable in the first version; an admission is approved by the owner and recorded |
| Take over a fresh node before the owner does | A node that has not been admitted only waits; it listens on no network |
| Stop or mislead a node or a Head with a malformed message | A message has one permitted form and is checked as a whole before any part is used ([ADR-0029](decisions/0029-one-strict-encoding.md), *proposed*). The code that reads it allocates nothing and has to pass the [quality bar](quality-bar.md) |
| Reach the web app | The app is served over TLS and every Client authenticates with its own credential |

**What remains:**

- It can jam, flood and observe who talks when and how much.
- If it holds back a command and everything after it, it can still deliver them later, in order. Nothing tells the node yet that they are old ([open question 32](open-questions.md#to-find-out)).
- If a node loses power before its answer gets through, nobody knows whether the last command was carried out. Nona never repeats such a command by itself, but a person might ([open question 36](open-questions.md#to-find-out)).
- With 16,384 forged messages it can wear out a key and force the two nodes to agree on a new one ([open question 34](open-questions.md#to-find-out)).
- After a restart it can make a node answer old requests that it recorded, one in ten seconds. The answer is a challenge, and nothing is carried out. The first new request may have to wait ten seconds because of it.
- It can stop the news from one resource with a forged reset, or by changing the token of a notification, because then the follower itself sends the reset. The follower notices when the last state is out of date, asks again and learns the present one. How long that takes is up to the Max-Age of the state, a minute if nothing is said.
- It can have a node send the answer to one request 240 times to any address, by repeating that request for a minute. An answer has at most 1,152 bytes.
- It can make a node wait 30 seconds for an answer with a forged acknowledgement. If the real request does not arrive either, the node does not learn what became of it. Dropping the messages would do the same and cost more time.
- Flooding a Head with handshake attempts costs the Head public-key work. Bounding that is a task for Phase 1.

### 2. An attacker on the internet

Anyone who can reach a published address, and anyone who controls a server along the way, a rented relay included.

| It tries to | The design answers with |
|---|---|
| Reach an Extension | Extensions are never exposed and never join a carrier. Only Heads listen |
| Reach a Head without a credential | A Head accepts sessions only from holders of a credential of its realm or of a realm it has a grant with |
| Read or alter traffic at a relay | Carriers are untrusted. The session between two Heads is end to end, so a relay forwards ciphertext |
| Find the Head at all | An onion service publishes no address of the site |
| Abuse an outside service the Head uses | Egress is denied by default, allowed by class, and recorded |
| Exploit a flaw in the listening code | The exposed side is memory-safe Rust with one protocol on one port |

**What remains:** a relay learns which Heads talk and when. A published port can be flooded. A flaw in a Rust dependency facing the internet is still a flaw.

### 3. A stolen or opened node

Someone takes an Extension, reads its flash, clones it or reflashes it.

| It gains or tries | The design answers with |
|---|---|
| The node's key and credential | They carry that node's rights only. A node accepts commands from its home Head alone, so its key commands nothing else and cannot pose as a Head |
| Continued access as that node | The owner withdraws the credential at one Head; the withdrawal replicates and cannot be undone by a stale Head |
| The Wi-Fi password stored on the node | Nodes on other links never receive it. A separate network for nodes is recommended, and the password is changed after a theft |
| A place for malicious firmware | It gains nothing beyond the stolen key. With the hardened profile, secure boot refuses it |
| The key itself, by reading flash | The default profile does not resist this. The hardened profile encrypts flash and seals the key, where the chip can ([ADR-0022](decisions/0022-node-key-protection.md)) |

**What remains:** everything that node knew and could sense, and false readings from a clone until the credential is withdrawn. Nodes in exposed places should use the hardened profile.

**A stolen Head is worse.** It holds a Head's keys, the registry, the policy and the secrets for outside services. Disk encryption on Heads and a root key kept elsewhere limit the damage; recovery means raising the realm's epoch and re-issuing Head credentials. The procedure is not designed yet.

### 4. A manipulated AI

A model that follows instructions hidden in what it reads: a web page, a message, a calendar entry, a device name, something said aloud. Published results show that defences inside the model do not hold against an adaptive attacker, so the controls are structural.

| It tries to | The design answers with |
|---|---|
| Act on a node directly | A model holds no key and no session. Its only output is a typed request to the gate |
| Do something outside its remit | The gate decides outside the model. The model is the principal with the narrowest rights |
| Do something dangerous within its remit | Risk tiers: confirmation for consequential actions, no access to critical ones; argument ranges; rate limits; a switch that stops the model principal |
| Approve its own request | Confirmation comes from an authenticated person on a separate channel, and the prompt is generated by the Head from the typed request |
| Be steered by a device's description | Tool text is generated by the Head from typed fields. Nodes supply no free text to a model. Descriptor hashes are pinned at admission |
| Persist through memory | What a model writes for later is stored as a proposal with its origin and never widens a permission |
| Send household data out | All egress passes the egress gate: denied by default, classed, redacted where policy says, recorded. The model never holds an outside credential |

**What remains:** a person can be talked into approving. A model can do permitted but unwanted routine things. Redaction is probabilistic, so the most sensitive classes of data must be blocked, not masked. Data sent to a cloud model is out of the perimeter's control from then on.

## Outside the scope for now

| Not addressed | Note |
|---|---|
| Laboratory attacks on hardware, side channels | The hardened profile raises the cost; it is not a guarantee |
| Availability under jamming or sustained flooding | Fail-safe rules bound the consequences on each node |
| Traffic analysis | Timing, sizes and who talks to whom are visible on every link |
| A malicious owner, or a compromised Head acting as an insider | Containment and recovery only |
| The supply chain | A compromised dependency, toolchain or build machine. Versions are pinned; that is mitigation, not a solution |
| The security of bought devices behind a bridge | They live in the trust zone of the Head that owns the radio |
| Privacy between members of one household | Roles for people arrive in Phase 4 |
| An attacker who records traffic now and breaks it with a quantum computer later | Answered in part ([ADR-0027](decisions/0027-post-quantum-sessions.md)). Sessions rest on a shared key that such a computer does not break. What remains with the small profile: someone who also steals the current shared key can read the newest sessions |

## Open items

- Where the root key lives and how it is recovered ([open questions](open-questions.md)).
- The recovery procedure after a Head is compromised or stolen.
- A bound on handshake flooding of a Head, and on forged messages that wear out a key.
- How a node recognises a command that comes too late, or one that it has carried out before a loss of power.
- Whether nodes should hold a Wi-Fi password at all where another link is available.
