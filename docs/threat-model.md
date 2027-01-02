# Threat model

**Status (27 December 2026):** a first model, written before any code. The owner put four attackers in scope ([ADR-0008](decisions/0008-threats-in-scope.md)). The controls below are the design's answers; most are *proposed*, and only the strict encoding, the protection of messages, their transport, the handshake with a shared key, the check of credentials, the checks of what a node is asked and of what it answers, the withdrawal of a node, and a first gate are built and tested so far. Terms are defined in the [architecture](architecture.md#2-vocabulary).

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

**Not trusted:** any network, link, cable, gateway, relay or carrier; any Extension beyond its own narrow rights; any model, and anything a model reads; another realm beyond the grant it holds; a bought device behind a bridge.

## The four attackers

### 1. A hostile device on the LAN

A compromised phone, television or guest laptop on the same network. It can listen, replay, inject, impersonate addresses, redirect traffic and scan every port.

| It tries to | The design answers with |
|---|---|
| Read traffic between a node and its Head | Every message is encrypted and integrity-protected end to end (OSCORE) |
| Replay or alter a command | Every message is authenticated and has a number, and a node accepts rising numbers only. After a restart it does nothing before the sender has proved that the request is new ([ADR-0031](decisions/0031-how-nona-uses-oscore.md), *proposed*) |
| Hold a command back and deliver it when it suits | The command is refused as soon as a newer one has arrived. One that can do harm also has to prove that it is not older than ten seconds ([ADR-0041](decisions/0041-how-a-node-is-asked.md), *proposed*) |
| Repeat a command that arrived, so that it is carried out twice | The number of a message shows that it has been here before. The node sends the same answer once more, and does nothing. CI plays that with the real programs, for reports to the Head as well ([quality bar](quality-bar.md#the-programs)) |
| Change what stands outside the protection of a command, and be quicker than the real one | The command is carried out once, and its answer goes to both. The header and the address of a copy decide nothing but where that copy gets its answer. The node knows what the token has to be and does not look at it |
| Make a node believe that its message has arrived, or that nobody wants it | An acknowledgement or a reset is not protected and proves nothing. A forged one costs a wait or a follow, which the other node notices by the silence ([ADR-0033](decisions/0033-how-nona-uses-coap.md), *proposed*) |
| Draw the connection to its own address by passing on messages | What is repeated goes to every address that a node knows of the other one: where the last messages came from, and the one that it was given. So the connection comes back by itself. An attacker with two addresses who does that to both nodes parts them, unless one of the two was given an address that is right |
| Pose as a Head to a node, or as a node to a Head | Mutual authentication in every handshake (EDHOC) with a key that only the two share, or with credentials signed inside the realm. There is no shared network key to steal |
| Show a credential that nobody has signed, that was changed, or that belongs to somebody else | A node accepts only what goes back to the root that it has stored. Every key of the signer has to have signed, and the reader knows how many there are. A credential proves nothing about whoever shows it: the session does ([ADR-0037](decisions/0037-how-nona-uses-credentials.md), *proposed*) |
| Lock a node out by holding back a message of the handshake, or by cutting the power at the right moment | The Head keeps the old shared key until the node has shown that it has the new one. It refuses a handshake that is older than the last one that it has accepted ([ADR-0034](decisions/0034-how-nona-uses-edhoc.md), *proposed*) |
| Spoil a handshake with a message of its own | Both go on waiting for the right one. An error or an acknowledgement does not keep the first message from the other addresses that the node knows |
| Make a node give up a session that works, by posing as a Head that has lost it, or with old requests | A call is not protected and proves nothing. The node asks the Head something under the session, once a minute at most, and begins a handshake only if no answer comes. What it cannot get through to somebody who has sent an old request does not count |
| Keep a node so busy with handshakes that it cannot use its session | If the session works, nothing that a stranger can send makes the waits between two handshakes shorter. After one that has come to nothing, the node asks whether the session still works, and goes on with it |
| Be quicker than the Head every time | If somebody has answered and nothing has come of it, every address that the node knows gets a handshake of its own. That does not help against somebody who sees all of its messages, see below |
| Keep a node from noticing that its Head was started again, or has moved | The Head calls as long as it doubts that the node has a session with it, at every address that it knows of the node, and about once an hour in any case. The node does not ignore a call that comes at a bad moment, but looks into it later. It keeps up to three addresses from which calls have come, each until a handshake has gone there |
| Find out which nodes a Head knows | The name of a shared key is encrypted and changes with every handshake. A Head refuses everything about it with the same words |
| Admit itself as a new node | Onboarding needs the USB cable in the first version; an admission is approved by the owner and recorded |
| Be admitted at the cable under the name of another node, or in its place | The node signs a number that nobody can foresee, together with its name, its descriptor and the name of the Head. And the owner compares 16 digits on the display and the screen ([ADR-0051](decisions/0051-how-a-node-joins.md), *proposed*) |
| Read the password of the Wi-Fi or the first shared key at the cable, for example as another device at the same USB hub | Both are sealed to a fresh key, which the node has signed together with that number. So the same 16 digits protect them ([ADR-0051](decisions/0051-how-a-node-joins.md)). No program does that yet. Until step 8 of [Phase 1](roadmap.md#phase-1-the-first-real-node) both cross the cable readable, and nobody may record it |
| Take over a fresh node before the owner does | A node that has not been admitted only waits; it listens on no network. At its cable it takes an admission from anybody, because it has nothing with which it could check one. Then the Head never says that it has joined, and the owner resets it and writes its program anew |
| Stop or mislead a node or a Head with a malformed message | A message has one permitted form and is checked as a whole before any part is used ([ADR-0029](decisions/0029-one-strict-encoding.md), *proposed*). The code that reads it allocates nothing and has to pass the [quality bar](quality-bar.md) |
| Get at the Head through an address of its computer that the owner has not meant | The Head listens only at the address that the owner has stated, and not at the others of its computer ([ADR-0056](decisions/0056-a-head-listens-at-one-stated-address.md), *proposed*). That does not keep out everybody from another network of this computer, such as a VPN: macOS and Linux can take what is for the stated address from there as well. Only a firewall rule for that network keeps them out. And whoever gets through has no key |
| Reach the web app | The app is served over TLS and every Client authenticates with its own credential |

**What remains:**

- It can jam, flood and observe who talks when and how much.
- If it holds back a routine command, such as one for a light, and everything after it, it can still deliver it later. A command that can do harm has to prove that it is not older than ten seconds ([ADR-0041](decisions/0041-how-a-node-is-asked.md)).
- It can hold back what a node reports, or acknowledge it in the name of the Head, which then hears of it late or not at all. A press of a button that it hears of later than after ten seconds has no effect any more, if the node says so. If only the report itself was held back, nothing shows its age, and only a question of the Head does ([open question 32](open-questions.md#to-find-out)).
- If a node loses power before its answer gets through, nobody knows whether the last command was carried out. The Head repeats by itself only what can be done twice without harm, and only within ten seconds. After that a person decides, and may be wrong ([open question 36](open-questions.md#to-find-out)).
- With 16,384 forged messages it can wear out a key. The two nodes agree on a new one when half of them have arrived, and nothing is interrupted. To get ahead of that it has to send more than about 180 in every second. Then the two are apart from the moment when the key is used up until the next handshake: at 280 in a second for a quarter of the time, at 1,000 for more than three quarters. Whatever the rate, that costs a node no more than three writes to its storage in a minute.
- If it sees the first message of a handshake and answers faster than the Head, that handshake fails, and it can do so every time. A node without a session gets none as long as that goes on, and after a restart of the Head no node has one. A session that works goes on, and the node can use it more than nine tenths of the time. But nobody can replace it, so after 16,384 forged messages the node has none either.
- If it also acknowledges every request of a node in the name of the Head, the node does not repeat them, and every one that gets lost has to be given up. On a link that loses one datagram in twenty, the node can use its session for four fifths of the time then.
- After a restart it can make a node answer old requests that it recorded, one in ten seconds. The answer is a challenge, and nothing is carried out. The first new request may have to wait ten seconds because of it.
- It can stop the news from one resource with a forged reset, or by changing the token of a notification, because then the follower itself sends the reset. The next time when the node has something to report from there, it finds out that nobody follows it, and asks its Head something. Then the Head follows everything anew. If there is nothing to report, the follower notices it when the last state is out of date, after an hour at the latest ([chapter 3](../spec/03-node-interface.md), section 1.3).
- It can have a node send the answer to one request 240 times to any address, by repeating that request for a minute. An answer has at most 1,152 bytes. And it can have a Head send calls to any address, ten in a second, with one message for each. A call has 22 bytes.
- It can make a node wait 30 seconds for an answer with a forged acknowledgement. If the real request does not arrive either, the node does not learn what became of it. Dropping the messages would do the same and cost more time.
- It can keep a Head busy with first messages of a handshake. Each one costs the Head two multiplications on a curve, a fraction of a millisecond on the development machine, and a place in a list of fixed length. From one address it can take half of the places at most, rounded up. An address contains the UDP port, so a single computer has many of them. With those it can push out the handshake of a node. That takes at most as many messages as there are places, or half as many in the name of the node if the places are taken, all of them between two messages of the node. The handshake that came first is out after as many as there are free places, and one more. A proof of the address would not stop that computer, only somebody who forges addresses. It is planned for Phase 7, when Heads can be reached from the internet.
- On Linux it can cut a Head off from all its nodes with about a hundred forged messages in a second. The Head answers the first message of a handshake, whoever it seems to come from. If nobody is at that address, Linux keeps the answer for about three seconds, and when it has a few hundred of them, nothing else goes out. The Head itself goes on. This was found in the sources of Linux, and nobody has seen it happen ([open question 81](open-questions.md#to-find-out)).
- It can make a node without a session try again once in 60 to 90 seconds, and not less and less often, with one forged call a minute. That costs a battery much. So does a forged answer to the first message of a handshake, but less: one multiplication on the curve for each that has the right form.
- It can have a node whose Head is away send the first message of every handshake to somebody else as well, with a single call in the name of that one. That is about 70 datagrams in a day until the Head is back, or up to 400 if another Head has an address that the node remembers of its own.
- If a Head gets a new address that a node does not know, somebody who calls from four other addresses all the time can keep the node from hearing of it. Three are not enough. Then the owner has to say where the Head is.
- If the Head has another address by now than when a node was admitted, the one that the node was given is wrong. Then an attacker with two addresses who passes on messages can part the two, as above. So the address of a Head should stay the same ([open question 80](open-questions.md#to-find-out)).
- It can find out how many nodes a Head has, and when one of them gets another key, by measuring how long a refusal takes. It cannot tell which node that is.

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
| The node's key and credential | They carry that node's rights only. A node accepts commands from its home Head alone, so its key commands nothing else and cannot pose as a Head to anybody but that node |
| Posing as that node with a copy of its shared key, unnoticed | The first handshake replaces the key. After that the real node cannot connect any more, and that shows |
| Continued access as that node | The owner withdraws the node at one Head; the withdrawal replicates and cannot be undone by a Head that was cut off. What is withdrawn is the key itself, so it does not come back under another name |
| The Wi-Fi password stored on the node | Nodes on other links never receive it. A separate network for nodes is recommended, and the password is changed after a theft |
| A place for malicious firmware | In the realm of the stolen node it gains nothing beyond the stolen key. With the hardened profile, secure boot refuses it. If the node goes to another owner, such a program can pretend a reset, join their realm and get the password of their Wi-Fi. So a used node gets its program anew before it joins ([ADR-0050](decisions/0050-the-first-real-node.md)) |
| The key itself, by reading flash | The default profile does not resist this. The hardened profile encrypts flash and seals the key, where the chip can ([ADR-0022](decisions/0022-node-key-protection.md)) |

**What remains:** everything that node knew and could sense, and false readings from a clone until the credential is withdrawn. Nodes in exposed places should use the hardened profile.

**A stolen Client,** such as a phone, can do what its person may do. The owner withdraws it at one Head, like an Extension. A Head that has not heard of that yet accepts it until its credential ends. How long that is, is [open](open-questions.md) (item 56).

**A stolen Head is worse.** It holds a Head's keys, a shared key for each of its nodes, the registry, the policy and the secrets for outside services. Disk encryption on Heads and a root key kept elsewhere limit the damage; recovery means raising the realm's epoch and re-issuing Head credentials ([chapter 1](../spec/01-credentials.md), section 5.2). Then every Extension that hears of the new epoch refuses the stolen Head, and every credential that it has signed is void. It does not know the keys that others share, so it cannot sit between them. That is why a home Head does not introduce its node to another Head by making their first key ([ADR-0037](decisions/0037-how-nona-uses-credentials.md)). What remains:

- **An Extension that hears from nobody but the stolen Head never learns of the new epoch.** It goes on with that Head for as long as that one renews its lease, or until another Head reaches it and shows its new credential.
- **Until it is withdrawn, a stolen Head can admit anybody,** with any tags, and withdraw every Extension and every Client. What is withdrawn has to be reset and admitted again. The same goes for a node that it has admitted and given another root, because that one never hears of the withdrawal. The stolen Head can also change names, tags and the ends of Clients in the registry. And if it admits a Client, good Heads do what that one asks for. So the owner has to look at everything that it has written, and at what others have written at its request or that of its Clients ([chapter 1](../spec/01-credentials.md), section 5.2). It cannot withdraw another Head. The names by which the owner picks the Heads that stay do not come from the registry, or it could make the owner withdraw the wrong one.
- **It takes the root key.** If that is far away or lost, nothing shuts the stolen Head out ([open questions](open-questions.md), items 1 and 53).

### 4. A manipulated AI

A model that follows instructions hidden in what it reads: a web page, a message, a calendar entry, a device name, something said aloud. Published results show that defences inside the model do not hold against an adaptive attacker, so the controls are structural.

| It tries to | The design answers with |
|---|---|
| Act on a node directly | A model holds no key and no session. Its only output is a typed request to the gate |
| Do something outside its remit | The gate decides outside the model. The model is the principal with the narrowest rights |
| Do something dangerous within its remit | Risk tiers: confirmation for consequential actions, no access to critical ones; argument ranges; rate limits; a switch that stops the model principal |
| Approve its own request | Confirmation comes from an authenticated person on a separate channel, and the prompt is generated by the Head from the typed request |
| Be steered by a device's description | There is no text in a descriptor. Tool text is generated by the Head from numbers that stand for something, and text that a node states elsewhere never gets to a model ([ADR-0040](decisions/0040-how-a-node-describes-itself.md)). A node whose offer changes is set aside until the owner approves it |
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
| Other programs in the account under which a Head runs | They can read its keys and give it every command ([ADR-0045](decisions/0045-how-nona-talks-to-nonad.md)). A Head that is to last needs an account of its own |
| The security of bought devices behind a bridge | They live in the trust zone of the Head that owns the radio |
| Privacy between members of one household | Roles for people arrive in Phase 4 |
| An attacker who can compute private keys on elliptic curves, with a quantum computer or with a better method | Answered in part ([ADR-0027](decisions/0027-post-quantum-sessions.md), [ADR-0049](decisions/0049-nothing-rests-on-an-elliptic-curve-alone.md)). Sessions rest on a shared key that such an attacker does not get out of the network. What remains with the small profile: someone who also has a copy of one shared key, for example from a backup of a Head or from a recording of the cable at which the node joined, and who has recorded every handshake since, can read what follows and give orders in the name of the Head. Such a recording also gives them the password of the Wi-Fi. And they could forge the signatures of a realm with one root key. `nona-1`, the second key and a second lock on what a node gets when it joins come before a realm that is to last ([ADR-0028](decisions/0028-two-signatures-on-long-lived-records.md), [ADR-0051](decisions/0051-how-a-node-joins.md)) |

## Open items

- Where the root key lives and how it is recovered ([open questions](open-questions.md)).
- The program that carries out the recovery after a Head is compromised or stolen. The rules for it exist.
- A proof of the sender's address before a Head does any work for a handshake.
- What brings nodes back to a Head that was restored from a backup ([open question 40](open-questions.md#for-the-owner-to-decide)).
- How two Heads get their first key without anybody else knowing it ([open question 58](open-questions.md#to-find-out)).
- How a node recognises a command that it has carried out before a loss of power ([open question 36](open-questions.md#to-find-out)).
- Whether nodes should hold a Wi-Fi password at all where another link is available.
