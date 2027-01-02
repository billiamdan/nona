# 1. Credentials

**Status (2 January 2027):** draft, protocol version 0. It holds what Phase 0 needs: signed records in general, the names of realms and nodes, the credential, what a reader checks, and how a credential is withdrawn. How the owner withdraws one of several Heads is here as well, because the epoch in a credential is there for that. Nobody builds that part before Phase 6, and the chapters on leases and replication can still change it. The second root key, which does not rest on a curve, is prepared here and comes before the first realm that is to last ([ADR-0049](../docs/decisions/0049-nothing-rests-on-an-elliptic-curve-alone.md)). The reasons behind this chapter are in [ADR-0037](../docs/decisions/0037-how-nona-uses-credentials.md).

The words must, must not, should and may carry the meanings of RFC 2119 and RFC 8174. Bytes are written in hexadecimal. [01-credentials.cddl](01-credentials.cddl) defines the structures. Head, Extension, Client, realm and the other terms are explained in the [architecture](../docs/architecture.md#2-vocabulary). Two more are used here. The **registry** is what the Heads of a realm know about its nodes (chapter 10). The **owner's program** is the one that has the root key of the realm.

A **credential** says what a node is: a Head, an Extension or a Client of a certain realm, and in which groups. The root key of the realm signs those of its Heads, and a Head signs those of the Extensions and Clients that it admits. A credential is no secret and proves nothing about whoever shows it. That this is the node in question has to come from somewhere else, above all from the session (section 6).

## 1. Signed records

A signed record is something that one node signs and that others believe later, without asking it. A credential is one. Leases, rule tables, updates and grants (chapters 6, 7, 8 and 11) will be others. This section holds for all of them.

### 1.1 The form

A record is a COSE_Sign structure (RFC 9052, section 4.1) in the strict form of [chapter 0](00-conventions.md):

| Part | What it holds |
|---|---|
| The header of the record | The kind of the record, a text in the parameter `typ` (RFC 9596), and nothing else |
| The payload | What the record says, as a byte string. The chapter that defines the kind says what is in it |
| The signatures | One or more. Each has a header of its own with its algorithm and nothing else, and the signature itself |

All headers are protected ones, so the signatures cover them. COSE also has unprotected headers. They are always empty here. No tag stands in front of a record.

**A record of one kind must never pass for one of another.** Every kind has a name of its own, and a reader refuses every record that does not have the name it expects. The name of a credential is `application/x.nona.credential`.

### 1.2 What a signature covers

It covers the structure `sig-structure`, which is `Sig_structure` in RFC 9052, section 4.4: the header of the record, the header of this signature, and the payload. A reader must put in the bytes as they arrived (chapter 0, section 1.3).

**A signature is no name for a record.** Anybody can make a second valid signature out of a valid one with ECDSA, without any key. So two records that differ only in their signatures say the same. Nothing may depend on the bytes of a signature, or on a digest of something that contains one.

### 1.3 Which signatures a reader demands

**The reader decides that, and never the record.** The reader has the public keys of the signer from somewhere else, and never from the record. The chapter that defines a kind of record says where from, and which of these keys sign it. For a credential it is all of them. Then

- the record must have exactly one signature for each of these keys, in the order in which the reader has the keys;
- each signature must name the algorithm of its key;
- each signature must be right.

If one of them is missing, if there is one more, or if one is wrong, the reader must refuse the record. **It must not leave out a signature because it does not know it.** A reader that does not know the algorithm of one of the keys cannot use the record at all. It refuses that key already, before it sees any record.

Without this rule a second signature would be worth nothing. In COSE every signature stands for itself: anybody can take one away, and the others remain valid. Here a reader notices that, because it knows how many there have to be.

In this version there is one algorithm, and a realm gets one root key. In a later version it gets two, and the second one is for ML-DSA-65 ([ADR-0028](../docs/decisions/0028-two-signatures-on-long-lived-records.md)). Then every record that the root signs has two signatures, under the same rules. A reader must be able to deal with several keys already, and the test vectors contain such cases.

### 1.4 Keys and algorithms

| Algorithm | Number | Public key | Signature |
|---|---|---|---|
| ECDSA on the curve P-256 with SHA-256 | −9 (ESP256, RFC 9864) | The coordinates x and y of a point, 32 bytes each | The numbers r and s, 32 bytes each |

This is the same computation as ES256, which has the number −7. That number does not say which curve is meant, and RFC 9864 advises against it wherever something new begins. A reader must refuse it. A signature of another length is wrong, like any other one that does not fit.

A public key is a COSE_Key with exactly the entries that `key` lists. **It must be checked before it is used:** both coordinates are below the prime of the curve, and the point is on it.

**A key serves one purpose.** The root keys sign the credentials of Heads. A Head has one key pair for its sessions and at least one other for the records that it signs. A node that belongs to two realms has other keys in each of them. The key of an Extension is for its sessions. In this version it signs one thing with it, and that is that it wants to join ([chapter 5](05-joining.md), section 3.2). A reader only notices if a key stands twice in one credential (section 4.2). The rest is up to those who make keys and sign credentials.

**Every key pair of a node is made on that node, and the private key never leaves it.** Whether a backup of a Head contains it, and where the root keys live, is not decided yet (open questions [40 and 1](../docs/open-questions.md#for-the-owner-to-decide)).

**A signature needs a number that nobody can guess.** Whoever knows it can compute the private key. The signer must derive it from the private key and the record as in RFC 6979, and should add 32 random bytes as section 3.6 there describes. They stand behind the digest of the message, in step d and in step f. Then neither bad random numbers nor two records signed at the same moment do any harm. The library that a node borrows has no place for these bytes. So what a node signs may contain something new and random instead, such as a fresh public key ([chapter 5](05-joining.md), section 3.2). The signer must check every signature before it hands it out.

## 2. Names

**Nobody chooses the name of a realm or of a node. It follows from the keys.**

| What | Its ID is the SHA-256 digest of |
|---|---|
| A realm | Its *root*: the list of its root public keys, encoded as `root` |
| A node | Its public key for sessions, encoded as `key`, just as it stands in its credential |

An ID has 32 bytes. Where it has to be text, it is written as 64 hexadecimal digits in lower case. Four things follow:

- **Two realms or two nodes have the same ID only if they have the same keys,** and then nobody can tell them apart. So nobody has to hand out IDs or to ask whether one is free, not even while two Heads cannot reach each other.
- **A node with another key is another node.** Whoever resets a node makes it forget its key. It comes back with another ID, and nothing that the old one was allowed holds for it.
- **The ID of a realm covers all of its root keys and their order.** A record that names the realm therefore also says which keys have to sign it. A realm cannot get another root key, lose one, or change their order. It would be another realm.
- **A node whose ID is known already is the same node.** If the owner says that this is another device, then one of the two has a copy of the key, or its random numbers are bad. A Head must not admit it.

People do not use these names. The owner gives a node a name of their own. It stands in the registry of the realm and in no credential. The owner's program keeps the names of the Heads as well (section 5.2).

## 3. The credential

### 3.1 What it says

The payload of a credential is a set of claims as in a CBOR Web Token (RFC 8392):

| Claim | Key | Who has it | What it means |
|---|---|---|---|
| `exp` | 4 | A Client | When it ends, in seconds since 1 January 1970, 00:00 UTC. At that second it is not valid any more |
| `cnf` | 8 | Everybody | The public key of the node for its sessions (RFC 8747) |
| Nona's own | −65537 | Everybody | A map with the entries below. The key is from the range that RFC 8392 leaves for private use |

| Entry | Key | Who has it | What it means |
|---|---|---|---|
| Realm | 1 | Everybody | The ID of the realm |
| Role | 2 | Everybody | 1 for a Head, 2 for an Extension, 3 for a Client |
| Tags | 3 | Everybody | The groups to which the node belongs. There may be none |
| Epoch | 4 | A Head | See section 5.2 |
| Keys for records | 5 | A Head | The public keys with which this Head signs records, in their order |
| Signer | 6 | An Extension or a Client | The ID of the Head that has signed this credential |

**A credential has exactly the claims of its role.** A reader must refuse it if one is missing or if there is any other one. RFC 8392 lets a reader ignore what it does not know. Here that could be a restriction, and then somebody would be allowed more than the signer wanted.

**There is no claim for the subject.** The ID of the node follows from its key. A claim could only say the same once more, or something wrong.

**Only the credential of a Head has an epoch,** because only the root may say how high it is. **Only that of a Client has an end.** An Extension has no clock and could not check the end of a Head's. Its own is meant to stay, and nobody could renew it while its Head is away.

**A tag** has 1 to 32 characters from `a` to `z`, `0` to `9` and `-`, and does not begin with `-`. A credential has at most eight. Tags are for policies. What people call a room, in whatever language, belongs in the registry. The tags are the keys of a map in which every value is `true`, so chapter 0 already says that each stands there once and in which order.

**A credential has at most 1,024 bytes.** With one key of each kind and without tags, that of a Head has 319 bytes (from epoch 24 on a few more), that of an Extension 273, and that of a Client 279. This limit and that of a root (section 4.1) are those of this version. They rise with the second root key: one for ML-DSA-65 has 1,952 bytes, and a signature 3,309.

### 3.2 The chain

```text
root  --signs-->  Head  --signs-->  Extension or Client
```

- The root signs credentials of Heads and no others.
- A Head signs credentials of Extensions and Clients and no others, with all the keys for records that its own credential lists.
- So the chain is never longer than that.
- **A credential is worth as much as that of its signer is at this moment.** If a Head is withdrawn, so are all credentials that it has signed. What becomes of its other records is up to their chapters.

### 3.3 Before somebody signs one

Nobody can take back a signature. So whoever signs a credential must be certain that

- the device is the one that the owner means, and it has the private key that belongs to the public one. How a node shows that when it joins is in [chapter 5](05-joining.md), section 3.2;
- the ID belongs to this node and to no other one. If it is known already, this is the same node once more, in the same role, and it is not withdrawn. So no Head becomes an Extension, not even the signer itself;
- if a Head signs for a node that is new: its own credential would pass the checks of section 4.2 at this moment (section 5.3).

**Then it checks the finished credential like a reader,** with the root and with everything that it knows, and hands it out only if it passes. A Head also stores the node in its registry before it hands out the credential. Otherwise a loss of power could leave a credential in the world that nobody can withdraw, because no registry knows it.

## 4. What a reader checks

### 4.1 What it has to know

| | An Extension | A Client | A Head |
|---|---|---|---|
| The root of its realm | It has stored it at onboarding | The same | The same |
| The highest epoch that it has seen in a credential which it has accepted | It has stored it (section 4.3) | The same | The same |
| The IDs of the withdrawn Extensions and Clients | It knows none | It knows none | They are in the registry |
| The time | It does not know it | It has a clock | It has a clock |

**An Extension needs no clock and asks nobody.** With the root and one number it can judge the credential of every Head. The number is 0 until it has accepted a first one. With the credential of the Head that has signed its own it can judge its own as well, and it does so before it stores it at onboarding.

A root that was stored or has arrived is checked before it is used:

| # | Check | Refusal |
|---|---|---|
| 1 | It has at most 1,024 bytes | `too-long` |
| 2 | It has the form `root`. No key stands there twice | `malformed` |
| 3 | The point of every key in it is on the curve (section 1.4) | `bad-key` |

### 4.2 In which order

The first check that fails decides. For the credential of an Extension or a Client, the reader first goes through all of these checks with the credential of the Head that has signed it. Which Head that is, the credential says itself, and row 7 makes sure of it. If the reader does not have the credential of that Head, the refusal is `other-signer`. If that of the Head is refused, so is the other one, under the same name. Then nobody has checked the other one itself, so it can be a forgery.

| # | Check | Refusal | For |
|---|---|---|---|
| 1 | The credential has at most 1,024 bytes | `too-long` | All |
| 2 | It has the form `signed-record` | `malformed` | All |
| 3 | Its kind is that of a credential | `kind` | All |
| 4 | Its payload has the form `claims`. No public key stands there twice, and that for sessions is not among those for records | `bad-content` | All |
| 5 | Its realm is that of the reader | `other-realm` | All |
| 6 | Its role is that of a Head where a Head is expected, and another one where not | `role` | All |
| 7 | It names this Head as its signer | `other-signer` | Extension, Client |
| 8 | There is exactly one signature for each key of the signer, in their order, and each names the algorithm of its key | `signatures` | All |
| 9 | Every signature is right | `not-authentic` | All |
| 10 | The point of every key in it is on the curve (section 1.4) | `bad-key` | All |
| 11 | Its epoch is not lower than the highest one that the reader has seen | `old-epoch` | Head |
| 12 | The node is not withdrawn | `withdrawn` | Extension, Client |
| 13 | The reader knows the time | `no-clock` | Client |
| 14 | It has not ended yet | `expired` | Client |

**After row 9 a credential is genuine:** a signer of the realm has made it. But whoever shows it may be somebody else, because it is no secret. So the reader still has to compare the ID with that of the node which it means: the one at the other end of the session (section 6), or itself, if it checks its own credential. A Head must also have the private key for each of the keys in its own one.

If the borrowed cryptography cannot do its work, the refusal is `failed`, and another try can succeed.

**A refused credential changes nothing.** Nobody learns of a new epoch from it, and nobody erases a key because of it. The reason can be the Head that has signed it, and tomorrow there can be a new one. If the credential of the Head was accepted and only the other one refused, the reader can take the new epoch from that of the Head or leave it.

**What was right an hour ago can be wrong now.** A reader must go through the checks again, with everything that rests on them, when its highest epoch rises, when a node is withdrawn, and when a Client's credential ends. If several credentials have arrived together, it goes through all of them first. Otherwise it would end sessions that are good again a moment later.

**A Head should have a clock that goes on without power.** One without does not know the time after a loss of power. It must refuse all Clients until it does, and must not take the time for the one at which its clock begins. If the internet is gone as well, the owner has no Client that works.

### 4.3 The highest epoch

If the epoch in the credential of a Head is higher than the highest one that the reader has seen, it takes its place. That also holds for a Head whose credential the reader only checks because of another node. **The reader must have stored the new epoch before it relies on anything in that credential.** Otherwise a loss of power would bring a withdrawn Head back. It never goes down. Only an admission over the cable begins anew, because it replaces everything that the node got before ([chapter 5](05-joining.md), section 3.3).

**The easiest way is to store the credential itself.** Then the highest epoch is the highest one in all the credentials of Heads that the node has stored. One write stores both. A loss of power has nothing that it could tear apart, as long as the old one goes only when the new one is complete (chapter 2, section 3.6). An Extension stores the credentials of the Heads with which it shares a key, and a Head stores those of all Heads.

**The credential that a node has of a Head is only replaced by one with a higher epoch,** or by another admission. With the same epoch it says the same (section 5.2). Otherwise anybody could let a node write to its flash as often as they like.

A node also needs the number by itself if it accepts credentials that it does not store, or removes the one with the highest epoch. Then the highest epoch is the highest one of them all, the number included. The order matters, because the power can fail between two writes: a new credential is stored before the number, and the number before anything is removed. And a node checks and stores one credential before it turns to the next one, so that nothing older lands on top of something newer.

**What a node reads after a start can be gone after the next loss of power** (chapter 2, section 3.6). So after every start it writes once more the credentials of Heads that it has read, and the number if it has one, and relies on them only when that has worked. A Head does the same, also with its set of withdrawn nodes. If the owner withdraws a node whose ID stands there already, the Head answers only after a write that has worked.

For a node that wakes up often this is much ([open question 47](../docs/open-questions.md#to-find-out)). It may write only the highest epoch instead, as a number by itself. Then it must write a credential that it has only read once more before it confirms it to a Head (section 5.2).

## 5. Withdrawal

### 5.1 An Extension or a Client

The owner tells any Head of the realm. This Head, in this order,

1. ends the session with the node and forgets any handshake that is under way (chapter 2, sections 3.6 and 3.9). From then on no request goes to the node any more, and none from it is accepted;
2. adds the ID of the node to the set of withdrawn nodes in its registry. Only when that is stored, it tells the owner that the node is withdrawn;
3. erases the keys that the two share;
4. tells the other Heads (chapter 10).

If the power fails in between, the Head goes on when it starts again: it keeps no shared key with a node whose ID is in the set.

**The set only grows.** A Head that was cut off for a while can therefore not bring back what another one has withdrawn: the two put their sets together. A node that is to be admitted again has to be reset first. Then it has another key and another ID.

**The set says nothing about Heads.** A Head is withdrawn in another way, and only with the root key. Otherwise one that has turned could shut out all the others for good. So whoever finds the ID of a Head in the set ignores it. And whoever has a credential from the root is a Head, whatever another Head has signed about it.

The node is not told. Whoever has it now may be a thief. It goes on trying to reach its Head and gets no session. What it does without a Head stands in its rule table (chapters 6 and 7).

### 5.2 A Head

An Extension knows no set of withdrawn nodes. What it knows is a number that only rises: the **epoch** of the realm. It begins with 1. Whoever wants to withdraw a Head raises it.

1. The owner confirms which Heads stay. With the root key the owner's program signs a new credential for each of them, with a higher epoch (section 5.3). A Head that gets none is withdrawn by that, also one that has only broken down. So others should have taken over its nodes before. **All of the new credentials have to be signed and stored before the first one is handed out.** Otherwise a good Head can meet a node that knows the new epoch before there is a credential for it.
2. **Every Head that stays gets all of the new credentials,** and not only its own, and learns which Heads get one. The owner's program brings them, and every Head that has them passes them on to the others, also without a session. That goes on until each has confirmed that it has all of them, and that it knows which Heads get one. Otherwise it would refuse the others, and every node for which they have signed, until it has theirs. And if one of those breaks down in the meantime, the others would refuse all nodes for which it has signed, until one of them signs anew.
3. A Head checks and stores them. Then it shows its own
   - **to its nodes:** the Extensions that are at home with it or that it takes over because their lease has run out, and the Clients that use it. It does so without a session, also if it has one with the node, because the node can have ended that one already (see below). It repeats this until the node has confirmed under a session that it has stored the credential (chapter 3);
   - **to the nodes of the withdrawn Head,** if it can reach them, and also if it shares no key with them. They have to hear of it at once, because from then on they refuse the withdrawn Head. That goes also for nodes that the withdrawn Head has handed over, as long as these have had no session with their new home Head, and for all that are withdrawn (section 5.1). It can have arranged both, and go on using them. Nobody can confirm anything without a session. So a Head repeats it until the node has one with a good Head, or until the owner says that it is enough. It knows which Head was withdrawn, because it has learned which Heads get a new credential. One that is only missing can also be late;
   - **to no other Extension.** One that is at home with another Head that stays would refuse that one, until that one has shown its own. For the same reason a Head shows an Extension or a Client only its own new credential, and never that of another Head.
4. From then on the node refuses every Head with a lower epoch (section 4.2).

**A Head must not believe everybody who says which Heads get a new credential.** A credential proves itself, but such a list does not. It counts only if it comes under a session, from the program or from another Head, and if the Head still accepts the other side when it has stored the new credentials. Otherwise the withdrawn Head, or a Client that it has admitted, could say that it gets one as well, and that it is only late. A list also names its epoch, and says nothing about a later one.

**The program must not rely on a registry for this,** because the Head that has turned can have changed it.

- **The names** by which it shows the Heads to the owner are those that it has kept itself since it signed for each of them for the first time. Otherwise the Head that has turned exchanges two names, and the owner withdraws the wrong one. If the registry has another name for one of them, the program says so. It shows a Head that it does not know as unknown, with its ID and without the name in the registry. The owner compares the ID with the one that the Head itself shows.
- **The keys and tags** it takes from the newest credential of each Head that it has itself or can find at any Head. Nobody but the root can have signed those. But the root has also signed the older ones, and keys for records can have been replaced because somebody else had them. Only the Head itself surely has its present keys, because it has made them. But it can have missed its newest credential, and with it that a tag was taken away from it. So the program asks that Head and all the others, takes the newest one, and tells the owner whom it could not ask.

**The credential of a Head needs no protection on its way.** The root has signed it, so it does not matter who brings it. A node must be able to take one from anybody, without a session. It can need that in three cases:

- Its home Head is the one that was withdrawn. The node has no session with any other Head.
- Its home Head breaks down when the node has its new credential, and not yet that of another Head. Then the node refuses the other one.
- It has seen the new credential of another Head before that of its home Head. Anybody can show it one (section 7). Then it has ended the session with its home Head, and begins no handshake with it until that one has shown its own. A Client that uses two Heads gets there without a stranger: the first Head that shows its new credential puts an end to the session with the other one.

**An Extension, a Client or another Head must also ask for it.** If it would begin a handshake with a Head, and refuses that Head only because the credential that it has of it is too old, it asks for the new one instead, at the same addresses and as often ([chapter 2](02-session.md), sections 3.7 and 3.9). It must not only wait. The Head may not know where the node is, and a node that sleeps most of the time is seldom awake when a Head shows it something. And to a Head that it refuses, the node says nothing else. So the two could stay apart for good. The Head answers everybody with its own credential, because that is no secret. But an Extension asks no other Head as long as it accepts its home Head and the lease holds (chapter 6). Otherwise the answer could put an end to the session with its home Head.

The messages for this come with the chapters on several Heads ([open question 49](../docs/open-questions.md#to-find-out)).

**Every credential that the withdrawn Head has signed ends with it,** also that of a node which another Head has admitted. So another Head signs new ones for those of these nodes that are to stay.

- If there is time, for example because the Head is only taken out of service, that comes before the epoch rises. Then no node is out because of it.
- **If the Head is in foreign hands, the epoch rises first.** Until then it is a Head like all others: it reads in the registry what is about to happen, and it can withdraw everything for good. Only the Client with which the owner gives the orders gets a new credential before that, if it needs one. The other nodes are refused until a good Head has signed for them. After that those that are at home with a good Head come back by themselves (chapter 2, section 3.10).

**The owner decides what stays.** For that the program shows three lists. It takes them from the registries of all Heads that stay, and never from that of the one that goes:

- **The nodes whose present credential this Head has signed.** Each of them needs a new one, or it is out.
- **Everything that this Head has written about nodes:** whom it has admitted, withdrawn or handed over to another Head, and where it has changed a name, tags, a credential or the end of a Client. That goes also for nodes for which another Head has signed since. It can have admitted some in secret, and given other tags to nodes that others have admitted. So the registry says of each entry which Head has made it, who has asked for it, and which Heads have passed that on. No later entry changes that (chapter 10).
- **Everything that good Heads have written at the request of this Head, or of a Client from any of these lists, this one included.** What this Head has passed on in the name of somebody else counts as its own request. A good Head has signed these admissions and changes, so the new epoch does not end them.

**A new credential alone does not bring a node to another Head.** The two also need a shared key, which nobody else knows (section 6). If they have none, only a reset helps in this version. After it the other Head admits the device over the cable, as a new node ([chapter 5](05-joining.md)). Later the two can make the full handshake with credentials (step 8 of the [session layer](../docs/roadmap.md#building-the-session-layer)).

**If the withdrawn Head was the only one,** the epoch rises all the same, although there is nobody for whom the program could sign. The Head that takes its place gets a credential with the new epoch, and shows it to every node that it can reach. From then on that node refuses the old Head. But to get to the new one, each of them has to be reset and admitted over the cable.

**A withdrawn Head does not come back.** Whoever wants to use it again has to reset it first, like any other node. With its old keys, everything that it has ever signed would be good again. So the owner's program remembers the IDs of the withdrawn Heads, stores them together with the new epoch, and signs for none of them any more.

It can have forgotten them, because it comes from a backup or because there is a second copy of it. So a Head that is added makes new keys for that in any case, also if it has some already. And the Heads keep the last credential of every Head. One that has a lower epoch there than the others was withdrawn or forgotten, and the program asks the owner which. Only a forgotten one gets a new credential for the keys that it has.

**A new credential does not end the one before. Only the epoch does.** So it rises with every change in the credential of a Head, in the same steps: when the Head gets more or fewer tags, or other keys for records. Only when a Head is added, the epoch stays as it is. All Heads get the new credential then, too, and the new Head gets those of the others.

**If a Head gets other keys for records, it comes first.** It stores its new private keys, gets the new credentials, and signs anew for all nodes for which it has signed before. It does so before it goes through their credentials again (section 4.2), and if the power fails in between, it goes on when it starts again. No other Head ever gets the new credential of this one without those that it has signed with its new keys, also not when the epoch rises once more. Otherwise it would refuse all of these nodes. If this Head is lost before that, others sign for its nodes. If several Heads get other keys, they do so one after the other, each with an epoch of its own.

For an Extension or a Client the registry says which tags count and when the time of a Client is over, and not what an old credential says. A Head that has not heard of that yet goes by the credential. So whoever wants to shut a Client out earlier withdraws it when the time has come. That is for good (section 5.1).

### 5.3 What each side must not do

- **Nobody concludes an epoch from anything but the credential of a Head that has passed every check.** A Head that merely claims a number could otherwise lock out all others.
- **The owner's program must take a new epoch each time, and never one that was there before.** Whoever is withdrawn second would otherwise keep a valid credential. But the program cannot be sure that it knows the last one: its own number can come from a backup or be gone, and a Head that it asks can have missed the last one, or keep it to itself. So it takes the number of minutes since 1 January 1970, or one more than the highest that it has stored or finds in the credentials of the Heads, if that is higher. That is only as good as the clock of its computer. So it shows the owner the date, the time and the time zone, and signs only when the owner has confirmed all three. It stores the new number before it hands out anything. The numbers go up to 4,294,967,295, and nobody can lower the epoch again.
- **A Head whose own credential is older than the highest epoch that it has seen must not admit a new node.** It may have been withdrawn, or its new credential is still on its way. Until that is there, all others refuse the node. So a Head goes through the checks with its own credential, too, at every start and whenever its highest epoch rises. It goes on with the nodes whose credentials it has signed, and signs what else they need, as long as they accept it (section 6).

## 6. The credential and the session

Two nodes have three things in connection with each other:

| | What it says | When it is sent | When it changes |
|---|---|---|---|
| The credential of this chapter | What a node is in the realm | At onboarding, and whenever it has changed. That of a Head needs no session for that (section 5.2), and that of a Client needs none if the one before has ended | With everything that it says, and with its signer |
| The small credential of the handshake ([chapter 2](02-session.md), section 3.2) | For which two nodes a shared key was made | Never | Never, as long as every shared key comes from the one before |
| The shared key | That the other side is one of these two | Never | With every handshake |

**The small credential contains the ID of the node, as text,** in the place of its name (`sub`), and the name of the first key that the two have shared (`kid`). So a handshake that succeeds shows more than that the other side knows a secret. Both sides mean the same two nodes, and with them the public keys in their credentials.

**The credential of this chapter does not travel in the handshake.** A handshake succeeds only if both sides put exactly the same bytes into it. If a renewed credential had reached only one side, the two could not find each other again.

**A shared key exists only between nodes that have accepted each other's credentials, and it is worth no more than these:**

- A Head must use the session and the shared keys with a node only as long as the credential of the node would pass the checks of section 4.2. When a Client's credential ends, so does its session, unless there is a new one by then. The Head can also sign the next one later, and then the two go on with the key that they share. If another Head has signed it, the Client shows it without a session, because it has none here any more ([open question 49](../docs/open-questions.md#to-find-out)). As long as the Head does not accept the credential, it lets no handshake with the shared keys succeed ([chapter 2](02-session.md), section 3.11). But it keeps them, unless the node is withdrawn.
- For the nodes whose credential it has signed itself, and which stand in its registry as such, a Head takes the epoch in its own credential for the highest one. It can hear of a new epoch before it gets its own new credential. Otherwise its whole site would stand still until then. That does not hold for a node that it has admitted and for which another Head has signed since: such a credential is worth as much as that of the other Head.
- An Extension or a Client must use those with a Head only as long as the newest credential that it has of that Head would pass them. When it has stored a higher epoch, its sessions with all Heads below that end. It keeps the keys that it shares with them, and uses them again when it has their new credentials.

**Nobody but the two may know a shared key** ([chapter 2](02-session.md), section 3.2). What section 5.2 says about the time after a withdrawal rests on that. The first key crosses the cable when the node joins, sealed so that only this node can open it ([chapter 5](05-joining.md), section 3.4). Every handshake makes another key, and whoever knows the one before and has only listened does not know that one. So a home Head must not introduce its node to another Head by making the first key of the two. It would know that key. If it turned, it could pose as either of them, and sit between them even after it was withdrawn. A node gets to a second Head by the full handshake with credentials (step 8 of the [session layer](../docs/roadmap.md#building-the-session-layer)), and before there is one only by a reset. How two Heads get their first key is still open ([open question 58](../docs/open-questions.md#to-find-out)).

**A credential does not say which version of the protocol its node speaks.** It stays the same through many updates, and nobody would sign a new one for each. The version belongs where the two nodes speak to each other: a node states it in its descriptor ([chapter 0](00-conventions.md), section 3). The kind of a record stands for the form of that record. If the form of a credential changes in a later version, its kind gets another name.

## 7. What this does not give

- **Certainty for a node that hears only from a withdrawn Head.** It never learns of the new epoch, for as long as that Head renews its lease. That ends when a good Head reaches the node and shows its new credential. Chapter 6 has to allow that at any time, and not only when the lease has run out ([open question 54](../docs/open-questions.md#to-find-out)).
- **The same knowledge everywhere at once.** A Head that is cut off accepts what others have withdrawn until it hears of it.
- **Every site at work while the epoch rises.** A node that has seen the new credential of one Head refuses all Heads whose new ones it does not have. Anybody can show it one. So if a Head cannot be reached when the epoch rises, its nodes can be cut off from it until it gets its own. The owner should bring it there soon, if need be by hand.
- **A memory beyond a backup.** A Head that is brought back from a backup has forgotten every withdrawal and every epoch since then. Another Head can tell it. If there is none, the owner has to go through its nodes before it accepts any ([open question 40](../docs/open-questions.md#for-the-owner-to-decide)). The same goes for the owner's program (section 5.2).
- **Protection from a Head that has turned.** Until all others know that it is withdrawn, it can admit anybody, with any tags. It can also withdraw every Extension and every Client, and what is withdrawn stays so. It can change the tags of every node and the end of every Client in the registry, and that counts until the owner takes it back (section 5.2). It can admit a Client, and then good Heads do what that one asks for. A node that it admits can get another root from it. Then that node refuses every good Head, never hears of the withdrawal, and has to be reset. Only the root key can withdraw such a Head (open questions [52 and 53](../docs/open-questions.md#to-find-out)).
- **Protection from a stolen Client.** Until it is withdrawn or its credential ends, it can do what its person may do. If that is to admit and to withdraw nodes, the epoch does not help, because a good Head has signed. The end is worth as much as the clock of the Head ([open question 56](../docs/open-questions.md#to-find-out)).
- **A way back after the root key is lost.** Everything goes on, but nobody can admit or withdraw a Head any more ([open question 1](../docs/open-questions.md#for-the-owner-to-decide)). Whoever steals the root key owns the realm.
- **Protection from somebody who can compute private keys on the curve,** with a quantum computer or with a better method. They could forge the signatures of this version. The second key of the root closes this gap for the credentials of Heads. It is planned from the beginning, because a device that knows only one root key could never be moved to another one safely. What a Head signs keeps its one signature, until Heads get a second key for records, too.
- **Secrecy.** Whoever gets hold of a credential can read it. Where that matters, it travels under a session.
- **Proof that somebody is the node in the credential.** That comes from the session, or from the proof that a node gives when it joins ([chapter 5](05-joining.md), section 3.2). Nothing else uses the private key of a node so far.

## 8. Test vectors

- [vectors/01-signatures.txt](vectors/01-signatures.txt): the borrowed algorithm. The cases of the Wycheproof project, those of RFC 6979, the examples of RFC 8392 and of the COSE working group, and keys that are none.
- [vectors/01-credentials.txt](vectors/01-credentials.txt): roots and credentials, good ones and refused ones, and the small credentials of section 6.
- [vectors/01-making.txt](vectors/01-making.txt): how signatures and credentials are made. So far only a Head and the owner's program do that, and only the Rust side reads this file. A node signs when it joins (chapter 5), but no program of a node does that yet.
