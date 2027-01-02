# 5. Joining and reset

**Status (2 January 2027):** draft, protocol version 0. No program follows it yet. It says how an Extension joins a realm over the USB cable, and how it is reset, as far as Phase 1 needs it. Joining without a cable comes later. The reasons behind this chapter are in [ADR-0051](../docs/decisions/0051-how-a-node-joins.md).

The words must, must not, should and may carry the meanings of RFC 2119 and RFC 8174. Bytes are written in hexadecimal. [05-joining.cddl](05-joining.cddl) defines the messages. Head, Extension, realm, credential, descriptor and the other terms are explained in the [architecture](../docs/architecture.md#2-vocabulary).

Here *the node* is the Extension that joins. *The computer* is what stands at the other end of the cable: the Head, and the program with which the owner works. These two can be one program or two. *The owner* is whoever the realm belongs to. The *ID* of a node is the digest of its public key ([chapter 1](01-credentials.md), section 2), and here its *name* is what the owner calls it. Whoever does not build any of this needs only sections 1, 4 to 7, and the table of the stages in section 3.1.

## 1. How a node joins

A node that belongs to no realm joins no network, switches nothing, and waits at its cable.

| | Who | What happens |
|---|---|---|
| 1 | The computer | asks who is there |
| 2 | The node | says which version it speaks, how things stand with it, and its public key. Its display shows the first 16 digits of its ID (0 to 9 and a to f) |
| 3 | The computer | sends a new random number and the ID of the Head |
| 4 | The node | makes a fresh key pair. It sends its descriptor, and signs the number, its own ID, the hash of the descriptor, the ID of the Head and the fresh public key |
| 5 | The owner | compares all 16 digits on the display with those on the screen, and says no if one is different. Otherwise the owner looks at what the node offers, gives it a name and tags, types the network and its password, and agrees |
| 6 | The Head | signs the credential, and stores the node and the first key that the two will share |
| 7 | The computer | seals everything that the node needs, so that only the fresh private key opens it, and sends it |
| 8 | The node | opens it, checks it, stores it, and says so |
| 9 | Both | meet in the network and make their first handshake ([chapter 2](02-session.md), section 3) |

**Everything that follows rests on the comparison in row 5.** Without it the password of the network can go to anybody at the cable.

Each handshake replaces the shared key. When the node first shows that it has the new one, the Head erases the first key (chapter 2, section 3.6). **Then the node has joined,** and no message at the cable can change anything any more. Only the Head can say that it has joined, and not the display or an answer at the cable.

**Until the node has stored the key from its first handshake, one more try always helps,** unless it is damaged or was withdrawn. After that it belongs to whoever has made this handshake with it. Normally that is the Head, and the two find each other by themselves. If it is somebody else, the Head never says that the node has joined, and only a reset helps (section 4).

## 2. The cable

### 2.1 A line

Every message is one line of text:

```text
nona-ask 8100 9037f92b
```

| Part | What it is |
|---|---|
| The mark | `nona-ask` in front of what the computer asks, and `nona-answer` in front of what the node answers |
| The message | One item in the strict form of [chapter 0](00-conventions.md), in hexadecimal digits with small letters |
| The check | The first four bytes of the SHA-256 digest of the message, in the same kind of digits |

One space stands between two parts. A line ends with the byte `0a` or `0d`, and an empty line means nothing. **Whoever writes a line writes `0a` behind it, and also in front of it.** A line can lose its end on the way. Without the `0a` in front the next one would hang on to the rest of it, and be lost as well. Nothing else may get into a line while it goes out, such as what the program of the node tells its developer.

**A line has at most 9,000 characters,** its end not counted. Every message of this version fits into that. The first check that fails decides:

| # | Check | Refusal |
|---|---|---|
| 1 | The line has at most 9,000 characters | `too-long` |
| 2 | It begins with the mark of the other side and a space | `foreign` |
| 3 | After that come the digits of at least one byte, a space and eight digits, and nothing else | `garbled` |
| 4 | The check belongs to the message | `garbled` |

**What is refused here means nothing and gets no answer.** A foreign line can come from a boot loader, or from the program of the node for its developer. It can also be one that a side has written itself, because some systems send back what they hear. That is why each side has a mark of its own. The check helps against accidents, and not against somebody who changes a line on purpose.

### 2.2 Questions and answers

- **The computer asks, and the node only answers,** within five seconds.
- **The computer drops what is only late:** an answer that begins with another number than its open question, and a proof that is refused as `other-number`.
- **It begins again by itself,** with the first question, if five seconds bring nothing else, or if the node answers `other-proof` or `needs-reset` (section 3.5). It may have been started again in between, or have joined. Only the first question may be asked every second, until something answers.
- **At stage 5 or 6 it asks for no proof.** Section 4 says what the owner hears then.
- **The owner hears of it** if the computer refuses any other answer, if the node gives any other reason, or if the computer has begun again three times. Then the owner decides about one more try.
- **The owner need not agree once more** as long as the ID and the descriptor are the same.
- **The connection can end at any moment.** The node may have been started again, or only its port is gone and the node goes on. The computer opens the port again as soon as it is there, and begins again.
- **The node must take in a whole line without a loss, also while it is busy with something else.** What does not fit into the buffer of a driver can be gone without an error.
- **The computer must take the port for itself alone.** It switches off whatever changes lines on the way or sends them back. It leaves the control lines of the port as they are, because they can start the node again.

## 3. The messages

The CDDL says which form a message has. If a key, a root, a descriptor or a record is packed in a byte string, its form is a check of its own.

### 3.1 Who is there?

The question is `[0]`, and the answer `[0, version, stage, keys, needs]`:

| Entry | What it is |
|---|---|
| Version | The version of the protocol that the node speaks (chapter 0, section 3) |
| Stage | How things stand with the node, see below |
| Keys | The public key of the node, as it stands in its credential |
| Needs | 0 if it needs no settings for its network, and 1 if it needs those of a Wi-Fi network |

**The form of a line, this question and the first two entries of its answer are the same in every version, and this answer always fits into 9,000 characters.** So a computer can always find out which version the node speaks. If the Head speaks another one, the computer shows both numbers to the owner and asks nothing more.

| # | Check | Refusal |
|---|---|---|
| 1 | The answer is an array that begins with a 0 and an integer | `malformed` |
| 2 | That integer is the version of the Head | `version` |
| 3 | The answer has the form `here`, and the key in it the form `key` | `bad-content` |
| 4 | The point of the key is on the curve (chapter 1, section 1.4) | `bad-key` |

| Stage | How things stand | It can be admitted |
|---|---|---|
| 0 | The node belongs to no realm | Yes |
| 1 | It was admitted, and tries to get into its network | Yes |
| 2 | The same, but the network is not there | Yes |
| 3 | The same, but the network does not let it in, most likely because of the password, or gives it no address | Yes |
| 4 | It is in its network and has an address there, but the key from its first handshake is not stored yet | Yes |
| 5 | That key is stored | No |
| 6 | It is damaged: something that it has stored is missing, cannot be read, or could not be written once more | No |

After an admission, and after a start at one of the stages 1 to 4, the stage is 1 until a try to get into the network has ended. A node that needs no settings is at 4 at once. If only the session is missing or cannot be read, that is no damage. Another handshake follows then (chapter 2, section 3.9).

**The node must have stored its private key before anybody sees the public one,** on the cable or on the display. Otherwise a loss of power could leave the Head with a credential for a node that is gone.

**After a start the node writes once more what it has stored last,** because only a write that has worked is sure to outlast a loss of power (chapter 2, section 3.6). At stage 0 that is its private key, and it also erases the note of section 5.2 once more. At the stages 1 to 4 it is its admission, and at stage 5 chapters 1 and 2 say what it is. Until that has worked the node is at stage 6 instead. It tries again as in chapter 2, and also at every first question, before it answers.

At stage 6 the node may not find its private key, or not be sure of it. Then the list of keys is empty.

### 3.2 The proof

The question is `[1, head, number]`: the ID of the Head, and 32 random bytes that the Head has drawn for this question. Nobody must be able to foresee them. Otherwise somebody who has the node for a minute could let it sign what the Head will only ask for tomorrow.

The answer is `[1, descriptor, proofs]`. The proof is a signed record as in chapter 1, section 1, of the kind `application/x.nona.joining`. It says exactly this:

| Entry | Key |
|---|---|
| The number | 1 |
| The ID of the node | 2 |
| The hash of its descriptor ([chapter 4](04-descriptor.md), section 5) | 3 |
| The ID of the Head, as in the question | 4 |
| A fresh public key of the node | 5 |

**For every proof the node makes a fresh key pair on the curve P-256,** as for a handshake (chapter 2, section 3.3). Random bytes that are no private key count as a failure (section 3.5). The proof names its public key, an x-coordinate, and the admission will be sealed to that. The private key stays in the memory of the node, together with the SHA-256 digest of the payload that it has signed. **It is good for one admission.** The node wipes both when it is asked for the next proof, when an admission in the right form arrives, whatever comes of it, and when it cannot be admitted any more.

The key from the answer before signs the proof, and no other one. With the fresh key in it no two signatures are the same computation, also if somebody asks the same question again and again (chapter 1, section 1.4). The first check that fails decides:

| # | Check | Refusal |
|---|---|---|
| 1 | The answer has the form `proof` | `malformed` |
| 2 | The proof in it has the form `signed-record` | `malformed` |
| 3 | Its kind is the right one | `kind` |
| 4 | Its payload has the form `joining-content` | `bad-content` |
| 5 | It has the number of the open question | `other-number` |
| 6 | It names this Head | `other-head` |
| 7 | It names the node that has the key from the answer before | `other-node` |
| 8 | It names the descriptor beside it | `other-descriptor` |
| 9 | There is exactly one signature, and it names the algorithm of that key | `signatures` |
| 10 | The signature is right | `not-authentic` |
| 11 | The fresh key belongs to a point on the curve (chapter 2, section 3.3) | `bad-key` |
| 12 | The descriptor passes the checks of chapter 4, section 4 | The names there |

**Only then does the computer show the node to the owner.** Display and screen show the first 16 digits of the ID in groups of four, the display as long as the node can be admitted. **The owner compares them, and must say no if they differ.** Then somebody is in between, or another device has answered, and nothing may be admitted at this cable until that is clear. **No program may skip the comparison, or do it for the owner,** because the computer seals the password to whatever key it was shown. Signature and digits belong together:

- **The signature shows that a device with this private key has agreed to join this Head, with this descriptor and this fresh key, after the number was sent.** It does not show which device that is. Somebody can pass on the question and the answer.
- **The digits show that it is the device in the hand of the owner,** if the right program runs on it (section 5.3). They are 64 bits of the ID. To find another key with the same digits takes about 2^64 tries.

A node signs nothing else with this key. **If a later version does, that record gets another name.** Otherwise somebody could let a node with old firmware sign for the new purpose.

### 3.3 The admission

When the owner has agreed, the Head does what chapter 1, section 3.3, demands of somebody who signs a credential. **It must have stored the node, its credential, its descriptor and the first shared key before the admission goes out.** It writes them with every admission, also if they are there already, because what it has read after a start can be gone later. It notes in its log whom the owner has admitted, and when.

The admission is `[root, head, credential, first key, address, network]`:

| Entry | What it is |
|---|---|
| Root | The root of the realm |
| Head | The credential of the Head |
| Credential | That of the node |
| First key | The profile of the sessions, which is 0 for `nona-0`, the name of the first shared key, and the key (chapter 2, sections 3.1 and 3.2) |
| Address | Where the Head is: its IP address in 4 or 16 bytes, and its UDP port in two, the higher byte first |
| Network | `null`, or for Wi-Fi the number 1, the name of the network and its password. An empty password means an open network |

**The address is that of a single computer, and the node can reach it there.** So the computer never sends the port 0, or an address that stands for no computer or for many, such as 0.0.0.0 or a broadcast address. And to a node that is a device of its own it never sends one that means the same computer, such as 127.0.0.1. The node does not check that. With an address that is of no use to it, it stays at stage 4.

**An admission never crosses the cable readable,** also not in a test. The third question is `[2, sealed]`, and only the node can open what is sealed (section 3.4). The first check that fails decides what the node does:

| # | Check | Refusal | Reason in the answer |
|---|---|---|---|
| 1 | The node is at a stage at which it can be admitted | `needs-reset` | There is no answer |
| 2 | The question has the form `sealed-admission` | `malformed` | There is no answer |
| 3 | The node has the private key of its newest proof. From here on it does not have it any more | `other-proof` | 21 |
| 4 | The one-time key in it belongs to a point on the curve (chapter 2, section 3.3) | `bad-key` | 21 |
| 5 | What is sealed can be opened | `not-authentic` | 21 |
| 6 | It has the form `admission` | `malformed` | 20 |
| 7 | The root passes the checks of chapter 1, section 4.1 | The names there | 20 |
| 8 | The credential of the Head passes those of section 4.2 there, and then that of the node does. No epoch that the node has seen before counts here | The names there | 20 |
| 9 | It is the credential of this node | `other-node` | 20 |
| 10 | There are settings for the network if the node needs them, and otherwise none | `network` | 20 |
| 11 | All of it is stored | `failed` | 12 |

Before row 11 nothing else changes at the node. If the cryptography, which is needed from row 4 on, cannot do its work, the refusal is `failed` as well, and the reason 12.

**The node stores all of it in one step,** in the place of what it got before. After a loss of power there is either the old or all of the new. If that takes several records, the last one says which of them count. A handshake can end while the node checks the rest, so row 1 must still hold when it begins to store.

**Before it stores it forgets every handshake that is under way,** and a result that it could not store yet. Otherwise it could end up with the realm of one Head and the key of another. It may begin its next handshake as after a start (chapter 2, section 3.9).

**When all of it is stored the node answers `[2]`,** and not before. If the storage says that it has failed, the node goes on as after a start, because the new can be there all the same.

**The password must go into no file, no log and no program that is built on the computer.** Only the program at the cable needs it, and not the Head. Neither side says or shows a password or a key again, and both wipe the memory in which an open admission has stood, as far as they can reach it.

### 3.4 The seal

What is sealed has the form of COSE_Encrypt (RFC 9052, section 5.1) for one receiver, with the methods ECDH-ES + HKDF-256 (RFC 9053, section 6.3.1) and AES-CCM-16-64-128. So it needs nothing that the handshake of chapter 2 does not have. The computer

1. takes the fresh public key from the proof that has passed every check, and the SHA-256 digest of the payload of that proof, as it arrived;
2. makes a one-time key pair on the same curve for this admission, and draws a nonce of 13 random bytes;
3. computes the shared secret of the fresh key and the one-time key, which is an x-coordinate, and from it a key of 16 bytes, with HKDF and without a salt. The info is `kdf-context`, which is always the same;
4. encrypts the admission with that key. `enc-structure` is authenticated with it. It contains the digest, which ties the admission to this one proof.

The node comes to the same key with its own private key. **Both wipe their private keys as soon as they have the shared secret, and that secret and everything made from it as soon as the admission is sealed, or the node has tried to open it.** Each of these opens a recording. So after a start the node first clears the places where one of them, or an open admission, can have stood, because a start alone does not.

Of the one-time key the message contains x, and for y always `false`. Both points with this x give the same secret. RFC 9052, section 8.5.4, recommends naming the key of the receiver. The message does not do that, because the node has only one. **Nothing in it chooses a method.** The node takes these and no others.

### 3.5 When the node cannot do it

To the last two questions it can also answer `[1, reason]` and `[2, reason]`. The reason is a number from the table in chapter 0, section 2.2:

| Number | Reason | Which means |
|---|---|---|
| 12 | `failed` | The cryptography or the storage has not done its work. One more try can help |
| 19 | `needs-reset` | The node is at stage 5 or 6, and gives no proof. This reason comes before all others |
| 20 | `bad-admission` | Something in the admission is refused, or it is for another node |
| 21 | `other-proof` | The node cannot open the admission, for example because it was started again or was asked for another proof since |

What does not have the form of a question gets no answer, and neither does an admission at stage 5 or 6.

If the answer to an admission is neither `[2]` nor one with a reason, the computer refuses it as `malformed`.

## 4. One more try

**The node can be admitted again until the key from its first handshake is stored,** also by another Head and for another realm. After that it takes nothing more until it is reset.

**The Head admits the node again as long as it has the first key that the two have shared.** Until the node has shown that it has the next one, the Head cannot know which of the two the node has. So every admission has the same first key, and changes none of the keys that the Head has for this node. **The Head reads and stores these keys in one step, and nothing else changes them in between.** Otherwise it would write back what it has read, and lose the next key, which can be the only one that the node has. The Head notes which of them is the first one, because two keys can have the same name. The first row that fits decides:

| What the Head has of this node | What it does | Refusal |
|---|---|---|
| Its ID among the withdrawn ones | The node has to be reset | `withdrawn` |
| Nothing, or no key | It makes the first key | |
| The first key, by itself or beside the next one | It gives the first key again, and leaves the next one as it is | |
| Only a later key | The node has joined | `joined` |

What can go wrong, and what helps then:

| What has gone wrong | How things stand | What helps |
|---|---|---|
| The password was mistyped | The node is at stage 2 or 3 | One more try with the right one |
| The power has failed on one side, or a line got lost | The node has everything from this try, or what it had before | One more try |
| The last message of the handshake, message 4, got lost (chapter 2, section 3.3) | The Head has the first key and the next one, and the node the first one | The node goes on by itself, and one more try helps as well |
| The node stays at stage 4 | The password was right. The address of the Head is wrong, or something in the network keeps the two apart | Put that right first, and then one more try |
| The node is at stage 5, and the Head has the first key and the next one | Normally both have the next key | Wait two minutes. Normally the node goes on by itself |
| **The node is at stage 5 and not withdrawn, and the Head has only its first key, or none** | The node has joined somebody else, or this Head has lost its keys | Only a reset, see below |
| The node stays at stage 6 | It is damaged | Only a reset |

After an admission the computer goes on asking for the stage and shows it. So the node should stay at the cable until it has joined. At stage 2 or 3 the computer should offer one more try at once, and at stage 4 after two minutes, because a handshake can take that long. If the Head still has the first key when the node has been at stage 5 for two minutes, the computer tells the owner that the node may have joined somebody else.

**The row in bold is certain if the answer is true.** The Head stores the next key before it sends message 4 (chapter 2, section 3.6), and without message 4 no node comes to stage 5. So another Head has admitted the node, or somebody at the cable has given it an admission of their own (section 6), or this Head has lost its keys, for example because it comes from a backup or cannot read them any more. The computer must tell the owner. **It looks up the node whose key stands in this answer, and only after the answer has come.** Otherwise the handshake or another node can come in between, and it would send a good node to the reset. If it can have been somebody at the cable, a reset is not enough: they can have read everything on the node, also the password, and changed its program (section 6). So they have to be gone first. Then the owner writes the program anew (section 5.3), and changes the password if the node was ever admitted here (section 5.1).

**At stage 5 or 6 the answer proves nothing.** Nobody asks for a signature then, and anybody can build a device that shows the key of another node. So the computer speaks of the node with these 16 digits, and not of this device.

## 5. Reset

### 5.1 When

Only a reset helps if a node

- has joined, and is to get another Head, another realm, another network or another password;
- has joined, and both it and its Head have other addresses by now, for example from a new router, and neither can get its old one back;
- has joined, and its Head has lost its key;
- was withdrawn, and is to come back;
- is damaged, and stays so when it is asked again.

**It also has to be reset before it is given away or thrown away.** One that is lost or broken cannot be reset. Then the owner withdraws it and changes the password of the network. Until then whoever has that password can use the network. With WPA2 they can also read what they have recorded there before, and a new password does not change that. After the change every other node in the network has to be reset and admitted once more.

### 5.2 How

**A node is reset by hand and in no other way,** by something that nobody does by accident, such as holding two buttons for five seconds. There is no message for it, neither on the cable nor in a session. Whoever can touch a node can do it.

1. The node stores a note that it is being reset, and starts again, also if the storage says that it has failed. Then nothing else is running that could store a key or a password once more.
2. It erases everything but the note: its private key, the root, the credentials, every shared key, every session with its number, the addresses and the settings of its network, and every copy that its platform has made of them. Then it adds to the note that this is done.
3. It clears its memory.
4. It erases the note.

**Then it makes another key pair, and is another node** (chapter 1, section 2), at stage 0. If the note is there at a start, the node writes it once more and goes on with step 2, or with step 3 if step 2 is done. It does nothing else before the reset is over. **No step begins before the one in front of it has worked.** If the storage says that it has failed, the node goes on as after a start. So neither a loss of power nor a failed write leaves half of the old node behind. The reset is over when the display shows new digits. If there are none after a second reset either, the node counts as broken (section 5.1).

**Erased means that it is not in the storage chip any more,** and not only that nobody asks for it ([open question 43](../docs/open-questions.md#to-find-out)).

**The memory is clear when no key and no password of before is in it any more.** A loss of power after step 2 does that, and a start alone does not. A dip of the supply that only starts the chip again is no loss of power here, because the memory stays. A board that can cut its own supply takes step 3 in this way. **If a node starts because its power is back, and its note says that step 2 is done, step 3 is done too.** A board that cannot cut its supply overwrites all of its memory in which there can have been a key or a password, also that of the borrowed libraries.

### 5.3 What a reset does not do

**It does not tell the Head,** and the Head need not agree to it. Otherwise an owner whose Head is broken would be locked out. So the owner withdraws the old ID there (chapter 1, section 5.1).

**It does not replace the program.** Whoever had the node before can have put another one on it, which only pretends to be reset and shows any digits. So **whoever gets a used node must erase its whole flash and write the program anew before it joins.** They start the loader of the chip by hand for that, because such a program could pretend to be the loader as well. That does not undo what somebody has done to the hardware, such as burning a fuse of the chip.

## 6. Who gets what at the cable

Like every other link, the cable is not trusted ([ADR-0008](../docs/decisions/0008-threats-in-scope.md)).

| Somebody who | gets |
|---|---|
| listens, for example with a recording or as another device at the same USB hub | which node joins which Head, what it offers, and from the size of the admission about how long the password is. **Not the password, and not the first key** |
| can change what goes through | the same, and can keep the two from getting together. But see below the table |
| puts a key of their own in the place of the node's | nothing. The digits are different |
| has a device that shows the key of another node | nothing, unless that node signs for them at this moment. Then see the next row. If that node has joined already, the computer cannot tell the two apart (section 4) |
| exchanges the node for a device of their own that looks the same | everything that the node would have got, also the password, and can send the Head false readings. Nothing shows which program runs on a device |
| gives a node an admission of their own before it has joined | the node. It has nothing with which it could check a root, and takes the one that it gets. The Head never hears from it, and so never says that it has joined. A reset alone is not enough then (section 4) |
| asks a node again and again before it has joined | as many signatures as they like. They are worth nothing at a Head, because that asks for a number that nobody could foresee. But the library of the node must give nothing away by them ([open question 35](../docs/open-questions.md#to-find-out)) |

**A recording stays closed,** because everything that could open it is gone by the time the node has joined (section 3.4). Only somebody who can compute private keys on the curve (section 7), or who could foresee the random numbers of one side ([open question 44](../docs/open-questions.md#to-find-out)), could still open it.

**All of this is about what crosses the cable, and not about what lies on the node.** In the development profile whoever can do more at the cable than listen can read and change everything on the node, then or later, with every key and the password ([ADR-0022](../docs/decisions/0022-node-key-protection.md)). With its private key they can also pose as this node.

## 7. What this does not give

- **Certainty about the program on a node.** The node says itself which firmware it runs and what it offers, and the signature says nothing about that.
- **Another network, another Head or another address of its Head without a reset,** for a node that has joined ([open question 77](../docs/open-questions.md#to-find-out)). The same goes for one whose Head comes from a backup and has lost its key ([open question 40](../docs/open-questions.md#for-the-owner-to-decide)).
- **Help for a node without a display.** Its owner has nothing to compare, so it cannot be admitted yet ([open question 75](../docs/open-questions.md#to-find-out)).
- **Protection from whoever answers in the place of the owner:** a device that poses as a keyboard, or another program in the same account. Such a program can also read the password and the keys of the Head.
- **Protection if somebody can compute private keys on the curve.** They could let a device pose as another node here, and open every recording of the cable, also one from years before. So a realm that is to last needs a second lock on the admission first, one with ML-KEM-768 ([ADR-0049](../docs/decisions/0049-nothing-rests-on-an-elliptic-curve-alone.md), [open question 68](../docs/open-questions.md#to-find-out)).
- **A check of the whole by programs of other people.** They can check the record, the signature and the seal, which follow published standards. The order of the questions is Nona's own.

## 8. Test vectors

[vectors/05-joining.txt](vectors/05-joining.txt): lines, whole and broken; the messages of both sides, good ones and hostile ones; how an admission is sealed and opened; and stories of a node and its Head, with a mistyped password, a second admission, losses of power and a reset.
