# ADR-0051: A node joins with three questions, and one more try always helps

**Status:** Accepted (that the node signs a fresh number, that a reset by hand is enough, and that the password of the Wi-Fi and the first shared key are hidden on the cable), Proposed (the rest) · **Date:** 2027-01-02 · **Decided by:** the owner of this project decided the first two points on 29 December 2026 ([ADR-0050](0050-the-first-real-node.md), points 2 and 3), and the third one on 2 January 2027 ("Hide both now"); the rest is proposed by the assistant and awaits the owner's review

[ADR-0050](0050-the-first-real-node.md) says what has to come out when a node joins over the USB cable. This record says how, and why in this way. The rules themselves are in [chapter 5 of the specification](../../spec/05-joining.md). It amends [ADR-0021](0021-onboarding.md) and answers open questions 55 and 59, and what question 74 asks about the specification.

## Context

- **Both programs of today say no too early.** The node takes nothing more as soon as it has stored one admission. So a mistyped password would cost a reset, a withdrawn ID and a new node. The Head refuses as soon as it has accepted message 3 of the first handshake, which the node may not have stored yet.
- **The cable loses lines, and the connection ends at any moment.** The [trial of the StickS3](../../research_notes/Starts%20of%20the%20StickS3/trial.md#the-port) has shown how. What does not fit into the buffer of the driver is gone without an error, together with the end of the line, and then the next line is lost as well. A port can vanish while the node goes on. A boot loader writes to the same port. Some systems send back what they hear.
- **A restart does not clear the memory.** In the trial every bit that was looked at was still there after each of the 2,100 restarts that did not cut the supply.
- **Published ways to ask for a credential fit in part.** In a request by PKCS #10 (RFC 2986, sections 3 and 4) the device signs its name and its key, so that nobody can ask for a credential for somebody else's key. But nothing in it is fresh, and it does not name who is asked. In FIPS 196, which NIST withdrew in 2015, the device signs a random number of whoever checks, and can add the name of that one (section 3.2, based on ISO/IEC 9798-3). The first is made for X.509 certificates, which Nona does not use ([ADR-0017](0017-credentials-and-revocation.md)), and the second does not say what is asked for. So the ideas can be taken over, and not the formats.
- **The cable gives away more than it seems to.** A hub for USB 2 sends whatever comes from the computer to every device that is plugged into it, also if nothing is wrong with it ([Angel and others](https://arxiv.org/abs/1506.01449), section 3.3, and [Su and others](https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/su), section 2). A log or another program on the computer can see it as well. Whoever gets the password can use the Wi-Fi until somebody changes it, and with WPA2 they can also read what they have recorded there before. And whoever gets the first shared key and is quick enough can stand between the node and its Head for good. They read everything, give orders and send false readings, and nobody notices while they are there at every handshake. After that it only looks like a broken node. [ADR-0050](0050-the-first-real-node.md) had proposed to trust the cable all the same, for the trials.

## Decision

1. **The computer asks three questions, and the node only answers:** who is there, the proof, and the admission. The node needs no clock for that, and writes only when somebody has just asked.
2. **Between two questions the node remembers only its newest proof:** the fresh private key that belongs to it, and the digest of what was signed (points 5 and 6), both in its memory only. If the power fails in between, they are gone. Then the node says so, and the computer begins again with the first question by itself. So whatever goes wrong leads back to there.
3. **Every message is a line of text** with a mark, the message in hexadecimal, and the first four bytes of its SHA-256 digest. People can read along with any terminal, and both sides have everything that it takes already. The mark says which side is speaking, so nobody answers a line that only came back.
4. **The node signs the number, its own ID, the hash of its descriptor, the ID of the Head and a fresh public key,** in a signed record of a kind of its own. That is the answer to open question 55. The reader has the key from the answer before, and the record names only the ID that follows from it ([chapter 1](../../spec/01-credentials.md), section 1.3). Without its ID there, somebody could show another key to which the same signature belongs. Such a key can be computed (SEC 1, section 4.1.6), and only the digits would tell. The fresh key is also what makes every signature another computation. Chapter 1 recommends random bytes for that, and the library of a node has no place for them.
5. **The computer seals the admission to this fresh key, all of it and always.** That is how the password and the first shared key are hidden, as the owner of this project has decided. Only the node can open it, and only once. Everything that it takes is there already: the key exchange, the derivation and the cipher of the handshake. The form is COSE_Encrypt, a published one, so programs by other people can check it. An admission that is not sealed is no message at all, also not in a test and not for the simulated node.
6. **The seal covers what the node has signed.** The digest of that is authenticated together with the admission. So it opens only if both sides mean the same number, node, descriptor and Head. Nobody has found an attack that needs this. It is a second net: should a node ever make the same fresh key twice, an admission for another question still does not fit.
7. **The owner of the node compares the first 16 digits of its ID,** and no program may skip that. The signature shows that somebody has the key. Only the digits show who. The password rests on that as well, because the computer seals it to whatever key it was shown. A test plays the owner: it compares the digits of the simulated node with those of `nona`.
8. **Both sides say no for the same reason, and only then.** The node says it when the key from its first handshake is stored, and the Head when it knows that, because then it erases the first key. Until then the Head gives the same first key every time and leaves the next one as it is.
9. **What a node believes and what its storage holds must not differ.** So it forgets every handshake, and then stores an admission in one step. If the storage says that it has failed, it goes on as after a start. And after a start it writes once more what it has stored last, before it relies on it. Three other instances of the assistant read the first draft, and two of them found four gaps in the order of events. All of these had this one cause.
10. **The computer tells the owner when a node has joined somebody else.** A blank node takes every admission, because it has nothing with which it could check a root. So another Head can have admitted it, or somebody at the cable. A Head always stores the next key before the node can. So if the node says that it has joined and the Head has only the first key, one of these two has happened, or the Head has lost its keys, for example because it comes from a backup. Only a reset helps then, and if it can have been somebody at the cable, not even that is enough (chapter 5, section 4). If the Head has the next key as well, the computer cannot be sure, and says after two minutes that it may be so. Somebody in between can change what the node says, and hide it. But the Head never reports such a node as joined. Another instance of the assistant, which read the finished chapter, found that nobody told the owner.
11. **A node that has joined takes nothing more at the cable. It has to be reset first.** That is the answer to open question 59 for Phase 1. How it gets another network or another Head without a reset is [open question 77](../open-questions.md#to-find-out) now.
12. **A reset ends with a clear memory,** and a note that says how far it has come makes sure that it comes to its end. A board that can cut its own supply clears it that way. Any other one overwrites it. That answers what open question 74 asks about the specification.
13. **The seal rests on P-256 alone.** It also needs good random numbers on both sides ([open question 44](../open-questions.md#to-find-out)). Whoever can compute private keys on the curve can open a recording of the cable, also one from years before. A realm of the trials is thrown away before that, and its keys with it. The password of the home network is not. It stays good until somebody changes it. A realm that is to last needs a second lock first, with ML-KEM-768 ([ADR-0049](0049-nothing-rests-on-an-elliptic-curve-alone.md), [open question 68](../open-questions.md#to-find-out)).
14. **There is room for a second key of a node** ([ADR-0049](0049-nothing-rests-on-an-elliptic-curve-alone.md), point 9): keys and proofs are lists, and have one entry in this version. Its proof need not be a signature. For a key that cannot sign, such as one for ML-KEM, there is a published way: whoever checks sends something that only this key can open, and the device shows that it has opened it (RFC 4211, section 4.2).

**Each rule is needed.** [joining.rs](../../crates/nona-credential/tests/joining.rs) is a model of a node, two Heads and a stranger. It tries every order of events within small bounds: lines that arrive late, twice or not at all, a loss of power at any moment, a start without one, a mistyped password, another admission, handshakes in the network, a withdrawal and a reset. A write can be interrupted or fail, and what it has brought can be there all the same, until the power fails the next time. The stranger listens at the cable, changes questions and proofs, gives the node an admission of their own, and uses every key that they can read. With all rules nothing goes wrong there, in 1,402,109 worlds in CI and in 42,369,203 by hand. The model takes for granted that the cryptography holds. In it nobody changes what the node answers to the first question, the computer never begins again by itself, and no Head loses its keys or fails during a handshake. If one of the rules is left out, this happens:

| Without this rule | What goes wrong |
|---|---|
| Nobody can foresee the number | A node signs in advance, and is admitted when it is not there |
| The node has to sign | A device shows the key of another node, and gets a credential for it |
| It has to sign the number of the open question | An answer from before is still good |
| The record names the Head | Another Head asks with the same number, and the signature is good here |
| The record names the descriptor | The Head stores a descriptor that the node does not have |
| It names the fresh key | A stranger puts a key of their own there, and reads the admission |
| The owner compares the digits | The device of a stranger is admitted in the place of the node |
| The admission is sealed | A stranger reads the first key and joins in the place of the node, or poses as its Head |
| The node stores its private key before it shows the public one | The Head has a credential for a node that is gone |
| After a start the node writes once more what it has stored last | The same. Its note or its admission can be gone as well |
| The Head stores everything before the admission goes out | There is a credential that no registry knows |
| It does that also if it has found everything in its storage | The same, when the power fails the next time |
| The Head gives the same first key every time | The node has the key of the first try, and the Head that of the second one |
| It leaves the next key as it is | The node has just stored the next key, and the Head throws it away |
| It reads the keys of a node and stores them in one step | The same, if it accepts message 3 in between |
| It refuses when the first key is gone | It makes a new one, and throws away the only key that the node has |
| It does not refuse sooner | Message 4 gets lost, and one more try does not help |
| The computer tells the owner if the node has joined and the Head has only the first key | The owner waits for a node that has joined somebody else |
| For that it looks at the keys of the Head last | The handshake comes in between, and the owner resets a node that is at home |
| The node takes another admission until the key from its first handshake is stored | The password is mistyped, and one more try does not help |
| It takes none after that | A late line brings back the first key, which the Head has erased |
| That also holds if there is no session beside this key | The same, if the power fails between the two |
| The stage still has to be right when the node stores the admission | The same, if a handshake ends during the checks |
| It stores an admission in one step | The power fails in between, and it has the key of one Head and the realm of another |
| Before that it forgets every handshake | The same, when the last message of one arrives |
| It goes by its storage if that says that it has failed | The same. The new admission was there, and the node went on with the old one. And after a reset something of the old node is left |
| The node notes that it is being reset | The power fails, and half of the old node is left |
| It starts again before it erases | Something else that still runs, such as the library of the radio, stores its copy of the password once more |
| It does that also if the storage says that the note has failed | The same. The note was there all the same |
| The reset erases the key pair | The node comes back under its old ID, which is withdrawn |
| The reset clears the memory | Keys of before are still in it |
| It leaves that out only after a loss of power | The same, if the node starts again in the middle and its power stays on |
| And only if the node has noted before that everything is erased | The same, if the power fails in the middle. At the next start the storage reads what is left |

**Two rules are not in this table:** that only the newest fresh key counts, and that it is good for one admission. The order of events needs neither, and the model finds nothing without them. They are there so that the private key is gone as soon as possible. Then a recording stays closed, also for somebody who gets at the memory of the node later. And there has to be a place for one such key only.

## Alternatives considered

| Option | Why not |
|---|---|
| Trust the cable for the trials, or give the nodes a Wi-Fi of their own | Less work now, and the owner of this project had the choice. But then two rules for people would have to protect the password: nothing between the node and the computer, and no recording |
| An encrypted conversation over the cable first, by a handshake | More messages and more code for the same result. And the draft for shared keys rests on a key that nobody else knows |
| In the first handshake the node also signs something from the session | The Head would notice if somebody had joined in the place of the node. But it costs as much, changes chapters 2 and 3, and the password stays readable |
| HPKE (RFC 9180) for the seal | It does not have the cipher of chapter 2, so every node would need another one. To be looked at again when ML-KEM comes |
| The nonce and the one-time key in the protected headers of the seal | They would be authenticated there. But the published examples have them in the other ones, and neither of the two libraries that check the seal opens one like that (tried on 2 January 2027) |
| A last look: before the owner hears that the node has joined, the computer asks it for a proof once more | That was needed as long as others could read the first key. With the seal the model finds nothing without it |
| The Head refuses a fresh key that it has seen in the proof before | The model finds nothing without it |
| The node takes only an admission of the Head for which it has signed | It would keep nobody out. Somebody in between can ask the node in their own name first |
| An admission of a fixed size | Its size shows about how long the password is. That is of little use to anybody, and every admission would be longer |
| The Head signs its question | A blank node has nothing with which it could check that |
| The node begins, and says who it is every second | It would need a clock, and would write where nobody reads |
| Frames of bytes and CoAP on the cable, as later on other links | They come with the link contract in Phase 3. Nobody can read along with them, and today both sides read lines |
| A CRC as the check | One more method on both sides. SHA-256 is there |
| Another first key for every admission | Cleaner at first sight. But then a lost line parts the two |
| One record for the realm and the newest key | A failed write could then do no harm. But every handshake would write up to 3 KB in place of a small record |
| 8 digits | 4 billion tries find another key with the same ones, and a computer makes these in a few hours |
| All 64 digits | Nobody compares them |
| A button on the node to agree | The cable and the digits say as much. The buttons are for the reset |
| A node that was admitted takes no other Head | The owner begins again with a new realm, and the node would have to be reset although it has never spoken with anybody |
| A node that has joined takes other settings from its own Head over the cable | With one stick a reset does the same. It needs a proof by the Head, and has to be there before a realm that is to last (open question 77) |

## Consequences

- **These places of today's programs have to change** when they follow the chapter, in steps 6 to 8 of [Phase 1](../roadmap.md#phase-1-the-first-real-node):
  - The Head has to refuse when the first key is gone, and not after message 3. It must not go by the names of the keys for that. They have two bytes, so one time in 65,536 the next key has the name of the first one.
  - The node stores the key and the realm in two records today. That is not enough if it goes from one Head to another before its first handshake.
  - It takes an admission only before it is started, and a node that is in order takes none. So it has never had to end a handshake for one.
  - Neither side can seal or open an admission. What it takes is there on both sides, and no new library comes for it.
  - If its storage takes nothing, it does not start at all. At the cable it has to say so, as stage 6.
  - `nona admit --yes` must not skip the digits, and the demo test uses it today.
- **Until they follow it, the password crosses the cable readable.** In step 4 the stick still joins in the simple way of [ADR-0047](0047-the-simulated-node-joins-through-a-pipe.md). So the rule of [ADR-0050](0050-the-first-real-node.md) that nobody may record the cable holds until step 8.
- **For COSE the fresh key is one that the receiver keeps,** because it has no variant with new keys on both sides. RFC 9053, section 6.3.1, expects that such keys are used as static ones on both sides, or their shared secret directly. ECDH-ES fits all the same: it asks only that the key of the sender is new each time, and that one is. That each key is used once is a rule of chapter 5, and the review from outside should look at it.
- **The seal makes an admission 86 bytes longer,** and a node computes two products on the curve more. A usual admission needs about 1,700 of the 9,000 characters of a line, and the longest one that is allowed 6,674. With a second lock and a second signature it will have more than 11 KB. Then the limit of a line changes, and that of a sealed text.
- **The library of a node has to sign by RFC 6979.** What is random stands in the record here, and not among the additional data of section 3.6 there.
- **Three reasons are new** in the table of [chapter 0](../../spec/00-conventions.md): `needs-reset`, `bad-admission` and `other-proof`.
- **A node without a display** has nowhere to show its digits ([open question 75](../open-questions.md#to-find-out)).
- **The kind of the record is not registered,** like that of a credential ([ADR-0037](0037-how-nona-uses-credentials.md)). It gets another name together with that one.
- **Nobody else has such a ceremony,** so the quality bar can say little about the order of the questions. The model and the [test vectors](../../spec/vectors/05-joining.txt) stand for it until somebody from outside has looked at it. The seal is another matter: two COSE libraries of other people open every sealed admission of the vectors ([quality bar](../quality-bar.md#the-programs-behind-the-vectors)).
- The simple way of [ADR-0047](0047-the-simulated-node-joins-through-a-pipe.md) stays until both programs follow the chapter.

## Revisit when

A node joins without a cable. Somebody turns on the hardened profile. The review from outside finds a fault. Or the first realm that is to last is near: then the admission needs its second lock, and a node its second key, both in Phase 2.

Evidence: [trial of the StickS3](../../research_notes/Starts%20of%20the%20StickS3/trial.md); RFC 2986, RFC 4211 (section 4), RFC 6979, RFC 9052, RFC 9053; SEC 1, version 2.0; [FIPS 196](https://csrc.nist.gov/pubs/fips/196/final); Angel and others, [Defending against malicious peripherals with Cinch](https://arxiv.org/abs/1506.01449), 2016; Su and others, [USB Snooping Made Easy](https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/su), 2017; [joining.rs](../../crates/nona-credential/tests/joining.rs).
