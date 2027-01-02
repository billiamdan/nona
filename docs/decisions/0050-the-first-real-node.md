# ADR-0050: The first real node signs to join, and a real key comes last

**Status:** Accepted (the seven points under "The owner's decisions"), Proposed (the rest) · **Date:** 2026-12-29 · **Decided by:** the owner, in two question dialogs of 29 December 2026; the rest is proposed by the assistant and awaits the owner's review

> **Note, 2 January 2027.** [Chapter 5](../../spec/05-joining.md) says how a node joins and how it is reset, and [ADR-0051](0051-how-a-node-joins.md) why in this way. Open questions 55 and 59 have their answers. **The cable is not trusted after all.** The owner has decided that the password and the first shared key are hidden on it, so the first point under "Consequences" does not hold for a node that joins by chapter 5. Until step 8 of Phase 1 the stick joins in the simple way of [ADR-0047](0047-the-simulated-node-joins-through-a-pipe.md). There the password still crosses the cable readable, and nobody may record it.

Phase 1 makes the M5Stack StickS3 the first real node. Before it began, the assistant looked into four areas and made a plan: how a node joins, the board and its software, what changes at the Head, and what has to be true before a real key lies on a device. The owner has decided the seven points below. This record amends [ADR-0021](0021-onboarding.md) and [ADR-0042](0042-errors-and-the-version.md), proposes an exception to [ADR-0008](0008-threats-in-scope.md), and answers open question 2. The notes behind it are not in the repository. What a step rests on comes with that step. Here a node is the device that joins, and the Head is the program on the computer that commands it. In a handshake the two agree on a fresh key. The other words are explained in the [architecture](../architecture.md#2-vocabulary).

## Context

- **The rules speak of a "real" node and a "real" key, and never said what that is.** The quality bar has to be passed before "the first real node relies on this code" ([ADR-0026](0026-own-protocol-libraries.md)), and some open questions are due before "a real key on a real device".
- **Nobody had decided how a node proves its private key when it joins.** Chapter 1, section 3.3, wants the Head to be certain of it before it signs a credential. [ADR-0021](0021-onboarding.md) has no step for that.
- **[ADR-0027](0027-post-quantum-sessions.md) dropped the handshake in which both sides show static keys** (EDHOC method 3), because no standard leads from it to ML-KEM. So that way is not open for joining either.
- **In the development profile whoever can connect a cable to a node can read and change its whole flash,** with all keys in it ([ADR-0022](0022-node-key-protection.md)).
- **The stick fell silent once,** and nobody knew why when this plan was made ([open question 65](../open-questions.md#to-find-out)).

## The owner's decisions

1. **The StickS3 is there for trials.** The programs of the project may replace what is on it as often as needed in Phase 1. Nothing that cannot be undone is ever written to it, so no fuse of the chip is burned (a setting that can be made only once). **Until the conditions below are true, every key and every password is erased from it the same day,** and its realm is thrown away. In the first trials the stick may join in the simple way of [ADR-0047](0047-the-simulated-node-joins-through-a-pipe.md), in which nobody checks that it has the private key of its name.
2. **A node signs to join.** The Head sends a number that it has never used before, and the node signs it. So the Head knows that the node has the private key of its name.
3. **A reset by hand is enough when a node changes its owner or is thrown away.** After that it is another node without any rights, and its old name is withdrawn at the Head. The old Head need not release it.
4. **The compiler for the chip may be used in CI,** in one fixed version, checked by its checksum. With it CI checks the size and the stack of Nona's own C code against limits, and that this code allocates nothing.
5. **The trials run in the owner's home network.** The password of that network stays valid, so only its copy on the stick is erased the same day. In the exit demo a second computer opens a network of its own and plays the attacker: it records everything, searches the recording, and sends everything again.
6. **Motion sensor and infrared follow right after the exit demo,** still in Phase 1.
7. **Version 1 of the protocol promises as little as possible.** The number of a version never stands for two different things, and a Head speaks only the newest version. If the numbers of a node and its Head differ, `nona` shows both, and the node gets the new firmware over the cable. More can be promised with the first realm that is to last.

## What follows from that, proposed

**A real key is one that need not be erased the same day, and a real node is a device that has such a key.** The realm of the exit demo has the first real keys. It is thrown away later all the same, at the latest in Phase 2: as soon as ML-DSA-65 is there, every node refuses a root with a single key ([ADR-0049](0049-nothing-rests-on-an-elliptic-curve-alone.md), point 4). [ADR-0028](0028-two-signatures-on-long-lived-records.md) and [ADR-0037](0037-how-nona-uses-credentials.md) mean something else by a real root key: that of a realm that is to last. Phase 1 has no such realm.

**How a node joins.** The number that the Head sends is random, so nobody can have it signed in advance. The node signs it together with its own name, the digest of what it offers, and the name of the Head that has asked. So the signature is of no use at another Head. It shows that a device has the key, and not that this is the device in the owner's hand. For that the owner compares the first 16 digits of the node's name on the display of the stick and on the screen, and says no if they differ. The program on the stick draws these digits, so this helps only if it is the right program.

**One more try has to help every time.** Until the node has stored its first handshake with the Head, it can be admitted again and again, so a mistyped password costs only one more try. Today both say no earlier ([ADR-0047](0047-the-simulated-node-joins-through-a-pipe.md), point 4): the node as soon as it has stored one admission, and the Head as soon as it has accepted message 3 of the first handshake, which the node may not have stored yet. Chapter 5 has to change that, and to make sure that the two still end up with the same key. After that handshake the node has to be reset before it can be admitted again.

**The owner types the password of the home network.** Nona must write it to no file, no log and no finished program on the computer, and the assistant must never see it. It crosses the same cable as everything that the stick says, so nobody may record that cable meanwhile. On the stick it lies in the flash, and the whole flash is erased the same day. Trials that copy the flash use a password that was made up for the test.

**The order.** The stick obeys early, and the rules for joining are built beside that. Near the end the stick joins by these rules. The steps are in the [roadmap](../roadmap.md#phase-1-the-first-real-node).

**Before the first real key lies on the stick,** these things have to be true:

- The stick starts reliably, or starts again by itself if it falls silent ([open question 65](../open-questions.md#to-find-out)).
- It joins by the rules of chapter 5, and the simple way of [ADR-0047](0047-the-simulated-node-joins-through-a-pipe.md) is gone on both sides.
- Every row of the [quality bar](../quality-bar.md) but the review from outside is passed for all of Nona's protocol code. For the ceremony the rows about published vectors and about implementations by other people can say little, because nobody else has one like it.
- All test vectors that the C side reads pass on the chip itself, those of version 1. So far only one story of them has run there ([quality bar](../quality-bar.md#what-this-does-not-show)).
- CI plays the whole exit demo without a stick.
- The Head listens only at the address that the owner has stated. The stick obeys nobody but its Head, and never tries to reach the internet.
- The random numbers of the stick come from a good source, also right after a start ([open question 44](../open-questions.md#to-find-out)).
- The storage loses nothing when the power fails, and a reset leaves no old key and no password in the flash ([open question 43](../open-questions.md#to-find-out)).
- The finished program was checked, and it has no key from the test vectors. That nothing in it writes to a fuse is checked for every program before it goes on the stick, from the first trial on.
- The whole flash was erased before, and the program on the stick is the one that was checked.
- The number of the protocol is 1, and chapter 0 says what it promises.
- The owner has decided about the exception to [ADR-0008](0008-threats-in-scope.md) (see the consequences).

A page in the repository will say for each of them how it was shown. The list can still grow.

**The exit demo does not wait for two open questions** ([35 and 64](../open-questions.md#to-find-out)), about whether the time of a calculation on the chip can give a key away. Mbed TLS 4.1.1, the library on the chip, lacks corrections against that in AES and in P-256, which version 4.1.2 has, and no release of ESP-IDF has that version yet. To join, a node signs on P-256 with a key that lasts. And it is open how the port makes sure that AES takes the same time for every key. The realm of the demo is thrown away, and the guide will say that both questions are open. They have to be answered before a realm that is to last.

## Alternatives considered

| Option | Why not |
|---|---|
| First an encrypted conversation over the cable, and the node signs a value from it | Nobody can listen on the cable then. But whoever does more there than listen can read and change the whole flash anyway, and it is one large step more. It can be added later. The node still signs then, only something else |
| The handshake with signatures (EDHOC method 0) | Programs by other people could check it as a whole. But it is a second method of the handshake, under the whole quality bar. The signature chosen here is a first piece of it |
| The node proves nothing in Phase 1, because its realm is thrown away | It breaks chapter 1 with the first real node, and the ceremony would be built twice |
| Only published test keys until all conditions are true | Stricter, and possible. But a key that is gone the same day protects nothing for long either, and the trials are closer to real use |
| The old Head has to release a node before somebody else can admit it | A thief could not use a stolen node as a new one. But an owner whose Head is broken would be locked out |
| Motion sensor and infrared before the demo | They lower no risk, and the demo does not need them |
| A Head speaks every version from 1 on | Phase 2 changes the formats again. Each change would cost code for old versions that nobody needs |

## Consequences

- **The cable is trusted while a node joins.** That is an exception to [ADR-0008](0008-threats-in-scope.md), by which no link is trusted, and it is proposed.
  - The first shared key and the password of the Wi-Fi cross the cable readable, and somebody in the middle of it who passes everything on is not noticed. A hub, a dock or a program on the computer is enough for that.
  - With both, somebody can stand between the node and its Head from the first handshake on, read everything and give orders. Nobody notices as long as they are there at every later handshake as well ([ADR-0049](0049-nothing-rests-on-an-elliptic-curve-alone.md), consequences).
  - A blank node has nothing with which it could check a root, and takes the one that it gets. So somebody in the middle can keep the node for themselves.
  - It is acceptable only as long as the same cable can read and change the whole flash. It has to be looked at again with the hardened profile, and before a node joins over a radio.
- **For whoever gets a used node a reset is not enough,** because it does not replace the program. Whoever had the node before can have put another one on it over the cable, and that one can pretend the reset. So the new owner erases the whole flash and writes the program anew before the node joins. Point 3 is about whoever gives the node away.
- **The signature at joining rests on P-256 alone.** Whoever can compute private keys on this curve can let a device pose as another node there. For a realm that is thrown away, the proposal is to live with that. Before one that is to last it has to be looked at again ([ADR-0049](0049-nothing-rests-on-an-elliptic-curve-alone.md), point 1).
- **No program by other people can check the ceremony as a whole,** only the form of its records and the signature. The review from outside has to look at it.
- **Whoever has the stick in hand can read the password of the network that it is in.** The [threat model](../threat-model.md) recommends a separate network for nodes, and the trials depart from that. The guide to the exit demo will warn of it.
- **A node that is lost or broken cannot be reset by hand.** Then its name is withdrawn, and the password of the Wi-Fi is changed.
- **The radio code of the chip comes ready-made from its maker,** and it runs in the same memory as the keys. No step of this phase can check it.
- **The demo does not show everything that an attacker in the network can do.** One who owns the network can hold back a command for a light and let it through later ([open question 32](../open-questions.md#to-find-out)). The guide will say what was not shown.
- A new version means that every node goes to the cable once. With one stick that is nothing.
- **Chapters 0 to 5 of the specification change with the work, and not yet.**
  - Chapter 5 will be new. [ADR-0021](0021-onboarding.md) wanted the same messages for a cable, a radio and a tap. But the first shared key crosses the cable readable, and over the other two it must not. So chapter 5 says what holds for the cable only.
  - Chapter 0 (section 3) and [ADR-0042](0042-errors-and-the-version.md) say that a Head speaks the version of its node, and should know every version that one of them has. By point 7 it knows only the newest.
  - Chapter 1 says that a key serves one purpose (section 1.4), that nobody but the two knows a shared key from the cable (section 6, and chapter 2, section 3.2), and that nothing uses the private key of a node to prove who it is (section 7).
  - Chapters 1 and 2 send a node that is admitted already to the cable for a new shared key. In Phase 1 it is reset before that ([open question 59](../open-questions.md#to-find-out)).
  - Chapter 4 has the number of the version in its CDDL, and every chapter that is written has it in its status line. It is 0 today.

## Revisit when

A node joins without a cable. Somebody turns on the hardened profile. The review from outside finds a fault in the ceremony. Or the first realm that is to last is near, which needs more promises than these.
