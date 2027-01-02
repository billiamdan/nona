# ADR-0049: Nothing that is to last rests on an elliptic curve alone

**Status:** Accepted (that Phases 0 and 1 stay as planned; that both additions come before the rest of Phase 2 and before a realm that is to last; that nothing rests on P-256 alone any more, while it stays as the second lock; and that the owner looks once more at what a root signs with), Proposed (the rest, also which of the two comes first, and their demo) · **Date:** 2026-12-27 · **Decided by:** the owner, on a proposal by the assistant ("First in Phase 2", "Keep it as second lock"); the rest is proposed by the assistant and awaits the owner's review

> **Note, 29 December 2026.** [ADR-0050](0050-the-first-real-node.md) proposes that two more things have to be true before the first realm that is to last: open questions [35 and 64](../open-questions.md#to-find-out) have their answers, and the signature at joining, which rests on P-256 alone, has been looked at again.

> **Note, 2 January 2027.** Nona uses P-256 in one more place now. What a node gets when it joins is sealed with it alone ([ADR-0051](0051-how-a-node-joins.md), point 13). Whoever has recorded the cable and can compute private keys gets the first shared key and the password of the Wi-Fi. So ADR-0051 proposes that two more things have to be true before the first realm that is to last: the admission has a second lock, with ML-KEM-768, and a node has its second key (point 9).

The owner had already decided on the two additions that this record is about. The handshake `nona-1` agrees on keys with ML-KEM-768 as well ([ADR-0027](0027-post-quantum-sessions.md)). And ML-DSA-65 gives the most important records a second signature ([ADR-0028](0028-two-signatures-on-long-lived-records.md)). Both are new methods that contain no curve. This record brings them forward, and says what has to be true before a realm may last. It amends ADR-0027 and ADR-0028.

## Context

In December 2026 several agencies, two AI companies, browser makers and cryptographers warned about cryptography that is in wide use. The [notes of 27 December](../../research_notes/Elliptic%20curves%20in%20December%202026/elliptic_curves.md) keep apart what is known, concluded and rumoured. In short:

- **Nobody has shown in public that a private key on P-256 can be computed.** Nobody has said officially which method is weaker than was thought. The signs point to elliptic curves, and to those of 256 bits most of all.
- **The advice is to move to post-quantum methods soon.** The project whose P-256 the Head uses advises against it for anything new.
- **A larger curve is only a stopgap.** Germany and France ask for at least 384 bits where the new methods take longer. But Germany's BSI warns that curves of 384 bits, too, could fall below the level that it asks for, if the new results are confirmed and improved.

Nona uses P-256 in two places, and they are not in the same position:

| | If P-256 falls | Can it be repaired later? |
|---|---|---|
| **Sessions** (`nona-0`) | They stay secret, because they rest on the shared key as well. But somebody can have a copy of one shared key, from an old backup of a Head or from a node that was opened and put back. If they have recorded every handshake since, they can read what follows, and give orders in the name of the Head. As long as they only read, nobody notices | Yes, with new firmware and a new setting. What was recorded until then stays open |
| **Signatures** of the root and of the Heads | Whoever computes the root key owns the realm | **No.** By the rules so far a realm can never get another root key ([ADR-0037](0037-how-nona-uses-credentials.md)). Every node would have to be admitted anew, with the cable |

No node has a key that matters yet. So this is the cheapest moment to put the work in the right order.

## Decision

1. **The rule.** In a realm that is to last, somebody who can compute every private key on a curve can still read nothing, order nothing, and forge nothing that a node or a Head accepts. And if they once had a copy of a shared key, it is worth nothing to them after a handshake with `nona-1` to which they could only listen (a lease or a rule table that they have given the node before that is another matter, see the consequences). The shared key and the second signature are there for the first sentence, and `nona-1` for the second one. **A test shows both:** its attacker gets the private key to every public key on P-256, and for the second sentence also a copy of a shared key, and listens. Whatever is still to come keeps this rule as well: the handshake with credentials, rules between two nodes, and onboarding without a cable.
2. **Phases 0 and 1 stay as planned,** with `nona-0`, and in a realm that is thrown away. Nothing that exists has to be changed for them. And only `nona-0` can meet the [quality bar](../quality-bar.md) that the owner has set for the first real node, because two programs by other people speak it.
3. **Phase 2 begins with both additions,** before its other work: first `nona-1` over UDP, then ML-DSA-65 on both sides with the second root key. In this order, because a handshake can be corrected later and a root key cannot. So the new libraries are learned on the part that can be repaired. The two have a demo of their own: that of Phase 1 once more, with both additions, and with the test of point 1.
4. **Only after that, and when the list below is done, there is a realm that is to last.** As soon as ML-DSA-65 is there, every reader, so a node, a Head and a Client, refuses a root that does not have one key for P-256 and one for ML-DSA-65, in this order. The same goes for the keys with which a Head signs records. So no realm of Phase 1 lives on by accident. Its nodes get this firmware over the cable and are admitted anew. A realm that is made for trials in Phase 2 would pass, so it is thrown away as well.
5. **In such a realm `nona-1` is the only profile, except where it would take too long.** On Wi-Fi, on Ethernet, with the long frames of ESP-NOW and between two Heads in one network its messages fit into one piece. For the wired buses and the short frames of ESP-NOW they have to be split. That comes in Phase 3, and then the same goes there. For ESP-NOW this is other than ADR-0027 says. Paths between two sites are [open question 68](../open-questions.md#to-find-out).
6. **Where it would take too long, as on LoRa, `nona-0` stays for coming back.** New is that the first handshake of such a node is one with `nona-1`, over the cable at which it is admitted. After that a copy of its first shared key is worth nothing. It repeats `nona-1` now and then, as ADR-0027 says. If that does not get through for long, the Head tells the owner, because somebody may be disturbing it on purpose.
7. **One signature is enough only for a lease and a rule table,** as today, and only if they come under a session with the Head that has signed them, or over the cable together with the root. Whoever brings a node its root could make everything else as well. A node that has its root already takes them only under a session. Whatever somebody else can pass on carries the signatures of all keys of its signer: credentials, manifests of updates, grants, the transfer of a node to another Head, and the entries of the event log. That a record soon ends is no reason for a single signature any more. So every Head gets a second key for records together with the root, and so does whoever else signs updates.
8. **P-256 stays as the older half of each pair, and no larger curve is built.** For the root this is looked at once more, see below.
9. **The names of nodes and realms stay as they are.** Two keys never give the same name, also if somebody can compute the private one. So a second key of a node can stand beside the first one, and the first one gives the name. The credential gets a place for it when its form changes for ML-DSA-65 anyway. That place takes a key for ML-KEM as well as one for signatures, because [open question 31](../open-questions.md#to-find-out) can hardly be answered by then.

**Why P-256 can stay (point 8).** In a session with `nona-1` it is one of three locks. It matters only if somebody has a copy of the shared key and ML-KEM-768 has failed as well. With `nona-0` on slow links it is one of two. There it matters as soon as somebody has such a copy, until the next handshake with `nona-1`. BSI says that the pair of P-256 and ML-KEM-768 can be used in TLS from now on. A draft defines it to the last byte, with examples, but is not final yet. And both sides of Nona have P-256 already, tested and measured. **Not everybody agrees.** Some cryptographers advise a larger curve beside ML-KEM. And for France's ANSSI the pair does not fully meet its advice, and is accepted for a time of transition. What speaks for P-256 here is the shared key, which stands beside both in every session.

**The root is another matter.** It has no shared key beneath it. If the curve falls, it rests on ML-DSA-65 alone, and it cannot be changed later. So before the second root key is built, the owner decides once more what a root signs with, and how a realm could get another one ([open question 69](../open-questions.md#for-the-owner-to-decide)). By then more will be known.

## Before the first realm that is to last

- Both additions are there, and the test of point 1 passes.
- The root key has a home, and there is a way out if it is lost, stolen or computed ([open questions](../open-questions.md#for-the-owner-to-decide) 1 and 69).
- An update over the air works and needs both signatures. It is the tool that repairs everything else. For nodes that can only be reached over LoRa, that tool is the cable.
- It is decided who holds the keys that sign updates, and what helps if they are lost or stolen ([open question 71](../open-questions.md#for-the-owner-to-decide)). A node gets the public halves when it is admitted ([ADR-0023](0023-firmware-update.md)), so that has to be clear by then.
- The Head runs under an account of its own. Whatever else runs in the same account can read its keys ([threat model](../threat-model.md#outside-the-scope-for-now)). Then no other account can open the socket of today ([ADR-0045](0045-how-nona-talks-to-nonad.md)), so `nona` has to run in that account, too, or it needs another way.
- It is decided what counts as the check from outside for `nona-1` ([open question 70](../open-questions.md#for-the-owner-to-decide)).

## What this changes

The documents have changed together with this record, and six older records have notes. In chapters 1 and 2 of the specification only the places that spoke of a quantum computer are different. Their rules change with the work itself.

| Where | What |
|---|---|
| [Roadmap](../roadmap.md) | Step 7 is split. `nona-1` over UDP moves from Phase 3 to the beginning of Phase 2. ML-DSA-65 moves from the end of Phase 2 to right behind it. Splitting messages stays in Phase 3 |
| [Threat model](../threat-model.md) | The row about a quantum computer also holds for a better attack on curves. A backup of a Head is named as a way to the shared keys |
| [ADR-0021](0021-onboarding.md) | The first session of a node on a narrow link begins over the cable (point 6) |
| [ADR-0026](0026-own-protocol-libraries.md) | Nothing yet. For `nona-1` its quality bar needs a word from the owner (open question 70) |
| [ADR-0027](0027-post-quantum-sessions.md) | `nona-1` from Phase 2 on, and also on ESP-NOW for every handshake |
| [ADR-0028](0028-two-signatures-on-long-lived-records.md) | ML-DSA-65 at the beginning of Phase 2. That a record soon ends is no reason for a single signature any more (point 7) |
| [ADR-0035](0035-public-key-cryptography.md) | P-256 only beside something else. The library for ML-KEM on the Head is due at the beginning of Phase 2 |
| [ADR-0037](0037-how-nona-uses-credentials.md) | A Head gets its second key for records when the root does. The credential gets a place for a second key of a node |
| [ADR-0043](0043-limits-of-the-session-profiles.md) | Its limits for `nona-1` count from the beginning of Phase 2. In Phase 1 the measuring program runs once more with the radio on, to see whether the memory is there |
| [Open questions](../open-questions.md) | 15 gets another date. For 31 this record proposes one of its two ways. In 40 the handshake with credentials cannot come before Phase 2 any more. 45 also covers `nona-1` on slow links. 54 also asks how a node gets rid of forged records. 68 to 71 are new |

## Alternatives considered

| Option | Why not |
|---|---|
| Leave the order as it is | The first realm that is to last would begin with `nona-0`. The profile is a setting from onboarding, so every node would have to go to the cable once more to get `nona-1` |
| Both additions before the first real node | Even the realm for trials would be protected. But that one is thrown away. Phase 1 is the first contact with real hardware and has enough new things. And `nona-1` cannot meet the quality bar as the owner has set it |
| `nona-1` at the end of Phase 1 | The same safety as proposed here. But the demo of the first real node would have to wait for it, for the same two reasons |
| The realm waits, and the work stays where it is | As safe, and it changes a single line of the roadmap. But then the first realm that is to last comes in Phase 3 |
| P-384 beside ML-KEM-768 | **The strongest alternative for the curve.** More margin, for about 0.15 seconds and 64 bytes more at each handshake. A draft for certificates has this pair, with test vectors. But in a session the curve is only the third lock. Both sides would need a second curve for it. And at the slow clock a handshake would take 0.8 seconds, where [ADR-0043](0043-limits-of-the-session-profiles.md) proposes 0.5 as the limit |
| P-384 beside ML-KEM-1024 | Published, and what the strictest rules ask for. But its messages of 1.7 KB do not fit into one packet, not even on Wi-Fi |
| P-384 alone, in the place of P-256 | If the effort of the new attacks grows with the cube root, as some guess, it would help much. If the published methods become practical, it would help little. Against a quantum computer it does not help at all. And everything would have to be changed again soon after |
| No curve at all | The handshake would be seven times as fast. But ML-KEM and ML-DSA are young, and the same research is directed at them. BSI, and the cryptographers who examined the latest attack on lattices, advise to combine them with something else |
| No key exchange, only the shared key | Whoever once had a copy of a shared key could follow it for ever, without computing anything |

## Consequences

- **The first real use comes later than the first real node.** Until both additions are there, Nona is for trials.
- **Phase 2 gets longer,** and has two parts with a demo each. On the stick `nona-1` costs 11 ms, 10 KB of flash and about 17 KB of memory for a moment ([measurements](../../research_notes/Session%20layer%20on%20the%20ESP32-S3/measurements.md)).
- **The messages of `nona-1` are longer than chapter 2 allows.** A datagram may have 1,152 bytes there, and message 1 needs 1,285. Wi-Fi and Ethernet carry that. A path through the internet may not ([open question 68](../open-questions.md#to-find-out)).
- **The quality bar asks for two implementations by others, and for `nona-1` there is one at best.** libedhoc can probably be taught it in a test program, and lakers cannot. That is why open question 70 goes to the owner.
- **The programs behind the test vectors** can take the examples of the draft for `nona-1`. For ML-DSA-65 that is not enough, because they have to sign Nona's own records. The owner has allowed them only AES and P-256 of their own ([ADR-0039](0039-the-programs-behind-the-test-vectors.md)), so that needs another word.
- **On LoRa a copied key stays dangerous for longer,** until the next handshake with `nona-1`. At the fastest setting that one takes some seconds, and a node uses up 2 of the 36 seconds in which it may send in an hour. At the slowest it takes about two hours. Chapter 2 gives up long before that, so slow links need other times ([open question 45](../open-questions.md#to-find-out)).
- **What somebody with such a copy has put on a node stays there.** Whoever can compute keys on the curve can also sign with P-256 in the name of the Head. So as long as they have a session with the node, they can give it a lease or a rule table, because one signature is enough for these two (point 7). The next handshake with `nona-1` to which they can only listen puts an end to their orders, but not to these records. If theirs has the highest number that there is, the node refuses every real one after it. The test of point 1 does not show that, because its attacker only listens. So the chapters on leases and rule tables have to say how a Head finds such a record after that handshake, and how the node gets rid of it ([open question 54](../open-questions.md#to-find-out)). A second signature would not be enough for that. Whoever has the copy from a backup of the Head can have all the keys with which it signs ([ADR-0046](0046-the-files-of-a-head.md)). And on LoRa every renewal of a lease would then be on the air for 6 seconds at the fastest setting, and for nearly 3 minutes at the slowest.
- **Whoever has a copy of a shared key and sits between the two during every handshake stays in.** No handshake with a shared key helps against that. It shows as soon as they are gone, because the node and its Head have different keys then.
- **Browsers come in Phase 4, and services outside in Phase 8.** Whether the rule can hold there, too, depends on what they offer by then ([open question 21](../open-questions.md#to-find-out), which so far asks about browsers only).
- **Credentials get 13 to 18 times as large.** A node keeps 11 KB for its realm and not 0.7. An entry of the event log would grow by 3.3 KB. One signature for many entries would keep that small, and the chapter on replication has to decide that before Phase 6.
- **A backup of a Head has to be kept like the Head itself.** It can contain its private keys as well ([ADR-0046](0046-the-files-of-a-head.md)). Whoever has those can sign in its name, and for that no curve has to fall. And the encryption of a backup must not rest on a curve.

## Revisit when

The two companies or an agency say which curves are affected. NIST or BSI publish their new timetables, which are announced for soon and for early 2027. An attack on ML-KEM or ML-DSA appears that is more than theory. Or an attack on P-256 becomes cheap: then both additions come before the next node does anything that matters.

Evidence: [What is known about elliptic curves of 256 bits](../../research_notes/Elliptic%20curves%20in%20December%202026/elliptic_curves.md), and the [measurements on the ESP32-S3](../../research_notes/Session%20layer%20on%20the%20ESP32-S3/measurements.md).
