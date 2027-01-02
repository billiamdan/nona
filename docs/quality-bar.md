# The quality bar, and where the code stands

**Status:** 29 December 2026. The encoding, OSCORE, CoAP, the handshake, the credentials and the capabilities have passed every row but the last, the review from outside. For the capabilities two more rows can say little, because nobody else has these formats. The programs that use all of this have [a section of their own](#the-programs).

[ADR-0026](decisions/0026-own-protocol-libraries.md) decided that Nona writes its own protocol libraries, and it set the checks they have to pass. Every row but the last has to pass before the first real node relies on the code, which is in Phase 1. Until then the first stick has only keys for one day, and its first real key is that of the realm in the exit demo ([ADR-0050](decisions/0050-the-first-real-node.md)). The last one has to pass before Phase 7.

This page is the record of that. A row counts as **passed** only if CI repeats it, or a script named on this page does. Everything else is **partly** or **open**, however good it looks.

| Check | Encoding | OSCORE | CoAP | Handshake | Credentials | Capabilities |
|---|---|---|---|---|---|---|
| Published vectors | Passed | Passed | Passed | Passed | Passed | There are none. Nona's own pass |
| Implementations by other people | Passed, by hand | Passed, by hand | Passed, by hand | Passed, by hand | Passed, by hand | The form only, by hand |
| Model tests of all state | It has no state | Passed | Passed | Passed | Passed, for the rules of its callers | Passed, for the rules of its callers |
| Hostile vectors | Passed | Passed | Passed | Passed | Passed | Passed |
| Fuzzing, both sides compared | Passed, by hand | Passed, by hand | Passed, by hand | Passed, by hand | Passed, by hand | Passed, by hand |
| Bounded proofs | Passed, by hand | Passed, by hand | Passed, by hand | Passed, by hand | Passed, by hand | Passed, by hand |
| Code size, stack and "no allocation" in CI | Passed | Passed | Passed | Passed | Passed | Passed |
| Review by an outside specialist | Open | Open | Open | Open | Open | Open |

## The encoding

The strict form of CBOR of [chapter 0](../spec/00-conventions.md), in [crates/nona-cbor](../crates/nona-cbor/src/lib.rs) and [nona/cbor.h](../firmware/core/include/nona/cbor.h) ([ADR-0029](decisions/0029-one-strict-encoding.md)).

**Published vectors.** [00-encoding.txt](../spec/vectors/00-encoding.txt) holds every example of RFC 8949, Appendices A and F, and 17 of the 25 of the draft "CBOR Serialization and Determinism", next to Nona's own cases: 406 in all. Both sides read the same file in CI. They have to give the stated value or the stated reason for a refusal, and to write each accepted value back to the same bytes.

**Implementations by other people.** [cbor_outside.py](../firmware/core/tests/cbor_outside.py) asks two libraries that know nothing about Nona's rules, and compares the verdict and the value. On 23 December 2026 both agreed with Nona on every message of one to three bytes, which is 16.8 million, and on 300,000 random ones:

- **dcbor 0.25.2**, in Rust, checks the whole encoding by itself. It has one rule more, a normal form for text, so the ten messages that broke that rule were left out.
- **cbor2 5.9.0**, in Python, says nothing about the order of map keys, because the script puts them in order.

A third library, QCBOR 2.0 beta 1, was asked once. It agreed on everything but the order of map keys: it puts shorter keys first, which is the older rule in section 4.2.3 of RFC 8949. Nona follows section 4.2.1. The example given there decides the question, and it is now among the vectors.

This runs by hand, because none of these libraries is a dependency of Nona.

**Model tests of state.** There is nothing to test. The library keeps nothing between two calls.

**Hostile vectors.** 297 of the 406 cases must be refused, and each names the reason.

**Fuzzing.** [both_sides.rs](../crates/nona-cbor/tests/both_sides.rs) sends the same messages to the Rust and the C reader and compares every verdict and value. In CI these are 1.3 million messages: all of up to two bytes, all of three and four bytes made from 32 telling byte values, and 200,000 random ones, many of them damaged on purpose. Larger runs by hand on 23 December 2026 found no difference either: 9 million more random messages, and all 4.3 billion messages of one to four bytes, where only the verdicts were compared. Since 24 December [the fuzzer](#the-fuzzer) watches which code each input reaches and searches for the rest.

**Bounded proofs.** In C for messages, values and buffers of any size, in Rust for those of up to 16 bytes: nothing is read or written outside the memory that belongs to the call, nothing overflows, every loop ends, and nothing panics. No message makes a reader go deeper than 16 levels. An item lies inside its message. What did not fit into the buffer is never reported as written. A number, a byte string, `true`, `false` and `null` read back as they were written. [The proofs](#the-proofs) says how this is shown and what it assumes.

**Size and stack.** Measured by hand on 24 December 2026 with the compiler for the ESP32-S3 (GCC 8.4, `-Os -ffunction-sections -mlongcalls`): 1,891 bytes of code and constants, no static memory, and at most 480 bytes of stack whatever the message. The C code calls nothing but `memcmp`, `memcpy` and `memset`, so it cannot allocate. The compiled Rust library contains no call to a panic. Since 29 December CI holds the C code of all parts together against [limits](#the-limits-for-the-chip).

**Do the tests notice a fault?** This is not a row of the bar, but the other rows are worth little without it. On 23 December 2026, 103 faults were planted in the C code and 60 in the Rust code, one at a time: a limit off by one, a check left out, a comparison turned round. The tests caught all but four. Three of them, in C, change nothing that can be observed. The fourth is in the Rust writer and would need strings larger than any memory, so only the proof can notice it. The first rounds had missed five faults in the C code, three about sizes so large that a sum or a product wraps round and two about the order of map keys. Twelve vectors and one stronger test came out of that.

## OSCORE

The protection of messages of [chapter 2](../spec/02-session.md), section 1, in [crates/nona-oscore](../crates/nona-oscore/src/lib.rs) and [nona/oscore.h](../firmware/core/include/nona/oscore.h) ([ADR-0031](decisions/0031-how-nona-uses-oscore.md)).

**Published vectors.** [02-oscore.txt](../spec/vectors/02-oscore.txt) begins with those of RFC 8613, Appendix C, and goes on with Nona's own: 880 steps in 44 short stories. Both sides read the same file in CI and have to give the same bytes, or the same reason for a refusal, at every step.

**Implementations by other people.** [oscore_outside.py](../firmware/core/tests/oscore_outside.py) lets Nona's C side talk to two of them. On 23 December 2026 each understood the other every time. On the day after, the rules for the transport changed the code a little, and both checks were repeated with the same result:

- **aiocoap 0.4.18**, in Python: 100,000 requests with their answers, in 10,000 random contexts. Both nodes asked, answered and followed resources, and either could begin as after a restart, with nothing but a stored number. Both refused messages that had been changed on the way or that arrived twice.
- **libcoap**, in C, at commit 4c912647: 90 contexts over UDP, with the client and the server that come with it. With them it reads, writes and follows a resource, and its server refuses a request that arrives twice. After a restart of Nona, libcoap's client repeated its request with the proof that Nona asked for, and Nona did the same for libcoap's server.

A third one, uoscore-uedhoc, was asked once. Requests worked in both directions, and Nona understood its answers. It can read Nona's answers only if the ID of the Nona node is empty: from an answer with a number of its own it also expects the sender, which Nona leaves out.

This runs by hand, because none of them is a dependency of Nona.

**Model tests of state.** Two tests, both in CI. The first tries [every order of events](../crates/nona-oscore/src/every_order.rs) within small bounds: a node with five numbers and three starts, up to two numbers on their way to the storage at the same time, three messages from the other node, and an attacker who delivers any of them at any time and as often as wanted. In none of the 4.7 million states that can be reached is a number used twice or a request accepted twice, or after a newer one. Larger bounds, tried by hand with up to 16 million states, gave the same result. The second lets two nodes with real keys live through [4,000 random worlds](../crates/nona-oscore/tests/restarts.rs) in which power fails at any step, the nodes change to a new key, and the applications send back Echo values from wherever they have them. The C side goes through 2,000 more of them together with the Rust side.

**Hostile vectors.** 221 of the 880 steps must be refused, and each names the reason.

**Fuzzing.** [both_sides.rs](../crates/nona-oscore/tests/both_sides.rs) gives both sides the same random stories, honest and hostile, and compares every result to the last byte: 816,278 steps in CI, and 36 million more by hand on 24 December 2026. [The fuzzer](#the-fuzzer) makes the choices in the same stories.

**Bounded proofs.** What the first model test shows for a handful of numbers is proved for every number, on both sides and for the code as it is. Whatever messages arrive, in whatever order, and wherever the power fails:

- no number is used twice, and none before a higher one is in the storage;
- no request is accepted twice, or after a newer one, or if it is from before the last start;
- an answer is accepted only for the request to which it belongs, and of several only newer ones;
- the value that proves a start leaves a node in a challenge and in nothing else;
- what is refused is not given out, and it changes no more than the [specification](../spec/02-session.md) allows.

As for the encoding, nothing leaves its memory, overflows, runs forever or panics. [The proofs](#the-proofs) has the limits of all this.

**Size and stack.** Measured by hand on 25 December 2026, as for the encoding: 7,102 bytes of code and constants, no static memory, 144 bytes for a context, 24 for each request that waits for its answer, and 16 for each that is yet to be answered. At most 1,296 bytes of stack, to which the borrowed cryptography adds its own. The C code calls nothing but the encoding, the message format, the interface to the cryptography and four functions of the C library (`memcmp`, `memcpy`, `memset`, `strlen`), and the compiler adds one of its own that shifts large numbers. So it cannot allocate. The compiled Rust library contains no call to a panic.

**When the borrowed library fails.** On a chip it can: no free place for a key, a fault in the hardware. [test_oscore_failures.c](../firmware/core/tests/test_oscore_failures.c) lets it fail at every single call, one after the other. No number is used twice, no key is left behind, and the same step succeeds when it is tried again. Since 24 December it does the same with a whole conversation. There the nodes try again by themselves, and every question gets its answer.

**Do the tests notice a fault?** 137 faults were planted in the C code and 117 in the Rust code, that of the message format included. The tests caught all but eight. Seven of those change nothing that can be observed: each removes a check, a wipe or a first value that something else makes up for. The eighth matters only when the cipher fails, which it never does in a test of the Rust side; the proof notices it. The first rounds had missed several that could be observed, such as an answer that made older requests acceptable. New stories came out of each. On 24 December, when the code had changed for the transport, a program planted more of them, as described [for CoAP](#coap). The tests noticed 469 of 521 in C and 164 of 187 in Rust. The others were looked at one by one and change nothing that can be observed either.

**A second reader.** On 23 December 2026 another instance of the assistant, one that had not written the code, read the specification and both sides and tried to break them. It did so three times:

- The first reading found ten gaps that all the rows above had missed. The most serious one: the value of a challenge is a plain number, so a request that brought it back under the next key could make a restarted node accept old commands a second time.
- The second found nine more, some of them brought in by the corrections. After a restart, a node could not be commanded any more by a sender that repeats nothing by itself. Replayed requests could wear out a key by way of the challenges. And whoever can cut the power could try out forged answers without end.
- The third found no fault in the code, but one rule that was incomplete: a request that came too early for its challenge was forgotten, and its sender could wait for a minute and a half.

All of them are closed, in the specification first, and those that code can close have a story or a test. The others are duties of the next step and stand in the [roadmap](roadmap.md#building-the-session-layer). This is not the outside review of the last row, because the second reader and the author have the same training.

## CoAP

[Chapter 2](../spec/02-session.md), section 2: the datagram, repeating, asking and being asked, following a resource, and large bodies ([ADR-0033](decisions/0033-how-nona-uses-coap.md)). In Rust this is [crates/nona-coap](../crates/nona-coap/src/lib.rs) and [crates/nona-peer](../crates/nona-peer/src/lib.rs), in C [nona/coap.h](../firmware/core/include/nona/coap.h), [nona/block.h](../firmware/core/include/nona/block.h) and [nona/peer.h](../firmware/core/include/nona/peer.h).

**Published vectors.** For CoAP the RFCs have figures and hardly any bytes. Four files hold them next to Nona's own cases, and both sides have to give the stated result for each line in CI:

| File | Cases | Refused | From the RFCs |
|---|---|---|---|
| [02-coap.txt](../spec/vectors/02-coap.txt) | 75 messages | 40 | Six messages of RFC 7252 and RFC 8613 |
| [02-datagrams.txt](../spec/vectors/02-datagrams.txt) | 142 datagrams | 89 | The figures of RFC 7252, Appendix A, and of RFC 7641, Appendix A |
| [02-blocks.txt](../spec/vectors/02-blocks.txt) | 168 steps | 54 | The examples of RFC 7959, section 3 |
| [02-transport.txt](../spec/vectors/02-transport.txt) | 4,352 steps in 144 stories | 177 | The figures once more, with protection |

**Implementations by other people.** [coap_outside.py](../firmware/core/tests/coap_outside.py) lets Nona's nodes talk over UDP to the client and the server of **libcoap**, at commit 4c912647. Its client reads a temperature from a Nona node and follows it, adds to a counter, writes and reads up to 5,900 bytes in blocks, waits for a slow answer, asks without wanting an acknowledgement, and goes on after the node was restarted. A Nona node asks libcoap's server for the same. In half of the conversations libcoap loses some datagrams, of those that it sends or of those that it receives. In the end the two sides of Nona talk to each other. On 24 December 2026 all 24 conversations went well, with the C side and with the Rust side, and so did 48 more with other random numbers. This runs by hand, because libcoap is not a dependency of Nona.

**Model tests of all state.** Two, both in CI:

- The first tries [every order of events](../crates/nona-peer/src/every_order.rs) in ten small worlds. Two nodes ask, answer, follow and give up. The network loses, repeats and reorders whatever is sent, a node restarts, time passes, and somebody changes what stands outside the protection of a request. In none of the 728,315 states is something carried out twice that must not be, an answer taken for another one, or an older state shown after a newer one. From every one of them it then tries peace: everything that is open comes to an end, a request that still goes out gets its answer, so does a new one, and whoever follows something learns the next change. Larger bounds, tried by hand with 7.5 million states, gave the same result.
- The second lets two nodes live through [40,000 random worlds](../crates/nona-peer/tests/worlds.rs), 10,000 with a long story and 30,000 with a short one. There a stranger also forges, repeats and redirects messages, the nodes change to a new key or reach the end of one, the storage is slow, and so are the applications. They end in peace as well. In three worlds of sixteen nothing gets lost, and the stranger only changes the headers of requests, repeats and passes on. There every follow has to be alive in the end. In two of sixteen the nodes take each other for another implementation, and there a changed token can cost an answer, as the specification says. By hand these were 28 million worlds, and 16 million more after the handshake had changed a few rules here.

**Hostile vectors.** 360 of the 4,737 cases above must be refused, and each names the reason. In many more something hostile arrives and has no effect.

**Fuzzing.** Three tests give both sides the same input and compare every result: [datagrams](../crates/nona-coap/tests/datagrams.rs), [blocks](../crates/nona-coap/tests/blocks.rs) and [conversations](../crates/nona-peer/tests/both_sides.rs). For the conversations these are 822,572 steps in CI, honest ones, hostile ones and calls in a senseless order, and 37 million more by hand on 25 December 2026. The [program behind the test vectors](#the-programs-behind-the-vectors) is a third version of the same rules. It gave the same results at 21.7 million other steps, but for two rare cases that are named there. [The fuzzer](#the-fuzzer) makes the choices in these stories, too.

**Bounded proofs.** For the C side it is proved by induction that a conversation keeps its rules, whatever arrives, whatever the application does, whatever time it is, and after any number of events:

- a message goes out five times at most, always with the same protected bytes, each wait is twice as long as the one before, and what is repeated goes to every address that the node knows, once each time;
- a node has one request open at a time, and it always comes to an end;
- a request that could do harm twice is never sent a second time, and there is never a third version of any;
- a copy of the last request gets the same answer behind its own header, or an acknowledgement, or is remembered until there is an answer. That is never more than four times in one second, and never after a minute. The token of a copy makes no difference between two nodes of Nona;
- as long as a request waits, everything else leaves a number for its answer;
- answers and notifications do not wait for each other, one that is not acknowledged ends its own follow and no other, and two challenges are ten seconds apart;
- what is not protected proves nothing, and what is refused changes nothing;
- no answer can belong to two things that the node waits for. It belongs to the conversation that its token names, and to no other one, and gets a reset if nobody waits for it there;
- whoever does what is due comes to an end with that.

For the Rust side some of these are proved, one or two things at a time: the times of a message, the end of a request, an answer next to a notification, the ten seconds, what a copy gets, the addresses, the number for an answer, and a number that is reported late. Everything at once is too large for Kani. The two model tests and the comparison with the C side have to speak for the rest. For both sides it is proved that datagrams are read as the specification says, and that a body cut by one side is put together by the other without a gap. [The proofs](#the-proofs) has the limits.

**Size and stack.** Measured by hand on 25 December 2026, as for the encoding: 11,550 bytes of code and constants, no static memory, and at most 1,728 bytes of stack, those of OSCORE included. For each other node, 680 bytes for the conversation with its security context, 104 for each resource that can be followed in both directions, and up to 4,560 for the messages that may have to be repeated. A node that needs no large messages can do with less. The C code calls nothing outside the core but `memcmp`, `memcpy` and `memset`, and the compiler adds a function of its own that shifts large numbers. So it cannot allocate. The compiled Rust library contains one call to a panic, that of Rust itself for a computer that has no memory left.

**Do the tests notice a fault?** This time a program made the faults. It goes through the code and turns round one comparison, changes one number, leaves out one statement, or exchanges one state for another: 1,425 faults in C and 598 in Rust, of which 184 and 51 do not compile. The tests noticed 1,199 of the other 1,241 in C and 518 of the other 547 in Rust, 23 of them only by the comparison of the two sides. The rest were looked at one by one, and they change nothing that can be observed: a first value that is overwritten before anybody reads it, a check that another one repeats, one more step through an empty place, a buffer that is larger than it has to be. When the condition for a new follow became stricter on 26 December 2026, thirteen faults were planted there on each side. The vectors notice every one, and so do the proofs in C.

The first round had missed five that can be observed. Each has a story or a test now: news that would take the very last number of a key while a request waits; a request that is given up at the moment when its key is replaced; a copy from another address when the key has been replaced; the end of a follow in the first millisecond of a clock; and a library that fails when it has to protect a challenge.

**A second reader.** On 24 December 2026 another instance of the assistant, one that had not written the code, read the specification and both sides and tried to break them:

- The first reading found ten gaps. A node carried out commands although their answer could never be heard, once a key was worn out. A node that asked something after its restart, as it should, made the other one's open request too old. One copy of a request with a changed header kept its real sender from hearing the outcome. And a number that the storage reported late could make a new key use it twice, which breaks the cipher.
- The second found six more, most of them in the corrections of the first. One changed token could still end a follow or begin one that never got any news. The last answer under a key could not be repeated. And a node could spend the number that its answer needed on something else.
- The third found one more way in which a follow could die, and a price for one of the cures: the token that a node preferred over a changed one can be computed by anybody who listens, and with that an attacker could keep an answer from another implementation. Both ended with a simpler rule. A node does not look at the token of a request any more.
- The fourth looked at the new rules only. It found an answer that went on to an old address although the node had learned a better one since.

All of them are closed, in the specification first, and each has a story, a model test or a proof that would notice it. What cannot be closed there, such as a forged reset, stands in the [threat model](threat-model.md). This is not the outside review of the last row, because the second reader and the author have the same training.

**What these checks changed.** The rules about copies and addresses look long for what they do. Each is there because one of the checks above found a case without it:

- *What is repeated goes to every known address.* A random world: a stranger passed on one message, and from then on everything went there. A second address, used in turn, cured that. But libcoap's client, which has a new port for every request, then got its news too slowly.
- *An answer does not wait for a notification.* A random world: one lost notification held up an answer for 48 seconds, and its request was given up after 30.
- *A node does not look at the token of a request.* All small worlds: one changed copy and a slow application were enough, and the real request got no answer. The first cure was to prefer the right token over a wrong one. Random worlds by the million and the second reader each found one more case in which that was not enough.
- *No limit for all replies together.* All small worlds: with one, whoever is quick uses it up.

## The handshake

[Chapter 2](../spec/02-session.md), section 3: how two nodes that share a key make a new one, how the messages travel, when a node begins, and when the old key goes ([ADR-0034](decisions/0034-how-nona-uses-edhoc.md)). The four messages are EDHOC, in [crates/nona-edhoc](../crates/nona-edhoc/src/lib.rs) and [nona/edhoc.h](../firmware/core/include/nona/edhoc.h). The rest is in [crates/nona-handshake](../crates/nona-handshake/src/lib.rs) and [nona/handshake.h](../firmware/core/include/nona/handshake.h).

**Published vectors.** Both sides reproduce the handshake of the draft for shared keys, Appendix B, to the last byte, and the next shared key with its name. Three files hold that and Nona's own cases, and both sides have to give the stated result for each line in CI:

| File | Cases | Refused | From publications |
|---|---|---|---|
| [02-cryptography.txt](../spec/vectors/02-cryptography.txt), the new part | 386 | 52 | The keys of the draft, the examples of NIST for SHA-256, and every case of Wycheproof for P-256 that can be told by the x-coordinate |
| [02-edhoc.txt](../spec/vectors/02-edhoc.txt) | 673 steps in 36 stories | 200 | The draft, Appendix B, and messages of RFC 9529 |
| [02-handshake.txt](../spec/vectors/02-handshake.txt) | 4,934 steps in 170 stories | 297 | None. There are no published ones |

**Implementations by other people.** [edhoc_outside.py](../firmware/core/tests/edhoc_outside.py) lets each side of Nona shake hands with **lakers** in Rust, at commit 86c5075, and with **libedhoc** in C, at commit 0363bd3, half of the time as the one that begins and half as the one that answers. Every handshake has other keys, names, credentials and IDs, and both ends have to get the same keys out of it. On 24 December 2026 all 8,000 did. In 8,000 more somebody changed one bit of a message, or the two did not share the same key or the same credentials, and none of them succeeded. On 27 December 2026 all of this was repeated, with 16,000 good and 16,000 bad handshakes, and the two shook hands with each other as well, without Nona. That worked 4,000 times out of 4,000, half of them begun by each, and none of 4,000 bad ones did. So the two are fit to judge Nona: if they did not agree, one of them would have to be wrong. This runs by hand, because neither is a dependency of Nona.

**Model tests of all state.** Three, all of them in CI:

- The first tries [every order of events](../crates/nona-handshake/src/every_order.rs) between a node and its Head in five small worlds, with up to three handshakes: any datagram arrives at any time and as often as wanted, either of them loses its power at any moment, somebody else answers message 1, somebody calls the node, something from the old session arrives late, and the Head is told about the node once more. Either storage takes its time or fails, with the old content or with the new one in it afterwards, or with the new one in a cache that the next loss of power empties. In none of the 83,971 states has the Head lost a key that the node has or can get back. From every one of them it then tries peace: the two come to a session although the node has nothing to say, and no key that the node had before is left. With one more handshake in each of these worlds, tried by hand, there are 3,664,860 states, and the result is the same.
- The second begins with [everything that a node can remember about the place of its Head](../crates/nona-handshake/src/every_place.rs), right or wrong: the address that it was given, those that it has learned, those of three calls, which address has its turn and how long the node has failed. For each of these 5,734 states it draws what is around the node: at the wrong places nobody, or a device that refuses or acknowledges everything, or another Head that is quicker than the right one; a way that takes up to six seconds; two strangers who call all the time; a Head that calls often, seldom or never; and a node that looks at its messages only once in 50 seconds. Half of the nodes that believe in a session had an answer under it shortly before, so that only a call tells them something. There are 115,380 more states in which the node has learned the address of a call in another way, too. Of those only some are drawn. As long as one of the two knows where the other one is, they find each other. If the node is awake, that takes a minute at most in half of the runs, and seven in 95 of 100. If it sleeps for so long at a time, half of the runs take five minutes at most, and 82 of 100 seven. It never takes more than 37 minutes, or 55 if the node sleeps. A node that has failed for long and that nobody calls waits for the end of its pause first, and then it takes up to 70. By hand this was tried with 750 different surroundings for each state.
- The third lets two Heads and up to four nodes live through [1,000 random worlds](../crates/nona-handshake/tests/worlds.rs), with the conversations that come after their handshakes. Addresses change, other devices get those that were left, and a Head sends from a second one. Somebody answers message 1 before the Head does and maybe refuses message 3, or passes on everything between two nodes for a while. Ways take up to five seconds, and some are closed for hours. Keys are nearly used up, storages take up to three minutes or fail, for a key as for the number of a session, some sleep for a while or work late, now and then the power fails everywhere at once, an attacker forges, holds back and repeats, a Head asks one thing after the other without a pause, and an owner changes what is known of a node, sometimes wrongly. In none of these worlds does a key protect two messages under one number, and no request is accepted twice. In the end each Head has to reach every node of its own again, although none of them says anything by itself, and every node its Heads. An owner helps only where neither of the two knows an address of the other one any more. By hand these were 224,000 worlds. Twenty-one more have a story. They show that all nodes are back 30 seconds after their Head was started again, with or without something to say; that a forged call shortly before that changes only the time; that a forged call in every second for ten minutes causes no handshake; that 8,192 forged messages lead to another key and interrupt nothing, also at a Head that never stops asking; that somebody who answers every message 1 and calls every minute leaves a node its session for 95 % of the time at least; that two Heads which have exchanged their addresses, or have left them to other devices, still reach their nodes, also over a way that takes five seconds and while a stranger calls; that somebody who passes on everything for a while does not part the two, whatever they have lost after that; that many nodes of a Head with few places do not stay in step with each other; that a Head which answers from a second network gets its nodes, too; that a node whose storage takes no number for ten minutes is back as soon as it does; and that a node without its Head begins no more handshakes than [ADR-0034](decisions/0034-how-nona-uses-edhoc.md) says, if another Head has one of its addresses.

**A whole conversation.** [nodes.rs](../crates/nona-peer/tests/nodes.rs) lets two programs talk over UDP that have nothing but one shared key and a folder each. They make a session, and the node follows a value of its Head. Then the node loses its power, writes once more what it has read, and goes on with the session that it has stored. Then the Head loses its power, and the two find each other again after 15 seconds. CI does that with the Rust side and the C side in both roles.

**Hostile vectors.** 549 of the 5,993 cases must be refused, and each names the reason: points that are not on the curve, wrong sizes, messages that are cut or have a longer form, IDs that are too long or not free, tags under the wrong key, a message for a handshake that is over.

**Fuzzing.** Two tests in CI give both sides the same random stories, honest and hostile, and compare every result: [EDHOC](../crates/nona-edhoc/tests/both_sides.rs) and [the exchange around it](../crates/nona-handshake/tests/both_sides.rs), with up to three nodes at one Head. These are 59,263 steps, and by hand there were 2.57 million more. The [program behind the test vectors](#the-programs-behind-the-vectors) is a third version of the same rules, and it gave the same results at 1.3 million steps. [The fuzzer](#the-fuzzer) looks for more.

**Bounded proofs.** For the C side it is proved by induction that both ends keep their rules, whatever arrives, whatever the caller does, whatever time it is, and after any number of events. For EDHOC:

- only the next step can be made, and what is refused changes nothing, except that a message with a wrong tag is counted;
- nothing comes out before the other node has shown that it has the shared key: the key for its tag was made from it, and so is whatever comes out;
- the nine labels of the key schedule are all different, so that no secret is derived twice for two purposes, and a key protects one message. That each place uses its own label is up to the vectors;
- no key of the borrowed library stays behind, whatever fails.

For the exchange around it:

- a shared key goes only when the node has shown that it has the next one, and the next one always stays;
- the node gets message 4 as soon as the keys are stored, and not before; and if the node cannot store them, it keeps them and tries again, and begins no other handshake until then;
- between the beginnings of two handshakes lies a minute and what was drawn on top, and nothing takes any of that away;
- whoever has a reason begins as soon as the pace allows and not before, after a failure with a longer wait, and only an urgent reason, another stated address or a call for an urgent reason brings that time forward;
- if a handshake has come to nothing after message 3, if something was given up, or if a call came, the node doubts its session and asks; only if nothing comes in the time for that, the session is lost, and whatever is accepted after that brings it back;
- during a doubt no handshake begins, unless the key is used up;
- a call is dealt with or remembered, and never forgotten, and it brings about one question in a minute at the most;
- a node is called as long as the Head has a reason to doubt, at every address and at none twice, not too often and not too early, and nobody else can use up its calls;
- a request goes to every address that a node knows, and if somebody has answered in vain, every address has a turn and none has two;
- when either side learns where the other one is, it does not forget where it was before;
- a call counts for less if it comes from an address that seems to belong to another Head, and only then;
- no handshake keeps its place forever, and which one has to go follows the rule;
- the random bytes, with the private key among them, are wiped, whatever comes of the call.

For the Rust side the parts are proved that have to do with numbers and forms: the pace, the calls, the limit of messages with a wrong tag, the names in their short form, that two secrets never have the same source, and that the readers do not panic, whatever arrives. The model tests and the comparison with the C side have to speak for the rest. [The proofs](#the-proofs) has the limits.

**Size and stack.** Measured by hand on 25 December 2026, as for the encoding: 6,649 bytes of code and constants for EDHOC and its table of algorithms, and 13,126 for the exchange around it. A node that only begins handshakes needs about half of the second part, and the linker leaves out the rest. No static memory. A node has 936 bytes for each Head. A Head has 232, 528 more for each node, and 312 for each place. At most 2,208 bytes of stack at a node and 2,752 at a Head, to which the borrowed cryptography adds its own. The C code calls nothing outside the core but the interface to the cryptography and `memcmp`, `memcpy`, `memset` and `strlen`, so it cannot allocate. The whole core has 40,325 bytes now. The compiled Rust library for EDHOC contains no call to a panic, and the other one only that of Rust itself for a computer that has no memory left.

**When the borrowed library fails.** [test_edhoc_failures.c](../firmware/core/tests/test_edhoc_failures.c) and [test_handshake_failures.c](../firmware/core/tests/test_handshake_failures.c) let it fail at every single call of a handshake, one after the other. Nothing is given out, no key stays behind, nobody is blamed for it, and the two come to the same session with the next repetition of a message.

**Do the tests notice a fault?** The program that made the faults for the conversation did it here, too: 2,329 faults in C, those in the port to the borrowed cryptography included, and 1,024 in Rust, of which 305 and 162 do not compile. The tests noticed 1,846 of the other 2,024 in C and 784 of the other 862 in Rust. The rest were looked at one by one. Most change nothing that can be observed: a first value that is overwritten before anybody reads it, a secret that is wiped a moment later anyway, a check that another one repeats, a buffer that is larger than it has to be. A few would show only if the borrowed library failed in the middle of its work. And five leave memory behind that has to be given back. The sanitizer notices that in CI, which runs on Linux, and on the development machine it was tried by hand.

Eight rounds were needed, because the rules changed in between. The first ones missed some that can be observed, and each has a story or a test now. One was more than a gap in the tests: if what is authenticated with message 3 had not fitted into its buffer, the C side would have gone on with nothing. It always fits, and now a vector with the longest name and the longest credentials shows that, and the code stops if it does not. The others were: memory that is not empty before a handshake begins; a key that stays behind when there is no space for a message; a message for a handshake that is too old, and one that arrives when half of the places belong to its address; a call that is owed to a node before the first one has gone out; and a library that has no place for another key. Later rounds showed about twenty rules that only the comparison of random stories had checked. The vectors are the contract, so each of these got a story. There were more of them, as a reader showed later on, see below.

**Readers with fresh eyes.** On 24 and 25 December 2026 other instances of the assistant, which had not written the code, read the specification and both sides one after the other, and tried to break them with programs of their own around both. The first one found no way to lock the two out for good, to use a number or a key twice, or to get a secret out, and in 105,210 steps no difference between the two sides. But the rules around the handshake had gaps:

- If a handshake came to nothing after message 3, the Head could have ended the session while the node went on with it. A node that only does what it is told would never have noticed. From then on such a handshake was followed by another one until one succeeded. (That was not the best answer, as the review below showed.)
- One forged call shortly before the Head was started again was enough to hide that from a silent node, because it ignored the next calls for a minute. Calls during a handshake were ignored, too. Now they are remembered. And the Head goes on calling until the node has shown its session, instead of three times after its start.
- While a slow storage was still writing the next key, the handshake could lose its place, and then message 4 never went out. Now such a place cannot be taken.
- One datagram with a node's own address pushed out its handshake. Now an address has to have half of the places first.

Seven smaller ones were about documents that promised too much, and about pointers in C that become invalid earlier than one might think.

When these were closed, the next one began from the beginning, with the new rules. In 135,060 steps it found no difference between the two sides, and again no number and no key that was used twice. But it did find a way to lock the two out for good, and more gaps:

- Somebody could hold back message 3, wait until the node had been taken out of a running Head and added again, and then push the present key aside with the old message. Now whatever has begun before a Head knows a node is too old for it.
- A Head never called a node again that had shown its session once. If the node lost it later and did not know where its Head was, nobody noticed. Now a Head calls whenever it has a reason to doubt, and after an hour of silence without any.
- A node began every handshake with the address from which its Head had spoken last. If that belonged to another Head by now, no handshake led anywhere. Now every address that it knows has its turn.
- A Head called at one address only, and a node kept only that of the last call. A stranger could push out the right one in both cases. Now a Head calls at every address that it knows, and a node keeps that of a call until a handshake has gone there.
- A Head with a single place for handshakes could be kept busy from a single address. Now it has two at least.
- One forged call, or two old requests, could end a session that worked, if the Head took its time for an answer. Now a promise to answer counts, and a challenge that gets lost does not.
- Four smaller ones: a node forgot a question that it could not ask at once, a forged call undid all the pauses, an answer for one conversation got a reset from another one, and the interfaces did not say everything that a caller has to know.

Then came the third. It found no number and no key used twice, and in 1,600 random stories no difference between the two sides. But once more it found a way to lock a node out for good, this time without an attacker:

- If another device had the address where the Head was before, and answered message 1 with an error or an acknowledgement, the node took that for an answer. So the message never got to its other addresses, not even to the one from which the Head was calling. Now only message 2 ends the repetition of message 1.
- Six smaller ones: the text did not say how long a Head may take to store a key, what an old key is worth if the Head is started again before it is erased, and with which address a node goes on after its storage has failed. A node could not be told at its start where its Head was seen last. A caller who reports a write before everything has gone out loses a message, and nobody said so. And if a caller begins a handshake with an unusable key while there is another one, the two sides gave that two names.

This was the third fault of the same kind: something that a node remembers about addresses keeps it from its Head. So there is a model test now that begins with everything a node can remember, and random worlds in which other devices have the addresses that somebody has left. The new test showed at once that a stranger who calls all the time could still turn seven minutes into twenty-two, and a call from another Head could hide the right one for a while. Both are closed.

The fourth was asked what the tests and models leave out, and to go there. It let nodes and Heads sleep, power fail everywhere at once and six nodes share two Heads, and watched in 12,200 random worlds that no number protects two messages and no request is accepted twice. It found no way to lock anybody out, and one gap in the interfaces. A program that adds a node to a running Head once more must not read its storage too early, or the Head goes on with a key that the node does not have any more. Now both say in which order this is done. The tests have learned from this reader, too: the random worlds do all of that now, and the stories for both sides have up to three nodes at one Head.

While that one was reading, the author found one more fault that has to do with addresses. A computer with two networks may answer from another address than the one at which it was asked. A node took no answer from an address that it did not know, so with such a Head it never got a session. RFC 7252 does not allow a Head to do that, but it happens easily. Now the token of an answer is enough.

**The review of the whole step.** Then the session of the assistant that had given the task repeated every check on a copy, and let three more readers begin from nothing: one looked for ways to keep the two apart, one wrote a third implementation from the text alone, and one read the C code. The third implementation worked with the C side in both roles, and the bytes, the derivations and the handling of memory were clean. But they had 19 points, and four of them were serious:

- **A stranger could mute a node for good.** Whoever answered message 1 before the Head did and called once a minute kept the node in handshakes, so that it could not use a session that worked. The rule from above, another handshake after every one that has come to nothing, had made that possible. Now such a handshake is a reason to ask whether the session still works, and as long as it does, neither a call nor a wish of the Head makes the waits any shorter. In a simulation of three days the node can use its session for 98 % of the time now, and before for a third at best.
- **A slow Head never got its node** if another Head had an address that the node knew and was quicker. Now every address gets a handshake of its own after somebody has answered in vain.
- **One power cut could lock a node out** if its port stored the session before the key, or if the key that it read came from a cache. Now the order is stated, a failed write is repeated until it has worked, and after every start a node writes once more what it has read.
- **Three addresses were enough to hide a Head that had moved,** and one computer has as many as it has UDP ports. Now a node keeps three addresses of calls, and nobody can push one out before it has had its chance.

The others were about CI, which would have stopped with the newer compiler and library there, about interfaces that did not say who wipes a private key, and about documents: above all, the list of departures from the RFCs had gaps. All 19 are closed.

The tests had missed the serious ones because no model had a stranger who answers message 1, a slow way, two calls before the node looks, or a start with a long pause. They have all of that now. And the new rules were attacked before anything was written into the specification: three readers simulated what they cost, whether the text can be read in two ways, and whether two nodes always find each other again. That brought six changes, among them the doubt instead of a check of its own, the turns for a node that sleeps, and what counts as a call of another Head. When everything was written, a run of 224,000 random worlds found one more: a call took away the random part of the pause, so nodes that had lost their sessions at the same moment stayed in step with each other, and at a Head with few places and a long way they pushed each other out every time. Now nothing takes that part away.

**The readers of the new rules.** Four more readers then began from nothing with the new rules. One looked for ways to keep the two apart. One wrote a node and a Head in Python from the text alone. One read the C code and wrote a program from its headers alone, and one planted faults to see what the tests and proofs let through. Four others tried to refute what they had found. In more than three million steps the two sides gave the same results, and in 210,000 random worlds nobody ended up with different keys, and no number was used twice. Real programs of both sides were killed 2,688 times in the middle of handshakes, with the same result. But the readers had found this:

- **Somebody who passed on a single exchange could part the two for good.** Both took the address from which the last message of a handshake had come, and forgot the one before. And the storage kept only one of the addresses that they had learned. If that one was a stranger's, and both lost their power, neither knew the way any more. Now the address before remains the other one, and both are stored. The random worlds could not show this, because an owner helped there as soon as a Head did not know where its node was. Now they help only when neither of the two knows the way, and somebody passes on messages for a while.
- **Two other Heads could keep a node busy,** and so could a single one with two networks. The node remembered only the last address that had led nowhere, so in a day it began 1,150 handshakes. Now it remembers that for each address, and with two of them it is 230. In the other direction it had taken its own Head for another one as soon as a message 4 was lost. Now that takes an error, or 16 handshakes.
- **A caller who took the example in `nona/peer.h` at its word used numbers twice** after a loss of power. It named the place of a number in the storage by a count that begins again with every start. Several other duties of a caller were in the specification and not in the interfaces, for example that a Head answers every request, and that removing a node does not end its session.
- **Moving a key left copies of it behind** in Rust, on the stack and in memory that was given back, and in C one function did the same. Now the shared keys and the secret of a session keep their place, and only a pointer to them moves. The two keys with which a session protects and opens messages, the private key, and the secrets in the middle of a handshake are wiped where they lie. But moving them can leave copies on the stack, and `hkdf` does that anyway ([ADR-0030](decisions/0030-symmetric-cryptography.md)).
- **One address could push out the handshake of somebody else** although it had half of the places already, if all of its own were being stored.
- **The stories and the proofs had gaps.** The fourth reader planted 316 faults in the C code by hand and 207 in Rust, each of which gets one rule wrong. The code was right in all of these places. But 41 faults in C that can be observed passed all stories, and 25 of them everything that runs in CI. Thirty rules could be broken at once, in the same way on both sides, and nothing noticed it. The proofs let 44 through, because some claims said less than their words. Now there are 46 more stories, five of them from the reader who checked this, and about 30 stronger claims. With the newest rules there are 327 such faults in C, and the tests notice all but six. These change nothing that can be observed. Five older stories had lost their point when the rules changed. That happens without any of them failing. So whoever changes a rule has to plant such faults again.

The other findings were sentences that could be read in two ways, and numbers on this page that were out of date. All of this is corrected.

After that a last run of 224,000 random worlds found one more. A Head that had used up its key stopped calling as soon as it heard the node, although it could not answer any more. Now that doubt lasts until the next handshake.

**The second review.** The session that had given the task then repeated every check on another copy, let three more readers begin from nothing, and set a sceptic on what they found. Nobody found a way to lock a node out, to use a number or a key twice, to read or to forge. No rule and no code of the libraries had to change. But there were 16 points, most of them about documents that said too much. These had to do with more than words:

- **Nothing said what a caller does when the write of a number fails.** A conversation names each number only once. A caller who just goes on is mute as soon as the numbers before are used up, for up to 64 minutes, until its Head calls. Now the specification and both interfaces say that the same number has to be tried again. Two stories show it, and in the random worlds such writes fail, too.
- **Two sentences of the specification were not what the code does,** and for one of them no test noticed the difference. By the text a node would have waited 30, 60 and then 120 seconds after one restart of its Head after the other, and not 15 each time. Now there is a story for that.
- **The fuzzer could miss a find,** and some claims of the proofs said less than this page. Both are described below.

While these were being corrected, the random worlds showed a fault of their own. Their Head sometimes reported a finished write before it had sent an answer that was due, and lost that answer. The headers forbid this. Now it keeps to them, and the worlds with a story hold for a thousand other random numbers as well. For three of them the time limit had been a matter of luck before.

Three more readers then went over the corrections and tried to refute them. What they found was small, with one exception that waits for the first node that sleeps: one that loses its memory in between, and is awake for less than 15 seconds each time, never notices that its Head was started again. That belongs to [open question 47](open-questions.md#to-find-out).

What cannot be closed, such as a stranger who answers message 1 faster than the Head, stands in the [threat model](threat-model.md). As above, this is not the outside review of the last row.

## Credentials

[Chapter 1](../spec/01-credentials.md): signed records in general, the names of nodes and realms, what a credential says, and what a reader checks ([ADR-0037](decisions/0037-how-nona-uses-credentials.md), [ADR-0038](decisions/0038-signatures-on-the-head.md)). In Rust this is [crates/nona-credential](../crates/nona-credential/src/lib.rs), in C [nona/record.h](../firmware/core/include/nona/record.h) and [nona/credential.h](../firmware/core/include/nona/credential.h). Both sides check. Only the Rust side signs.

**Published vectors.** Both sides have to give the stated result for each line of the first two files in CI, and the Rust side also for the third:

| File | Cases | Refused | From publications |
|---|---|---|---|
| [01-signatures.txt](../spec/vectors/01-signatures.txt) | 334 | 130 | All 262 cases of Wycheproof for this algorithm, RFC 6979, the signed token of RFC 8392, and eleven examples of the COSE working group |
| [01-credentials.txt](../spec/vectors/01-credentials.txt) | 588 | 507 | None. There are no published ones |
| [01-making.txt](../spec/vectors/01-making.txt) | 59 | 29 | The two signatures of RFC 6979 |

**Implementations by other people.** Two scripts, both by hand, because none of this is a dependency of Nona:

- [credential_outside.py](../firmware/core/tests/credential_outside.py) lets both sides meet **python-cwt 4.0.0** and **pycose 1.1.0**. Each round has a new realm with one or two root keys, a Head with one or two keys for records, and a node. Both libraries found every signature right that Nona had made, and read the same claims. Both sides of Nona accepted what the libraries had made. Then one bit was changed, and nobody accepted that. On 26 December 2026 these were 600 rounds, and 1,020 more before the rules changed for the last time.
- [check_cddl.py](../spec/vectors/programs/check_cddl.py) asks the CDDL tool of the author of CDDL about all 443 roots, keys and credentials in the vectors that are in the strict form. The file with the structures allows exactly the 151 of them that have the right form. The first run found a mistake there: one rule had a name that every CDDL file already contains.

**Model tests of all state.** The library keeps nothing between two calls. But whoever uses it has to store the right things at the right time and hand them on. [epochs.rs](../crates/nona-credential/tests/epochs.rs) tries every order of events in two small worlds. In the first one a reader among strangers never takes a withdrawn Head again after it has once relied on the new epoch, wherever the power fails and however often it is started again. In the second one there are two good Heads, of which one can break down, the withdrawn one, a node, and a stranger who shows everybody whatever there is. The node or the Heads may also not find the other side any more. In the end the node always refuses the withdrawn Head. It is back at its home Head, if that is a good one and works, and otherwise it gets to another good one. That takes a key with each of them that nobody else knows. Only a node of the withdrawn Head that no good one can reach never hears of all this. Five of the rules behind that can be left out there, and each of them turns out to be needed. 66 faults were planted into the rules. The tests notice 56 of them. With the other ten no node is lost or cut off either. A larger model, which is not in the repository, has three good Heads, restarts, and handovers or a second raise of the epoch. No node is lost there either, in up to 22.9 million situations. The program of the owner is in none of these. The models of three readers have it. Two of them let every Head answer with the last epoch, and nothing went wrong. The third did not, and showed that the program could use an epoch twice after it had come back from a backup. With the rule of today that cannot happen in any order of its events, as long as the clock of its computer is right.

**Hostile vectors.** 637 of the 922 cases in the first two files must be refused, and each names the reason. Most of these credentials were changed first and signed after that, by somebody who has all the keys. Otherwise a wrong signature would hide everything else. Among them are a signature that is missing, one too many, or in the wrong place; a right signature over something else; numbers that are the same in their last 32 bits only; and names that differ in a single bit. For each check there is a credential that fails it together with the next one, so that the order counts, too.

**Fuzzing.** [both_sides.rs](../crates/nona-credential/tests/both_sides.rs) asks both sides 2,000 random questions in CI. About 1,600 of them are about credentials, and about half of these were changed before they were signed. By hand these were 36,500 more, and 18,000 before the rules changed for the last time. The program that computed the vectors is a third version of the same rules. Three of the readers below wrote one more each from the text of the chapter, and asked more than 300,000 questions without finding a difference. [The fuzzer](#the-fuzzer) looks for more.

**Bounded proofs.** For the C side, whatever arrives and however long it is: if a credential is accepted, then

- the whole message was checked before anything was taken out of it;
- all keys of its signer have signed it, one signature for each key and no more. For a Head these are the root keys that the reader has stored, and for every other node those of a Head whose own credential was accepted just before;
- it belongs to the realm of the reader, has the expected role and exactly the claims of that role, and names this Head;
- every public key in it can be used, none stands there twice, and the name of the node is the digest of its key;
- the epoch of the Head behind it is not below that of the reader, and it is given out, so that the reader can store it;
- an Extension or a Client is not withdrawn, and the time of a Client is not over.

What is refused is not given out. Whatever is refused because of its epoch, a withdrawal or its time had right signatures. If the Head behind a node is refused, that is the credential of the Head, and nobody has checked that of the node. For the Rust side the checks and their order are proved in the same way, that every key has signed, what a tag is, and that a fresh signature is checked before it is given out. As elsewhere, nothing leaves its memory, overflows, runs forever or panics. [The proofs](#the-proofs) has the limits.

**Size and stack.** Measured by hand on 26 December 2026, as for the encoding: 4,725 bytes of code and constants, and no static memory. What a reader knows takes 64 bytes, and what a credential says 80. At most 1,360 bytes of stack, to which the borrowed cryptography adds its own. The C code calls nothing outside the core but the interface to the cryptography and `memcmp`, `memcpy`, `memset` and `strlen`, so it cannot allocate. The whole core has 45,087 bytes now. The compiled Rust library contains no call to a panic.

**When the borrowed library fails.** [test_credential.c](../firmware/core/tests/test_credential.c) lets it fail at every single call, for credentials of every kind from the vectors, good ones and others. Then nothing is given out, nobody is blamed for it, and the next try gives the right result. [test_failures.c](../firmware/ports/psa/test_failures.c) does the same one layer below, between the port and the library, with every error that the library knows. A reader also let 3,200 of the 94,000 places fail at which the library asks for memory, with the same result.

**Do the tests notice a fault?** The program that made the faults for the conversation did it here, too: 711 in C, the new part of the port included, and 340 in Rust, of which 15 and 42 do not compile. The tests noticed 683 of the other 696 in C and 276 of the other 298 in Rust. The rest were looked at one by one, and they change nothing that can be observed: a first value that is overwritten, a check that another one repeats, a remainder that is too small to be anything. One of them, in Rust, leaves out the check of a fresh signature. Only the proof can notice that, because the library does not compute wrongly in a test.

Two readers planted 239 more in C by hand and found much that the tests had let through, see below. Now they notice all of these that can be observed.

**Readers with fresh eyes.** On 26 December 2026 five other instances of the assistant, which had not written any of this, tried to break it. In more than 300,000 questions of their own they found no difference between the two sides, no credential that was accepted and must not be, and none that was refused under a wrong name. What they did find:

- **The first version of the rules parted good Heads.** The first reader played the withdrawal of a Head through in every order. Each Head got only its own new credential, and that could travel only under a session. So as soon as the epoch rose, two good Heads refused each other and had no session left to change that. Now every Head gets all of them, and the credential of a Head needs no session.
- **A Head that had turned could shut out all others for good,** by entering them into the set of withdrawn nodes, which only grows. Now that set says nothing about Heads.
- **The second reader wrote a reader and a maker from the text alone.** All vectors for reading came out right at the first run. But some sentences were missing, for example in which two steps the random bytes go into a signature, and what a signer has to check. A maker also did not notice keys that do not belong to the realm. Now it does.
- **The third and the fourth took the C code apart** and found nothing wrong in it, but much that no test would have noticed: names that differ in their last bytes only, numbers that are the same in their last 32 bits, right values under wrong labels, the third of three signatures, more than 64 withdrawn nodes, a message that is taken apart without having been checked as a whole. There are 147 more vectors now. And 22 faults that were planted against the claims of the proofs went unnoticed, because a stand-in allowed less than the real function can do, or because a claim said less than its words. All 22 are noticed now. One result of the interface was a trap: a node could not tell bytes that make no key from a library that is busy, and might have made itself a new name.
- **The fifth wrote down from the corrected text what the three programs have to store and send,** and tried every order again, with the power failing at the owner's program, too. A withdrawn Head came back if it was added again with its old keys, or if the owner's program came from a backup. A Head that hears of a new epoch before it gets its own new credential was not allowed to sign anything, so its whole site would have stood still. And the authors' own model showed less than it said. All of this is corrected, and what cannot be prevented stands in section 7 of the chapter.
- **Other readers took the corrected state apart, and after that every correction.** Again nobody found a credential that was accepted and must not be. But rules for the withdrawal of a Head were missing or wrong. The owner chose the Heads that stay by names that the Head which had turned could exchange. A node that heard of the new epoch from a stranger first stayed cut off from its home Head. A new sentence kept the nodes of the withdrawn Head in the dark, and the program could use an epoch twice. All of that is corrected. Most of the rest came from keys that one Head makes for two others, because it knows them. Rules that were to make up for that had another gap in each round. So there are no such keys any more, and with them most of these rules are gone. The last round found a gap in what was left: a node that refused its home Head could only wait until that one found it. Now it asks.

As above, this is not the outside review of the last row.

## Capabilities

What a node offers, how a Head asks it, and what either of them refuses: [chapter 4](../spec/04-descriptor.md), [chapter 3](../spec/03-node-interface.md) and [chapter 0](../spec/00-conventions.md), sections 2 and 3 ([ADR-0040](decisions/0040-how-a-node-describes-itself.md), [ADR-0041](decisions/0041-how-a-node-is-asked.md), [ADR-0042](decisions/0042-errors-and-the-version.md)). The part of a Head is in Rust, in [crates/nona-capability](../crates/nona-capability/src/lib.rs). The part of a node is in C, in [nona/descriptor.h](../firmware/core/include/nona/descriptor.h), [nona/node.h](../firmware/core/include/nona/node.h) and [nona/reason.h](../firmware/core/include/nona/reason.h). For the comparison each language also has the other part, written for the tests only: a [node in Rust](../crates/nona-capability/tests/node/mod.rs), and a [reader of descriptors in C](../firmware/core/tests/read_table.h).

**Published vectors.** There are none, because the formats are Nona's own. So all cases are Nona's. Both sides have to give the stated result for each line of the first two files in CI, and the Rust side also for the third:

| File | Cases | Refused |
|---|---|---|
| [04-descriptors.txt](../spec/vectors/04-descriptors.txt) | 502 | 433 |
| [03-node.txt](../spec/vectors/03-node.txt) | 733 steps in 35 stories | 290 requests, by the node |
| [03-head.txt](../spec/vectors/03-head.txt) | 426 steps in 22 stories | 179 |

**Implementations by other people.** Nobody else has these formats, so only the form can be compared. [check_cddl.py](../spec/vectors/programs/check_cddl.py) asks the CDDL tool of the author of CDDL about the 523 descriptors in the vectors that are in the strict form, large ones in parts, and 760 times whether a payload can be a command, an answer, the state of an event or a reason. On 27 December 2026 the two files with the structures allowed exactly the 254 descriptors and the 318 payloads that have the right form. For one descriptor, with eight descriptions of data in one action, the tool finds no end.

**Model tests of all state.** A node remembers what it has reported, and a proof covers that, see below. The rest is up to the program of a Head: it has to begin anew with a node at the right moments (section 1.3 of chapter 3). [anew.rs](../crates/nona-capability/tests/anew.rs) plays these rules through in CI, in every order of events. A node and a Head are started again, the node also with other firmware. Messages get lost or come too late, somebody forges a reset, a command goes out in the middle of a beginning, the Head has to refuse what the node says about its descriptor or gives up its own request for somebody, one capability has a fault for a while, and the owner approves what is asked, or does not. All of that can happen any number of times. In none of the 821,979 states does the Head read a report by the wrong descriptor, not even one that somebody has held back since before the update. If nothing goes wrong any more, it begins anew four times at most, in whatever order things come. In the end it follows whatever the node lets it follow, or it has set the node aside for the right reason. Fifteen of the rules can be left out there, and each of them turns out to be needed.

What a Head knows after a command (section 4.4) has a small world of its own, [after_a_command.rs](../crates/nona-capability/tests/after_a_command.rs). Commands are carried out, refused or given up, somebody changes the property by hand as well, and everything that the two have said arrives at any later moment or never. In none of its 189,938 states does the Head state a value from before a command that was carried out. As soon as nothing gets lost any more, it knows how things are, does not have to wait for a report, and people cannot keep it from that by asking all the time. Each of the eight rules can be left out there as well, and is needed.

**Hostile vectors.** 902 of the 1,661 cases must be refused, and each names the reason. In some of them two things are wrong, which pins the order of the checks.

**Fuzzing.** [both_sides.rs](../crates/nona-capability/tests/both_sides.rs) lets both sides judge the same descriptors and lets the same node be asked, by a Head and by somebody who sends whatever they like. In CI these are about 53,000 answers. By hand they were 6.3 million more, for the last time on 27 December 2026. What the Head in Rust refuses to send, the node in C has to refuse as well, for the same reason. The program that makes the vectors is a third version of the rules, and one of the two readers below wrote a fourth from the text alone. Neither gives another result. [The fuzzer](#the-fuzzer) looks for more.

**Bounded proofs.** For the C side, whatever is asked, whatever the board says, whatever time it is, and after any number of calls:

- the board is asked to do something only if the request was made for the present descriptor, and only what this descriptor allows: with a method that is possible there, with as many values as it lists, and each of them of the right type and within the limits. For one request that happens once at most;
- a command of tier 2 or 3 is carried out only if it brings a value that stands for a moment of the last ten seconds;
- every request gets an answer. What a check refuses, it refuses for the first reason that applies, and then the board is not asked to do anything;
- what the node says about a property or about results is what the board has said, and `null` in the place of everything that the descriptor does not allow. The state of an event is the count, the time and the values as they were noted;
- a report goes out only for what somebody follows. After one that went out the next does not come before the pause is over, and there is another one in any case when the last one does not hold any longer. Of several that are due the oldest goes first;
- a table of a board is accepted exactly if it keeps the rules of chapter 4. Then the descriptor has everything that it announces, and nothing is written outside of the buffer.

For the Rust side it is proved, one capability at a time: exactly those are accepted that keep the rules, no request passes the check that the descriptor does not allow, nothing comes out of an answer that it does not allow, and what counts as new about an event has happened since the message before, also if the node was started again in between or has a slow clock. As elsewhere, nothing leaves its memory, overflows, runs forever or panics. [The proofs](#the-proofs) has the limits.

**Size and stack.** Measured by hand on 27 December 2026, as for the encoding: 7,023 bytes of code and constants, of which 4,929 are for the node, and no static memory. A node takes 40 bytes and 80 for each capability, besides its descriptor in the flash and once more in the form that is sent. At most 1,248 bytes of stack, those of the encoding included, to which the functions of the board add their own. The C code calls nothing outside the core but the digest and `memcmp`, `memcpy` and `memset`, and the compiler adds a function of its own that divides large numbers. So it cannot allocate. The whole core has 52,156 bytes now. The compiled Rust library contains no call to a panic.

**When the borrowed library fails.** It computes a single digest here, at the start. [test_node.c](../firmware/core/tests/test_node.c) lets that fail: then there is no node, and the next try works. What a node does if its answer or its report cannot be protected stands at the head of `nona/node.h`, and a reader played that through with the conversation of chapter 2.

**Do the tests notice a fault?** The program that made the faults for the conversation did it here, too: 1,066 in C and 551 in Rust, of which 30 and 58 do not compile. The tests noticed 998 of the other 1,036 in C and 478 of the other 493 in Rust, one of them only by the comparison of the two sides. The rest were looked at one by one, and they change nothing that can be observed: an array that is larger than it has to be, a first value that is overwritten, a limit that another one implies, a check of something that a fault in the board would have to change while it is written. The first rounds had missed some that can be observed, such as numbers of three digits in a path, a list of four values, and a range that is the wrong way round in the arguments of an action. There are vectors for them now. Two of the readers of 27 December planted 172 more by hand, such as a node that reads its board twice for one report. Of these, nine that can be observed got past everything that CI ran, and each of them has a vector or a test now.

**Readers with fresh eyes.** On 26 December 2026 two other instances of the assistant, which had not written any of this, tried to break it. One took the chapters and wrote its own reader, node and Head from the text alone. The other one took the code, and let the node in C talk to a Head for whole days, as the lines at the head of `nona/node.h` say, over links that lose, forge and delay messages. Each had several rounds, because every correction was read again. They found no difference between the two sides that matters, no command that was carried out and must not be, and no way for the text of a node to a model. In the last round nothing serious was left. What they did find:

- **The first draft lost presses of a button.** Nothing in the first answer of a follow counted as new, so nobody acted on a press between two follows, and there are two of them whenever the key is replaced or the link was down. The first correction went too far: a press from an hour ago would have opened the garage when the link came back. Now an event says how often it has happened and how long ago, a rule finds out what is new, and nobody acts on a wish that is older than ten seconds. The ten seconds hold for commands, too.
- **Nobody noticed that a node had lost its followers,** for up to an hour. A node that finds that nobody follows any more asks its Head something now.
- **The rules for putting that right had another gap in each round.** First every reason had an answer of its own, and a node with new firmware was not followed. Then a single capability with a fault could set the whole node aside, or keep the Head busy without end. Then a beginning could cut off the one before on a slow link, again without end. And whoever had asked in vain forgot it as soon as anything else got through, on both sides. What helped was one procedure for all reasons, and then the model above that tries every order of events. It came late. With it at hand from the beginning, most of these gaps would have shown themselves at once.
- **A number could change its meaning.** With new firmware a rule for a lamp could have switched a heater, or a rule for 50 per cent could have meant 5. Now the chapter says when a number still means the same, and the crate compares it.
- **The lines at the head of `nona/node.h` had traps,** which matters because whoever makes a node copies them. The loop could run without end if a value changes quickly. A report that could not be protected was forgotten, and so was one that had to wait. An answer that had to go out a second time was overwritten by a report. A wish for a new session was answered with a refusal. All of that is corrected, and the lines were played through as they stand.
- **A correction starved reports.** After the first round the oldest report went first, but one that had to wait counted as reported. On a node that wakes up seldom, only the first of three quick values ever got through. Now a function of its own makes a report when its turn has come.

**A second check.** In the night to 27 December four more instances read all of it, each a part: the rules, the C side, the Rust side and the documents. A fifth tried to refute every finding. They found no way to have a command of tier 2 or 3 carried out late or twice, and no difference between the two sides and the program behind the vectors in more than half a million questions. What they did find is in the rules, the comments and the vectors:

- **A command that got no answer could end a beginning,** if the text was taken at its word, and then nobody followed anything for up to an hour. And a report that somebody had held back since before an update could be read by the new descriptor. The model had left out both. Both are in it now, with a rule for each.
- **A written lock could be open while the Head said that nothing had come of the command.** The node opens it, loses its power by that, and refuses the repetition, of which the Head hears nothing. Now section 4.1 of chapter 3 says what a Head may claim after a refusal.
- **An approval could be stored by halves,** and a stricter policy of the owner could be taken for the tier of the node.
- **About twenty rules of the tables had no vector,** among them that a property of tier 3 needs a proof. A node without that rule passed every file. See [the programs behind the vectors](#the-programs-behind-the-vectors).

After that a reader who had seen nothing of all this held only the changed sentences against the rest, and found four wrong ones among them. One said "nobody knows" also where a refusal is certain. One blamed the link where only a restart can be the reason. One forgot that a policy can be stricter than the descriptor. And one could have lost such a policy in a power cut. They are corrected. The same reader looked at the corrections as well, and a few more words changed. In a simulation of 180,000 commands of tier 2, with power cuts at any moment, the Head never said wrongly that nothing had come of one. With a property of tier 1 that can still happen, and section 4.1 of chapter 3 accepts it.

One more instance read what had changed after that, and another one tried each of its eight findings with programs. Seven of them stood, and these places have other words now. The most important one: by section 1.3 of chapter 3 a Head could ask a node that is set aside for what it wants to follow, although chapter 4 forbids that. No code had to change, only texts and comments.

As above, this is not the outside review of the last row.

## The programs

`nonad`, `nona` and the simulated node ([ADR-0048](decisions/0048-how-nonad-works.md)). They are no protocol code, and most rows of the table say nothing about them. But the specification leaves duties to them, nearly all of them about the order of events, and a program that starts the real thing and waits tries only a few orders. So CI does this:

**Every order of events, where the Head decides.** When it begins anew with a node ([anew.rs](../crates/nona-head/src/anew.rs)), and what it does with a command and may say about it ([wish.rs](../crates/nona-head/src/wish.rs)), is code that has no surroundings. For each of the two a test plays a small world around that code, in every order of events: messages get lost or come late, the node is started again, also with other firmware, somebody holds a message back. In none of the 411,240 states of the first world does the Head read a report by the wrong descriptor, and from each of them it finds back to what it wants to follow. It does so as well if two people read or switch something all the time, and neither of them ever waits for more than one request of the Head's own, except for one more after each refusal because the node shows another descriptor. In the second world the node is started again once, and 25 seconds pass. In none of its 219,974 states does the Head say anything about a command that is not so, with the one exception that chapter 3, section 4.1, allows: if a property that can do no harm was written and the node was started again right after that, the Head can say that nothing has come of it.

**Whole programs in a world of their own.** [worlds.rs](../crates/nona-head/tests/worlds.rs) runs the code of `nonad` against the code of the node, in C. The clock, the network and the storage belong to the test. So an hour takes a moment, and everything can fail:

- The life of a node, from the realm to its withdrawal with two updates in between, takes 23 writes at the Head and 17 at the node. The power fails at each of them, before it or after it. Or somebody kills the program there, and the power fails at one of its next writes, so that something is gone that it has read already. Or the storage refuses the write. The story gets to its end each time, and what either program has said is done stays so. A node that is withdrawn stays out, and no number protects two different messages.
- Somebody toggles the relay while messages get lost, arrive twice or take seconds, and while both sides lose their power now and then, or stand still for up to 100 seconds, as if the computer had slept. In about a thousand tries in CI, and in 24,000 by hand, the Head has said "done" only of what was carried out once, and "nothing has come of it" only of what was not. Nothing was carried out twice.
- Somebody switches the relay in different ways, over links as bad as those, and others look again and again what the Head says about it without asking the node. They have looked 11,000 times in CI, and more than 200,000 times by hand. The Head has never told how it was before a command. On links like these it says how things are in every third look only. In the others it says that it does not know, or it has not heard anything yet since a start. If nothing gets lost, it knows how things are as soon as the question after the command is answered. In every fourth of these worlds two more people ask something all the time.
- Whoever follows a node knows in the end how it is, and hears of no press of a button twice.
- After a restart people wait as long as [the guide](demo.md) says, if nothing gets lost: a moment for the node, and never more than ten seconds, however long it was away; about 15 seconds if it is both; and a minute and a half at most for the Head alone.
- If the network of the Head was away for a while and somebody asks the node something when it is back, the answer comes within ten seconds, and mostly at once. What the node reports by itself can take a quarter of an hour. In the test the network is away for up to eight hours, and nobody has to find the other computer in it again. In a real network macOS can need more than half a minute for that ([ADR-0056](decisions/0056-a-head-listens-at-one-stated-address.md)).
- Fifty-seven shorter stories: several people want something at the same time or all the time, or leave before it is done, a request of the Head gets lost, a file is gone or damaged, a report says that it holds for years, somebody forges messages until half of the key is used up or passes on all of them for a while, and so on.

**By hand, a node that says whatever it likes.** One of the instances of the assistant below wrote it, and it has the right keys. In 1,500 random worlds with six million steps the Head never stopped, never ran in circles, and never said anything about a command that was not so.

**The demo with the real programs.** [demo.rs](../crates/nona-cli/tests/demo.rs) plays it in 25 seconds, from an empty folder to the request that is refused. A program between the two records each datagram. Every one of them is protected, belongs to a handshake, or is empty. No request of the Head can be found in any, no name, and no eight bytes in a row of any file that the Head, the owner's program or the node has, their keys among them. The same search finds all of it if nobody protects it. The test also looks at the files: the root key is only with `nona`, and a shared key only with the two that share it.

**An attacker who sends everything again.** In two more tests of [demo.rs](../crates/nona-cli/tests/demo.rs) the program [attacker.py](../attacker/attacker.py) stands between the Head and the node, and records everything. Nothing of the files of the realm can be read in the recording, no name, and no request. Then it sends all of it again, from the two addresses that they take for each other, and at the same time from one of its own: in order, backwards, three times mixed, and three times with a changed bit in each.

- The relay does not switch a single time, also if somebody has started the node again right before, or both programs. The node counts what arrives, and the test fails if more than one datagram in ten gets lost.
- The Head does not take an old report of a button for a new press.
- After all that the two still do what their owner wants, each thing once.

In a third test the attacker is alone. The test itself is the Head and the node there, and compares every copy that it gets. CI plays all three with every change. By hand the recording also came from tcpdump, without anybody in between.

**One address.** [address.rs](../crates/nona-head/tests/address.rs) starts `nonad` at an address and looks that it answers there and from there. Then it asks the system at which addresses somebody has this port, and it has to be this one alone. An address that stands for many, or that the computer does not have, is refused with a reason. What `nonad` says when it cannot send, or when its address is gone, has tests of its own.

**Two other instances of the assistant** tried to break this on 2 January 2027, before it was finished. One took the code, and the other one played the guide as a newcomer. They found about twenty points. The most important ones:

- **On Linux a few hundred forged messages could have stopped the whole Head.** If nobody answers at an address, the system keeps the datagrams for it for some seconds. Once it has a few hundred of them, sending waits, and `nonad` sends in the one thread that decides everything. Now it waits a few milliseconds at most, and the simulated node does not wait at all. What is left of that is [open question 81](open-questions.md#to-find-out). This was found in the sources of Linux, and nobody has seen it happen. Linux limits this on purpose, and the mistake was ours.
- **The tests passed although the attacker left out every second datagram,** or changed no bit, or `nonad` never said that it could not send. Each of that turns a test red now.
- **The attacker said that nothing can be read,** although it had not read all of a damaged recording.
- **Two documents promised too much:** that one address keeps out everybody from other networks, and that everything goes on by itself when the address is back.

Then both looked at the corrections. One of the new tests could not have passed on Linux, and the first cure for the waiting was only half of one.

These tests were tried with planted faults as well. They turn red if the node takes a request twice, if it wants no proof after a start that a request is new, if the Head takes an old report again, if `nonad` listens at every address, and in seventeen more cases. They do not notice if the node takes only the very last request once more, because after a command the Head always asks something. The test vectors notice that.

**Do the tests notice a fault?** By hand, on 27 and 28 December 2026, 241 faults were planted one at a time into the code that decides in `nonad` and into the program of the node: a rule left out, two steps in the wrong order, something said before it is stored. The first tests missed 41 of 89. Now they notice 230 of the 241. With the simulated node nobody can see the other 11. For some of them another part does the same a moment later, and the rest needs a node that breaks its own word or a library that fails.

That was one list. Two other instances of the assistant planted other faults later. Of 43 in the Head the tests had missed 18 that can be seen, and each of these has a test now. **Of 44 in the program of the node `worlds.rs` notices 11.** Most of the other 33 are about a library that fails, an address, or a branch that is seldom reached. The code was right in all of them. But whoever changes `extension.c` cannot rely on these tests alone.

**Three other instances of the assistant** began from nothing on 27 December 2026. One held the Head against the specification, one did the same with the program of the node, and one came as a newcomer, played the guide, and compared the documents with what happens. The first two also wrote tests and hostile programs of their own. Together they found about a hundred points, more than half of them small ones. These had to do with more than words:

- **The Head said "withdrawn, and that is for good" before that was stored.** If the storage failed then, the node was back after the next start. And if the file with the withdrawn nodes was lost, all of them were back without a word.
- **One node could keep the Head busy for everybody.** The Head read the whole descriptor for each message. For the longest one that took a seventh of a second, and it takes 0.05 ms now. A node could also fill the log and wear out the disk with one handshake after the other.
- **Programs that were gone kept their connections,** until the Head could not open its own files any more.
- **The ten seconds of a command began when the Head took it up,** and not when the person gave it. After a pause of the computer an old command could still go out.
- **After a pause both sides gave up first what had been answered long ago.** Chapter 2, section 2.4, wants it the other way round. So a person heard that nobody knows, although the answer was there.
- **If `nonad` ended in the middle of a command, `nona` said that nothing had come of it.** The relay had switched.
- **The node could use a number twice** if the storage had lost the record with the number and not the one with the session.
- **A Head that doubted whether the node had its session asked all the same.** Chapter 3, section 1.3, had left that open, and says now what is right.

**Two more instances** then went over everything that had been changed, again without knowing the reasons: one over the code, and one over the texts, the messages and the guide. They found 45 points, and none that was as serious as those above. The most important ones:

- **The Head could stay without news of a node until somebody used it,** if it had to refuse the answer about the descriptor a single time. The model had never tried that. It does now, and chapter 3 says what happens then.
- **A person had to wait for a request that the Head had made for itself,** for up to 45 seconds after a node had been away for a minute.
- **A command that can do harm still went out when its person had left,** although nothing had been done so far and the Head knew that.
- **`nona` asked for patience where waiting never helps:** if the Head has no keys for a node, or cannot use its descriptor.
- **Somebody who made the first real board after the header** would have had a button that says "just now" up to a minute late.

All of that is corrected, and nearly all of it has a test that would notice it.

**One more instance** read what had changed after that, and found that one of the corrections was wrong. So that nobody had to wait, the Head now gave up its own request. But then it forgot that one, and an outage of eleven seconds at the wrong moment could leave it without news for a minute, or for ten where reports hold for longer. Neither of the two models had that event. Both have it now, and with it a rule that brings the Head back. It also found eleven smaller things, for example that `nona nodes` could call a node connected that had been off for an hour, and read what became of each of them.

**Three more instances, and one that doubted them,** came before all this was merged. Again they began from nothing: one took the side of the owner, one the program of the node, and one the Head. The fourth tried each of their findings again. They found no way for a hostile node, a stranger or a loss of power to do real harm. This had to change:

- **`nona init` could give the Head its credential before the root key was certainly on the disk,** if it had been interrupted at a bad moment and was started again.
- **The program of a node could write into the folder of another one.** That happened if somebody erased the folder while the program ran, and admitted a new node in the same place. Then a stored number went down. A test plays that with the real programs now.
- **Of 43 faults that they planted in the Head, the tests had missed 18** that can be seen (see above).

**And one flaw came out when the demo was played by hand.** Right after a command, `nona show` told how things had been before, as if they were so now. Here that lasted for a tenth of a second. With a lost report it could have been a minute. Chapter 3 had said nothing about it. Section 4.4 is new, and so is its model.

**One more instance** then read this correction, again without knowing the reasons, and found a dozen points. The most important ones: if a node went off right at a command, whoever followed it went on believing the old state for up to two minutes. On a slow link, somebody who switches something every few seconds could keep the Head from hearing of it at all. And chapter 3 let a Head give up a question earlier than chapter 2 allows. All of that is corrected. What stays is the price: on a link where an answer takes a second, several commands in a row take nearly twice as long ([ADR-0048](decisions/0048-how-nonad-works.md)).

**Four more instances** came right before the merge, and did not know the reasons either. One read the code of the Head and let it run in 17,000 random worlds of their own, one played the guide and more than forty other things with the real programs, and the other two tried again what those two had found. In none of those worlds did the Head tell an old state as the present one. This had to change:

- **Two programs that asked something all the time kept the Head from its own questions,** for as long as they went on, although nothing got lost and each of them waited for its answer. After a command nobody heard any more how the relay was, and the Head did not look at a node that had come back with other firmware. What people want had always gone first. On one computer not even 24 programs could bring that about: it takes a link on which an answer takes longer than a program needs for its next question. There even one program was enough if it did not wait for its answers. Now the Head goes first when it has waited twenty times as long as they do. No model and no story had a crowd in it. Two models, some stories and some of the random worlds have one now.
- **A person's question was given up after ten seconds,** also if the node had acknowledged it. Chapter 2 wants the Head to wait longer then, because a challenge can be on its way.
- **If the credential of the Head was damaged, `nonad` said that only a new realm helps.** But `nona init` can bring it back.

The models and stories had not shown what such an order costs people on a slow link. **Three more instances** and many trials did, and it was changed until it cost little ([ADR-0048](decisions/0048-how-nonad-works.md) has the numbers, and what else was tried).

One more thing came out on slow links: if an answer took between eight and ten seconds, neither the people nor the Head got any, because each cut off the other. The Head waits for up to nine and a half seconds now, and only from there on it is still like that. What stays: if somebody gives one command right after the other on a link that takes more than five seconds, most of the answers come too late ([ADR-0048](decisions/0048-how-nonad-works.md)).

None of this is the outside review of the table's last row, because all of them are the same assistant, with the same training.

**What this does not show.** The programs were stopped for a while, in the tests and by hand, but no computer has slept, so nobody has seen the ten seconds go on during that. The network is the loopback interface. By hand the node once ran on a second Mac in the same Wi-Fi, on 2 January 2027. Reading, switching, its button and the attacker went as on one computer. Then the Wi-Fi of the Head was off for a minute, and the node came back by itself ([ADR-0056](decisions/0056-a-head-listens-at-one-stated-address.md)). CI does not repeat any of that. The attacker only repeats what it has seen: it holds nothing back, makes up no message and poses as nobody. Whether a disk keeps what it says it has stored is up to the disk.

## The fuzzer

A random message is seldom interesting. A fuzzer keeps an input that has reached something new in the code, changes it, and so gets further and further in. [fuzz/run.py](../fuzz/run.py) runs one by hand, with both sides in the same process ([ADR-0036](decisions/0036-a-fuzzer-for-both-sides.md)). It stops at a panic in Rust, at anything that a sanitizer reports in C, at every difference between the two, and at an input that takes more than 20 seconds or 4 GB of memory. The targets:

| Target | What the fuzzer decides |
|---|---|
| `messages` | The bytes that arrive: CBOR, messages and datagrams of CoAP, blocks, and each message of a handshake |
| `capabilities` | The bytes of a descriptor, of a request to a node and of the answer of one, as they may arrive. Or the choices in the random questions and stories of the tests |
| `credentials` | The bytes of roots, keys and credentials, as they may arrive. Or the choices in the random questions of the tests, where a credential is changed first and signed after that |
| `edhoc`, `handshake`, `oscore`, `transport` | What happens in the random stories of the tests: who sends what, what is changed on the way, when the power fails, how long somebody waits |

On 25 December 2026 each of them but `capabilities` and `credentials` ran for ten minutes on three processor cores. These were 4 million inputs, and nothing was found. The stories of handshakes were the fewest, 28,000, because each of them takes several multiplications on the curve.

It has to notice something, too. Six faults were planted, three on each side, such as a byte read behind the end of a message, an ID that is one byte too long, or a place that is never freed. It found each of them within a minute, without having learned anything before.

But the script around it could miss a find. When libFuzzer starts several processes, it first tries whatever it has already, and says nothing about an input that fails there. It also goes on after one that takes too long. So for a fault that one of the seeds reaches, the script said that nothing was found. Now the files decide that libFuzzer writes for each find. Five more faults show that this works: for a seed a difference between the two sides, an endless loop, a read behind the end of an array and 5 GB of memory, and a crash for an input that an earlier run had learned. Every run also begins with the files that earlier ones have left. So a find is not lost if a run is interrupted or killed, and it counts until the fault is gone. The ten minutes above had left no file. With the new script each target ran once more, for five minutes, and nothing was found in 1.4 million inputs.

On 26 December 2026 `credentials` ran for ten minutes on three cores as well. These were 127,082 inputs, and nothing was found. So did `capabilities` on 26 and on 27 December, with 548,146 and 704,268 inputs, and nothing was found either. On 27 December 2026 `transport` ran for ten minutes once more, after the condition for a new follow had changed. These were 1,224,260 inputs, and nothing was found.

## The proofs

A test tries a case. A proof covers all of them, within limits that have to be stated. [ADR-0032](decisions/0032-proofs-of-the-protocol-code.md) says how these are made. Two scripts run them, by hand:

| | C, with CBMC 6.11.0 | Rust, with Kani 0.69.0 |
|---|---|---|
| Script | [firmware/core/proofs/prove.py](../firmware/core/proofs/prove.py) | [crates/prove.py](../crates/prove.py) |
| Proofs | 180, each for 64-bit and for 32-bit addresses | 117 |
| Messages, values and buffers of the encoding and of CoAP | Any size | Up to 16 bytes |
| Messages of a handshake | Any size | Up to 8 bytes, or 12 with what stands in front of them |
| Credentials | Any size | What a record, a key and the claims are is up to the tests. The checks are proved for anything that these can be |
| Capabilities | A node has two, and a table three, each with up to four values. Texts, bytes and what they stand in have any size | One at a time. An answer has up to 6 bytes, or 7 items of any kind, and a request up to 2 values |
| Time on the development machine | 29 minutes, six at a time | 11 minutes, four at a time |

On 27 December 2026 every claim held, and everything that has to be able to happen could happen.

### What the proofs assume

- **The cryptography is perfect.** A message opens only if the other node has protected it, and only as what it was.
- **The other node is honest** and keeps the same rules. If both nodes are Nona's, that is what the proof shows for each of them. The proof of a conversation in C does not need this: there, anything can arrive.
- **The caller does what the library asks for.** It reports a number as stored only when it is, and never writes a lower one over a higher one. It makes one context from a key and no second one, and starts it with the stored number. It drops open requests together with the key. And it reports a shared key as stored only when it is.
- **Some things are smaller than they could be.** For OSCORE, a message has at most three options in C wherever the code goes through all of them, and two in Rust, where IDs have up to two bytes as well. In C nothing is larger than 2^48 bytes, or 64 KiB with 32-bit addresses. A conversation has room for two follows in each direction in C, one that something happens to and one to which nothing may happen, and for one or none in Rust. In the same way a Head has two nodes there and two places for handshakes, but four where it chooses the one that has to go. Where the signatures of a record are compared with the keys of its signer, there are up to 13 of each in C, and more keys do not fit into a root. In Rust there are up to three. A reader knows up to three withdrawn nodes in C and two in Rust. What counts as new about an event is shown for messages within a minute, and for a clock of the node that is slow by a second at most in that time.
- **A board leaves its things alone.** Its table never changes, and a text or bytes that it gives stay as they are until the answer is written.
- **The check of UTF-8 in Rust's standard library** is taken for granted. The one in C is Nona's own and is proved.
- **The compilers are right.** The proofs read the source, not the machine code.

### What they found

No fault that anyone could use. Some improvements came out of the work all the same:

- Both readers of the encoding were rebuilt in smaller parts, so that each can be proved. All the rows above were then repeated for them. Planting faults in the new C reader showed that two mistakes in the order of map keys would have passed every test. There are vectors for them now.
- In Rust, a sealed message that was shorter than its tag left the caller's buffer as it was, instead of filling it with zeros. OSCORE never gets that far, because it checks the size first.
- The first versions of the proofs had gaps of their own. One proved nothing, because a check had been switched off. Another let the power fail only between two calls. A third relied on a promise that nobody had proved. A reader found one more of that kind: the proofs of the exchange took the sizes of the four messages for granted. Now those of EDHOC claim them. This is why every proof has to show that something happens in it, and why faults are planted for the proofs, too.
- The faults that were planted for the conversation in C showed five things that no proof had claimed: that whatever is due stays due until it goes out, that an acknowledgement which belongs to a message is taken, that a follow is refused only when there is no room, that an old key is wiped before the new one is used, and that a number which the storage reports late for an old key says nothing about the new one. All five held, and they are claimed now.
- For the handshake they found nothing wrong in the code, while the second reader found gaps in the rules. That is no accident. A proof shows that the code keeps the rules that somebody has stated, and not that these are enough. What the reader found is claimed now, too.
- The faults planted in the exchange around the handshake brought more claims: that no two handshakes or sessions of a Head have the same ID; that nothing which is due later is forgotten; that a node asks at most one question in a minute because of calls; and that it does not matter what was in the memory before. One fault showed that a sentence on this page was not proved at all: a request goes to every address that a node knows. All of these held, and they are claimed now.
- The second review of the handshake found five more sentences on this page that said more than the claims: that a handshake begins neither before the random part of the shortest wait is over nor before the longer wait after a failure, that the key which opens message 3 or 4 and whatever comes out at the end are made from the shared key, that the labels of the key schedule are all different, and that a call is never forgotten, not even when a handshake begins while it has to wait. A fault against each of them had passed. They held as well, and they are claimed now.
- The stricter condition for a new follow showed one more thing that no proof had claimed, although the conversation relies on it: that OSCORE protects an answer with an Observe option only if its request asked to follow, and only if the option is empty and there once. It held, and it is claimed now.
- For the capabilities the planted faults showed seven claims that were weaker than their words: that a node only starts if its hash was computed, that nothing is left of one that did not start, that a table is refused because of the board only if the board lacks something, that an array with nothing in it is no payload, which reason stands for which fault in a block, that a descriptor is never too long, and when a report is due in any case. The last but one could not fail, because no table in the proof was large enough. And for the last one the proof had asked the very function that it was about. The code was right in all seven. It was wrong in an eighth case that a reader found: if somebody writes how many values there are and forgets the list, the node read it at address 0 instead of refusing the table. No proof had ever handed out such a table. Now they do.

### Do the proofs notice a fault?

They got the same planted faults as the tests, one at a time. This is what they noticed:

| | Encoding | CoAP messages | OSCORE and the interface to the cryptography | Datagrams and blocks | The conversation | EDHOC | What is around the handshake | Credentials | Capabilities |
|---|---|---|---|---|---|---|---|---|---|
| C | 52 of 103 | 14 of 16 | 56 of 118 | 223 of 234 | 115 of 120 | 48 of 120 | 101 of 120 | 470 of 578 | 722 of 760 |
| Rust | 27 of 60 | 8 of 11 | 55 of 106 | Not tried | Not tried | Not tried | Not tried | Not tried | Not tried |

The first three columns are from 23 December 2026 and the faults that were chosen by hand. The next four are from the day after, with those that a program made. The last three of these are samples, because some of the proofs take minutes. In that for the conversation one fault ended without a result, because the proof ran out of memory. The column for credentials is from 26 December and has all of them but 62. Those change the numbers at the top of the two files, such as the labels of the claims. No proof says what these numbers have to be, and the vectors notice every one. The column for the capabilities is from the night to 27 December. It has every fault for which there is a quick proof, and 40 of the others. Left out are 73 that change numbers of the format or the code of a refusal, which the vectors notice as well. For three faults the proof did not end within six minutes. Of the other 35 that went unnoticed, 15 change which entries a descriptor gets, which is up to the vectors, and the rest change nothing that can be observed.

In the exchange around the handshake a reader planted 316 more by hand on 25 December. The proofs in C noticed 272 of them, and 311 since the claims are stronger. Two of the other five change nothing at all, and the stories notice the other three.

The others change something about which the proofs claim nothing: which messages have the right form, what a refusal is called, the limits on size, and whether a node gets on again after a restart. The tests notice those, except for the few that change nothing at all. In turn the proofs notice two faults in the Rust code that no test can bring about: a number that is taken only after the cipher has failed, and a size that wraps round.

## The limits for the chip

[firmware/limits.py](../firmware/limits.py) compiles Nona's own C code for the ESP32-S3 and holds it against limits. CI does that with every change. The owner has allowed the compiler for it ([ADR-0050](decisions/0050-the-first-real-node.md)): the one of ESP-IDF v6.1.1, always in this version, and checked by its checksum. On a development machine with ESP-IDF the same command works, and takes a second.

| | On 29 December 2026 | Limit |
|---|---|---|
| Flash | 45,337 bytes | 50,000 |
| Static memory | None | None |
| Memory of a node, which the program of a board hands to this code | 12,856 bytes, for 16 capabilities and a descriptor of 1,024 bytes | 14,000 |
| Stack | 2,480 bytes | 2,700 |

That there are limits is the owner's decision. The assistant proposes the numbers, about a tenth above those of that day. If somebody needs more, they raise the limit in the same commit and say why in its message. These limits do not take the place of those that [ADR-0043](decisions/0043-limits-of-the-session-profiles.md) proposes. A node with room for 16 capabilities and a descriptor of 1,024 bytes needs 16.6 KB together with the borrowed library, and the limit there is 16. So the program of a board has to ask for less.

**What it counts.** All C code of a node together: the core, its port to the borrowed library (TF-PSA-Crypto, the cryptographic half of Mbed TLS), the program around the core, and every new file that ends in `.c`. It is compiled for size, as ADR-0043 recommends for the firmware. The program has a list of what is left out: the tests and proofs, the program that measures, the boards, the port to a computer, and the part of a Head. In C there is a Head for the tests alone.

- **Flash** is code and constants. On 28 December a program that only shows sizes was built outside CI, a variant of [firmware/measure](../firmware/measure/README.md#flash-and-static-memory) with Wi-Fi and the program around the core in it. It is not made to run, and this variant is not in the repository. Nona's code had 44,561 bytes there, and the same functions have 45,189 here. A part of the difference comes from calls to the borrowed library, which are shorter in a whole program. The sizes of the parts further up are from an older compiler, and were counted before the linker had left anything out. So together they are more.
- **Stack** is the deepest chain of calls. The compiler writes down how much each function takes and whom it calls. Where that is not enough to add it up, the check fails: if a function takes more while it runs, if it can call itself, or if there is a call through a pointer and the program does not say where that leads. Outside CI the numbers of all 333 functions were compared with the machine code of the same build. They are the same.
- **"No allocation"** means that whatever this code uses from outside has to be on a list. There are four functions of the C library on it, three that the compiler adds for large numbers, nine that the platform and the board hand over, and for the port those that it needs of the borrowed library. `malloc` is not on it.

**What it does not see.**

- What the borrowed library, the C library, the platform and the functions of a board need comes on top, memory from the heap as well. For the borrowed library that is measured on a board with this chip, the M5Stack StickS3, and ADR-0043 proposes limits for Nona's code and this library together.
- **The chain that needs the most stack on the chip is not the deepest one here.** It leads into the borrowed library, where the shared secret on P-256 is computed. When it was [measured](../research_notes/Session%20layer%20on%20the%20ESP32-S3/measurements.md), it took 3,360 bytes, most of them in the library. That was without the program around the core. With this program Nona's own functions in this chain take 1,136 bytes today, by this count, so these are no part of the 3,360. Some of them can grow a lot before the limit notices it: with 800 bytes more in `nona_edhoc_receive_2`, for example, this check would stay green. Only a measurement on the board shows that.
- One part by itself. The limits are for the sum of all parts and for the deepest chain of calls. A small part such as the encoding could grow to three times its size before they notice it.
- The Rust side. [ADR-0026](decisions/0026-own-protocol-libraries.md) forbids allocation in C only. Whether the compiled Rust libraries contain a call to a panic is still looked up outside CI.
- Nona's own code for ESP-IDF and for the first board with a chip. It comes later in Phase 1 and cannot be compiled without ESP-IDF. The boards are left out already, and the port for ESP-IDF will be. Whether the firmware is built with the settings that are used here has to be looked at then.
- A second structure for which a board has to provide the memory, if there is one some day. The program counts only `nona_extension`, so somebody has to add the new one.
- The library as it is on the chip. The port is compiled with the one of the tests on a computer: TF-PSA-Crypto 1.1.2 with only what the core needs. The chip has the older one of Mbed TLS 4.1.1, and ESP-IDF switches on more of it. Outside CI the two were compared. With the one for the chip, one function of the port takes more stack and seven take a little less, and the deepest chain is the same.
- Files that do not end in `.c`, a function in a header that only a board uses, and code that only a setting of ESP-IDF switches on. What is placed in RAM on purpose counts as flash only.

**Does it notice a fault?** CI asks that itself. With every run it plants a `malloc` in a new file, and then two arrays of 1.5 KB on the stack, in two functions of which one calls the other. It fails if the check does not turn red for the right reason. On 29 December 2026, 95 changes that it has to notice were planted on the development machine, one at a time. The present version turns red for each of them, for the right reason:

- `malloc` and its like, in the core, in the port, in the program around the core, in the part of a Head and in a new file, also through a pointer, and as a name that may stay open when the program is linked (a weak symbol);
- an array of 3 KB on the stack, in the deepest function and in a small one, 300 bytes more in the deepest, an array whose size is known only when the program runs, a function that calls itself, and two that call each other;
- code that has grown over the limit, by a table of 5,000 bytes and by a function of 7 KB;
- one byte of static memory, 2,000 bytes more for each node, and memory that only a board would use;
- a new file and a new folder with code that only a board or a platform would call;
- calls through a pointer to functions of its own, also if somebody calls these directly as well, and if it is a board that hands them over. For four of them the right depth was known, and the program comes to the same number;
- a call from the core to the borrowed library, `printf`, numbers of the type `double`, and a number of 64 bits that loses its upper half without a word. No test on a computer notices that one, because a size has 64 bits there and 32 on the chip.

50 changes that do no harm passed, such as a hundred bytes more, a function that moves to a new file, or another name for one. Two more passed because of the gaps above: a second structure of 9,000 bytes for a board, and the 800 bytes in `nona_edhoc_receive_2`.

**Other readers.** More instances of the AI assistant, which had not written the program, went over it on the same day. They planted most of these changes and found gaps. These are closed, or named above. Of the closed ones these three matter most. The first version counted only what the program around the core calls, so a new file for the cable or for the storage would have gone past the limits. The second still missed a new folder. And the third took every function that a board hands over for a foreign one. If it is one of Nona's own, as one for the storage may be some day, its stack was not counted.

## The borrowed cryptography

[ADR-0030](decisions/0030-symmetric-cryptography.md) names the libraries. The bar is not made for them, but Nona relies on them, and one of the Rust packages, `ccm`, has never been audited.

- **In CI,** both libraries have to give the results of RFC 5869, RFC 3610, RFC 8613 and NIST that fit Nona's algorithms ([02-cryptography.txt](../spec/vectors/02-cryptography.txt)), and the same bytes for 30,000 random questions. For P-256 these are the keys of the draft, random ones that are none in half of all cases, and the 317 cases of Wycheproof that can be told by the x-coordinate alone. For signatures they are those of [01-signatures.txt](../spec/vectors/01-signatures.txt) and about 1,000 random ones, half of which were changed, and 500 random key pairs. The interface to the cryptography gives nothing out when an algorithm is unknown, a size is wrong or the library has no place for another key ([test_crypto.c](../firmware/core/tests/test_crypto.c)).
- **By hand,** on 23 December 2026, both gave the stated result for all 1,122 cases that NIST and Wycheproof have for AES-CCM with keys of 128 bits, whatever the size of nonce and tag, and for the 83 cases of Wycheproof for HKDF with SHA-256 that Nona's interface can express.
- **The project behind the package `p256` advises against P-256 for new applications** since 4 December 2026. That is about the curve and not about the package. Nona keeps it, but nothing that is to last rests on it alone ([ADR-0049](decisions/0049-nothing-rests-on-an-elliptic-curve-alone.md)).
- **The Rust packages contain calls to a panic,** which Nona's own code does not: for a message of 64 GB or more, for more key material than HKDF can give, and for a state of the wrong size inside the cipher. Reading the code showed that none of them can be reached from outside. The packages for signatures contain some, too. What they get from outside is a key of 65 bytes, a signature and a digest, and for each of them they give an error back if it is wrong. They were not read line by line. No vector, no random question and no input of the fuzzer has reached one.
- **A signing key is wiped when it is dropped, but copies of it stay behind on the stack** ([ADR-0038](decisions/0038-signatures-on-the-head.md)). So the program with the root key should end as soon as it has signed.

## The programs behind the vectors

The files in [spec/vectors](../spec/vectors/README.md) are the measure for both sides, so it matters where they come from. [Programs in Python](../spec/vectors/programs/README.md) make them ([ADR-0039](decisions/0039-the-programs-behind-the-test-vectors.md)). They state what has to come out, and a model of the rules has to come to the same. The model follows the text of the chapters. It shares no code with the Rust or the C side and takes no answer from them.

- **In CI,** the programs make all sixteen files once more, with 16,069 cases, and compare them with those in the repository to the last byte. That takes about fifteen seconds. The check itself was tried by hand: one byte changed at five places or more in each file, a file cut, lengthened or taken away, and one without a program. It noticed all of that.
- **By hand,** on 26 December 2026, the model was compared with the C side where no vector goes:
  - 54,000 random conversations with 21.7 million steps, honest and hostile ones. In 20,000 of them somebody also has the key, and says what no node of Nona would say;
  - 4,000 recorded stories about handshakes, with 952,989 steps;
  - the stories of all vector files for chapter 2 but the one about the ciphers, with small changes: 2.6 million lines. The changes were another number or byte, or a line that was left out, repeated, moved or taken from another story;
  - 18,000 random questions about roots, keys and credentials, which the Rust side answered as well. About half of the credentials were changed first and signed after that;
  - random descriptors and stories about nodes, with 670,000 answers of the C side and 1.4 million of the Rust side. They are from three states of the rules on the same day.

  All results were the same, protected bytes included, apart from two kinds:
  - A request with the number of an answer that has proved something (section 1.5 of chapter 2). By the text only a higher number is proven, and both sides let this one pass, too. That makes no difference as long as no node uses a number twice.
  - Something that is no message, if an application wants to send it. The model says that first, and so does the Rust side, which takes only what has been read already. The C side says it only after checks 1 to 5 of section 2.11. So another answer can come first, for example `busy` or `store-first` if the application asks, `gone` if it answers, and `nobody` or `later` if it notifies. The chapter leaves that open.
- **It found two faults in the model.** An early version had read one sentence in a wrong way: when a conversation has something open. Section 3.9 of the chapter says it clearly. And the model let a node start with a credential that cannot be used. Both sides refuse that.
- **What came out when the programs came into the repository.** Before that they were in temporary folders, and three of the files no longer agreed with them. The C side had given not only the protected bytes in the stories about the transport and in two about OSCORE, as this repository said. It had also given all of the answers in 122 cases of [02-transport.txt](../spec/vectors/02-transport.txt): how a conversation goes, where the last message of a handshake came from, and five whole stories. For these the C side was only compared with itself. The model has worked them out since, and they were right. So no vector has changed.

**Five places where the chapter and both sides did not say the same.** A second reader held the model against the text of [chapter 2](../spec/02-session.md) and found them. The two sides agreed with each other in all five, and the model did the same as they. So neither the comparison nor the third version had noticed anything, and no vector asked about it. On Nona's two sides, none of them could cost a key or a number, and no message but a call, which comes again anyway. The owner decided on 26 December 2026 how to correct them ([ADR-0033](decisions/0033-how-nona-uses-coap.md), [ADR-0034](decisions/0034-how-nona-uses-edhoc.md)):

| What happens | What is right |
|---|---|
| A follow is over, and the application has not heard of it yet | It keeps its place until then, or until the application forgets it. The chapter had said nothing |
| A message has an Observe option that section 1.2 does not allow, and all places are taken | `bad-content`, as the chapter says. Both sides had said `no-room` in some of these cases, and they follow the chapter now |
| A copy of the last request gets no reply | It shows no address. The chapter had said both yes and no |
| A confirmable answer to a handshake has the right token and a critical option | It is not acknowledged. By its letter, the chapter had wanted that |
| The next datagram arrives before a call has gone out to all addresses of a node | The rest of that call is lost. The caller has to let everything go out first, and the [README of the vectors](../spec/vectors/README.md) says so now |

The first four have stories in the vectors.

**Do the vectors notice a fault?** A program makes 3,972 small changes in the model for chapters 0 and 2, one at a time: a number greater or smaller by one, a comparison turned round, or a condition, a line or half of a double assignment left out. At first the vectors missed 61 changes that somebody could have seen. They were about 37 rules. One of them is that in the second row above. In the other 36, the model and both sides agreed. For four of them (sections 2.2, 2.7, 2.8 and 2.10) the chapter had left room for something else, and it says now what is right. Somebody else's implementation could have got any of them wrong and still passed every vector. So there are 1,190 more cases since, most of them in short stories at the end of the files.

Now the vectors do not notice 153 changes. Nobody can see 123 of these, because the result stays the same. 27 are about the limit of 16,384 messages with a wrong tag. No vector has that many, and each side has a test of its own for it. **The last three are about the only rule of chapter 2 that this program found and no vector pins:** the message ID of a call begins again with 0 after 65,536 calls (section 3.10). A story for that would have more than 130,000 lines. By hand, the model and both sides made 65,540 calls each, and gave the same.

For chapter 1 these are 549 changes. Nobody can see the 19 that the vectors do not notice.

For chapters 3 and 4 these are 1,306 changes, and 60 larger ones that somebody chose. At first the vectors missed 32 that somebody could have seen. They were about 20 rules, among them that a property of tier 3 needs a proof, that a critical option is refused also when the descriptor is asked for, and that an event is not reported because it gets older. A node in C with a fault against one of these rules passed every vector. There are 85 more cases since. Nobody can see the 35 changes that the vectors do not notice now.

For chapter 5 these are 472 changes, 118 of them in the part about the seal. Nobody can see the 10 that the vectors do not notice. **No code follows this chapter yet.** Both libraries learn it in step 6 of [Phase 1](roadmap.md#phase-1-the-first-real-node), and then this page gets a column for joining. What there is already is a [model](../crates/nona-credential/tests/joining.rs) of its rules, which CI plays through in every order of events ([ADR-0051](decisions/0051-how-a-node-joins.md)).

**Programs by other people have looked at chapter 5 as well,** by hand on 2 January 2027:

- [check_cddl.py](../spec/vectors/programs/check_cddl.py) asked the CDDL tool of the author of CDDL 931 questions about its messages. The file with the structures allows exactly the 230 that have the right form. For one answer, with eight descriptions of data in one action, the tool finds no end.
- [check_cose.py](../spec/vectors/programs/check_cose.py) gave every sealed admission of the vectors to two COSE libraries, pycose 1.1.0 and python-cwt 4.0.0. Both opened all 91. python-cwt wants both coordinates of the one-time key, so the program writes them out for it. They refused the 23 messages that a node refuses because of another key, another digest or a changed byte. They were not asked about messages in a wrong form, because COSE allows more than the chapter.
- The key for the seal comes out as in three published examples of the COSE working group. The programs compare that whenever they make the file.

**Other instances of the assistant read chapter 5,** three before the admission got its seal, in four rounds, and three after that. In between four more read it, and another four worked out the seal: one proposed it, one attacked it, one counted what it costs, and one judged.

- **Each time one of them wrote a program from the text alone.** The second one took its cryptography from another library, and agreed with all 1,280 lines that the vectors had by then at its first run. In the 80,281 random questions that could be compared, it and the model gave the same answers. It also planted 125 faults in its own program. The vectors did not notice 13 of them, and have 57 more cases since. Three are left, about a computer that seals what it never gets to seal.
- **Each time one of them tried to break the rules.** The second one found nothing against the seal. But in some orders of events the owner would have heard something wrong, for example that a node needs a reset that had just joined. For that this reader made another model, which has the computer at the cable in it. With the corrected rules it finds nothing in 1.2 million worlds.
- **Each time one of them did not know the project.** The second one found that the chapter promised too much about people who can do more at the cable than listen. It says now what they get.

By hand, a program on top of the Rust libraries also judged the 677 lines that begin with `here`, `question`, `proof`, `check-admission`, `seal` and `open` as the vectors do.

## What this does not show

- **Both sides were written by the same hands,** with the same assistant, and read by another instance of it. So was the model behind the vectors. The comparison between them finds slips, not shared misreadings. The published vectors and the libraries by other people are the evidence against those.
- **The tests have not run on a microcontroller.** On 27 December 2026 the C code ran on an ESP32-S3 for the first time, to be [measured](../research_notes/Session%20layer%20on%20the%20ESP32-S3/measurements.md). It gave the bytes of the test vectors for a whole handshake and for one question with its answer. That is one story, and not the thousands of cases of the vectors. On the chip the cryptography comes from another build of Mbed TLS.
- **It says nothing about time.** That a borrowed cipher takes the same time for every key is a claim of its authors. On newer ARM processors that also needs a switch ([open question 51](open-questions.md#to-find-out)). Whether it holds for AES on the chip of a node is open ([open question 64](open-questions.md#to-find-out)).
- **Some of it others cannot repeat yet.** The programs that planted the faults are not in the repository, and neither are the hostile node, the program that compared the stack of each function with the machine code, those that compared the model behind the vectors with the C side, and the programs of those who have read chapter 5.
- **Tests show faults, not their absence, and a proof ends where its claims end.** Nothing proves that the readers accept the right messages. The vectors and the libraries by other people speak for that.
