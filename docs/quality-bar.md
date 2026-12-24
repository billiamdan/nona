# The quality bar, and where the code stands

**Status:** 24 December 2026. The encoding, OSCORE and CoAP have passed every row but three: fuzzing that watches the code, sizes checked in CI, and the review from outside. The handshake is not written yet.

[ADR-0026](decisions/0026-own-protocol-libraries.md) decided that Nona writes its own protocol libraries, and it set the checks they have to pass. Every row but the last has to pass before the first real node relies on the code, which is in Phase 1. The last one has to pass before Phase 7.

This page is the record of that. A row counts as **passed** only if CI repeats it, or a script named on this page does. Everything else is **partly** or **open**, however good it looks.

| Check | Encoding | OSCORE | CoAP | Handshake |
|---|---|---|---|---|
| Published vectors | Passed | Passed | Passed | Open |
| Implementations by other people | Passed, by hand | Passed, by hand | Passed, by hand | Open |
| Model tests of all state | It has no state | Passed | Passed | Open |
| Hostile vectors | Passed | Passed | Passed | Open |
| Fuzzing, both sides compared | Partly | Partly | Partly | Open |
| Bounded proofs | Passed, by hand | Passed, by hand | Passed, by hand | Open |
| Code size, stack and "no allocation" in CI | Partly: measured by hand | Partly: measured by hand | Partly: measured by hand | Open |
| Review by an outside specialist | Open | Open | Open | Open |

## The encoding

The strict form of CBOR of [chapter 0](../spec/00-conventions.md), in [crates/nona-cbor](../crates/nona-cbor/src/lib.rs) and [nona/cbor.h](../firmware/core/include/nona/cbor.h) ([ADR-0029](decisions/0029-one-strict-encoding.md)).

**Published vectors.** [00-encoding.txt](../spec/vectors/00-encoding.txt) holds every example of RFC 8949, Appendices A and F, and those of the draft "CBOR Serialization and Determinism", next to Nona's own cases: 406 in all. Both sides read the same file in CI. They have to give the stated value or the stated reason for a refusal, and to write each accepted value back to the same bytes.

**Implementations by other people.** [cbor_outside.py](../firmware/core/tests/cbor_outside.py) asks two libraries that know nothing about Nona's rules, and compares the verdict and the value. On 23 December 2026 both agreed with Nona on every message of one to three bytes, which is 16.8 million, and on 300,000 random ones:

- **dcbor 0.25.2**, in Rust, checks the whole encoding by itself. It has one rule more, a normal form for text, so the ten messages that broke that rule were left out.
- **cbor2 5.9.0**, in Python, says nothing about the order of map keys, because the script puts them in order.

A third library, QCBOR 2.0 beta 1, was asked once. It agreed on everything but the order of map keys: it puts shorter keys first, which is the older rule in section 4.2.3 of RFC 8949. Nona follows section 4.2.1. The example given there decides the question, and it is now among the vectors.

This runs by hand, because none of these libraries is a dependency of Nona.

**Model tests of state.** There is nothing to test. The library keeps nothing between two calls.

**Hostile vectors.** 297 of the 406 cases must be refused, and each names the reason.

**Fuzzing.** [both_sides.rs](../crates/nona-cbor/tests/both_sides.rs) sends the same messages to the Rust and the C reader and compares every verdict and value. In CI these are 1.3 million messages: all of up to two bytes, all of three and four bytes made from 32 telling byte values, and 200,000 random ones, many of them damaged on purpose. Larger runs by hand on 23 December 2026 found no difference either: 9 million more random messages, and all 4.3 billion messages of one to four bytes, where only the verdicts were compared. What is missing is a fuzzer that watches which code each input reaches and searches for the rest. It needs tools that are not installed yet.

**Bounded proofs.** In C for messages, values and buffers of any size, in Rust for those of up to 16 bytes: nothing is read or written outside the memory that belongs to the call, nothing overflows, every loop ends, and nothing panics. No message makes a reader go deeper than 16 levels. An item lies inside its message. What did not fit into the buffer is never reported as written. A number, a byte string, `true`, `false` and `null` read back as they were written. [The proofs](#the-proofs) says how this is shown and what it assumes.

**Size and stack.** Measured by hand on 23 December 2026 with the compiler for the ESP32-S3 (GCC 8.4, `-Os`): 1,869 bytes of code and constants, no static memory, and at most 480 bytes of stack whatever the message. The C code calls nothing but `memcmp`, `memcpy` and `memset`, so it cannot allocate. The compiled Rust library contains no call to a panic. CI does not check any of this yet; it will once the firmware build for the chip runs there.

**Do the tests notice a fault?** This is not a row of the bar, but the other rows are worth little without it. On 23 December 2026, 103 faults were planted in the C code and 60 in the Rust code, one at a time: a limit off by one, a check left out, a comparison turned round. The tests caught all but four. Three of them, in C, change nothing that can be observed. The fourth is in the Rust writer and would need strings larger than any memory, so only the proof can notice it. The first rounds had missed five faults in the C code, three about sizes so large that a sum or a product wraps round and two about the order of map keys. Twelve vectors and one stronger test came out of that.

## OSCORE

The protection of messages of [chapter 2](../spec/02-session.md), section 1, in [crates/nona-oscore](../crates/nona-oscore/src/lib.rs) and [nona/oscore.h](../firmware/core/include/nona/oscore.h) ([ADR-0031](decisions/0031-how-nona-uses-oscore.md)).

**Published vectors.** [02-oscore.txt](../spec/vectors/02-oscore.txt) begins with those of RFC 8613, Appendix C, and goes on with Nona's own: 840 steps in 41 short stories. Both sides read the same file in CI and have to give the same bytes, or the same reason for a refusal, at every step.

**Implementations by other people.** [oscore_outside.py](../firmware/core/tests/oscore_outside.py) lets Nona's C side talk to two of them. On 23 December 2026 each understood the other every time. The rules for the transport changed the code a little on the day after. Then the check with libcoap was repeated, and the one with aiocoap was not:

- **aiocoap 0.4.18**, in Python: 100,000 requests with their answers, in 10,000 random contexts. Both nodes asked, answered and followed resources, and either could begin as after a restart, with nothing but a stored number. Both refused messages that had been changed on the way or that arrived twice.
- **libcoap**, in C, at commit 4c912647: 90 contexts over UDP, with the client and the server that come with it. With them it reads, writes and follows a resource, and its server refuses a request that arrives twice. After a restart of Nona, libcoap's client repeated its request with the proof that Nona asked for, and Nona did the same for libcoap's server.

A third one, uoscore-uedhoc, was asked once. Requests worked in both directions, and Nona understood its answers. It can read Nona's answers only if the ID of the Nona node is empty: from an answer with a number of its own it also expects the sender, which Nona leaves out.

This runs by hand, because none of them is a dependency of Nona.

**Model tests of state.** Two tests, both in CI. The first tries [every order of events](../crates/nona-oscore/src/every_order.rs) within small bounds: a node with five numbers and three starts, up to two numbers on their way to the storage at the same time, three messages from the other node, and an attacker who delivers any of them at any time and as often as wanted. In none of the 4.7 million states that can be reached is a number used twice or a request accepted twice, or after a newer one. Larger bounds, tried by hand with up to 16 million states, gave the same result. The second lets two nodes with real keys live through [4,000 random worlds](../crates/nona-oscore/tests/restarts.rs) in which power fails at any step, the nodes change to a new key, and the applications send back Echo values from wherever they have them. The C side goes through 2,000 more of them together with the Rust side.

**Hostile vectors.** 220 of the 840 steps must be refused, and each names the reason.

**Fuzzing.** [both_sides.rs](../crates/nona-oscore/tests/both_sides.rs) gives both sides the same random stories, honest and hostile, and compares every result to the last byte: 816,278 steps in CI, and 36 million more by hand on 24 December 2026. As for the encoding, a fuzzer that watches which code each input reaches is still missing.

**Bounded proofs.** What the first model test shows for a handful of numbers is proved for every number, on both sides and for the code as it is. Whatever messages arrive, in whatever order, and wherever the power fails:

- no number is used twice, and none before a higher one is in the storage;
- no request is accepted twice, or after a newer one, or if it is from before the last start;
- an answer is accepted only for the request to which it belongs, and of several only newer ones;
- the value that proves a start leaves a node in a challenge and in nothing else;
- what is refused is not given out, and it changes no more than the [specification](../spec/02-session.md) allows.

As for the encoding, nothing leaves its memory, overflows, runs forever or panics. [The proofs](#the-proofs) has the limits of all this.

**Size and stack.** Measured by hand on 24 December 2026, as for the encoding: 6,962 bytes of code and constants, no static memory, 144 bytes for a context, 24 for each request that waits for its answer, and 16 for each that is yet to be answered. At most 1,296 bytes of stack, to which the borrowed cryptography adds its own. The C code calls nothing but the encoding, the message format, the interface to the cryptography and four functions of the C library (`memcmp`, `memcpy`, `memset`, `strlen`), and the compiler adds one of its own that shifts large numbers. So it cannot allocate. The compiled Rust library contains no call to a panic.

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
| [02-coap.txt](../spec/vectors/02-coap.txt) | 72 messages | 37 | Six messages of RFC 7252 and RFC 8613 |
| [02-datagrams.txt](../spec/vectors/02-datagrams.txt) | 139 datagrams | 86 | The figures of RFC 7252, Appendix A, and of RFC 7641, Appendix A |
| [02-blocks.txt](../spec/vectors/02-blocks.txt) | 161 steps | 51 | The examples of RFC 7959, section 3 |
| [02-transport.txt](../spec/vectors/02-transport.txt) | 3,619 steps in 119 stories | 142 | The figures once more, with protection |

**Implementations by other people.** [coap_outside.py](../firmware/core/tests/coap_outside.py) lets Nona's nodes talk over UDP to the client and the server of **libcoap**, at commit 4c912647. Its client reads a temperature from a Nona node and follows it, adds to a counter, writes and reads up to 5,900 bytes in blocks, waits for a slow answer, asks without wanting an acknowledgement, and goes on after the node was restarted. A Nona node asks libcoap's server for the same. In half of the conversations libcoap loses some datagrams, of those that it sends or of those that it receives. In the end the two sides of Nona talk to each other. On 24 December 2026 all 24 conversations went well, with the C side and with the Rust side, and so did 48 more with other random numbers. This runs by hand, because libcoap is not a dependency of Nona.

**Model tests of all state.** Two, both in CI:

- The first tries [every order of events](../crates/nona-peer/src/every_order.rs) in ten small worlds. Two nodes ask, answer, follow and give up. The network loses, repeats and reorders whatever is sent, a node restarts, time passes, and somebody changes what stands outside the protection of a request. In none of the 728,315 states is something carried out twice that must not be, an answer taken for another one, or an older state shown after a newer one. From every one of them it then tries peace: everything that is open comes to an end, a request that still goes out gets its answer, so does a new one, and whoever follows something learns the next change. Larger bounds, tried by hand with 7.5 million states, gave the same result.
- The second lets two nodes live through [40,000 random worlds](../crates/nona-peer/tests/worlds.rs), 10,000 with a long story and 30,000 with a short one. There a stranger also forges, repeats and redirects messages, the nodes change to a new key or reach the end of one, the storage is slow, and so are the applications. They end in peace as well. In three worlds of sixteen nothing gets lost, and the stranger only changes the headers of requests, repeats and passes on. There every follow has to be alive in the end. In two of sixteen the nodes take each other for another implementation, and there a changed token can cost an answer, as the specification says. By hand these were 28 million worlds.

**Hostile vectors.** 316 of the 3,991 cases above must be refused, and each names the reason. In many more something hostile arrives and has no effect.

**Fuzzing.** Three tests give both sides the same input and compare every result: [datagrams](../crates/nona-coap/tests/datagrams.rs), [blocks](../crates/nona-coap/tests/blocks.rs) and [conversations](../crates/nona-peer/tests/both_sides.rs). For the conversations these are 805,951 steps in CI, honest ones, hostile ones and calls in a senseless order, and 33 million more by hand on 24 December 2026. The program that computed the test vectors is a third version of the same rules. It gave the same results at 6 million other steps. As for the other parts, a fuzzer that watches which code each input reaches is still missing.

**Bounded proofs.** For the C side it is proved by induction that a conversation keeps its rules, whatever arrives, whatever the application does, whatever time it is, and after any number of events:

- a message goes out five times at most, always with the same protected bytes, each wait is twice as long as the one before, and what is repeated goes to every address that the node knows, once each time;
- a node has one request open at a time, and it always comes to an end;
- a request that could do harm twice is never sent a second time, and there is never a third version of any;
- a copy of the last request gets the same answer behind its own header, or an acknowledgement, or is remembered until there is an answer. That is never more than four times in one second, and never after a minute. The token of a copy makes no difference between two nodes of Nona;
- as long as a request waits, everything else leaves a number for its answer;
- answers and notifications do not wait for each other, one that is not acknowledged ends its own follow and no other, and two challenges are ten seconds apart;
- what is not protected proves nothing, and what is refused changes nothing;
- no answer can belong to two things that the node waits for, and a conversation says of the same datagrams that they belong to it as it then accepts;
- whoever does what is due comes to an end with that.

For the Rust side some of these are proved, one or two things at a time: the times of a message, the end of a request, an answer next to a notification, the ten seconds, what a copy gets, the addresses, the number for an answer, and a number that is reported late. Everything at once is too large for Kani. The two model tests and the comparison with the C side have to speak for the rest. For both sides it is proved that datagrams are read as the specification says, and that a body cut by one side is put together by the other without a gap. [The proofs](#the-proofs) has the limits.

**Size and stack.** Measured by hand on 24 December 2026, as for the encoding: 11,097 bytes of code and constants, no static memory, and at most 1,728 bytes of stack, those of OSCORE included. For each other node, 664 bytes for the conversation with its security context, 104 for each resource that can be followed in both directions, and up to 4,560 for the messages that may have to be repeated. A node that needs no large messages can do with less. The C code calls nothing outside the core but `memcmp`, `memcpy` and `memset`, and the compiler adds a function of its own that shifts large numbers. So it cannot allocate. The compiled Rust library contains one call to a panic, that of Rust itself for a computer that has no memory left.

**Do the tests notice a fault?** This time a program made the faults. It goes through the code and turns round one comparison, changes one number, leaves out one statement, or exchanges one state for another: 1,425 faults in C and 598 in Rust, of which 184 and 51 do not compile. The tests noticed 1,199 of the other 1,241 in C and 518 of the other 547 in Rust, 23 of them only by the comparison of the two sides. The rest were looked at one by one, and they change nothing that can be observed: a first value that is overwritten before anybody reads it, a check that another one repeats, one more step through an empty place, a buffer that is larger than it has to be.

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

## The proofs

A test tries a case. A proof covers all of them, within limits that have to be stated. [ADR-0032](decisions/0032-proofs-of-the-protocol-code.md) says how these are made. Two scripts run them, by hand:

| | C, with CBMC 6.11.0 | Rust, with Kani 0.69.0 |
|---|---|---|
| Script | [firmware/core/proofs/prove.py](../firmware/core/proofs/prove.py) | [crates/prove.py](../crates/prove.py) |
| Proofs | 71, each for 64-bit and for 32-bit addresses | 69 |
| Messages, values and buffers of the encoding and of CoAP | Any size | Up to 16 bytes |
| Time on 18 processor cores | 8 minutes | 3 minutes |

On 24 December 2026 every claim held, and everything that has to be able to happen could happen.

### What the proofs assume

- **The cryptography is perfect.** A message opens only if the other node has protected it, and only as what it was.
- **The other node is honest** and keeps the same rules. If both nodes are Nona's, that is what the proof shows for each of them. The proof of a conversation in C does not need this: there, anything can arrive.
- **The caller does what the library asks for.** It reports a number as stored only when it is, and never writes a lower one over a higher one. It makes one context from a key and no second one, and starts it with the stored number. It drops open requests together with the key.
- **Some things are smaller than they could be.** For OSCORE, a message has at most three options in C wherever the code goes through all of them, and two in Rust, where IDs have up to two bytes as well. In C nothing is larger than 2^48 bytes, or 64 KiB with 32-bit addresses. A conversation has room for two follows in each direction in C, one that something happens to and one to which nothing may happen, and for one or none in Rust.
- **The check of UTF-8 in Rust's standard library** is taken for granted. The one in C is Nona's own and is proved.
- **The compilers are right.** The proofs read the source, not the machine code.

### What they found

No fault that anyone could use. Some improvements came out of the work all the same:

- Both readers of the encoding were rebuilt in smaller parts, so that each can be proved. All the rows above were then repeated for them. Planting faults in the new C reader showed that two mistakes in the order of map keys would have passed every test. There are vectors for them now.
- In Rust, a sealed message that was shorter than its tag left the caller's buffer as it was, instead of filling it with zeros. OSCORE never gets that far, because it checks the size first.
- The first versions of the proofs had gaps of their own. One proved nothing, because a check had been switched off. Another let the power fail only between two calls. A third relied on a promise that nobody had proved. This is why every proof has to show that something happens in it, and why faults are planted for the proofs, too.
- The faults that were planted for the conversation in C showed five things that no proof had claimed: that whatever is due stays due until it goes out, that an acknowledgement which belongs to a message is taken, that a follow is refused only when there is no room, that an old key is wiped before the new one is used, and that a number which the storage reports late for an old key says nothing about the new one. All five held, and they are claimed now.

### Do the proofs notice a fault?

They got the same planted faults as the tests, one at a time. This is what they noticed:

| | Encoding | CoAP messages | OSCORE and the interface to the cryptography | Datagrams and blocks | The conversation |
|---|---|---|---|---|---|
| C | 52 of 103 | 14 of 16 | 56 of 118 | 223 of 234 | 115 of 120 |
| Rust | 27 of 60 | 8 of 11 | 55 of 106 | Not tried | Not tried |

The first three columns are from 23 December 2026 and the faults that were chosen by hand. The last two are from the day after, with those that a program made. For the conversation they are a sample, because some of its proofs take minutes. One of these 120 ended without a result, because the proof ran out of memory.

The others change something about which the proofs claim nothing: which messages have the right form, what a refusal is called, the limits on size, and whether a node gets on again after a restart. The tests notice those, except for the few that change nothing at all. In turn the proofs notice two faults in the Rust code that no test can bring about: a number that is taken only after the cipher has failed, and a size that wraps round.

## The borrowed cryptography

[ADR-0030](decisions/0030-symmetric-cryptography.md) names the libraries. The bar is not made for them, but Nona relies on them, and one of the Rust packages, `ccm`, has never been audited.

- **In CI,** both libraries have to give the results of RFC 5869, RFC 3610, RFC 8613 and NIST that fit Nona's algorithms ([02-cryptography.txt](../spec/vectors/02-cryptography.txt)), and the same bytes for 30,000 random questions.
- **By hand,** on 23 December 2026, both gave the stated result for all 1,122 cases that NIST and Wycheproof have for AES-CCM with keys of 128 bits, whatever the size of nonce and tag, and for the 83 cases of Wycheproof for HKDF with SHA-256 that Nona's interface can express.
- **The Rust packages contain calls to a panic,** which Nona's own code does not: for a message of 64 GB or more, for more key material than HKDF can give, and for a state of the wrong size inside the cipher. Reading the code showed that none of them can be reached from outside.

## What this does not show

- **Both sides were written by the same hands,** with the same assistant, and read by another instance of it. The comparison between them finds slips, not shared misreadings. The published vectors and the libraries by other people are the evidence against those.
- **Nothing has run on a microcontroller.** The C code was compiled for the ESP32-S3 without a warning, and tested on the development machine only. On the chip the cryptography comes from another build of Mbed TLS, with the chip's hardware behind it.
- **Nothing was measured about time.** Whether a borrowed cipher takes the same time for every key is a claim of its authors that was not checked.
- **Tests show faults, not their absence, and a proof ends where its claims end.** Nothing proves that the readers accept the right messages. The vectors and the libraries by other people speak for that.
