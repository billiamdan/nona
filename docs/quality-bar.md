# The quality bar, and where the code stands

**Status:** 23 December 2026. The encoding and OSCORE have passed every row but three: fuzzing that watches the code, sizes checked in CI, and the review from outside. Of CoAP only the format of a message exists, which OSCORE needs. The handshake is not written yet.

[ADR-0026](decisions/0026-own-protocol-libraries.md) decided that Nona writes its own protocol libraries, and it set the checks they have to pass. Every row but the last has to pass before the first real node relies on the code, which is in Phase 1. The last one has to pass before Phase 7.

This page is the record of that. A row counts as **passed** only if CI repeats it, or a script named on this page does. Everything else is **partly** or **open**, however good it looks.

| Check | Encoding | OSCORE | CoAP | Handshake |
|---|---|---|---|---|
| Published vectors | Passed | Passed | Partly: the format | Open |
| Implementations by other people | Passed, by hand | Passed, by hand | Partly: the format | Open |
| Model tests of all state | It has no state | Passed | Open | Open |
| Hostile vectors | Passed | Passed | Partly: the format | Open |
| Fuzzing, both sides compared | Partly | Partly | Partly: the format | Open |
| Bounded proofs | Passed, by hand | Passed, by hand | Partly: the format | Open |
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

**Published vectors.** [02-oscore.txt](../spec/vectors/02-oscore.txt) begins with those of RFC 8613, Appendix C, and goes on with Nona's own: 804 steps in 39 short stories. Both sides read the same file in CI and have to give the same bytes, or the same reason for a refusal, at every step.

**Implementations by other people.** [oscore_outside.py](../firmware/core/tests/oscore_outside.py) lets Nona's C side talk to two of them. On 23 December 2026 each understood the other every time:

- **aiocoap 0.4.18**, in Python: 100,000 requests with their answers, in 10,000 random contexts. Both nodes asked, answered and followed resources, and either could begin as after a restart, with nothing but a stored number. Both refused messages that had been changed on the way or that arrived twice.
- **libcoap**, in C, at commit 4c912647: 90 contexts over UDP, with the client and the server that come with it. With them it reads, writes and follows a resource, and its server refuses a request that arrives twice. After a restart of Nona, libcoap's client repeated its request with the proof that Nona asked for, and Nona did the same for libcoap's server.

A third one, uoscore-uedhoc, was asked once. Requests worked in both directions, and Nona understood its answers. It can read Nona's answers only if the ID of the Nona node is empty: from an answer with a number of its own it also expects the sender, which Nona leaves out.

This runs by hand, because none of them is a dependency of Nona.

**Model tests of state.** Two tests, both in CI. The first tries [every order of events](../crates/nona-oscore/src/every_order.rs) within small bounds: a node with five numbers and three starts, up to two numbers on their way to the storage at the same time, three messages from the other node, and an attacker who delivers any of them at any time and as often as wanted. In none of the 4.7 million states that can be reached is a number used twice or a request accepted twice, or after a newer one. Larger bounds, tried by hand with up to 16 million states, gave the same result. The second lets two nodes with real keys live through [4,000 random worlds](../crates/nona-oscore/tests/restarts.rs) in which power fails at any step, the nodes change to a new key, and the applications send back Echo values from wherever they have them. The C side goes through 2,000 more of them together with the Rust side.

**Hostile vectors.** 217 of the 804 steps must be refused, and each names the reason.

**Fuzzing.** [both_sides.rs](../crates/nona-oscore/tests/both_sides.rs) gives both sides the same random stories, honest and hostile, and compares every result to the last byte: 830,310 steps in CI, and 15 million more by hand on 23 December 2026. As for the encoding, a fuzzer that watches which code each input reaches is still missing.

**Bounded proofs.** What the first model test shows for a handful of numbers is proved for every number, on both sides and for the code as it is. Whatever messages arrive, in whatever order, and wherever the power fails:

- no number is used twice, and none before a higher one is in the storage;
- no request is accepted twice, or after a newer one, or if it is from before the last start;
- an answer is accepted only for the request to which it belongs, and of several only newer ones;
- the value that proves a start leaves a node in a challenge and in nothing else;
- what is refused is not given out, and it changes no more than the [specification](../spec/02-session.md) allows.

As for the encoding, nothing leaves its memory, overflows, runs forever or panics. [The proofs](#the-proofs) has the limits of all this.

**Size and stack.** Measured by hand on 23 December 2026, as for the encoding: 6,521 bytes of code and constants, no static memory, 136 bytes for a context, 24 for each request that waits for its answer, and 16 for each that is yet to be answered. At most 1,296 bytes of stack, to which the borrowed cryptography adds its own. The C code calls nothing but the encoding, the message format, the interface to the cryptography and four functions of the C library (`memcmp`, `memcpy`, `memset`, `strlen`), so it cannot allocate. The compiled Rust library contains no call to a panic.

**When the borrowed library fails.** On a chip it can: no free place for a key, a fault in the hardware. [test_oscore_failures.c](../firmware/core/tests/test_oscore_failures.c) lets it fail at every single call, one after the other. No number is used twice, no key is left behind, and the same step succeeds when it is tried again.

**Do the tests notice a fault?** 137 faults were planted in the C code and 117 in the Rust code, that of the message format included. The tests caught all but eight. Seven of those change nothing that can be observed: each removes a check, a wipe or a first value that something else makes up for. The eighth matters only when the cipher fails, which it never does in a test of the Rust side; the proof notices it. The first rounds had missed several that could be observed, such as an answer that made older requests acceptable. New stories came out of each.

**A second reader.** On 23 December 2026 another instance of the assistant, one that had not written the code, read the specification and both sides and tried to break them. It did so three times:

- The first reading found ten gaps that all the rows above had missed. The most serious one: the value of a challenge is a plain number, so a request that brought it back under the next key could make a restarted node accept old commands a second time.
- The second found nine more, some of them brought in by the corrections. After a restart, a node could not be commanded any more by a sender that repeats nothing by itself. Replayed requests could wear out a key by way of the challenges. And whoever can cut the power could try out forged answers without end.
- The third found no fault in the code, but one rule that was incomplete: a request that came too early for its challenge was forgotten, and its sender could wait for a minute and a half.

All of them are closed, in the specification first, and those that code can close have a story or a test. The others are duties of the next step and stand in the [roadmap](roadmap.md#building-the-session-layer). This is not the outside review of the last row, because the second reader and the author have the same training.

## CoAP

So far only the format of a message, without its transport header, in [crates/nona-coap](../crates/nona-coap/src/lib.rs) and [nona/coap.h](../firmware/core/include/nona/coap.h). Transport over UDP, following a resource and block-wise transfer come with step 4 of the [roadmap](roadmap.md#building-the-session-layer).

- **Vectors:** [02-coap.txt](../spec/vectors/02-coap.txt), 72 messages, 37 of which cannot be read. Six come from RFC 7252 and RFC 8613; the RFCs have no more.
- **Implementations by other people:** aiocoap and libcoap read what Nona writes, and the other way round, in the comparison above.
- **Both sides compared:** all 65,536 messages of a code and two more bytes, and 100,000 random ones.
- **Proofs:** the same as for the encoding, with the same limits. An option reads back as it was written.
- **Size:** 1,232 bytes, and at most 224 bytes of stack.

## The proofs

A test tries a case. A proof covers all of them, within limits that have to be stated. [ADR-0032](decisions/0032-proofs-of-the-protocol-code.md) says how these are made. Two scripts run them, by hand:

| | C, with CBMC 6.11.0 | Rust, with Kani 0.69.0 |
|---|---|---|
| Script | [firmware/core/proofs/prove.py](../firmware/core/proofs/prove.py) | [crates/prove.py](../crates/prove.py) |
| Proofs | 34, each for 64-bit and for 32-bit addresses | 39 |
| Messages, values and buffers of the encoding and of CoAP | Any size | Up to 16 bytes |
| Time on 18 processor cores | About one minute | About two minutes |

On 23 December 2026 every claim held, and everything that has to be able to happen could happen.

### What the proofs assume

- **The cryptography is perfect.** A message opens only if the other node has protected it, and only as what it was.
- **The other node is honest** and keeps the same rules. If both nodes are Nona's, that is what the proof shows for each of them.
- **The caller does what the library asks for.** It reports a number as stored only when it is, and never writes a lower one over a higher one. It makes one context from a key and no second one, and starts it with the stored number. It drops open requests together with the key.
- **Some things are smaller than they could be.** For OSCORE, a message has at most three options in C wherever the code goes through all of them, and two in Rust, where IDs have up to two bytes as well. In C nothing is larger than 2^48 bytes, or 64 KiB with 32-bit addresses.
- **The check of UTF-8 in Rust's standard library** is taken for granted. The one in C is Nona's own and is proved.
- **The compilers are right.** The proofs read the source, not the machine code.

### What they found

No fault that anyone could use. Some improvements came out of the work all the same:

- Both readers of the encoding were rebuilt in smaller parts, so that each can be proved. All the rows above were then repeated for them. Planting faults in the new C reader showed that two mistakes in the order of map keys would have passed every test. There are vectors for them now.
- In Rust, a sealed message that was shorter than its tag left the caller's buffer as it was, instead of filling it with zeros. OSCORE never gets that far, because it checks the size first.
- The first versions of the proofs had gaps of their own. One proved nothing, because a check had been switched off. Another let the power fail only between two calls. A third relied on a promise that nobody had proved. This is why every proof has to show that something happens in it, and why faults are planted for the proofs, too.

### Do the proofs notice a fault?

They got the same planted faults as the tests, one at a time:

| | Encoding | CoAP | OSCORE and the interface to the cryptography |
|---|---|---|---|
| C | 52 of 103 | 14 of 16 | 56 of 118 |
| Rust | 27 of 60 | 8 of 11 | 55 of 106 |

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
