# ADR-0032: CBMC and Kani prove the code that runs, and the replay rules hold for every number

**Status:** Accepted (the tools), Proposed (the method) · **Date:** 2026-12-23 · **Decided by:** the owner asked for both tools to be installed; the method is proposed by the assistant and awaits the owner's review

> **Note, 24 December 2026.** The conversation with another node ([ADR-0033](0033-how-nona-uses-coap.md)) is proved in the same way: in C step by step, as in point 3, in Rust with one or two things under way at a time. The proofs have grown to about 4,200 lines of C and 3,300 of Rust, and a full run takes about eleven minutes on 18 processor cores.
>
> **Note, 25 December 2026.** The handshake ([ADR-0034](0034-how-nona-uses-edhoc.md)) was not too large for this method: in C both of its parts are proved step by step, in Rust those that have to do with numbers and forms. The proofs have about 7,800 lines of C and 4,200 of Rust now, and a full run takes 15 minutes.
>
> **Note, 26 December 2026.** Signed records and credentials ([ADR-0037](0037-how-nona-uses-credentials.md)) are proved in the same way. A reader found that two stand-ins allowed less than the functions for which they stand, against point 2. That is corrected. The proofs have about 9,600 lines of C and 4,700 of Rust now.

[ADR-0026](0026-own-protocol-libraries.md) demands bounded proofs, with CBMC for the C code and Kani for the Rust code. This record says what is proved and how. What came out is in [quality-bar.md](../quality-bar.md).

## Context

Tests try cases. Nona's tests try millions, and the model test of OSCORE tries every order of events, but only with a handful of numbers. Two questions stay open after all of them: whether some message makes a reader leave its memory, and whether a number can be used twice somewhere between the fifth and the millionth.

CBMC turns code and a claim about it into one large formula and searches for an input that makes the claim false. If there is none, the claim is true for every input. Kani does the same for Rust and uses CBMC inside. This works as long as the formula stays small, and three things make it large: loops, long messages, and memory that can be anywhere.

## Decision

1. **The tools are CBMC and Kani.** They stay on the developer's machine. Nona does not depend on them, and nobody needs them to build it.
2. **What is proved is the code that runs, not a model of it.** Where a proof does not look into a function, something stands in for it that may do whatever the function promises, and more. That the function keeps its promise is a proof of its own. Only the cryptography is taken for granted.
3. **The rules against repetition are proved step by step.** One statement says what is true of a node at any time, another what is left of it when the power fails. Every proof begins with any node for which the first one is true, lets one thing happen, and shows that the promises are kept and that the statement is true again. So it is true after any number of events. The promises are those of [ADR-0031](0031-how-nona-uses-oscore.md): no number is used twice, and no request is carried out twice, after a newer one, or from before a restart.
4. **Each side has its own proof,** written for its own code. A mistake in a shared one would be in both.
5. **In C, messages can have any size.** For every loop that goes through one, the proof says what is true each time a round begins. In Rust they have up to 16 bytes, because Kani's support for this is still experimental.
6. **A proof has to show that it is about something.** It marks what has to be able to happen. A claim about something that never happens is always true.
7. **Proofs are tested like other code.** Faults are planted in the code, and each one that the proofs let through needs an explanation.
8. **Two scripts run everything and give one verdict:** [firmware/core/proofs/prove.py](../../firmware/core/proofs/prove.py) and [crates/prove.py](../../crates/prove.py). They run by hand, after every change of the code that they are about.

## Alternatives considered

| Option | Why not |
|---|---|
| A model of the protocol in a language made for that, such as TLA+ | It would prove the design and say nothing about the code. What a node has to remember is small enough to prove the code itself |
| Go through every loop a fixed number of times, in C as well | The proofs would hold for short messages only, and C is the side where leaving the memory does harm. In Rust it ends in a panic |
| One world of messages and nodes for both sides | Less to write, but the two sides are separate so that they do not share mistakes |
| Leave it at the tests | They find faults. They cannot show that there are none |

## Consequences

- **Code has to be cut so that it can be proved.** What happens in one round of a loop is a function of its own. Both readers of the encoding were rebuilt for this.
- **A proof is as good as what it assumes:** that the cryptography is perfect, that the other node is honest and keeps the same rules, and that the caller does what the library asks of it. The [quality bar](../quality-bar.md#what-the-proofs-assume) has the whole list.
- **The proofs are about the source, not about what a compiler makes of it.** Kani builds with a Rust version of its own, too.
- **The proofs are code that has to be kept up,** about 1,500 lines of C and 1,900 of Rust. Whoever changes what a node remembers has to change them as well.
- **CI does not run them yet.** It would have to install both tools for every run. Until then a change can break a proof unnoticed if nobody runs the scripts.
- The handshake of step 5 can be proved in the same way.

## Revisit when

Kani's support for loops is no longer experimental; the limit of 16 bytes can then go. Or more people work on this code; CI should then run the proofs. Or the handshake arrives and turns out to be too large for this method.

Evidence: the manual of CBMC 6.11 on contracts for functions and loops, that of Kani 0.69 on stubs and on experimental features, and the runs described in the quality bar.
