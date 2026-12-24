# ADR-0031: Every message has its own number, a node accepts only rising ones, and a restart needs proof

**Status:** Proposed · **Date:** 2026-12-23 · **Decided by:** the assistant, for the owner's review

> **Note, 24 December 2026.** Building the transport on top of this ([ADR-0033](0033-how-nona-uses-coap.md)) made some rules more exact:
>
> - To point 4: the answer to a question of its own proves to a restarted node only that requests with a higher number are new. Requests with a lower number are not refused. They still get a challenge. Without this, the first question of a node could cost the other one the request that it had just sent.
> - To point 7: a node that has received 16,384 messages that were not authentic opens no more and sends no request, because it could not open the answer. It still answers what it had accepted, and sends its notifications.
> - To point 7: a node opens a request only if a number is left for its answer, and whatever else it sends before the answer leaves that number. Otherwise a command could be carried out, and nobody would hear of it.
> - To points 3 and 7: whether a request is new is checked before the limits of the key. So a copy is recognised as one, and gets its answer once more, also when the key is worn out or no number is stored.

[ADR-0026](0026-own-protocol-libraries.md) decided that Nona writes its own OSCORE. This record says how Nona uses it. The rules themselves are in [chapter 2 of the specification](../../spec/02-session.md), section 1.

## Context

OSCORE (RFC 8613) fixes every byte on the wire. It leaves open how a node treats numbers, restarts and old messages, and most of what can go wrong with it goes wrong there:

- **The same number twice under one key** breaks the cipher: both messages can be read, and others can be forged. It happens when a node forgets its counter in a loss of power.
- **An old command accepted again.** It happens when a node forgets, in the same loss of power, what it has already accepted.
- **A command that arrives late.** Attackers do this to car keys: they block the first press of the button, let the second through, and keep the first for later.

Two facts shape the answer. In Nona both ends ask and answer under one key ([ADR-0027](0027-post-quantum-sessions.md)). And the flash memory of a cheap controller wears out, so not every number can be stored.

## Decision

1. **Every message takes a number of its own,** answers included. That no number is used twice then rests on one counter and on nothing else.
2. **Numbers are stored ahead, in blocks.** A node stores the end of a block before it uses the first number in it, and after a restart it goes on from there. The stored number never goes down, so a key that comes back from a backup is not used again.
3. **A node accepts rising numbers only.** The RFC's default lets a message through that is up to 31 numbers late.
4. **After a restart nothing is acted upon without proof.** A node should ask something as soon as it has started, because the reply is proof enough. If a request comes in before that, the node answers it with a challenge, and a request that brings the value of the challenge back is proven. It sends one challenge in ten seconds at most, because each costs a number and old requests can be replayed by the thousand. A request that comes in between waits for its challenge, and its sender waits for the answer at least 15 seconds.
5. **The value of a challenge is a plain number,** so it needs no random numbers. It may go back only under the key under which it came, as RFC 9175 demands. The library of the sender sees to that.
6. **A challenge does not say whether the request was carried out before the restart.** So a sender repeats by itself only what does no harm when it is done twice. Of anything else it reports that the outcome is unknown. Its next requests carry the value of the challenge, whatever they ask for, until one gets through. RFC 9175 recommends to repeat every request.
7. **A key has limits,** and they are enforced: about a million messages, and 16,384 that turned out not to be authentic. The values are those of the IETF draft on key limits for OSCORE. The second count begins again with every start. So a node opens no message before it has stored a new number, and every start has its price.
8. **A refused message gets no answer.** The errors that the RFC allows here are unprotected, so anyone could forge them.
9. **An answer may state its sender.** The RFC permits it, and some implementations do it. What the answer states has to be right. Nona's own answers do not state it, because the node that asked knows whom it asked.
10. **Both implementations refuse in the same order and with the same names,** as they do for the encoding ([ADR-0029](0029-one-strict-encoding.md)).

In the code, protection turns one message into another, in a separate buffer. The library does no input or output: it says which number to store, and the caller says when it is stored.

## Alternatives considered

| Option | Why not |
|---|---|
| An answer borrows the number of its request, as the RFC allows | It saves 2 to 4 bytes per answer. But after a restart a node could answer the same request twice under the same number, and only a correct memory of requests would prevent that |
| The RFC's window of 32 numbers | It lets a message through that was overtaken by accident. It also lets through one that an attacker held back: a blocked "unlock" stays usable until 31 more commands went past |
| Store what was accepted, too | One write to flash for every command received. It may still be right for the few commands that must not be carried out twice |
| A random value in the challenge | A value from another key could then do no harm, even if the sender's library were careless. But a cheap controller may not have good random numbers yet just after a start, and the RFC demands the care in any case |
| Repeat every request after a challenge, as the RFC recommends | Whoever can cut the power at the right moment could have a command carried out once more for every cut |
| A fixed number of challenges for each start | Whoever replays that many old requests would lock out the new ones. A limit in time does not have this fault |
| Forget a request that comes before the ten seconds are over | Its sender does not learn that, and by default CoAP waits 93 seconds before it gives up. One replayed request after each restart would be enough to cause that |
| A mark in every open request that says which key it belongs to | It could be derived from the key, but it would take memory in every open request. The code that holds a key holds its open requests as well, and drops both together |
| A new handshake after every restart | It costs public-key work and several messages on a slow link. It stays the way out when the stored number is lost |
| The key renewal in RFC 8613, Appendix B.2 | It needs good random numbers at both ends and brings messages of its own |

## Consequences

- **The state that protects against repetition is small:** a few numbers, whether the start is proven, and the last value of a challenge. That makes it practical to test every kind of restart, and to prove that none of them repeats a number or a command ([ADR-0032](0032-proofs-of-the-protocol-code.md)).
- **One request at a time.** A node must wait until a request is acknowledged or answered, or give it up, before it sends the next one to the same node. CoAP does so by default. A request that is overtaken all the same is lost and has to be sent again.
- **Protection adds 14 to 16 bytes to a request and 13 to 15 to an answer,** if each ID has one byte. The higher figure applies once a node has protected 65,536 messages under one key.
- **A restart costs one extra round trip,** for the question that a node asks first or for the challenge.
- **A command can still be carried out twice:** the power fails between the deed and its answer, the outcome is unknown, and someone gives the command again. For most commands that does no harm. What to do about the others is an [open question](../open-questions.md).
- **A Head that is restored from a backup or a snapshot needs new keys with all its nodes.** How it notices that it was restored is another one.
- **Someone who recorded old requests can make a restarted node answer them with challenges,** one in ten seconds. That costs the node numbers and energy, and it can delay the first new request by ten seconds. But no command is carried out, and it ends when that request arrives.
- **Someone who sends 16,384 forged messages can wear out a key.** The two nodes then need a new one. How to bound this belongs to the handshake. The count is not stored and begins again at every start; the specification shows why that is safe.
- **What this does not solve is age.** Someone who blocks everything from some moment on can deliver it later, in order. Commands for which that matters need a time limit or a challenge of their own. That is an [open question](../open-questions.md).

## Revisit when

Two Heads talk over the internet and one request at a time turns out to be too slow; a window can then be added at the receiver without changing a byte on the wire. Or the IETF draft on key limits changes its values.

Evidence: RFC 8613, sections 3.2.2, 7 and 12 and Appendix B.1; RFC 9175, sections 2.2.1 and 2.3 and Appendix A, item 3; RFC 7252, section 4.5 for messages that arrive twice, 4.7 for one request at a time, 4.8.2 for the 93 seconds, 5.2.2 for answers that come later, 5.4.5 for options that appear twice, and 5.1, with RFC 8132, for the methods that may be repeated; draft-ietf-core-oscore-key-limits-08.
