# 2. Session

**Status (23 December 2026):** draft, protocol version 0. Section 1, the protection of messages, is written. How two nodes agree on a key and how a session survives sleep are not written yet; until then a key is set by hand, for tests only. The reasons behind section 1 are in [ADR-0031](../docs/decisions/0031-how-nona-uses-oscore.md).

The words must, must not, should and may carry the meanings of RFC 2119 and RFC 8174. Bytes are written in hexadecimal.

## 1. Message protection

Two nodes that have a session protect every CoAP message between them with OSCORE (RFC 8613), from end to end. The bytes on the wire are those of the RFC. This section says which of its options Nona uses, and what a node does where the RFC leaves the choice open.

### 1.1 The context

The two nodes share one *security context*. Under it both of them send requests, and both answer them.

| Parameter | Value |
|---|---|
| AEAD algorithm | AES-CCM-16-64-128, number 10 in the registry of COSE |
| Key derivation | HKDF with SHA-256 |
| Master Secret | At least as long as a key of the algorithm: 16 bytes |
| Master Salt | Any length; may be empty |
| Sender ID and Recipient ID | 0 to 7 bytes each. The two must be different |
| ID Context | Nona has none. An implementation must still support one of up to 32 bytes, because the test vectors of the RFC use it |
| Replay window | None. A node accepts rising numbers only (section 1.4) |

A context with other parameters must be refused, under the name `bad-parameter`. So must one with a stored number (section 1.3) above 2^20.

The keys and the Common IV are derived as in RFC 8613, section 3.2.1. The Common IV is as secret as the keys. [02-session.cddl](02-session.cddl) defines the structures that go into the derivation and into the authentication of a message.

### 1.2 What is protected

A message is handled here without its transport header, that is, without version, type, message ID and token. What remains is the code in one byte, the options, and the marker `ff` with the payload if there is one (RFC 7252, section 3). It has this form both before protection and after it.

Protection turns one such message into another. The code, the options and the payload are encrypted as they stand. The message that results has the code POST or Changed, the OSCORE option, and the ciphertext as its payload. If there is an Observe option, it has the code FETCH or Content and an Observe option of its own (RFC 8613, section 4.1.3.5).

Three options can be sent outside the protection, for the sake of proxies: Uri-Host, Uri-Port and Proxy-Scheme. Nona uses none of them. Whoever receives them must not rely on them.

A node must refuse to protect

- a request whose code is not 0.01 to 0.31, or a response whose code is not of class 2, 4 or 5;
- a message that contains Uri-Host, Uri-Port, OSCORE, Proxy-Uri or Proxy-Scheme among the options to be encrypted;
- a request with an Observe option that is neither empty (follow) nor `01` (stop following), or with more than one;
- a response with an Observe option, unless the request asked to follow; and then the option must be empty and stand there once;
- a message with more than one Echo option, or with one of more than 40 bytes (RFC 9175, section 2.2.1);
- a request with an Echo option of fewer than 8 bytes, unless it brings back the value that section 1.5 allows;
- a response with an Echo option of fewer than 8 bytes, unless it is the challenge of section 1.5.

### 1.3 Numbers

A node has one counter for everything it protects under a context: requests, responses and notifications. **Every message takes the next number**, starting with 0, and carries it in the OSCORE option as its Partial IV. RFC 8613 allows a response to do without and to borrow the number of its request. A node must not do that. It must still understand such a response.

**Before a node uses a number, it must have stored a higher one** in memory that survives a loss of power. It reserves a block of numbers, stores the number at which the block ends, and only then uses what is in it. When it starts again, it goes on with the stored number and skips the rest of the block. A failure of power at any moment therefore never leads to the same number twice.

**The stored number must never go down.** A lower number must not be written over a higher one, not even when both are on their way to the memory at the same time. A number that comes from a backup, or from a snapshot of the whole machine, may be lower than the last one used. A node that was restored from either must not use the contexts in it again.

A new context is stored together with its key and with the number 0. If a stored number cannot be read, the context must not be used again, and never as if the number were 0.

Taking a number and using it up is one step. So is comparing the number of a request with the ones before and noting it. Two messages under one context must not go through these steps at the same time (RFC 8613, sections 7.2 and 7.4).

### 1.4 Requests

**A node accepts a request only if its number is higher than the number of every request before it.** Requests take effect in the order in which they were sent, and no message takes effect twice.

A request that was overtaken by a newer one is lost. The default of RFC 8613 would let it through as long as it is no more than 31 numbers late. That would also let through a command that an attacker held back while the next ones went past. A node must therefore hold a request back until the one before it to the same node has been acknowledged or answered, or until it gives that one up. This is what CoAP does by default (NSTART = 1; RFC 7252, section 4.7).

### 1.5 After a restart

A node that starts with a stored number above 0 has forgotten which requests it has accepted. It must not act on a request until it holds a proof that the request is not an old one. Two things are such a proof:

- **An answered challenge.** The node answers the request with a protected 4.01 (Unauthorized) that contains one Echo option (RFC 9175) and nothing else. The value is the stored number with which the node started, in the shortest form of a CoAP integer. A request that brings this value back is proven, and with it all that have a higher number.
- **An answer to a question of its own.** The node has sent a request since it started, and an accepted response to it carries a number. That response is younger than the request, so every request with a higher number is proven too. From then on, one with a lower number counts as older than the last one accepted.

**A node must have stored a new number since it started before it accepts any message, and before it challenges a request.** Otherwise two starts could have the same Echo value, and a request that was accepted before the second start would count as new after it. And whoever can cut the power could try out forged messages without end (section 1.7).

A node whose stored number is 0 has never accepted anything. It needs no proof and sends no challenge.

**A node should ask something first.** If it sends a request of its own as soon as it has started, the answer usually proves the start before the first command arrives. A challenge is then left for the case that a request and the restart cross each other.

**A node must not send more than one challenge in ten seconds** under one context. After a restart someone can replay every request that they have recorded, and every challenge uses up a number.

**A request that comes in between has to wait for its challenge.** The node acknowledges it (RFC 7252, section 5.2.2) and challenges it when the ten seconds are over. If several are waiting, only the last one gets a challenge. That is enough, because the value is the same for all of them. The sender must wait for the answer at least 15 seconds after the acknowledgement, or after the request if it asked for none. One that gives up sooner could miss its challenge every time. So a replay can delay the first request after a restart by ten seconds, but it locks nobody out. As soon as a new request has arrived, all older ones are refused.

**An Echo value goes back only to where it came from** (RFC 9175, section 2.3). The value of a challenge is a plain number, and under another key the same number can belong to another start. A request that contained it before that start would count as proven after it. So a node notes the last Echo value of 1 to 7 bytes that came in an accepted response. It does this for each context separately, and it forgets the value when it is restarted itself. It must not protect a request with any other value of that size. If the key has changed in the meantime, the request goes out without the option.

If a message has several Echo options, only the first counts (RFC 7252, section 5.4.5). That holds for the proof in a request and for the value that a node notes.

An application can use the Echo option for purposes of its own. Its values must have at least 8 bytes, so that none of them can ever be the number of a start. That is also how a sender tells a challenge from a 4.01 of an application. A request has room for one value only. That of a challenge goes first, and the one of the application follows in the next request.

**A challenge does not say whether the request was carried out.** It says that the node has been restarted and has not acted on the request since. The node cannot know whether it did so before: the answer may have been lost together with the power. The sender may therefore repeat a request by itself, under a new number and with the Echo option, only if it does no harm to carry it out twice. GET, PUT, DELETE, FETCH and iPATCH are defined that way, POST and PATCH are not (RFC 7252, section 5.1; RFC 8132). Of any other request the sender must report that its outcome is unknown. RFC 9175 recommends to repeat every request. Nona does not, because whoever can cut the power at the right moment could then have a command carried out once more for every cut.

**After a challenge, every request must carry its value,** whatever it asks for, until one of them has been answered with something else than a challenge. If the sender does not repeat the old request, the next one is a new one, and it is carried out once. Without the value it would not be carried out, and neither would any after it.

### 1.6 Responses

A response is bound to its request: it cannot be taken for the answer to another one (RFC 8613, section 7.1). A node accepts one response to each request it has sent.

A request asks to follow a resource if its Observe option is the integer 0 (RFC 7641, section 2). The receiver accepts leading zeros. It ignores a value of more than 3 bytes, and every such option after the first (RFC 7252, sections 5.4.3 and 5.4.5).

If the request asked to follow a resource, the node accepts notifications, which are responses with an Observe option, until a response without that option ends it. Each must have a higher number than the one before. A response without a number counts as older than all others.

In the Observe option outside the protection, a notification carries the lowest 24 bits of its number. The receiver must ignore that option.

After a restart a node has forgotten the requests it was waiting for and the resources it followed. It has to ask again.

**A request and its answers belong to one key.** Under another key the numbers start again, and the same number stands for another request. A node must therefore not answer a request under any other key than the one it came with, nor take an answer under another key for the answer to it.

### 1.7 Limits of a key

| What | Limit | Who counts |
|---|---|---|
| Messages protected with a key | 2^20. The last number is 1,048,575 | The sender |
| Messages that turned out not to be authentic | 2^14 = 16,384 | The receiver, from 0 after each start |
| Size of a ciphertext with its tag | 4,096 bytes | Both |

The values belong to the algorithm, not to OSCORE, and come from draft-ietf-core-oscore-key-limits, version 08. When the first or the second limit is reached, the key must not be used any more, and the two nodes need a new one.

The second limit is about attempts to forge a message, each of which succeeds with a chance of 1 in 2^64. The count is not stored, so there can be 16,384 attempts after every start. But no message is accepted before a new number is stored (section 1.5). So every start costs a block of numbers, and a key has 2^20 of them. With blocks of 100 numbers this makes fewer than 2^28 attempts in the life of a key, and a chance below 1 in 2^36 that one of them succeeds.

The first limit is mostly in the hands of the two nodes. But a stranger can have a part in it, for example

- by replaying old requests after a restart, for the sake of the challenges. At one in ten seconds that is 8,640 numbers a day, and a new key would last for four months;
- by cutting the power. Every start costs a block;
- by swallowing the answers, because a node that asks again needs a new number. CoAP limits how fast it may do that (RFC 7252, sections 4.2 and 4.7);
- by setting off a sensor again and again, because every notification needs a number.

### 1.8 What is checked, and in which order

A refusal has a name, and both implementations must give the same name for the same message. The first check that fails decides.

A node that receives a message:

| # | Check | Refusal |
|---|---|---|
| 1 | The message has an OSCORE option | `not-protected` |
| 2 | It has one only. The value has the form of RFC 8613, section 6.1, with no reserved bit set and the number in its shortest form. A request states a number and a sender (`kid`). The ciphertext is longer than its tag | `malformed` |
| 3 | The message belongs to this context: the sender that it states is the Recipient ID, and the ID Context that it states is the right one. A response need not state either, and one from Nona does not | `unknown-context` |
| 4 | The ciphertext is within the size limit | `too-long` |
| 5 | The limit of messages that were not authentic is not reached | `worn-out` |
| 6 | A new number has been stored since the start | `store-first` |
| 7 | A request is newer than every request before it, and newer than the answer that proved this start, if there was one. A response is newer than the last one accepted for its request | `not-new` |
| 8 | The message is authentic | `not-authentic` |
| 9 | What was encrypted is a CoAP message. Its code is that of a request or of a response, as expected, it contains no OSCORE option, and a notification answers only a request that asked to follow | `bad-content` |
| 10 | For a request: it is proven | none, but the only answer to it is a challenge |

A node that sends one:

| # | Check | Refusal |
|---|---|---|
| 1 | The content is permitted (section 1.2) | `bad-content` |
| 2 | The ciphertext will be within the size limit | `too-long` |
| 3 | A number is left under this key | `worn-out` |
| 4 | It is below the stored number | `store-first` |

A refused message changes nothing, with two exceptions: a message that is not authentic is counted, and a request with bad content has used up its number. So has a request that is not proven.

**A refused message gets no answer.** RFC 8613 allows unprotected error messages, but anyone could forge them. How a node finds out that the other one has lost the key belongs to the handshake.

**The same request once more is not a refused message.** If an answer was lost, the sender repeats its request, with the same bytes. CoAP recognises the repetition before any of these checks, and the node sends the same answer again, also with the same bytes (RFC 7252, section 4.5). That uses up no number, and a challenge that is sent again this way does not count as a second one. A node must remember only authentic requests for this purpose. Otherwise a stranger could send something under the next message ID, and the real request would pass for its repetition.

The code and the options outside the protection are not checked. They say whether a message is a request or a response, as in any CoAP message, and nothing more.

### 1.9 How a message is read

Before protection comes into play, a message has to be readable as such. It is read from left to right, and the first of these rules that is broken decides:

| Rule | Name |
|---|---|
| The code, the announced extension of an option, and the value of an option are there in full | `truncated` |
| The upper and the lower half of an option's first byte are not 15, unless the byte is the marker `ff` | `reserved` |
| The number of an option is at most 65,535 | `number` |
| Something follows the marker `ff` | `empty-payload` |

### 1.10 What this does not give

- **Age.** A number shows that a request is newer than the ones before. It does not show how long the request was on its way. Someone who can hold back everything from some moment on can deliver it later, in order. A command for which that matters needs a proof of its own: a challenge from the application, or a time limit. The challenge of section 1.5 does not help, because its value stays the same until the next restart. What Nona does here is [not decided yet](../docs/open-questions.md).
- **Certainty after a lost answer.** If the answer to a request is lost and the node is restarted, nobody knows any more whether the request was carried out.
- **Secrecy of the traffic itself.** Sizes, times, the two IDs and the numbers are visible.
- **Protection after a key is stolen.** That depends on how the key was agreed on.

### 1.11 Test vectors

- [vectors/02-cryptography.txt](vectors/02-cryptography.txt): the borrowed algorithms, with the vectors of their own standards.
- [vectors/02-coap.txt](vectors/02-coap.txt): messages and how they are read.
- [vectors/02-oscore.txt](vectors/02-oscore.txt): short stories of one or two nodes, message by message. The first ones are those of RFC 8613, Appendix C.
