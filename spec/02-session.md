# 2. Session

**Status (24 December 2026):** draft, protocol version 0. Section 1, the protection of messages, and section 2, their transport in datagrams, are written. How two nodes agree on a key and how a session survives sleep are not written yet; until then a key is set by hand, for tests only. The reasons behind section 1 are in [ADR-0031](../docs/decisions/0031-how-nona-uses-oscore.md), those behind section 2 in [ADR-0033](../docs/decisions/0033-how-nona-uses-coap.md).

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
| Sender ID and Recipient ID | 0 to 7 bytes each. The two must be different. All contexts of a node must have different Recipient IDs, because the sender that a request states is all that shows to which of them it belongs. For the transport they have the same size, too, and at most five bytes (section 2.2) |
| ID Context | Nona has none. An implementation must still support one of up to 32 bytes, because the test vectors of the RFC use it |
| Replay window | None. A node accepts rising numbers only (section 1.4) |

A context with other parameters must be refused, under the name `bad-parameter`. So must one with a stored number (section 1.3) above 2^20.

The keys and the Common IV are derived as in RFC 8613, section 3.2.1. The Common IV is as secret as the keys. [02-session.cddl](02-session.cddl) defines the structures that go into the derivation and into the authentication of a message.

### 1.2 What is protected

A message is handled here without its transport header, that is, without version, type, message ID and token (section 2.1). What remains is the code in one byte, the options, and the marker `ff` with the payload if there is one (RFC 7252, section 3). It has this form both before protection and after it.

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

A request that was overtaken by a newer one is lost. The default of RFC 8613 would let it through as long as it is no more than 31 numbers late. That would also let through a command that an attacker held back while the next ones went past. A node must therefore hold a request back until the one before it to the same node has been acknowledged or answered, or until it gives that one up. This is what CoAP does by default (NSTART = 1; RFC 7252, section 4.7). Section 2.5 goes a little further.

### 1.5 After a restart

A node that starts with a stored number above 0 has forgotten which requests it has accepted. It must not act on a request until it holds a proof that the request is not an old one. Two things are such a proof:

- **An answered challenge.** The node answers the request with a protected 4.01 (Unauthorized) that contains one Echo option (RFC 9175) and nothing else. The value is the stored number with which the node started, in the shortest form of a CoAP integer. A request that brings this value back is proven, and with it all that have a higher number.
- **An answer to a question of its own.** The node has sent a request since it started, and an accepted response to it carries a number. That response is younger than the request, so every request with a higher number is proven too. This refuses nothing. A request with a lower number can be from before the restart or after it, so it still needs a challenge.

**A node must have stored a new number since it started before it accepts any message, and before it challenges a request.** Otherwise two starts could have the same Echo value, and a request that was accepted before the second start would count as new after it. And whoever can cut the power could try out forged messages without end (section 1.7).

A node whose stored number is 0 has never accepted anything. It needs no proof and sends no challenge.

**A node should ask something first.** If it sends a request of its own as soon as it has started, the answer usually proves the start before the first command arrives. A challenge is then left for the case that a request and the restart cross each other.

**A node must not send more than one challenge in ten seconds** under one context. After a restart someone can replay every request that they have recorded, and every challenge uses up a number.

**A request that comes in between has to wait for its challenge.** The node acknowledges it (RFC 7252, section 5.2.2) and challenges it when the ten seconds are over. If several are waiting, only the last one gets a challenge. That is enough, because the value is the same for all of them. The sender must wait for the answer at least 15 seconds after the acknowledgement, or after the request if it asked for none (section 2.5 says 30). One that gives up sooner could miss its challenge every time. So a replay can delay the first request after a restart by ten seconds, but it locks nobody out. As soon as a new request has arrived, all older ones are refused.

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

**Nobody acts on a request whose answer cannot arrive.** Three rules see to that:

- The second limit is about the key of the other direction, so a node that has reached it can still answer and notify. But it must not send a request any more, because it could not open the answer.
- A node that has no number left, under the key or in its storage, refuses a request before it opens it. If only the storage is late, the same request gets through when it is repeated.
- As long as a request waits for its answer or its challenge, one number stays free for that. Whatever else the node wants to send has to leave it (section 2.11).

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
| 5 | A request is newer than every request before it. A response is newer than the last one accepted for its request | `not-new` |
| 6 | The limit of messages that were not authentic is not reached. For a request: a number is left under this key, for the answer | `worn-out` |
| 7 | A new number has been stored since the start. For a request: the number for the answer is below the stored one | `store-first` |
| 8 | The message is authentic | `not-authentic` |
| 9 | What was encrypted is a CoAP message. Its code is that of a request or of a response, as expected, it contains no OSCORE option, and a notification answers only a request that asked to follow | `bad-content` |
| 10 | For a request: it is proven | none, but the only answer to it is a challenge |

A node that sends one:

| # | Check | Refusal |
|---|---|---|
| 1 | The content is permitted (section 1.2) | `bad-content` |
| 2 | The ciphertext will be within the size limit | `too-long` |
| 3 | A number is left under this key. For a request: the limit of messages that were not authentic is not reached | `worn-out` |
| 4 | The number is below the stored one | `store-first` |

Check 5 needs neither the key nor a number. It comes before the limits, so that a node can still give an answer once more that has used up its last number.

A refused message changes nothing, with two exceptions: a message that is not authentic is counted, and a request with bad content has used up its number. So has a request that is not proven.

**A refused message gets no answer.** RFC 8613 allows unprotected error messages, but anyone could forge them. How a node finds out that the other one has lost the key belongs to the handshake. Section 2.11 names the few empty messages that CoAP needs all the same.

**The same request once more gets the same answer.** If an answer was lost, the sender repeats its request, with the same bytes. The node refuses it as `not-new`, sees that it is the last one that it has accepted or challenged, and sends the same answer again, also with the same protected bytes (section 2.6). That uses up no number, and a challenge that is sent again this way does not count as a second one. A node must remember only authentic requests for this purpose, and must recognise them by what is protected. Otherwise a stranger could put another message in the place of the real one.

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

## 2. Transport

Section 1 turns a message into one that nobody can read or change. This section says how two nodes get such messages to each other in datagrams, which can be lost, repeated, delayed and overtaken, and which anyone can read and send. The format is that of CoAP over UDP (RFC 7252), together with following a resource (RFC 7641) and large bodies in blocks (RFC 7959). Nona uses a small part of each, and somebody else's implementation of CoAP and OSCORE can talk to a node that keeps to it. The reasons are in [ADR-0033](../docs/decisions/0033-how-nona-uses-coap.md).

Everything here is about two nodes that share a key. A node that talks to several others does all of it for each one separately. There are no proxies, no messages to several receivers at once, and no messages without protection. The handshake will be the exception to the last point.

### 2.1 The datagram

A datagram carries one message. It begins with a header of four bytes and a token of up to eight. What follows are the options and the payload of section 1.9, whose first byte, the code, stands in the header instead (RFC 7252, section 3).

| Bytes | Content |
|---|---|
| 1 | The version (2 bits), which is 1; the type (2 bits); the size of the token (4 bits) |
| 1 | The code |
| 2 | The message ID |
| 0 to 8 | The token |
| The rest | The options, and the marker `ff` with the payload if there is one |

The type and the code have to go together:

| Type | Empty message (0.00) | Request (0.01 to 0.31) | Answer (class 2, 4 or 5) | Any other code |
|---|---|---|---|---|
| 0, confirmable (CON) | Yes, a *ping* | Yes | Yes | No |
| 1, not confirmable (NON) | No | Yes | Yes | No |
| 2, acknowledgement (ACK) | Yes | No | Yes | No |
| 3, reset (RST) | Yes | No | No | No |

**A datagram has at most 1,152 bytes** (RFC 7252, section 4.6), and every node must be able to receive one of that size.

**An application can send up to 1,088 bytes:** its message as it is before protection, with the code, the options and the payload. That is a full block of 1,024 bytes (section 2.8) and 64 bytes for the rest. The protection, the value of a challenge, the header and the token add fewer than 64 bytes, so they always fit.

A datagram is read from left to right. The first of these rules that is broken decides:

| # | Rule | Name |
|---|---|---|
| 1 | It has at most 1,152 bytes | `too-long` |
| 2 | The header is there in full | `truncated` |
| 3 | The version is 1 | `version` |
| 4 | The token has at most 8 bytes | `token-size` |
| 5 | The token is there in full | `truncated` |
| 6 | The code goes with the type | `type` |
| 7 | An empty message ends with its message ID | `not-empty` |
| 8 | The options and the payload keep the rules of section 1.9 | The names given there |

### 2.2 What is sent, and where to

**A request is always confirmable.** A node must also accept one that is not, and then its answer is not confirmable either.

**An answer travels in the acknowledgement** of its request if the application gives it within one second. If not, the node sends an empty acknowledgement, and the answer follows in a confirmable message of its own (RFC 7252, section 5.2.2). A node must accept an answer in any of the three types. It acknowledges a confirmable one with an empty message, once it has accepted it.

**A message ID** belongs to every confirmable or not confirmable message. In each conversation a node counts them up by one, from a random number at its start. An acknowledgement or a reset has the message ID of the message that it is about. RFC 7252, section 4.4, forbids to use one again within 247 seconds. A node would have to send 265 messages in every second to come to that, and it would not confuse a node that follows section 2.6.

**The token of a request** is the Recipient ID of the node that asks, and behind it the number of the request (section 1.3), written as in the OSCORE option. The ID shows that node to which of its conversations an answer belongs, and the number to which request. So no two of its requests under a key have the same token, not in two conversations and not after a restart. For this all Recipient IDs of a node have the same size. They have at most five bytes, so that there is room for the number.

**The node that answers does not look at the token of a request.** It knows what the token has to be, because the ID is its own Sender ID and the number is protected. That is the token of its answer and its notifications, whatever stood in the request when it arrived. So it makes no difference if somebody has changed it on the way.

**Other implementations** choose the tokens of their requests as they like. Whoever shares a key with one of them has to know that, and brings back the token of the copy that came first (RFC 7252, section 5.3.1). The same goes for a request whose token would have more than eight bytes, because no node of Nona sends one.

**A node with several conversations** has to find out to which one a datagram belongs. It can see that without opening it:

| What arrives | What tells the conversation |
|---|---|
| A request | The sender that its OSCORE option states. The request passes the checks 1 to 3 of section 1.8 |
| An answer or a notification | Its token. It does not state its sender, and its address can be a new one |
| An empty acknowledgement, or a reset | Its address, and the ID of a message that is under way to there |
| A ping | Its address |

It must not hand a datagram to one conversation after the other until one of them takes it. A confirmable notification would get a reset from the first wrong one, and that ends a follow (section 2.7). Only a datagram that belongs to none of them is unexpected, and section 2.3 says what it gets.

Every other node has an address of its own. If a gateway stands in front of several, their addresses say which of them is meant. Otherwise nobody could tell to which conversation an acknowledgement belongs.

**An address is only the place where a message goes. It proves nothing about who is there.** Whoever gets hold of a new message can pass it on from another address. So a node knows up to three addresses of another one:

- the one from which the last accepted message came;
- the last other one from which an accepted message came, or a copy of the last request, if that was accepted (section 2.6);
- the one that it was given, if there is one.

What goes where:

- An acknowledgement and a reset go to where the message came from that they are about, and so does an answer inside an acknowledgement.
- A confirmable answer goes to where its request came from. A request and a notification go to where the last accepted message came from, and to the given address as long as there was none.
- **When one of these three is repeated, it goes there again and to all other addresses that the node knows,** once to each. So somebody who passes on messages costs it a wait of two or three seconds and not the connection, as long as one of the addresses is right. Somebody with two addresses can take the place of all but the given one. Then the connection is back as soon as the other node sends something new. So a node should be given an address whenever one is known.
- A request that is not proven (section 1.5) is not accepted, so it does not change the address.
- A node can be given another address at any time, or none. One that knows no address cannot ask. It has to wait until the other node has something to say, so it should keep the last address next to its stored number.

### 2.3 What is not protected proves nothing

The header, the token and all empty messages are outside the protection. Anyone can make them up. They must therefore have no effect that is worse than a lost message:

| What arrives | What the node does |
|---|---|
| An empty acknowledgement of its request | It stops repeating the request and waits for the answer (section 2.5) |
| An empty acknowledgement of its answer or notification | It takes the message for delivered |
| A reset for its answer or notification | It stops repeating the message. If a follow has begun with the same request, that is over (section 2.7) |
| A reset for its request | Nothing |
| A ping | It sends a reset, as RFC 7252, section 4.3, expects |
| A confirmable answer with a token for which it is not waiting | It sends a reset, so that the other node stops repeating it |

An acknowledgement or a reset counts only if it comes from one of the addresses to which the message goes.

**Nothing else that is refused gets a reply** (section 1.8). RFC 7252 would send a reset for a request that cannot be used. Nona does not, and it ignores such a reset when one arrives: whoever can send a datagram could otherwise end any request. How a node learns that the other one has lost the key is [still open](../docs/open-questions.md).

### 2.4 Repetition

A confirmable message is sent again until it is acknowledged or its sender gives up. An answer that is accepted acknowledges its request as well.

| What | Value |
|---|---|
| The first wait | 2,000 to 3,000 milliseconds, at random for every message |
| Every further wait | Twice as long as the one before |
| How often it is sent | At most 5 times to each address (section 2.2) |
| The last time | At most 45 seconds after the first |

These are the values of RFC 7252, section 4.8. After the last time the sender waits once more, again twice as long. Then it gives up, 62 to 93 seconds after it began. A wait begins when the message has gone out. If a node was asleep in the meantime, it sends late, and once the 45 seconds are over it does not send again but gives up. Before it does either, it takes in what has arrived while it slept.

**It is the same message every time, byte for byte.** Protecting it once more would give it a new number and make it another message.

### 2.5 Asking

**A node sends the next request to another node only when the one before has been answered or given up.** RFC 7252 lets the next one go as soon as the first is acknowledged (NSTART = 1), and section 1.4 needs no more than that either. Nona waits for the answer, because then the other node has to remember only one request. An application should therefore answer at once. If what it was asked to do takes longer, it answers that it has begun, and the end is something to be followed.

A request ends in one of four ways:

| How | What the node knows |
|---|---|
| An accepted answer that is not a challenge | The request was carried out or refused, as the answer says |
| It was given up: it was not acknowledged (section 2.4), or no answer came in the 30 seconds after an empty acknowledgement, or it would have to go out again and the node knows no address any more | Nothing. It may have been carried out |
| The application has given it up, because something else is more urgent | Nothing. It may have been carried out, and may even be carried out later, as long as no newer request has arrived |
| A challenge, if the request must not be repeated | The other node has been restarted, and has not carried it out since. It may have done so before |

The 30 seconds are more than the 15 that section 1.5 demands. They leave room for two lost datagrams.

This is also how a node slows down when nobody answers: five datagrams to each address, then silence for at least half a minute, and the next request only after that. RFC 7252, section 4.7, goes further. It allows no more than one byte per second on average towards somebody who does not answer. Nona leaves the longer pauses to the application, which knows whether there is a reason to ask again.

**A challenge** is an accepted answer with the code 4.01 whose first Echo option has 1 to 7 bytes (section 1.5). What becomes of the request that was challenged depends on what it asks for:

- **If it asks with GET, PUT, DELETE, FETCH or iPATCH, the node sends it again by itself, once.** The content is the same but for the Echo option, which has the value of the challenge. It is a new request with a new number, a new token and a new message ID. If that one is challenged as well, or if no number is left for it (section 2.11), the request ends.
- **Otherwise it ends.** The node must not repeat it by itself.

A challenge can also arrive for something that the node follows. A request that is open at that time goes on waiting for its own answer. In any case:

- **From then on every request carries the value,** until one that carried it is answered with something else than a challenge. If the application has put an Echo option into its request, the value takes the place of that option.
- **What the node follows there is over,** because the other node has been restarted and has forgotten who follows it. A follow goes on only if something has arrived for it that has a higher number than the challenge. Then it is younger than the restart, and somebody has held the challenge back. A challenge without a number of its own ends them all.

### 2.6 Being asked

A request goes through the checks of section 1.8 first, whatever its message ID.

**A node remembers one request from another node: the last one that it has accepted or that needs a challenge,** together with the answer to it. The next one takes its place at once, even if the application has not answered the one before. Whoever sent it does not wait for that answer any more, and if the application still gives it, it is not sent.

**A copy** of that request is one that is refused as `not-new` and that ends with the same tag, the last eight bytes of its ciphertext. Neither its header nor its address counts for that, because anybody can change them on the way. If it is confirmable, it gets a reply:

| What there is | What the copy gets |
|---|---|
| An answer or a challenge | The same protected message once more, byte for byte. It goes to where the copy came from, in an acknowledgement with the message ID of the copy |
| No answer yet. The copy has the type, the message ID and the address of the one that came first | An empty acknowledgement |
| No answer yet, and one of these is different | The same as if there was an answer, but later. The node remembers the last copy of this kind. As soon as there is an answer, it goes there as well |

If the other node is another implementation, a token counts like a message ID: the copy gets its own token back, and in the second row it has to have that of the first one.

So whoever changes the header of a request, or passes it on from another address, cannot keep the answer from its sender. The sender does not hear of a copy with another message ID or from another address, so it goes on repeating its request, and that is a copy as well. Only if the other message ID is that of a different message under way, the acknowledgement of such a copy is as good as a forged one (section 2.3).

A copy that is not confirmable gets no reply. The others get at most four in one second, and none once a minute has passed since the request first arrived. A second begins with the first reply after the last one was over. A copy counts when it arrives, also if its answer goes out later. An honest sender leaves at least two seconds between two copies and sends the last one after 45 seconds, so a few quick copies from somebody else do not use up the reply that it needs. Whoever makes four copies in every second does use them all up. That costs the sender the answer, as if somebody had swallowed it, and up to 240 answers go to any address. A smaller number for all of them together would be used up in a few seconds.

The number of a request decides before anything else does. So a stranger cannot put anything into the memory of a node, and a new request is never mistaken for a copy.

**After a restart,** as section 1.5 says, a request that is not proven gets a challenge:

- at once and in the acknowledgement, if there has been no other challenge under this key in the ten seconds before;
- otherwise when the ten seconds are over. The node sends an empty acknowledgement at once, and later the challenge in a confirmable message of its own. If another authentic request arrives in between, that one takes its place.

If the node is not able to protect the challenge, because the hardware or the library fails, it tries again ten seconds later. A challenge that a copy gets is not another one.

### 2.7 Following a resource

**How it begins.** The request has an empty Observe option. If the other node agrees, so has its answer, which is the first notification. If the answer has none, nobody follows.

For each other node, a node keeps at most one follow of a resource. A request that begins another one replaces it. A node may decline because it has no room. But it should have room for as many as it has resources that can be followed. Then something that the other node has forgotten never takes the place of something new.

**Other implementations renew a follow, or end it, with a request that has the same token** (RFC 7641, sections 3.6 and 4.1). So when a node answers a request to follow, an older follow with the token of that request is over, whatever the answer says. And a request whose Observe option is 1 ends the follow with its token at once. A node of Nona does neither, because each of its requests has a token of its own.

**Notifications.**

- A notification is a confirmable message with the token of the request that began it.
- **Only one notification is on its way to another node at a time.** But an answer and a notification do not wait for each other, as RFC 7641, section 4.5.1, would have it. If one of them was lost a few times, that could take 48 seconds, and a node waits only 30 seconds for an answer (section 2.5).
- If a resource changes while its node has to wait, for the one before or for a number, the node notes that, and sends the state as it is when its turn comes. So a follower learns the latest state, but not every state in between.
- If several resources have changed, the one whose last message to the follower is the oldest goes first.

**How it ends.**

| Who ends it | How |
|---|---|
| The node that is followed | With an answer without an Observe option. An answer that is not of class 2 ends it in any case |
| The follower | It forgets the follow. The next notification then gets a reset (section 2.3) |
| Nobody | If a notification is never acknowledged, its follow is over (RFC 7641, section 4.5), and so is the one that began with an answer that is never acknowledged |
| A restart | A node that has been restarted has forgotten who follows it. The other one learns that from a challenge (section 2.5), or from the silence |

**Silence.** A follower cannot tell whether nothing has changed or nothing gets through. The other node may have been restarted, or somebody has ended the follow with a forged reset. So every answer and notification says for how many seconds it holds, in its Max-Age option. If there is none, or if it has more than four bytes, that is 60 seconds. When this time has passed without news, and after it another 5 to 15 seconds, at random, then the follow is over (RFC 7641, section 3.3.1). An application that still wants to follow asks again.

**The numbers put the news of one follow in order, and nothing else.** News that was held up can be older than the answer to a GET that has arrived before it. An application that needs the latest state should learn it from the follow alone.

A follower should ask again from time to time even if there is news. A notification proves the order of what happened, not when it happened. The answer to a request cannot be older than the request. To ask again, a node forgets the follow first and then begins a new one. It misses nothing in between, because the answer brings the latest state, and nothing that is still under way for the old follow can arrive after it as news.

### 2.8 Large bodies

A body that does not fit into a datagram travels in blocks, one with each request and its answer (RFC 7959). The option Block1 (number 27) belongs to the body of a request, and Block2 (number 23) to that of an answer. Nona has them inside the protection only. A protected message that somebody has cut into blocks from outside is not put together again. It is refused, because a part of it is not authentic.

The value of the option is an integer of at most three bytes. Its lowest three bits give the size of a block, 16 bytes times 2 to the power of that number. The next bit says whether more blocks follow, and the rest is the number of the block, which begins with 0. The size 7 is not allowed.

**Whoever sends a body cuts it.**

- The blocks go in order, from the first to the last, and all but the last are full.
- The node that has the body chooses the size of the blocks. If the other one asks for a smaller size, or states one in its answer to a block, it must use that one from then on. An answer that is about another block than the one that was sent is refused, under the name `other-block`.
- A block that begins at the end of the body or behind it does not exist, unless it is the first one. A node refuses to cut it, under the name `no-such-block`, and answers a request for it with 4.00 (Bad Request).
- If the body of an answer needs more than one block, every answer with a part of it has an ETag option (number 4). As soon as the content is another one, so is the ETag.

**Whoever receives a body puts it together.** Only blocks that come from the same node and belong to the same resource make one body. For each block the first check that fails decides:

| # | Check | Refusal | The answer to such a request |
|---|---|---|---|
| 1 | The value of the option has at most three bytes | `block-length` | 4.02 (Bad Option) |
| 2 | The size is not 7 | `block-size` | 4.00 (Bad Request) |
| 3 | The payload has the size of a block, or no more than that if it is the last one | `block-payload` | 4.00 (Bad Request) |
| 4 | It is the first block, or it begins where the one before ended and has the same mark | `incomplete` | 4.08 (Request Entity Incomplete) |
| 5 | The body does not become larger than the node can take | `too-large` | 4.13 (Request Entity Too Large) |

The *mark* of a request is its Request-Tag option (RFC 9175, section 3), and that of an answer is its ETag. If there is none, the mark is that there is none. An option of more than eight bytes does not count, and of several only the first one does. Nona itself sends no Request-Tag. Blocks of two bodies cannot be mixed up anyway, because requests go one at a time and an old one is never accepted.

- **The first block always begins a new body.** What was there of another one is dropped.
- **A node uses a body only when it is complete.** Until then it answers each block of a request with 2.31 (Continue), and after the last one with the outcome. Each of these answers has the Block1 option of its block.
- A refused block does not change what the node has so far. Whoever sent it has to begin again with the first one.
- The options Size1 and Size2 may be there and are not used.
- A notification has only the first block. The follower asks for the others with requests of its own.

### 2.9 Options that a node does not know

An option with an odd number is *critical* (RFC 7252, section 5.4.1). A node that finds a critical option inside a request and does not know it must not act on the request. It answers with 4.02 (Bad Option). In an answer such an option makes the answer useless. A node ignores options with an even number that it does not know.

### 2.10 When the key is replaced

**Whatever is open belongs to the key under which it began, and ends with it.** The numbers begin again under the new key, so an old request could be taken for a new one (section 1.6). When a node replaces the key,

- the request for which it is still waiting ends, and nobody knows whether it was carried out;
- everything that it follows is over, and so is everything in which it is followed;
- it forgets the last request, its own answer to that, and any challenge;
- **a stored number of the old key says nothing about the new one,** not even if it was on its way to the storage and arrives only now. If a node took it for a number of the new key, it would use numbers that are not stored, and use them once more after the next restart. A node also needs a place of its own in the storage for each key. A late write for the old one must not take the place of the new one's number. The same holds if a node ends a conversation and begins another one with the same node under a new key.

The message IDs go on.

### 2.11 What is checked, and in which order

A node that receives a datagram:

| # | Check | Refusal |
|---|---|---|
| 1 | It can be read | The names of section 2.1 |
| 2 | An acknowledgement or a reset without content belongs to a message that has not been acknowledged yet, as section 2.3 says. An answer has the token of the request for which the node is waiting, and in an acknowledgement also its message ID, or it has the token of something that the node follows | `unexpected` |
| 3 | The message is protected, new and authentic | The names of section 1.8 |

An application that asks, answers or notifies:

| # | Check | Refusal |
|---|---|---|
| 1 | There is no other request open, if it asks | `busy` |
| 2 | It knows an address of the other node, if it asks | `no-address` |
| 3 | Its Recipient ID has at most five bytes, if it asks (section 2.2) | `bad-parameter` |
| 4 | The request is the last one and has not been answered, if it answers | `gone` |
| 5 | A number is left, if it asks or notifies, and another one if a request waits here for its answer or its challenge (section 1.7) | `worn-out` if the key has none, otherwise `store-first` |
| 6 | The message has at most 1,088 bytes (section 2.1) | `too-long` |
| 7 | An answer or a notification with an Observe option is of class 2 (RFC 7641, section 3.2) | `bad-content` |
| 8 | There is room for one more, if this begins a follow | `no-room` |
| 9 | The message may be protected | The names of section 1.8 |

A notification is never refused as `store-first`. It waits until a number is stored, as if another one was on its way (section 2.7).

**What is refused changes nothing,** apart from the two exceptions in section 1.8. There are three replies to refused messages: the reset for an answer that nobody is waiting for, the reply to a copy of the last request (section 2.6), and one more. If a confirmable notification is refused as `not-new`, the node acknowledges it. It has probably seen it before, and the acknowledgement was lost.

### 2.12 What this does not give

- **Certainty about a request without an answer.** Nobody knows whether it was carried out. A person who gives a command once more has to know that.
- **Age.** This is the gap of section 1.10. A request that was given up can still arrive later, as long as no newer one has. And whoever can hold back notifications can deliver them later, in order.
- **Resistance against somebody who wants to disturb.** A forged acknowledgement makes a node wait 30 seconds for an answer that does not come. A forged reset ends a follow, and so does a notification whose token somebody has changed, because the follower itself sends the reset then. It notices that when the time of the last state has run out. Whoever can also drop datagrams can do all of this without forging anything.
- **Protection for the tokens of other implementations.** Whoever changes the token of such a request, and is quicker than the real one, can cost its sender the answer or a follow. The sender notices that in the same way.
- **A limit for notifications.** Each one costs a number, and a key has 2^20 of them. How often a node reports a value that changes all the time belongs to the application.

### 2.13 Test vectors

- [vectors/02-datagrams.txt](vectors/02-datagrams.txt): datagrams and how they are read, those of RFC 7252 and RFC 7641 among them.
- [vectors/02-blocks.txt](vectors/02-blocks.txt): the Block options, cutting a body and putting one together, with the examples of RFC 7959.
- [vectors/02-transport.txt](vectors/02-transport.txt): stories of one or two nodes, datagram by datagram, with losses, restarts and hostile messages. The first ones follow the figures in RFC 7252, Appendix A.
