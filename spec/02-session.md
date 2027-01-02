# 2. Session

**Status (2 January 2027):** draft, protocol version 0. Three sections are written: the protection of messages, their transport in datagrams, and the handshake in which two nodes agree on a key. The post-quantum profile `nona-1` and the handshake with credentials are not written yet. The reasons behind section 1 are in [ADR-0031](../docs/decisions/0031-how-nona-uses-oscore.md), those behind section 2 in [ADR-0033](../docs/decisions/0033-how-nona-uses-coap.md), and those behind section 3 in [ADR-0034](../docs/decisions/0034-how-nona-uses-edhoc.md).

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

**Before a node uses a number, it must have stored a higher one** in memory that survives a loss of power. It reserves a block of numbers, stores the number at which the block ends, and only then uses what is in it. When it starts again, it goes on with the stored number and skips the rest of the block. A failure of power at any moment therefore never leads to the same number twice. If the write fails, the node soon tries to store the same number again, until that has worked or another key has taken the place of this one.

**The stored number must never go down.** A lower number must not be written over a higher one, not even when both are on their way to the memory at the same time. A number that comes from a backup, or from a snapshot of the whole machine, may be lower than the last one used. A node that was restored from either must not use the contexts in it again.

A new context is stored together with its key and with the number 0, or at once with the end of the first block. If a stored number cannot be read, the context must not be used again, and never as if the number were 0.

**A node that keeps a key in its memory only need not store the numbers.** When it loses its power, the key is gone with them, so no number can come back. Each number counts as stored at once. A Head must do it this way, because its storage can be brought back from a backup (section 3.9). It must also not be set back to a snapshot that contains its memory, and it cannot notice that by itself.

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

The values belong to the algorithm, not to OSCORE, and come from draft-ietf-core-oscore-key-limits, version 08. When the first or the second limit is reached, the key must not be used any more, and the two nodes need a new one. They agree on it when half of a limit is used up (section 3.9).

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

**A refused message gets no answer.** RFC 8613 allows unprotected error messages, but anyone could forge them. How a node finds out that the other one has lost the key stands in section 3.10. Section 2.11 names the few empty messages that CoAP needs all the same.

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

- **Age.** A number shows that a request is newer than the ones before. It does not show how long the request was on its way. Someone who can hold back everything from some moment on can deliver it later, in order. A command for which that matters needs a proof of its own: a challenge from the application, or a time limit. The challenge of section 1.5 does not help, because its value stays the same until the next restart. For commands that can do harm there is one in [chapter 3](03-node-interface.md), section 4.2.
- **Certainty after a lost answer.** If the answer to a request is lost and the node is restarted, nobody knows any more whether the request was carried out.
- **Secrecy of the traffic itself.** Sizes, times, the two IDs and the numbers are visible.
- **Protection after a key is stolen.** Whoever has it can read and forge all messages under it, those that were recorded before included. The next handshake puts an end to that.

### 1.11 Test vectors

- [vectors/02-cryptography.txt](vectors/02-cryptography.txt): the borrowed algorithms, with the vectors of their own standards.
- [vectors/02-coap.txt](vectors/02-coap.txt): messages and how they are read.
- [vectors/02-oscore.txt](vectors/02-oscore.txt): short stories of one or two nodes, message by message. The first ones are those of RFC 8613, Appendix C.

## 2. Transport

Section 1 turns a message into one that nobody can read or change. This section says how two nodes get such messages to each other in datagrams, which can be lost, repeated, delayed and overtaken, and which anyone can read and send. The format is that of CoAP over UDP (RFC 7252), together with following a resource (RFC 7641) and large bodies in blocks (RFC 7959). Nona uses a small part of each, and somebody else's implementation of CoAP and OSCORE can talk to a node that keeps to it. The reasons are in [ADR-0033](../docs/decisions/0033-how-nona-uses-coap.md).

Everything here is about two nodes that share a key. A node that talks to several others does all of it for each one separately. There are no proxies, no messages to several receivers at once, and no messages without protection. The handshake is the exception to the last point (section 3.7).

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

**A message ID** belongs to every confirmable or not confirmable message. In each conversation a node counts them up by one, from a random number at its start. An acknowledgement or a reset has the message ID of the message that it is about. RFC 7252, section 4.4, forbids to use one again towards the same address within 247 seconds. Within a conversation a node would have to send 265 messages in every second to come to that. It can happen after a restart, because nobody stores the last ID, and with messages that do not take part in this count: the two requests of a handshake have random IDs (section 3.7), and the calls of a Head count from 0 (section 3.10). That does no harm. A copy of a request is told by what is protected (section 2.6), one in a handshake by its payload, and nobody looks at the ID of a call. At worst an acknowledgement is taken for that of another message, which is no worse than a forged one (section 2.3).

**The token of a request** is the Recipient ID of the node that asks, and behind it the number of the request (section 1.3), written as in the OSCORE option. The ID shows that node to which of its conversations an answer belongs, and the number to which request. So no two of its requests under a key have the same token, not in two conversations and not after a restart. For this all Recipient IDs of a node have the same size. They have at most five bytes, so that there is room for the number.

**The node that answers does not look at the token of a request.** It knows what the token has to be, because the ID is its own Sender ID and the number is protected. That is the token of its answer and its notifications, whatever stood in the request when it arrived. So it makes no difference if somebody has changed it on the way.

**Other implementations** choose the tokens of their requests as they like. Whoever shares a key with one of them has to know that, and brings back the token of the copy that came first (RFC 7252, section 5.3.1). The same goes for a request whose token would have more than eight bytes, because no node of Nona sends one.

**A node with several conversations** has to find out to which one a datagram belongs. It can see that without opening it:

| What arrives | What tells the conversation |
|---|---|
| A request | The sender that its OSCORE option states. The request passes the checks 1 to 3 of section 1.8 |
| An answer or a notification | The ID at the front of its token. It does not state its sender, and its address can be a new one |
| An empty acknowledgement, or a reset | Its address, and the ID of a message that is under way to there |
| A ping | Its address |

A request or an answer without the OSCORE option belongs to none of them. It can only be part of a handshake (section 3.7).

It must not hand a datagram to one conversation after the other until one of them takes it. **If a protected message belongs to none of them, somebody believes in a session that is not there.** Section 3.10 says what comes of that. It gets no reset: the sender would take that for an answer and never find out.

Every other node has an address of its own. If a gateway stands in front of several, their addresses say which of them is meant. Otherwise nobody could tell to which conversation an acknowledgement belongs.

**Every datagram is for one node.** Nona sends nothing to a multicast or a broadcast address, and what was sent to one does not count. The port knows where a datagram was sent to, and drops such a one. Otherwise a single forged datagram could make all nodes on a link do something at the same moment.

**An address is only the place where a message goes. It proves nothing about who is there.** On an IP network it is the IP address together with the UDP port. So a single computer has as many addresses as it likes. And whoever gets hold of a new message can pass it on from another address. So a node knows up to three addresses of another one:

- the one from which the last accepted message came, or, after a handshake, the last message of that;
- the last other one from which an accepted message came, or a copy of the last request that gets a reply, if that request was accepted. The address of such a copy counts as soon as the copy arrives, also if its reply goes out later, or never because something newer comes first (section 2.6);
- the one that it was given, if there is one.

**When the first of these changes, the address before becomes the second one.** If there was none before, the second one stays. That also goes for the end of a handshake. A conversation that begins learns first what the storage holds, the older address before the newer one, and then the one of the handshake, if there was one. Otherwise somebody who passes on the last two messages of a single handshake could make both nodes forget where the other one is.

What goes where:

- An acknowledgement and a reset go to where the message came from that they are about, and so does an answer inside an acknowledgement.
- A confirmable answer goes to where its request came from. A request and a notification go to where the last accepted message came from, and to the given address as long as there was none.
- **When one of these three is repeated, it goes there again and to all other addresses that the node knows,** once to each. So somebody who passes on messages costs it a wait of two or three seconds and not the connection, as long as one of the addresses is right. Somebody with two addresses can take the place of all but the given one. If that happens to one of the two nodes, the connection is back as soon as the other one sends something new. If it happens to both, and neither was given a right address, they have lost each other. So at least one of the two should always be given an address, and it has to stay right.
- A request that is not proven (section 1.5) is not accepted, so it does not change the address.
- A node can be given another address at any time, or none. One that knows no address cannot ask. It has to wait until the other node has something to say, so it should store the addresses that it has learned (section 3.10).

### 2.3 What is not protected proves nothing

The header, the token and all empty messages are outside the protection. Anyone can make them up. They must therefore have no effect that is worse than a lost message:

| What arrives | What the node does |
|---|---|
| An empty acknowledgement of its request | It stops repeating the request and waits for the answer (section 2.5) |
| An empty acknowledgement of its answer or notification | It takes the message for delivered |
| A reset for its answer or notification | It stops repeating the message. If a follow has begun with the same request, that is over (section 2.7) |
| A reset for its request | Nothing |
| A ping | It sends a reset, as RFC 7252, section 4.3, expects |
| A confirmable answer that belongs to this conversation (section 2.2), with a token for which it is not waiting | It sends a reset, so that the other node stops repeating it |

An acknowledgement or a reset counts only if it comes from one of the addresses to which the message goes.

**Nothing else that is refused gets a reply** (section 1.8). RFC 7252 would send a reset for a request that cannot be used. Nona does not, and it ignores such a reset when one arrives: whoever can send a datagram could otherwise end any request. How a node learns that the other one has lost the key is in section 3.10.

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

**How it begins.** The request has an empty Observe option. If the other node agrees, so has its answer, which is the first notification. If the answer has none, nobody follows. If an application wants to send an Observe option that section 1.2 does not allow, that begins no follow, either. So the message is refused for that, and not because there is no room (section 2.11).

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

A follow that is over keeps its place at the follower until the application has heard of that or forgets the follow.

**Silence.** A follower cannot tell whether nothing has changed or nothing gets through. The other node may have been restarted, or somebody has ended the follow with a forged reset. So every answer and notification says for how many seconds it holds, in its Max-Age option. If there is none, or if it has more than four bytes, that is 60 seconds. When this time has passed without news, and after it another 5 to 15 seconds, at random, then the follow is over (RFC 7641, section 3.3.1). An application that still wants to follow asks again. If news arrives after that time, but before the application has heard of the end, for example because the node was asleep, the follow goes on.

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
| 4 | It is the first block. Or the one before was not the last, and this one begins where that one ended and has the same mark | `incomplete` | 4.08 (Request Entity Incomplete) |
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

- the request for which it is still waiting ends, and nobody knows whether it was carried out. Until the application has heard of that, or gives the request up, it can ask nothing else (`busy`, section 2.11);
- everything that it follows is over, and so is everything in which it is followed;
- it forgets the last request, its own answer to that, and any challenge;
- **a stored number of the old key says nothing about the new one,** not even if it was on its way to the storage and arrives only now. If a node took it for a number of the new key, it would use numbers that are not stored, and use them once more after the next restart. The same holds if a node ends a conversation and begins another one with the same node under a new key.

**Each key needs a place of its own in the storage for its number,** and that place must never have belonged to another key. A late write for the old key must not take the place of the new one's number. A count of the keys that begins again with every start is no name for such a place: after a loss of power the present key would get the place of an earlier one, and with it a number that is too low. And as long as the new key is not stored, nothing may be written over the number of the old one. Otherwise a loss of power in between brings the old key back with a number that it has used.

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

**What is refused changes nothing,** apart from the two exceptions in section 1.8 and the address of a copy that gets a reply (section 2.2). There are three replies to refused messages: the reset for an answer that belongs to this conversation and that nobody is waiting for, the reply to a copy of the last request (section 2.6), and one more. If a confirmable notification is refused as `not-new`, the node acknowledges it. It has probably seen it before, and the acknowledgement was lost.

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

## 3. The handshake

Two nodes that share a key make two new ones from it: a key for the messages of section 1, and the next shared key. They do so with EDHOC (RFC 9528) and its method for shared keys (draft-ietf-lake-edhoc-psk, version 11). The bytes of its messages are those of these two documents. This section says which of their options Nona uses, how the messages travel, when a node begins a handshake, and when the old shared key goes. The reasons are in [ADR-0034](../docs/decisions/0034-how-nona-uses-edhoc.md).

**One of the two nodes begins, always the same one.** RFC 9528 calls it the Initiator and the other one the Responder. An Extension begins with its Head, because it knows where the Head is and may be asleep when the Head would want to call. Below, *the node* is the one that begins and *the Head* the one that answers. For other pairs, the one that needs the other begins. Who begins between two Heads, chapter 10 will say. The two store the roles together with their first shared key, and neither takes a message that belongs to the other role.

### 3.1 The profile `nona-0`

| Parameter | Value |
|---|---|
| Method | 4: both sides have the same shared key. The draft suggests this number; IANA has not assigned it yet |
| Cipher suite | 2: AES-CCM-16-64-128, SHA-256 and a key exchange on the curve P-256. Section 1 uses the same cipher and the same hash function |
| Message 4 | It is always sent |
| Name of the shared key | A key identifier (`kid`) and nothing else |
| External authorization data | Nona sends none. A node skips what it does not know, unless it is marked as critical (section 3.12) |
| Size | Apart from a public key, a message has at most 128 bytes. A credential (section 3.2) has at most 128 bytes, too |
| Encoding | The strict form of [chapter 0](00-conventions.md) |

In the words of RFC 9528, section 3.9, this is an application profile. That is why it can do without suite 3, which section 8 of the RFC demands of everybody else. A node offers this suite and no other, and does not try another one if the Head refuses it. Which profile two nodes use is a setting that they got when the owner brought them together. Nobody on the way can talk them into a weaker one.

### 3.2 The shared key

| Part | What it is |
|---|---|
| The key | 32 bytes from a cryptographic random number generator, or derived in the handshake before. It belongs to SHA-256: no profile with another hash function may use it |
| Its name | 2 bytes, random for the first key and derived for every other |
| Two credentials | One says who the node is, the other who the Head is |

**Two nodes share it and nobody else.** It serves this handshake and nothing else. The first one comes with the admission of the node, sealed so that only this node can open it ([chapter 5](05-joining.md), section 3.4). Their first handshake replaces it. With another implementation the first key and its name may have other sizes: 16 to 64 bytes for the key, and at most 8 for the name.

**A credential** is a small set of claims, `credential` in [02-session.cddl](02-session.cddl): the name of the node, which is its ID as text ([chapter 1](01-credentials.md), sections 2 and 6), and the name of the first shared key of the two. It is never sent. Both sides put both into the derivation, so a handshake succeeds only if they agree on who they are. The two must be different. Otherwise somebody could send a node its own messages back, and it would take them for those of the other one. They stay the same as long as every shared key comes from the one before. What a node is allowed to do can change in the meantime, so it does not stand here but in its credential of [chapter 1](01-credentials.md).

**The name says which key is meant and nothing more.** A Head may have several keys with the same name. It tries each of them.

### 3.3 The four messages

| Message | From | What it holds |
|---|---|---|
| 1 | The node | The method, the suite, a public key made for this handshake, and the ID that the node wants to have |
| 2 | The Head | Its own public key, made for this handshake, and encrypted with the result of the exchange the ID that the Head wants to have |
| 3 | The node | The name of the shared key, encrypted, and a tag that only the shared key can produce |
| 4 | The Head | A tag that only the shared key can produce |

After message 3 the Head knows that it talks to the node, and after message 4 the node knows that it talks to the Head. Until then the node must not take anything for certain that has come out of the handshake.

**Every key pair is used in one handshake only,** and both nodes wipe the private key as soon as they have the result of the exchange. A node must not begin or answer before it has 32 random bytes that nobody can predict. These bytes are the private key itself. So whoever has handed them over keeps no copy, and wipes them, whatever comes of the message.

**A received public key must be checked before it is used.** It is an x-coordinate below the prime of the curve, and there is a point on the curve that has it. About half of all 32-byte values have none.

The derivations are those of RFC 9528, section 4, and of section 4 of the draft. In two more places the name of the shared key stands in the same short form as in the message: in what is authenticated with message 3, and in the last of the three hashes. RFC 9528, section 3.5.3.2, has that form only for what is encrypted in a message, and the draft can be read either way. Its test vectors come out only with the short form.

### 3.4 The names of the nodes

**The ID that a node asks for in a handshake becomes its Recipient ID** (section 1.1), and the Sender ID of the other one. The bytes are the same.

- It has 1 to 5 bytes, and all IDs that a node gives itself have the same size (section 2.2). An Extension can do with one byte. A Head should use two.
- It is none that the node uses at the moment, in a session or in another handshake. The node chooses it at random among those that are free.
- The Head must not choose the ID that stands in message 1. If message 2 contains the node's own ID, the node refuses it.
- The ID of the other node can have up to 7 bytes, because another implementation may choose it.

### 3.5 What comes out

Four values come out of a finished handshake, each with the exporter of RFC 9528, section 4.2.1, and an empty context:

| Label | Size | What it is |
|---|---|---|
| 0 | 16 bytes | The Master Secret of section 1.1 |
| 1 | 8 bytes | The Master Salt |
| 2 | 32 bytes | The next shared key |
| 3 | 2 bytes | Its name |

The labels 2 and 3 are the draft's suggestion, like the number of the method. Everything else that was derived on the way is wiped. The session begins with the number 0 (section 1.3).

None of the four leads to another one, or back to the shared key from which they were made. Whoever steals a shared key later cannot compute the ones before it.

Two nodes that have come to their key this way are nodes of Nona, and know the tokens of each other's requests (section 2.2). If one of them is another implementation, the other one has to store that together with the first shared key.

### 3.6 When the old key goes

Every handshake replaces the shared key, also the first one. A loss of power must never leave the two with different keys, because then only a reset could help, and the node would have to join once more ([chapter 5](05-joining.md)). So the Head keeps two keys for a while, in these steps:

1. **The Head accepts message 3.** It stores the next key beside the old one. When that is done, it sends message 4. From now on it uses the new session, and the old one is over.
2. **The node accepts message 4.** It stores the next key and the new session in the place of the old ones. When that is done, it uses the new session, and asks something right away (section 3.10).
3. **The Head accepts the first message under the new session.** Now it knows that the node has the next key, and erases the old one.

"Stored" means that it is still there after a loss of power. What the Head stores for a node it stores in this order, and one after the other.

**Each step writes one record, and a record counts only if it is whole.** The one before it is erased after that, and of two whole ones the newer counts. So after a loss of power there is either what was there before, or all of the new. The two keys that a Head has for a node belong into one record, because nobody could tell from two single ones which key the node has. The number of a new session goes into the record of the session, or into a place that no other session has had (section 2.10). A node that has to use two records writes the next key first, and the new session after that. The other way round, a loss of power between the two would lock it out: it would start with the new session, the Head would take that for a sign that the node has the next key, and erase the old one, which is the only one that the node has.

| When the power fails | The node has | The Head has |
|---|---|---|
| Before step 1 is stored | The old key | The old key |
| Before step 2 is stored | The old key | Both |
| Before step 3 is stored | The next key | Both |
| After that | The next key | The next key |

In every row the Head has the key that the node has. For that four rules are needed:

- **A node has one handshake at a time with a Head.** If it begins another one, it has given up the one before, and accepts nothing more for it.
- **A node uses its newest key,** and no older one.
- **A Head has at most two keys for each node.** If message 3 comes with the older one, the node has not got the newer one, and the next key takes its place. If it comes with the newer one, the older one is erased, and the next key stands beside the newer.
- **A Head refuses message 3 of a handshake that began before the last one that it has accepted from this node,** under the name `too-old`. The node has given that one up. Somebody can have held the message back, and it would push the key of the later handshake aside, which is the one that the node has. If a Head gets to know a node while it is running, or is told about it once more, every handshake that has begun before that is too old. What it is told comes from the storage. It must be read there after the Head has forgotten the node, and when nothing of that node is on its way to there any more. Otherwise it can lack the key that the node has just got, and then the two are locked out.

**If the storage fails:**

- In step 1 the Head sends no message 4 and forgets the next key. It goes on waiting for message 3, as if none had arrived, but what has begun before this handshake stays too old. The node repeats message 3, so there is another try.
- In step 2 the node has no session until the result is stored. It must not use the new one, and the Head has ended the old one. The node tries to store the same result once more after a minute, and then after twice as long each time, up to 64 minutes. Until then it begins no other handshake, because the result of that would have to go to the same storage. A write that was reported as failed may have worked. That does no harm, because the next one writes the same.
- In step 3 the Head does not accept the old key any more. It writes the same once more a minute after the last try, until one of these is reported as done. Each of them will do. But it knows that only as long as it runs. If it is started again before the old key is gone, it finds both, and accepts both.

A write may be reported as failed only when nothing of it can reach the storage any more. Otherwise it could take the place of something newer.

**What a node reads can be gone after the next loss of power,** if it comes from a cache. Only a write that has worked settles that, and after a start a node cannot know whether its last write had worked. So after every start it writes once more what it has read, and uses the session and the key only when this has worked. If it fails, the node tries again as in step 2. Without this rule the Head would erase the old key, and that could be the one that the node finds after the next loss of power. A Head need not do this with the shared keys. What it has read it uses only to accept handshakes and to admit a node once more ([chapter 5](05-joining.md), section 3.3), and it stores the keys anew with each of these.

**A handshake has succeeded for a node when its result is stored,** not before. What this chapter says about a handshake that succeeds counts from then on.

**Whatever was open under the old session ends with it** (section 2.10). If a node replaces a session that still works, it should wait until nothing is open.

### 3.7 How the messages travel

The messages travel in CoAP, as RFC 9528, Appendix A.2.1, describes. A handshake is two requests of the node with their answers:

| | Message 1 | Message 2 | Message 3 | Message 4 |
|---|---|---|---|---|
| CoAP | POST | 2.04 (Changed) | POST | 2.04 (Changed) |
| Uri-Path | `.well-known`, `edhoc` | | `.well-known`, `edhoc` | |
| Content-Format | 65 | 64 | 65 | 64 |
| Payload | `f5` and the message | The message | The ID of the Head and the message | The message |
| Size of the message | 37 or 38 bytes | 37 | 13 | 9 |
| Size of the datagram | 67 or 68 bytes | 48 | 45 | 20 |

The sizes are those with an ID of one byte for the node and of two for the Head. `f5` says that a handshake begins. The ID says in message 3 which one goes on.

**None of this is protected,** and section 2.3 holds here, too: whatever a stranger sends must have no worse effect than a lost message. So neither of the two nodes ends a handshake because of a message that it has to refuse. It goes on waiting for the right one. The node also says nothing about it. RFC 9528, section 9.7, allows both for a message that is probably forged. The Head sends an error (section 3.11), and goes on all the same. That departs from section 6 of the RFC, by which whoever sends an error ends the handshake. Then a single forged message 3 would be enough to stop a node.

**The node** knows up to six addresses at which its Head may be. The first three are those of section 2.2, in this order: the one from which the last accepted message came, the other one, and the one that it was given. After them come those of calls, three at most (section 3.10). An address that stands there twice counts once, in its first place. The addresses of calls count only while the reason for the handshake is urgent (section 3.9). Otherwise the session works, and the node knows where its Head is.

The node sends its requests as section 2.4 says: confirmable, five times at most, and always the same bytes. Message 1 goes to the first of these addresses at first, and message 3 to where message 2 came from. When they are repeated, they go there again and to all others that the node knows at that moment.

The tokens of these requests have four random bytes, so that nobody can guess them who does not see them. Their message IDs are random, too. **An answer counts if it has the token of the request,** and in an acknowledgement also its message ID. It can come in a confirmable message of its own, too. As long as this request is open, the node acknowledges each one that has its token and no critical option (section 3.12), also if it has to refuse what is in it.

**It does not matter from which address an answer comes.** A Head with two networks may answer from the other one, and a node that expects something else would never get a session. RFC 7252, section 5.3.2, demands that an answer leaves from where the request arrived, and a Head should see to that. But a node does not rely on it.

**Only message 2 ends the repetition of message 1.** An empty acknowledgement does not, and neither does an error. Anybody can send them, and not every address that the node knows belongs to its Head. After a power cut a printer can have the one that the Head had before. If the node took its error for an answer, the message would never get to the other addresses.

Message 3 is only for the Head that has sent message 2. If an empty acknowledgement or an error comes from there, the node stops repeating it, and the right answer may follow within 30 seconds, as in section 2.5. From any other address they mean nothing.

**Another Head can have an address that the node knows, too.** It answers message 1 as every Head does, and that handshake leads nowhere. It may be the quicker one every time. So if message 1 was for all addresses, and the handshake comes to nothing after message 3 has gone out, **every address gets a turn.** That is a handshake in which message 1 goes to this address and to no other one, also when it is repeated. The turns follow the order above. They begin behind the address from which message 2 came, or behind the first one if the node does not know that address, and go all the way round, so that this one has the last turn.

There are also turns if message 1 was for all addresses, but the node gives up before it has repeated it. That happens to a node that sleeps for more than 45 seconds (section 2.4). Then they begin behind the only address to which it has gone. Otherwise the others would never get it.

If one of these handshakes comes to nothing, the turns go on and do not begin again. One that succeeds ends them. After the last turn message 1 is for all addresses again. The next turn is fixed as soon as a handshake has come to nothing. An address that becomes known after that has a turn if its place comes later in the order. One that is gone has none. If the node knows only one address, there are no turns, because nothing would be different.

**A node that sleeps has to wake up whenever something is due in a handshake.** Then it looks first at what has arrived, and after that at what is due. One that always comes later may never get a session. Its request can be over after 45 seconds (section 2.4), although the answer is still on its way. And after 100 seconds the Head has given up the handshake (section 3.8).

**The Head** answers in the acknowledgement. It repeats nothing by itself. If a message arrives that it has accepted before, the same byte for byte, it sends the same answer once more, whatever the header of the copy says. It must not work through it a second time. A copy that arrives before there is an answer gets nothing, and the next one gets the answer. The Head does not remember what it has refused, so a copy of that is checked once more.

### 3.8 Unfinished handshakes

Anybody can send message 1. It costs a Head a place in memory and two multiplications on the curve. Therefore:

- **A handshake has 100 seconds for message 3 to arrive.** An honest node that is awake whenever something is due needs at most 90: 45 for each of its requests.
- **After message 4 has gone out for the first time a handshake stays for 60 seconds,** so that copies get their answer. As long as the Head is storing the result, it stays, however long that takes, unless nothing can come of it any more: a later handshake of the same node was accepted, the key with which it was made is gone, or the Head has forgotten the node. But the node waits for message 4 only 62 to 93 seconds (section 2.4), and the way there and back is part of that. So a Head whose storage always needs more than a minute never gets to the end of a handshake. The same happens if many nodes come back at once and their results wait for one another. So a Head should store the results of several nodes together if it can. If it cannot begin to write a result within 45 seconds after message 3 has arrived, it should leave it out and go on as after a write that has failed. Otherwise it stores one result after the other for nodes that have given up already.
- **A Head has a fixed number of places for handshakes, two at least.** It should have twice as many as it has nodes. Then all can come back at the same time, although a node of another Head may try this one by mistake (section 3.7). With fewer of them, nodes that are far away can push each other out again and again, and it takes hours until the last one is back. If all are taken, a new handshake takes the place of the oldest one. But if half of the places or more belong to handshakes from the same address as the new one, it takes that of the oldest of those. One whose result is being stored keeps its place. If there is none that may go, the new one gets no place. So somebody with one address can take half of the places at most from others, rounded up. Somebody with many of them can push out a node, and a single computer has enough ports for that. It takes at most as many messages as there are places, or half as many in the name of the node if the places are taken, and all of them between two messages of the node. The handshake that came first is out after as many as there are free places, and one more.
- **In one handshake at most 16,384 messages with a wrong tag are tried,** as under any key (section 1.7). If several keys have the name in question, each one that does not fit counts.

### 3.9 When a node begins one

**A session lasts as long as nothing is wrong with it.** The node begins a handshake if one of these holds, and only with a Head whose credential it accepts ([chapter 1](01-credentials.md), section 6):

| # | Reason |
|---|---|
| 1 | It has no session with its Head, or cannot read the stored one |
| 2 | The session is lost: the node had to doubt it, and the Head has not shown that it still has it (section 3.10) |
| 3 | The key is used up altogether (section 1.7) |
| 4 | Half of what the key can bear is used up: half of its 2^20 numbers, or half of the 2^14 messages that may fail |
| 5 | The Head asks for it under the protection of the session: a POST to the path of section 3.7 without a payload. The node answers it with 2.04. A Head does this when half of a limit is used up on its side, and again every two minutes as long as nothing comes of it. If a request of its own is open at that time, this one is the next |

It should also begin one when a session is a day old, unless that costs too much on its link. The less traffic there is under one key, the less is lost with it.

**The first three are urgent.** With the others the session still works, and it goes on until the new one is there. For them the node waits until nothing is open (section 3.6): until every request has its answer, and every other message its acknowledgement. What is only followed does not count. Two minutes after it could have begun, it begins all the same. A reason remains until a handshake succeeds. Only a lost session can turn out to work after all.

During a handshake the node sends no new request under the old session, because its answer could be lost. If the handshake comes to nothing, the node goes on with the old session until the next one. A handshake that is under way goes on even if its reason has ended.

**A Head keeps its sessions in memory only,** never in a file or a database. If it is started again, they are gone, and every node makes a new one. That is why nobody can bring back an old session with a backup, and use its numbers a second time (section 1.3). The shared keys do belong in the storage. To use one of them twice does no harm. If a node is taken out of a Head for good, its session has to end as well. Otherwise it goes on until the Head is started again.

**There is a pace.** The shortest wait between the beginnings of two handshakes with the same Head is 60 seconds, and up to 30 more at random. The node draws it when a handshake begins, and nothing makes the next one begin sooner. After a handshake that has failed the wait is two minutes, after the next one four, and so on, up to 64 minutes. Each of these gets up to half of its length on top, at random, too. After a handshake that has succeeded the waits begin with the shortest one again. A node that has just started knows of no handshake before, and may begin at once.

**The random part takes nodes out of step with each other.** They can lose their sessions at the same moment, for example when their Head is started again and calls all of them. If all of them went on at the same time, and the Head had fewer places than it should, they could push each other out of these every time (section 3.8).

While the addresses have their turns (section 3.7) and the reason is urgent, each wait is the shortest one, and the waits do not grow. After the last turn they go on growing from where they were before the first one. If the reason is not urgent, there is no hurry, and they grow after every turn, too.

**When there is an urgent reason and there was none before, the node begins to look for its Head.** There are no turns any more, and message 1 is for all addresses. The next handshake may begin after the shortest wait, and the waits begin with that one again. The same goes if somebody states another address of the Head than before while the reason is urgent. If it happens during a handshake, the node begins to look anew when that is over, if the reason is urgent then.

**A call can make one wait shorter** (section 3.10). If the handshake after it fails, the waits go on growing from where they were.

**So forged messages cannot wear out one key after the other for free.** Somebody who sends 16,384 of them still puts an end to a key. But the two nodes agree on another one when half of them have arrived, and nothing is interrupted. To get ahead of that, somebody has to send more than about 180 messages in every second. From about 270 on, the key is used up every time before the next one is there, and from that moment until the next handshake the two are apart: at 280 in a second for a quarter of the time, at 400 for nearly half, at 1,000 for more than three quarters. Whatever the rate, this costs a node one write to its storage in a minute, two if it stores the first numbers of the session by themselves (section 1.3), or three if these also have a place of their own (section 2.10), and no more. The shared key itself does not wear out: every handshake protects its messages with keys of its own.

### 3.10 The call

A Head that has lost a session cannot begin a handshake, and nobody would believe it: whatever it says without a key could come from anybody. But it can give the node a reason to find out.

**The call** is a POST to the path of section 3.7, not confirmable, without a token, without a payload and without protection. It leaves from the address at which the Head takes message 1, because that is where the node will send it. The message IDs of a Head's calls count up from 0 after every start, and nobody looks at them (section 2.2). In RFC 9528, Appendix A.2.2, the same request asks for message 1 as its answer. A node of Nona does not take it for that, because anybody can send it.

**A Head doubts that a node has a session with it**

- from its start and after every handshake, until it accepts the first message under the new session;
- when it has given up a message to the node: a request that got no answer, or an answer or a notification that got no acknowledgement (sections 2.4 and 2.5). What its application gives up does not count;
- when a protected message has come from an address of the node that belongs to none of its sessions;
- when the key of the session is used up (section 1.7);
- when it accepts the credential of the node again, after it had to refuse it and had ended the session for that ([chapter 1](01-credentials.md), section 6);
- when it has accepted nothing from the node for 64 minutes. That finds whatever else can have gone wrong, and costs a node that has nothing to say one question in an hour.

The doubt ends as soon as the Head accepts something from the node after that. Only if the key is used up, it lasts until the next handshake. Whatever the node says then, the Head cannot answer it any more.

**As long as it doubts, it calls.** The first call goes out at once, the next one ten seconds later, and after that each wait is twice as long as the one before, up to 16 minutes. After a handshake the first wait is two minutes, the next one four, and so on, up to 16 as well. If there is another reason while the Head doubts already, one more call goes out at once, and the wait that was running begins anew. The same goes if somebody states an address of the node that the Head did not know. Between two calls to the same node, and between a handshake and a call, there is always a second.

A call goes to every address that the Head knows of the node (section 2.2), once to each. If a protected message that belongs to none of its sessions comes from any other address, one call goes to there. In one second a Head calls no more than ten nodes, and no more than ten other addresses. A second begins with the first call after the last one was over. Many nodes only do what they are told. For them the calls are the only way to a new session, so a Head must not give up.

**The node doubts, too,** that its Head still has the session

- when it has given up a message to the Head, as above. A challenge does not count, because anybody can bring one about with an old request;
- when it has got a call, or a protected request that belongs to none of its sessions. Then the Head believes in a session that the node does not have;
- when a handshake has come to nothing after message 3 had gone out. The Head may have ended the session. And while the handshake lasted, the node could not find out. If the session was lost already, this is its chance to show that it works after all.

**Then it asks the Head something under the session.** Any request will do, for example a GET without options, also one that is open already. Like every request in a session it goes to the addresses of section 2.2. The doubt begins at once, or when the handshake that is under way has come to nothing. If the node has accepted nothing from the Head 15 seconds later, **the session is lost,** even if the question could not go out before that. Only if the Head has acknowledged a request by then and still owes its answer, the node waits for what comes of that. Until then no handshake begins, unless the key is used up altogether. With such a key the node does not begin to doubt either, because no question would get through.

**As soon as the node accepts something from the Head, whatever it is, the doubt was wrong,** and a session that was lost by then works again. All calls up to that moment are settled, too. A message that is given up during a doubt, or when the session is lost, is nothing new. One that was given up during a handshake counts when that is over, also if something was accepted in between.

**The Head has more time if it needs more.** If more than 7.5 seconds have passed from the beginning of the last doubt to the next message that the node has accepted, the Head has twice that time from then on instead of the 15 seconds, but two minutes at most. Otherwise a link with a long way there and back would lose its session with every call. The Head also gets this longer time if the session was lost in between. But a handshake that succeeds ends the doubt. What the node accepts after that does not count here, and the Head has as much time as before.

**The Head answers such a question at once,** even if its application is busy or slow, or does not know what is asked: 4.04 (Not Found) is an answer. It must not wait for anything but its own storage. If a Head never answers, the node takes every session for lost and makes the next one, about once in a minute and a half and without end.

**A question that cannot go out at once,** for example because a number has to be stored first, is tried again after a second, then after two, and so on, up to 64. It is due until the node has accepted something or the session is lost. That is enough for the session, but not for the interface of a node: there the node asks until it gets an answer ([chapter 3](03-node-interface.md), section 1.3).

**A call gets no answer.** The node remembers that there was one, and what it knows about the address at that moment. A protected request that belongs to none of its sessions is as good as a call in all that follows. The node takes it up when no handshake is under way and it does not doubt already, and not before a minute has passed since the last doubt that was wrong. If the reason for a handshake is not urgent, or if there is none, the node doubts, as above. If it is urgent, the call says that the Head is there, and the next handshake may begin after the shortest wait (section 3.9). While the addresses have their turns (section 3.7), that also holds for the first handshake after them.

**A call from another Head should not count that much.** Whatever a node sends under a session that is lost makes such a Head call. So a node whose own Head is away would begin a handshake about once in a minute, and all of them for nothing.

As far as a node can tell, an address belongs to another Head if message 2 came from there, and then an error to message 3. If message 1 had gone to a single address by the time when message 2 arrived, that one counts as well, because a Head may answer from another address than the one at which it was asked. After a call from such an address the next handshake may begin 15 minutes after the shortest wait. The node remembers this for each of its six addresses, until a handshake succeeds or another address takes the place.

The right Head can be taken for another one, too. If it was just started again, if the handshake has lost its place, or if a stranger has answered message 1 first, message 3 can be refused as well. Then the calls of the right Head count less until the next handshake that succeeds, and that can cost a quarter of an hour.

If no error has come, it may have been the right Head. It may have been slow with its storage, or message 4 was lost. So its calls count as those from any other address. But once 16 handshakes with an address have come to nothing in this way, something is wrong there that will not be over soon. Perhaps the storage of the Head has failed. From then on its calls count no more than those of another Head. The node counts these handshakes for each of the six addresses, too.

A forged call therefore costs a request and its answer, once in a minute, and then the Head begins anew with this node ([chapter 3](03-node-interface.md), section 1.3). If it follows ten things there, that makes 24 messages in all. Only somebody who can also hold back that answer brings about a handshake, and it does no more than replace the session.

**A call can come from an address that the node does not know yet,** because the Head has another one now. Then the node notes it, and message 1 goes there, too. There are three places for such addresses. Each keeps its place until it has had its chance: until a handshake has sent message 1 there and no message 2 has come from anywhere, or until it had its turn (section 3.7). An error or an acknowledgement is no message 2. After that it stays until another one needs the place. A new address takes the first empty place. If there is none, it takes the first one whose address has had its chance. If there is none of these either, the call counts, but the node does not note where it came from. Another call from an address that has a place changes nothing about it. A handshake that succeeds settles all calls, and the node forgets their addresses.

So three wrong addresses cannot keep the node from hearing of its Head, whoever calls from them. More of them can, if they call all the time. The address of another Head counts, too, and a single computer has enough of them.

A call does not say which Head it is from. A node with several Heads takes it for a call of each of them, because two of them may have exchanged their addresses.

**Each of the two should store where the other one is,** together with the keys: all three addresses of section 2.2, and the two that it has learned in one record. Those must not take the place of the one that it was given, because somebody can have passed on the messages. Whoever does that with many messages changes them many times, so storing them once in a few minutes is enough. After a start each has all three again. With the last one alone, somebody who passes on a single exchange could part the two for good, if both lose their power after that. A Head that knows no address of a node cannot call it, and a node that knows none of its Head has to wait for a call.

**A Head whose own address has changed** should send every node something under its session. Then the nodes know where it is. If it does not, a node finds out with the next call.

**A node should ask its Head something from time to time** if nothing else has shown that the session still works. Every ten minutes is enough where that costs little. If the Head does not know where the node is, only that helps. When the session is lost, there is nothing more to ask, except after a handshake as above.

**A node asks its Head something right after every handshake, and right after a start with a stored session.** The first of these questions tells the Head that the node has the next key (section 3.6). The second one finds out whether the Head was restarted in the meantime. Then the Head answers with a call, and the node knows 15 seconds later what it would otherwise find out only with its next message. For both the node has as much time as for every other request. If it gives them up, it doubts.

### 3.11 What an outsider gets to see

**A Head answers a message that it refuses with an error** (RFC 9528, section 6): 4.00 (Bad Request) with the Content-Format 64 and one of these payloads.

| When | Payload |
|---|---|
| Message 1 asks for a suite that the Head does not want | Code 2 and the suites that it supports, for `nona-0` this is `0202` |
| Anything else about message 1, and everything about message 3 | Code 1 and the text `refused` |

If the Head cannot do its part at the moment, because its cryptography fails or because it has no place or no ID to give, there is no answer. That is nothing that the node could do better, and it repeats its message anyway.

So nobody learns from the answer to message 3 whether the Head knows a key, a handshake or neither. The same goes for a node whose credential the Head does not accept at this moment ([chapter 1](01-credentials.md), section 6): the Head uses none of the keys that the two share, and refuses message 3 as if there were none. If a request cannot be read, or is not a confirmable POST to this path, there is no answer (section 2.3), and neither is there one if it has a critical option that has no place here (section 3.12). A node sends no error to the Head. It just waits for the right message.

**An error gets no answer.** Another implementation can send one to the Head, in a POST with the ID of the Head in front of it (RFC 9528, Appendix A.2.1). If an ID is followed by an integer and one more item, and by nothing else, that is an error, because no message 3 looks like that. The Head takes no notice of it, whatever its code is, and goes on waiting for message 3.

**An error proves nothing,** because anybody can send one. After message 1 the node goes on as if nothing had come. After message 3 it is as good as an empty acknowledgement (section 3.7), and the calls from its sender count less from then on (section 3.10).

**A Head must not ask for an Echo.** RFC 9528, Appendix A.2, lets it answer message 1 with 4.01 and an Echo option, so that a node has to show that it can be reached at its address. To a node of Nona every answer except 2.04 is an error. It would repeat message 1 without the option, and never get a session.

**What it takes a Head to refuse a message says a little more.** The time can tell whether it knows a key of this name. And a protected message that belongs to none of its sessions is answered with a call. The names and the IDs are random and change with every handshake, so that shows how many nodes a Head has, and when one of them gets another key, but not which one it is.

Somebody who only listens sees the public keys, the two IDs, the sizes and the times. The name of the shared key is encrypted. Somebody who poses as the Head and answers message 1 can read the name, but cannot finish the handshake. The name changes with every handshake.

### 3.12 What is checked, and in which order

The first check that fails decides. A refused message changes nothing, except that a message with a wrong tag is counted, and that after message 3 an error ends the repetition (section 3.7).

A message of the handshake:

| # | Check | Refusal | Message |
|---|---|---|---|
| 1 | It has the size of section 3.1 at most | `too-long` | All |
| 2 | It has the form of [02-session.cddl](02-session.cddl), in the strict form of chapter 0. In message 2 there is something encrypted after a public key of the right size | `malformed` | All |
| 3 | The method is 4 | `method` | 1 |
| 4 | The last one of the suites is supported, and none before it | `suite` | 1 |
| 5 | The public key has the right size (message 1) and passes the check of section 3.3 | `bad-key` | 1, 2 |
| 6 | What was encrypted has the right form | `bad-content` | 2, 3 |
| 7 | The ID has at most 7 bytes. In message 2 it is not the node's own | `bad-id` | 1, 2 |
| 8 | There is a key with this name. The keys of a node whose credential the Head does not accept at this moment do not count ([chapter 1](01-credentials.md), section 6) | `unknown-key` | 3 |
| 9 | The limit of messages with a wrong tag is not reached (section 3.8) | `worn-out` | 3, 4 |
| 10 | The tag is right, for one of the keys with this name | `not-authentic` | 3, 4 |
| 11 | What was protected has the right form | `bad-content` | 3, 4 |
| 12 | It contains no external authorization data that is critical and unknown | `critical` | All |

External authorization data is critical if its label is negative.

A datagram that arrives at a Head:

| # | Check | Refusal | Answer |
|---|---|---|---|
| 1 | It can be read | The names of section 2.1 | None |
| 2 | It is not protected. Otherwise it belongs to none of the sessions (section 2.2) | `unexpected` | None, but maybe a call |
| 3 | It is a confirmable POST to the path of section 3.7. Its only other critical options are Uri-Host and Uri-Port | `unexpected` | None |
| 4 | The payload is a sequence that begins with `f5` or with an ID, and something follows | `malformed` | An error |
| 5 | What follows an ID is not an error itself (section 3.11) | `error` | None |
| 6 | It has been accepted before | None. It gets the same answer | Message 2 or 4 |
| 7 | For message 3: there is a handshake with this ID that waits for it. There is none for an ID that is too long | `unknown-handshake` | An error |
| 8 | The checks above | Their names | An error |
| 9 | For message 3: this handshake did not begin before the last one that was accepted from this node, or before the Head knew the node | `too-old` | An error |

A datagram that arrives at a node:

| # | Check | Refusal |
|---|---|---|
| 1 | It can be read | The names of section 2.1 |
| 2 | It is a call, or a protected request that belongs to no session (section 3.10), or an answer to the request that is open, or the first empty acknowledgement of message 3 from where message 2 came from (section 3.7). An answer has no critical option, and a call at most those that a Head allows in the table above | `unexpected` |
| 3 | The answer is 2.04 | `error` |
| 4 | The checks above | Their names |

### 3.13 What this does not give

- **A way back after the Head has lost a shared key.** If a Head is brought back from a backup, its shared keys are as old as the backup, and every node that has made a handshake since has a newer one. Such a node has to be reset and admitted once more ([chapter 5](05-joining.md)). Until then it goes on trying: about 90 times in a day if it knows one address of the Head, and 230 times if it knows two, because each of them has its turn. The Head calls all the time if it knows an address of the node, and otherwise because of the question that the node asks under its old session after each of these handshakes. That costs a battery something. Only if the Head knows no address, and the node has no session, it is once in 64 to 96 minutes. The full handshake with credentials (step 8 of the [roadmap](../docs/roadmap.md#building-the-session-layer)) will be another way.
- **Resistance against somebody who wants to disturb.** Whoever sees message 1 and answers it faster than the Head makes that handshake fail, and can do so every time. A node without a session then gets none as long as that goes on. A session that works goes on, and the node can use it nearly all the time: such a handshake takes two minutes at most, the waits between them grow, and after each of them the node finds out whether the session still works. But if nobody can replace it, 16,384 forged messages put an end to it. Whoever also acknowledges every request of the node in the name of the Head makes a lost message of every lost datagram, because the node does not repeat it. If one datagram in twenty gets lost, the node can then use its session for four fifths of the time.
- **A sure way to a Head that has moved, whatever others do.** If the Head has a new address that the node does not know, the node needs a call from there. Four wrong addresses that call all the time can keep it from that (section 3.10), and a single computer has more of them. Then somebody has to state the new address.
- **Rest for a node without a Head.** Whoever sends it a call every minute makes it try again after every shortest wait, and not less and less often. So it hardly sleeps, and that costs a battery much. A single call in the name of somebody else makes it send a few datagrams there with every handshake, until the Head is back. That is up to 400 in a day, if another Head has an address of the right one.
- **A way to each other if neither knows where the other one is.** At least one of the two has to know an address where the other one can be reached. Somebody with two addresses who passes on two exchanges can bring this about, unless one of the two was given a right address (section 2.2).
- **Safety from a thief.** Whoever has the shared key can pose as either of the two nodes. After the first handshake of the thief, the key of the real node is of no use any more, so the theft does not stay hidden. The key before that one is of use to a thief, too, until the Head has erased it (section 3.6).
- **Secrecy in every case from somebody who can compute private keys on the curve,** with a quantum computer or with a better method. With `nona-0`, whoever also has a copy of one shared key and has recorded every handshake since can read what followed, and give orders in the name of the Head. As long as they only read, nobody notices. The two nodes erase every shared key after its handshake, but a copy can lie in an old backup of the Head, or come from a node that was opened and put back. And from a recording of the cable such a person gets the first key ([chapter 5](05-joining.md), section 7). The profile `nona-1` closes this gap ([ADR-0049](../docs/decisions/0049-nothing-rests-on-an-elliptic-curve-alone.md)).
- **An erased key that is really gone.** What a storage calls erased can still lie in the memory chip. That is up to the port.

### 3.14 Test vectors

- [vectors/02-cryptography.txt](vectors/02-cryptography.txt): also the key exchange on P-256, with the draft's keys, those of the Wycheproof project, and keys that must be refused.
- [vectors/02-edhoc.txt](vectors/02-edhoc.txt): stories of one or two nodes, message by message. The first one is that of the draft, Appendix B.
- [vectors/02-handshake.txt](vectors/02-handshake.txt): the same with datagrams, times, stored keys, losses and restarts.
