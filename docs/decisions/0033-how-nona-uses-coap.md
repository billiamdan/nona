# ADR-0033: One request at a time, one remembered request, and nothing unprotected decides anything

**Status:** Proposed · **Date:** 2026-12-24 · **Decided by:** the assistant, for the owner's review

> **Note, 24 December 2026.** The handshake ([ADR-0034](0034-how-nona-uses-edhoc.md)) hands out the names of the nodes now. It also answers two of the questions that are left open below. A Head that gets a request for a session that it does not have calls the node, and the node finds out by itself what that is worth (33). And a key is replaced when half of what it can bear is used up (34).
>
> **Note, 26 December 2026.** In three places [chapter 2](../../spec/02-session.md) and the two sides did not say the same. The owner decided to correct them like this:
>
> - An answer with an Observe option to a request that did not ask to follow is `bad-content` on both sides now, also if there is no room for another follow. That is what the chapter says. They had said `no-room` then, and that hid a mistake of the application. The same mistake turned up after that for other Observe options that section 1.2 does not allow, in answers and in requests, and the assistant corrected it there in the same way.
> - The chapter says now that a follow which is over keeps its place at the follower until the application has heard of that or forgets it. Both sides had done so, and the chapter had said nothing.
> - The chapter says now that a copy of the last request shows an address only if it gets a reply. It had contradicted itself, and both sides had done the safer of the two: otherwise somebody who has recorded that request could bring in a wrong address hours later.
>
> The assistant also made the chapter clearer in four more places, and the owner decided to keep that. Both sides had done from the beginning what it says there now, but the text had left room for something else:
>
> - The second address of a node stays if there was no first one (section 2.2).
> - A follow goes on if news arrives after its time, but before the application has heard of the end (section 2.7).
> - Nothing follows the last block of a body (section 2.8).
> - If a request ends with its key, the application can ask nothing else until it has heard of that or gives the request up (section 2.10).
>
> **Note, 26 December 2026.** The interface of a node ([ADR-0041](0041-how-a-node-is-asked.md)) answers more of them. A command that can do harm proves that it is new (32), the descriptor says which actions can be repeated (a part of 36), and also how often something is reported (38).

[ADR-0026](0026-own-protocol-libraries.md) decided that Nona writes its own CoAP, and only the features that it uses. This record says which ones, and how. The rules themselves are in [chapter 2 of the specification](../../spec/02-session.md), section 2.

## Context

CoAP (RFC 7252) brings requests and answers over datagrams that get lost, and two more documents add following a resource (RFC 7641) and large bodies (RFC 7959). Three facts shape how Nona uses them:

- **The protection covers the message and not its transport.** The message ID, the token, and all empty messages are open. Anyone on the same network can make them up, among them an acknowledgement ("I have it") and a reset ("I know nothing of that").
- **OSCORE accepts rising numbers only** ([ADR-0031](0031-how-nona-uses-oscore.md)). A request that is overtaken by the next one is lost. That record leaves seven duties to the transport: one request at a time, the same bytes when something is repeated, a limit for challenges, patience for an answer, the proof in every request after a challenge, no harmful request twice, and an end to everything when the key is replaced.
- **A cheap node has little memory and allocates none.** Whatever it has to remember for another node needs a place from the start.

## Decision

1. **The next request goes out when the one before has been answered or given up.** CoAP by default waits only for the acknowledgement. Because Nona waits for the answer, the other node has to remember one request and one answer, and that is all. An application can give up a request at any time, when something else is more urgent.
2. **The protection decides before the transport does.** CoAP recognises a repeated message by its sender and its message ID. Nona looks at the number under the protection first. Only a request that is too old for it, and that ends with the same tag as the one that the node remembers, is a copy. So nothing that a stranger sends is ever remembered, and a new request is never mistaken for an old one.
3. **A copy gets the same answer, whatever its header says.** Anyone can change the message ID, the token, the type and the sender's address of a request and pass it on first. If the header decided, the node would then carry out the command, and the one who gave it would not hear of it. There are at most four replies in one second, and none after a minute.
4. **A token says to which conversation and to which request an answer belongs, and nobody can change it.** It is the name that the asking node has in this conversation, its Recipient ID, and behind it the number of the request. The other node knows both, so it does not look at the token of a request and gives its answer the one that belongs there. Another implementation of CoAP may choose any token and gets it back. A node has to be told if it talks to one; so far only the tests do.
5. **What is not protected proves nothing, and does no more harm than a lost message.** A forged acknowledgement ends the repetition of a request, no more. A reset for a request is ignored. A reset for a notification ends the follow, and the follower finds out by itself.
6. **Every follow ends when there is no news for too long,** and the follower has to ask again. That is the answer to a lost, forged or forgotten end of a follow. After a restart of the other node a challenge says the same sooner, and ends everything there that is older than the challenge.
7. **Notifications are confirmable, one at a time, and give the latest state.** What changes in between is skipped. Answers and notifications do not wait for each other. If one of them is never acknowledged, only the follow to which it belongs is over.
8. **What is repeated goes to every address that the node knows.** Those are at most three: where the last message came from, the last other one, and the one that the node was given. The first draft had only the last address. In a simulation a stranger passed on a single message from another address, and the connection stayed cut off long after that stranger was gone.
9. **A node with several others can tell which datagram belongs to which conversation** without opening it: by the sender that a request states, by the token of an answer, and by the address of a message without content. To try one conversation after the other would be wrong. The first one that does not expect a notification sends a reset, and that ends a follow. An answer that names none of them gets no reset. It is a sign that the other node believes in a session that is gone, and [ADR-0034](0034-how-nona-uses-edhoc.md) says what comes of that.
10. **Whatever a node accepts it can answer.** As long as a request waits for its answer, everything else that the node sends leaves one number for it. Otherwise a command could be carried out, and nobody would hear of it.
11. **The library repeats by itself only what does no harm,** and only once. Of anything else it reports that nobody knows.
12. **Large bodies travel in blocks inside the protection,** in order and one after the other. A node uses a body only when all of it is there.
13. **The defaults of CoAP stay** where the RFC has some: 2 to 3 seconds, five times, 1,152 bytes. Nona's own values are one second for an application to answer before the acknowledgement goes out alone, and 30 seconds for an answer after that.

**Where this departs from the RFCs**

| What they say | What Nona does |
|---|---|
| RFC 7252, section 4.2: a reset ends a request | It is ignored. Anyone could send one |
| The same section: a confirmable message that cannot be used gets a reset | It gets nothing, unless it is a protected answer that nobody expects |
| RFC 7252, section 4.4: a message ID is not used again towards the same address within 247 seconds | Within a conversation it is not. After a restart the count begins at another random number, which can be close to the last one |
| RFC 7252, section 4.5: the sender and the message ID make a repetition | The number and the tag under the protection do |
| RFC 7252, section 5.2.2: after an empty acknowledgement the answer comes in a message of its own | It does, and a copy of the request that arrives after it gets the answer in its acknowledgement as well |
| RFC 7252, section 5.3.2: an answer comes from the address to which the request went | If it is protected and authentic, it can come from anywhere. After that the node knows this address, too |
| RFC 7252, section 5.3.1: an answer has the token of its request | Between two nodes of Nona it has the token that its request must have had, whatever has arrived |
| RFC 7252, section 4.7: one byte per second on average for somebody who does not answer | Five datagrams, then half a minute of silence at least. The application decides about longer pauses |
| RFC 7641, section 4.5.1: one answer or notification at a time | Answers and notifications do not wait for each other. That could take 48 seconds, and the other node waits only 30 for an answer |
| RFC 7641, section 4.1: every token has a follow of its own | Every resource has one for each other node, and the next one takes its place. So something that the other node has forgotten never needs room for long |

**In the code** this is a library with no input or output, like the others. It is told what arrives and what time it is, it says what to send and when to ask it again, and it gets its random numbers from the caller. It exists twice, as the crate `nona-peer` and as `nona/peer.h`. The format of a datagram and the blocks of a large body belong to the crate `nona-coap`, and to `nona/coap.h` and `nona/block.h`.

## Alternatives considered

| Option | Why not |
|---|---|
| The next request after the acknowledgement, as CoAP allows (NSTART = 1) | The other node would have to remember several requests, each with its answer. With one place it would drop the answer to the first |
| Recognise a repetition by its message ID first, as CoAP describes it | A stranger can guess the next message ID. If the node remembered that message, the real request would pass for its repetition. It would have to open every message before it remembers it, and then the number says the same more reliably |
| Answer a copy only if its header is the same | The first version of this code did that. Whoever changed one bit of the header and was quicker than the real request kept its sender from hearing the outcome |
| A random mark for each conversation at the beginning of its tokens | The second draft had this. The name that the node has in the conversation does the same, and nobody has to choose one more value. And the other node knows that name, but not the mark |
| Bring back the token that has arrived, also between two nodes of Nona | The third draft did, and preferred the right token if a copy with another one had come first. That took a rule for everything that could be under way with the wrong one, and the last of them was still missing when a second reader looked. Not looking at the token makes all of them needless |
| Refuse a request whose token is wrong | Then one changed byte would cost the request. This way it costs nothing |
| A limit for all replies to copies of one request together, 16 for example | An attacker uses them up in four seconds, and then the real sender goes without an answer. The trial of all small cases found that |
| Repeat a message to one address after the other, in turn | The second draft did. An old address then costs every second repetition. The client of libcoap has a new port every time and showed that |
| Give up an address as soon as another one has answered | An answer can be passed on as well |
| End everything that the other node follows when one message is not acknowledged | A single request with a changed token would end all of it |
| Remember every copy that came before the answer | The memory for that has no limit, or an attacker fills it. The node remembers the first one and the last one |
| Obey a reset for a request | Anyone who can send a datagram could end any request. Between two nodes of Nona nobody sends such a reset |
| Send a reset when a request cannot be opened | It would tell a node quickly that the other one has lost the key. But it proves nothing. Whether it is useful as a hint belongs to the handshake ([open question 33](../open-questions.md#to-find-out)) |
| Notifications that are not confirmable | They save the acknowledgement, which matters on a slow radio link. But then somebody has to make sure that the last state gets through. To be looked at again with LoRa in Phase 3. A node already accepts them |
| End a follow with a request of its own | It costs as much as the reset, and more code. A node understands such a request from others |
| Let the application do all this | The seven duties are easy to get wrong and hard to test in an application |
| Fragments made by the link instead of blocks | A link with small frames needs them anyway ([ADR-0009](0009-links.md)). They do not help with a file that is larger than the memory of a node |

## Consequences

- **What a node remembers for each other node has a fixed size:** its own request twice, one answer, one notification, and a few bytes for every follow. With room for the longest messages that is about 5 KB. A node that only sends short ones needs less than 1 KB.
- **The names of the nodes matter to the transport now.** A node needs a different Recipient ID for each node that it talks to, all of the same size and of five bytes at most. The handshake hands them out in step 5.
- **An application has to answer at once.** While it hesitates, the other node sends it nothing else. An action that takes time is answered when it begins, and its progress is a property to be followed. The chapter about the node interface has to say so.
- **A request costs a full round trip before the next one can go.** For a file that means one block for each round trip: about 1 MB in 1,024 steps, or 10 seconds if a step takes 10 milliseconds. Between two Heads that may become too slow.
- **Another implementation that sends its next request early loses an answer.** libcoap's tools do not do that.
- **A silent node gets at most five datagrams for a request within 45 seconds,** at each address that is known of it, and the next request after 62 to 93 seconds at the earliest, unless the application gives up sooner.
- **What waits after an interruption can take another 48 seconds.** The waits get longer every time, and nobody knows when the connection is back. If an interruption lasts longer than half a minute, the node that is followed may have given up. The follower learns that from the silence, so a property that matters should not say that it holds for long.
- **Someone on the same network can delay and disturb,** which is possible without forging anything, too. A forged reset stops the news from one resource until the last state is out of date. A forged acknowledgement can cost an application the answer to one request. So can somebody who repeats a request four times in every second. That also has its answer sent up to 240 times in a minute to any address.
- **Every notification costs a number** out of the million that a key has. How often a node reports a value that changes all the time has to be limited by the application ([open question 38](../open-questions.md#to-find-out)).
- **What this does not solve** is on the list of open questions already: a command that somebody holds back and delivers late (32), a lost key (33), a key that is worn out by forged messages (34), and a command that is carried out twice around a power cut (36).

## Revisit when

Two Heads have to exchange files faster than one block for each round trip allows. Or LoRa arrives, and an acknowledgement for each notification costs too much air time. Or the handshake needs a way to learn that a key is lost.

Evidence: RFC 7252, sections 4.2 to 4.8, 5.2 and 5.3; RFC 7641, sections 3 and 4; RFC 7959, section 2; RFC 8613, sections 4.1.3.4, 4.1.3.5 and 7.4; RFC 9175, sections 3 and 4; and the runs described in [quality-bar.md](../quality-bar.md).
