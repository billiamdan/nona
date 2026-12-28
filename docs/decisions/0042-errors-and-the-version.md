# ADR-0042: An error is a number, and a node states its version in its descriptor

**Status:** Proposed · **Date:** 2026-12-26 · **Decided by:** the assistant, for the owner's review

> **Note, 29 December 2026.** The owner has decided that from version 1 on a Head speaks only the newest version, and that more can be promised with the first realm that is to last ([ADR-0050](0050-the-first-real-node.md)). Until then point 4 and the consequence about every version do not hold, and a node with another version gets the new firmware over the cable. What comes after that is [open question 61](../open-questions.md#to-find-out).

The two parts of [chapter 0](../../spec/00-conventions.md) that were missing: what a node answers if it does not do what it was asked, and where it says which version of the protocol it speaks. The second one answers open question 42.

## Context

- **CoAP has a code for an error, and little more.** 4.00 can mean that a value is too high, or that there are too many of them. Whoever writes a Head or a board needs to know which.
- **RFC 9290 defines "concise problem details" for that.** It is a map with a title and a description in words, a few standard entries, and entries of an application.
- **No text of a node may reach a model** ([ADR-0018](0018-capability-descriptors.md)). The strict form has no tags, and its readers refuse what they do not know ([ADR-0029](0029-one-strict-encoding.md)).
- **The version has to be seen before the two rely on it.** It cannot be in the credential, which stays the same through many updates ([ADR-0037](0037-how-nona-uses-credentials.md)). The handshake has room for it.
- **A node knows one version.** Its Head has more memory, is easier to update, and is what updates the node.

## Decision

1. **The payload of an error is the number of its reason,** a single integer. The specification has one table of reasons for all chapters, with a name and a code for each. A reader that does not know a number goes by the code.
2. **Every request that a session has accepted gets an answer.** What a session refuses gets none, as before ([ADR-0031](0031-how-nona-uses-oscore.md)).
3. **The version is the first entry of the descriptor.** Three things never change, so that any Head can find out what any node speaks: the way to read the descriptor at the path `d`, a map of at most 4,096 bytes with this entry in it, and a refusal of class 4 for a request that was made for something else.
4. **The Head speaks the version of its node,** and not the other way round. A node need not know what its Head could speak.
5. **The handshake does not carry the version.** The session layer has a version of its own, the profile, which the two get together with their first key. What is above the session is only used after the Head has read the descriptor. And because every request names the descriptor ([ADR-0041](0041-how-a-node-is-asked.md)), a node that has changed its version refuses the first request. The Head then reads the descriptor again, whatever the reason in the refusal is. It need not understand that reason.

## Alternatives considered

| Option | Why not |
|---|---|
| RFC 9290 as it is | An entry of our own needs a number from IANA, or a URI of 20 to 40 bytes in every answer. What the RFC has itself are texts, the code once more, and the numbers of options that a node does not know. None of it says which value was wrong. And readers must ignore what they do not know. An integer and a map can be told apart, so a later version can still change to the RFC |
| Only the code of CoAP | A Head could not tell a stale command from a wrong value, or another descriptor from a missing capability |
| The name of the reason as text | Longer, and text from a node |
| The version in message 1 or 3 of the handshake, as external authorization data | It would come a little earlier. It would need a label that others must not use, a change on both sides, and a rule for what a node does with the answer. And it would not say anything that the descriptor does not say |
| The version in each request | Every request has the hash of the descriptor already, and the version is in that |
| The two agree on the highest version that both know | Somebody would have to protect that against being talked down. A node knows one version anyway |

## Consequences

- An error costs two bytes and the code.
- **The table only grows.** Each later chapter adds its own reasons there.
- **A Head has to know every version that one of its nodes has.** Otherwise it cannot even send that node an update. While the version is 0, nothing is promised at all.
- A tool for CoAP by somebody else shows such a payload as one byte that means nothing to it.

## Revisit when

Another program that speaks CoAP has to understand the errors of a node. Or the version of the session layer changes, and two nodes have to find out which profile they share.

Evidence: RFC 7252, sections 5.5.2 and 5.9; RFC 9290, sections 2 and 3.
