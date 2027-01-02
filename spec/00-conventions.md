# 0. Conventions

**Status (2 January 2027):** draft, protocol version 0. Both implementations follow it, but for the last three reasons in section 2.2, which came with chapter 5. The names of realms and nodes are in [chapter 1](01-credentials.md). The reasons behind section 1 are in [ADR-0029](../docs/decisions/0029-one-strict-encoding.md), and those behind sections 2 and 3 in [ADR-0042](../docs/decisions/0042-errors-and-the-version.md).

The words must, must not, should and may carry the meanings of RFC 2119 and RFC 8174. Bytes are written in hexadecimal. Values are written in the diagnostic notation of CBOR (RFC 8949, section 8).

## 1. Encoding

Every payload Nona sends, every record it stores for another node and everything it signs is encoded in CBOR (RFC 8949), in one **strict form**: the deterministic encoding of RFC 8949, section 4.2.1, restricted to the values in section 1.1. In this form a value has exactly one encoding. A writer must produce it, and a reader must refuse everything else. The frames around a payload, such as the header of a CoAP message, keep the format of their own standard.

### 1.1 What can be expressed

One value is called an item. [00-conventions.cddl](00-conventions.cddl) defines it in CDDL.

| Item | Limits |
|---|---|
| Integer | From −2^63 to 2^63 − 1, the range of a signed 64-bit integer |
| Byte string | Only the size of the message |
| Text string | Must be valid UTF-8 (RFC 3629) |
| Array | At most 16 levels deep, counted together with maps |
| Map | Keys are integers or text strings, each key at most once; the same 16 levels |
| `true`, `false`, `null` | |

An array or map that is not inside another one is at level 1. A byte string that itself holds encoded items starts again at level 1, because its content is read as a message of its own.

CBOR has more than this. Floating-point numbers, tags, `undefined`, other simple values and items of indefinite length must not appear. Three consequences:

- **Quantities are integers.** Where a fraction matters, the integer counts a decimal part of the unit, and the descriptor (chapter 4) says which part. A temperature of 21.5 °C, counted in tenths of a degree, is `215`.
- **Nothing in an item says what it means.** That follows from where the item stands, and the chapter that defines the place says so.
- **Text is a sequence of code points.** Two spellings of the same word in Unicode are two different values here. A chapter that compares text written by people must say how.

### 1.2 How it is written

1. Every integer, length and count uses the shortest form that holds it.
2. Every string, array and map states its length or count at the start.
3. The entries of a map stand in ascending order of their encoded keys, compared byte by byte. In practice: 0 and upwards first, then −1, −2 and so on, then text, shorter text before longer. This is not the older order of RFC 8949, section 4.2.3, which puts shorter keys first and which some libraries still use.

A writer must not hand out a message before the message has passed the same check that a reader applies.

### 1.3 How it is read

**A reader must check the whole message before it uses any part of it.** If any part breaks a rule, the reader must refuse all of it. It must not repair the message, skip the part or guess.

A signature, an authentication tag or a hash is checked over the bytes as they arrived, never over a new encoding of what was read.

A refusal has a name. Both implementations must give the same name for the same bytes, which keeps their readers equal in detail and not only in outcome. The reader goes through the message from left to right and reports the first rule that is broken. For each item it checks in this order:

| # | Check | Refusal |
|---|---|---|
| 1 | A first byte is there | `truncated` |
| 2 | The first byte begins an item that the strict form has: 00–1b, 20–3b, 40–5b, 60–7b, 80–9b, a0–bb, f4, f5 or f6 | `not-allowed` |
| 3 | An item in the place of a map key is an integer or a text string | `key-type` |
| 4 | An array or map is no deeper than level 16 | `too-deep` |
| 5 | The one, two, four or eight bytes that extend the first byte are there | `truncated` |
| 6 | They were needed: the number does not fit a shorter form | `not-shortest` |
| 7 | An integer is within its range | `range` |
| 8 | What the item announces can fit into the rest of the message: one byte for each byte of a string, one for each item of an array, two for each entry of a map | `truncated` |
| 9 | A text string is valid UTF-8 | `text` |
| 10 | A key is greater than the key before it in the same map | `key-order` |

After the last item the message must end; otherwise the refusal is `trailing`.

The names are for logs and tests. What a node answers to a message that it refuses is in section 2.

### 1.4 Sequences

Some messages are several items in a row with nothing around them: a CBOR sequence (RFC 8742). All messages of EDHOC have this form. Every item of a sequence follows the rules above and starts again at level 1. The sequence ends where the message ends, so `trailing` cannot occur. A sequence without any item is valid.

### 1.5 Relation to the standards

- RFC 9528 (EDHOC) defines its messages in the same deterministic encoding and allows an implementation to refuse any other. RFC 9052 (COSE) demands shortest and definite lengths for the structures it authenticates and forbids a key that appears twice in a map; the strict form satisfies both. OSCORE (RFC 8613) builds on those structures.
- The CBOR working group has a document in the last stage of approval, "CBOR Serialization and Determinism" (draft-ietf-cbor-serialization, version 13 when this was written). What it calls *deterministic serialization* differs from RFC 8949, section 4.2.1, only for floating-point numbers, so the strict form satisfies that too. The reader described here is what it calls a *checking decoder*.
- Records from other systems can be valid CBOR and still be refused: a COSE key with its entries in another order, or a CWT with a tag. Whoever brings such a record into Nona has to write it anew.

### 1.6 Test vectors

[vectors/00-encoding.txt](vectors/00-encoding.txt) lists messages with the value or the refusal that a reader must report. A writer must reproduce every accepted message from its value.

## 2. Errors

### 2.1 Who gets an answer

**Whoever is not known gets none.** A message that the session refuses gets no answer, because anybody could have sent it ([chapter 2](02-session.md), section 1.8). The exceptions are few, and chapters 2 and 5 name them.

**A request that the session has accepted always gets an answer,** also if the node does nothing about it. Its sender would otherwise wait for half a minute, and then doubt the session.

### 2.2 What it says

If a node does not do what it was asked, its answer has

- a code of class 4 if the request was wrong, or of class 5 if the node could not do it (RFC 7252, section 5.9),
- and as its payload the number of the **reason**, a single integer in the strict form.

A reader that finds something else there, or nothing, or a number that it does not know, goes by the code alone. The challenge of chapter 2, section 1.5, has the code 4.01 too, but it is no such answer and has no payload.

| Number | Reason | Code | Which means |
|---|---|---|---|
| 1 | `bad-option` | 4.02 | The request has an option that the node may not ignore and does not know |
| 2 | `no-resource` | 4.04 | There is nothing at this path |
| 3 | `other-descriptor` | 4.04 | The request was made for another descriptor than the one that the node has |
| 4 | `no-capability` | 4.04 | The node has no capability with this number |
| 5 | `method` | 4.05 | This cannot be done with it |
| 6 | `malformed` | 4.00 | The payload does not have the right form |
| 7 | `count` | 4.00 | It has too many values, or too few |
| 8 | `type` | 4.00 | A value has the wrong type |
| 9 | `out-of-range` | 4.00 | A value has the right type, and is not allowed |
| 10 | `stale` | 4.01 | The command has to prove that it is new |
| 11 | `unavailable` | 5.03 | The node cannot do this now, and has not begun |
| 12 | `failed` | 5.00 | The node has begun, and it did not work |
| 13 | `block-length` | 4.02 | These six are about large bodies, and stand in chapter 2, section 2.8 |
| 14 | `block-size` | 4.00 | |
| 15 | `block-payload` | 4.00 | |
| 16 | `incomplete` | 4.08 | |
| 17 | `too-large` | 4.13 | |
| 18 | `no-such-block` | 4.00 | |
| 19 | `needs-reset` | None | These three are for the cable, where there is no code ([chapter 5](05-joining.md), section 3.5). The node has joined, or it is damaged |
| 20 | `bad-admission` | None | Something in the admission is refused, or it is for another node |
| 21 | `other-proof` | None | The node cannot open the admission, for example because it was started again since |

This list is for all chapters. One that needs another reason adds a row with the next free number. A number never gets another meaning.

**There is no text in an answer,** because no text of a node may reach a model ([ADR-0018](../docs/decisions/0018-capability-descriptors.md)). Whoever reads the answer makes the words out of the number.

### 2.3 Relation to the standards

- **RFC 9290** has a form for this, *concise problem details*: a map with a title, a description, and entries of an application. Nona does not use it. An entry of its own would need a number from IANA, or a URI of 20 to 40 bytes in every answer. The title and the description are text. And a reader has to ignore what it does not know there, while a reader of Nona refuses it. The two forms can be told apart, one being a map and the other an integer, so a later version can still change to the RFC.
- **RFC 7252, section 5.5.2,** says that the payload of such an answer is text for people if there is no Content-Format option. Here it is always an integer, and there is no such option ([chapter 3](03-node-interface.md), section 2.1).

## 3. The version

**The protocol has one version, a single number.** It is 0 now. As long as it is 0, nothing is stable.

**A node states the version that it speaks in its descriptor,** as the entry with the key 0 ([chapter 4](04-descriptor.md)). Three things stay the same in every version, so that a Head can always find it out:

- The descriptor comes with a GET of the path `d`, in blocks if it is long (chapter 2, section 2.8).
- It has at most 4,096 bytes, and it is a map in the strict form in which this entry stands.
- A node refuses every request that was made for another descriptor or for another version, with a code of class 4.

At its cable a node says its version in the first answer, and that stays the same in every version, too ([chapter 5](05-joining.md), section 3.1).

**The Head speaks the version of its node.** A node has a small memory and knows one version only. The Head can know several, and it can be brought up to date more easily. It sees the version when the node is admitted. If a node changes it with an update, its descriptor is another one, and it refuses every request that was made for the old one (chapter 3, section 1.1). After its start it also asks its Head something. Then the Head reads the descriptor again, whatever reason there was in a refusal (chapter 3, section 1.3). So it finds out before the node has done anything. If it does not know the new version, it sets the node aside (chapter 4, section 5).

**A Head should know every version that one of its nodes has.** Otherwise it could not even send that node an update.

**Both change with version 1.** The owner has decided that a Head then speaks only the newest version, and that a node with another one gets new firmware over the cable ([ADR-0050](../docs/decisions/0050-the-first-real-node.md), point 7). Chapter 5 goes by that already.

**The session has a version of its own,** the profile (chapter 2, section 3.1). Two nodes get to know it together with their first shared key. So nothing about it has to be found out before the handshake.

**Not everything new needs another version.** Section 2.2 and chapter 4, section 3, have lists of numbers that can grow, and say what a reader does with a number that it does not know. A signed record has its version in the name of its kind ([chapter 1](01-credentials.md), section 6).
