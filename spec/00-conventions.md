# 0. Conventions

**Status (26 December 2026):** draft, protocol version 0. Section 1, the encoding, is written, and both implementations follow it. Versioning and error reporting are not written yet. The names of realms and nodes are in [chapter 1](01-credentials.md). The reasons behind this chapter are in [ADR-0029](../docs/decisions/0029-one-strict-encoding.md).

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

The names are for logs and tests. What a node answers to a message it refused belongs to error reporting, which is not written yet.

### 1.4 Sequences

Some messages are several items in a row with nothing around them: a CBOR sequence (RFC 8742). All messages of EDHOC have this form. Every item of a sequence follows the rules above and starts again at level 1. The sequence ends where the message ends, so `trailing` cannot occur. A sequence without any item is valid.

### 1.5 Relation to the standards

- RFC 9528 (EDHOC) defines its messages in the same deterministic encoding and allows an implementation to refuse any other. RFC 9052 (COSE) demands shortest and definite lengths for the structures it authenticates and forbids a key that appears twice in a map; the strict form satisfies both. OSCORE (RFC 8613) builds on those structures.
- The CBOR working group has a document in the last stage of approval, "CBOR Serialization and Determinism" (draft-ietf-cbor-serialization, version 13 when this was written). What it calls *deterministic serialization* differs from RFC 8949, section 4.2.1, only for floating-point numbers, so the strict form satisfies that too. The reader described here is what it calls a *checking decoder*.
- Records from other systems can be valid CBOR and still be refused: a COSE key with its entries in another order, or a CWT with a tag. Whoever brings such a record into Nona has to write it anew.

### 1.6 Test vectors

[vectors/00-encoding.txt](vectors/00-encoding.txt) lists messages with the value or the refusal that a reader must report. A writer must reproduce every accepted message from its value.
