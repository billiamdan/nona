# Test vectors

Files that both implementations must agree with, byte for byte: the Rust Head in `crates/` and the C node core in `firmware/core/`. A vector is the oracle that makes two independent implementations one protocol ([ADR-0015](../../docs/decisions/0015-rust-head-c-firmware.md)).

| File | Chapter | What it holds |
|---|---|---|
| [00-encoding.txt](00-encoding.txt) | [0, section 1](../00-conventions.md) | About 400 messages in and outside the strict form: every example of RFC 8949, Appendices A and F; one value in every encoding CBOR allows; structures of OSCORE, EDHOC and CWT; and the edges of Nona's own rules |
| [02-cryptography.txt](02-cryptography.txt) | [2, section 1.1](../02-session.md) | The borrowed algorithms: the vectors of RFC 5869, RFC 3610 and NIST, the key derivations of RFC 8613, and ciphertexts with one bit changed |
| [02-coap.txt](02-coap.txt) | [2, section 1.9](../02-session.md) | CoAP messages without their transport header, readable and not |
| [02-oscore.txt](02-oscore.txt) | [2, section 1](../02-session.md) | Stories of one or two nodes: those of RFC 8613, Appendix C, then hostile messages, restarts and limits |

In every file a line that begins with `#` is a comment, bytes are in hexadecimal, and `-` stands for no bytes. The last line, `cases` and a number, says how many cases there are, so that a test notices when it skipped one.

## Notation of 00-encoding.txt

One case per line.

```text
item 1864 is 100
item 1817 refused not-shortest
sequence 0102 is 1, 2
sequence 011c refused not-allowed
```

`item` means that the bytes are read as exactly one item, `sequence` as any number of them. After `refused` stands the name from the table in the chapter. After `is` stands the value in the diagnostic notation of RFC 8949, section 8, always written the same way so that programs can compare it as text:

- integers in decimal, and `true`, `false` and `null`
- byte strings as `h'0a0b'`, in lower case
- text in double quotes, with a backslash before `"` and `\`. Every character outside printable ASCII is written as `\u` and four hexadecimal digits, or as two such pairs above U+FFFF, as RFC 8949 does in Appendix A
- arrays as `[1, 2]` and maps as `{1: 2, 3: 4}`, with one space after each comma and colon

A reader passes when it reports the stated value or refusal. A writer passes when it produces the same bytes from every accepted value.

## Notation of the files that begin with 02

One case per line again: something to do, ` = `, and what comes out. A refusal has the name that the chapter gives it.

```text
hkdf SALT SECRET INFO SIZE = BYTES
seal KEY NONCE AAD PLAINTEXT = BYTES
unseal KEY NONCE AAD CIPHERTEXT = is PLAINTEXT
message BYTES = is CODE OPTIONS PAYLOAD
```

A message is written as its code, `0.01` for example, then each option as its number, a colon and its value, then the word `payload` and the payload if there is one.

In `02-oscore.txt` the cases form stories. A line that begins with `story` starts a new one, and nothing carries over from the one before. NODE is a name. SLOT is the name under which a node remembers a request that it has sent, or one that it has received; the two kinds are kept apart.

| Line | What the node does | What comes out |
|---|---|---|
| `context NODE SECRET SALT ID_CONTEXT SENDER_ID RECIPIENT_ID STORED` | Starts with these parameters and this stored number. `none` stands for no ID Context. A node of the same name is replaced, and with it all that it remembered: this is how a story tells of a restart | `ok` |
| `reserve NODE COUNT` | Asks which number to store so that COUNT more messages can be protected | The next number plus COUNT, or plus 1 if COUNT is 0, and at most 2^20. It is never lower than one that came out before or that is stored |
| `stored NODE NUMBER` | Learns that this number is stored. A number above 2^20 counts as 2^20 | `ok` |
| `protect-request NODE SLOT MESSAGE OUTER` | Protects a request. OUTER are options for outside the protection, encoded in a row | The protected message |
| `verify-request NODE SLOT BYTES` | Receives a protected request | `accepted` and the message, or `unproven` |
| `protect-response NODE SLOT MESSAGE` | Answers the request it received in this slot | The protected message |
| `challenge NODE SLOT` | Challenges the unproven request in this slot | The protected message |
| `verify-response NODE SLOT BYTES` | Receives an answer to the request it sent from this slot | `accepted` and the message |

Instead, any of them can end in `refused` and a name. If the bytes are not even a CoAP message, it is `unreadable` and a name.

## Where the expected results come from

From the published documents where they state them. The rest were computed from the chapter's text by a separate program before either implementation existed. In the files for chapter 2, every refusal and every accepted content was also stated by hand, and the program had to agree. Then the files were read by hand.

## For the chapters to come

- Plain text where one line per case is enough. The C tests read it without a parser that the firmware does not need. Cases with many named fields, such as a handshake, get their form when the first one is written.
- Negative cases sit beside positive ones: a truncated credential, a replayed message, a rule table with an older version. Each names the refusal.
- Borrowed standards bring their own vectors, and those come first, as in the files for chapter 2. Next are those of the pre-shared-key handshake. An implementation reproduces them before it runs any Nona vector.
- Test keys are published here on purpose and must never be used on a real node.
