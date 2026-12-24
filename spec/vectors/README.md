# Test vectors

Files that both implementations must agree with, byte for byte: the Rust Head in `crates/` and the C node core in `firmware/core/`. A vector is the oracle that makes two independent implementations one protocol ([ADR-0015](../../docs/decisions/0015-rust-head-c-firmware.md)).

| File | Chapter | What it holds |
|---|---|---|
| [00-encoding.txt](00-encoding.txt) | [0, section 1](../00-conventions.md) | About 400 messages in and outside the strict form: every example of RFC 8949, Appendices A and F; one value in every encoding CBOR allows; structures of OSCORE, EDHOC and CWT; and the edges of Nona's own rules |
| [02-cryptography.txt](02-cryptography.txt) | [2, section 1.1](../02-session.md) | The borrowed algorithms: the vectors of RFC 5869, RFC 3610 and NIST, the key derivations of RFC 8613, and ciphertexts with one bit changed |
| [02-coap.txt](02-coap.txt) | [2, section 1.9](../02-session.md) | CoAP messages without their transport header, readable and not |
| [02-oscore.txt](02-oscore.txt) | [2, section 1](../02-session.md) | Stories of one or two nodes: those of RFC 8613, Appendix C, then hostile messages, restarts and limits |
| [02-datagrams.txt](02-datagrams.txt) | [2, section 2.1](../02-session.md) | CoAP messages with their header, readable and not, those of RFC 7252 and RFC 7641 among them |
| [02-blocks.txt](02-blocks.txt) | [2, section 2.8](../02-session.md) | Large bodies: the Block options, cutting a body and putting one together, with the examples of RFC 7959 |
| [02-transport.txt](02-transport.txt) | [2, section 2](../02-session.md) | Stories of one or two nodes, datagram by datagram: those of the figures in RFC 7252, Appendix A, then losses, restarts, hostile messages and a new key |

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
datagram BYTES = is TYPE ID TOKEN CODE OPTIONS PAYLOAD
```

A message is written as its code, `0.01` for example, then each option as its number, a colon and its value, then the word `payload` and the payload if there is one. A datagram has its type in front of that (`con`, `non`, `ack` or `rst`), its message ID in hexadecimal, and its token.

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

In `02-blocks.txt` the first three lines stand for themselves, and the last two form stories. VALUE is the value of a Block option, and `none` stands for no option.

| Line | What is done | What comes out |
|---|---|---|
| `block VALUE` | Reads it, and writes it again | `is`, the number of the block, `more` or `last`, and the size of a block; then `as` and the value in its shortest form |
| `cut TOTAL LARGEST ASKED` | Cuts a part from a body of TOTAL bytes. LARGEST is the size of a block that the node wants, ASKED is the value of the option in the request, or what `after` gave | The value of the option for this part, where it begins, and its size |
| `after SENT CONFIRMED` | Finds out what comes after the block that was SENT, when the answer to it has the value CONFIRMED | The value to be given to `cut` |
| `body NAME LIMIT` | Begins to put a body together, of at most LIMIT bytes | `ok` |
| `put NAME VALUE MARK SIZE` | Gets a block with a payload of SIZE bytes. MARK is the value of the ETag or the Request-Tag, and `none` stands for neither | `at`, where the payload belongs, and `complete` if this was the last one |

In `02-transport.txt` a node has a security context as above and everything of section 2 around it. MESSAGE is what an application wants to send or gets, without its protection. TIME is in milliseconds. RANDOM is the random number that the node uses if it needs one: 2,000 + RANDOM mod 1,001 milliseconds for the first wait of a message, and 5,000 + RANDOM mod 10,001 on top of the time for which a state holds.

| Line | What happens | What comes out |
|---|---|---|
| `peer NODE SECRET SALT ID_CONTEXT SENDER_ID RECIPIENT_ID STORED ADDRESS MESSAGE_ID PLACES TOKENS` | A node starts. The first words are those of `context`. ADDRESS is the one that it is given of the other node, or `none`, MESSAGE_ID the first one that it uses, and PLACES how many follows it has room for in each direction. TOKENS is `known` if the other node is one of Nona, and `any` if it is another implementation | `ok` |
| `stored NODE NUMBER KEY` | It learns that this number is stored for this key. The keys count from 1 | `ok` |
| `address NODE ADDRESS` | It is given another address of the other node, or `none` | `ok` |
| `rekey NODE SECRET SALT ID_CONTEXT SENDER_ID RECIPIENT_ID STORED` | It replaces the key | `ok` |
| `ask NODE MESSAGE` | Its application asks something | `ok` |
| `give-up NODE` | Its application does not want to wait for the answer any more | `ok` |
| `answer NODE TICKET TOPIC MESSAGE` | Its application answers the request with this ticket. TOPIC is a number for the resource, and only matters if a follow begins with this answer | `ok` |
| `tell NODE TOPIC MESSAGE` | Its application says how this resource is now | `sent`, or `later` if another notification is on its way or no number is stored for this one, or `nobody` if nobody follows it |
| `forget NODE FOLLOW` | Its application does not want to follow this any more | `ok` |
| `receive NODE TIME RANDOM ADDRESS BYTES` | A datagram arrives from this address | See below |
| `poll NODE TIME RANDOM` | It is asked what has to be done now | See below |
| `belongs NODE ADDRESS BYTES` | It is asked whether a datagram from this address is for this conversation. That changes nothing | `yes` or `no` |

When a datagram arrives, the application gets one of these:

| Result | What it means |
|---|---|
| `request TICKET MESSAGE` | A request. The tickets count from 1 and go on when the key is replaced |
| `answer MESSAGE` | The answer to its request |
| `follow FOLLOW MESSAGE` | The same, and a follow begins with it. The follows are counted like the tickets |
| `news FOLLOW MESSAGE` | A notification |
| `end FOLLOW MESSAGE` | An answer that ends a follow |
| `restarted` | Its request ends with a challenge, and nobody knows whether it was carried out |
| `nothing` | The datagram is good, and there is nothing in it for the application |

`poll` gives one thing at a time, and is asked again until it gives `wait` or `idle`. The first one in this order that applies comes out:

1. `send ADDRESS BYTES`: an empty acknowledgement or a reset for the last datagram.
2. `store NUMBER KEY`: fewer than 20 numbers are left, and no other one is on its way to the storage. The number is the one for 100 more messages.
3. `send ADDRESS BYTES`: what the request of the other node needs. First comes an answer or a challenge that goes in an acknowledgement, or once because the request was not confirmable. Then comes the same message for the last copy of the request that has asked for it. Then comes an empty acknowledgement after one second, or an answer that goes by itself.
4. `send ADDRESS BYTES`: the node's own request. Or `no-answer`: it is given up.
5. `send ADDRESS BYTES`: a notification.
6. `behind TOPIC`: this resource has changed, and its notification had to wait. The application says now how it is.
7. `silent FOLLOW`: this follow is over. There was no news for too long, or the key was replaced, or the other node has been restarted.
8. `wait TIME`: nothing until then. Or `idle`: nothing until something else happens.

If an answer or a notification is given up, nothing comes out for that, and the list goes on.

A message that is repeated comes out once for each address. First comes the one to which a new message of its kind would go (section 2.2), then that of the last accepted message, the one that the node was given, and the last other one.

## Where the expected results come from

From the published documents where they state them. The rest were computed from the chapter's text by separate programs that share no code with either implementation. In the files for chapter 2, every refusal and every accepted content was also stated by hand, and the program had to agree. In those for its section 2, that goes for everything but the protected bytes: every time, address, message ID and token. Then the files were read by hand.

There is one exception. The protected bytes in the stories about the transport, and in two later ones about OSCORE, come from the C side, which had passed all the others before. The Rust side has to arrive at the same bytes by itself.

## For the chapters to come

- Plain text where one line per case is enough. The C tests read it without a parser that the firmware does not need. Cases with many named fields, such as a handshake, get their form when the first one is written.
- Negative cases sit beside positive ones: a truncated credential, a replayed message, a rule table with an older version. Each names the refusal.
- Borrowed standards bring their own vectors, and those come first, as in the files for chapter 2. Next are those of the pre-shared-key handshake. An implementation reproduces them before it runs any Nona vector.
- Test keys are published here on purpose and must never be used on a real node.
