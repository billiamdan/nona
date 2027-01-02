# Test vectors

Files that both implementations must agree with, byte for byte: the Rust Head in `crates/` and the C node core in `firmware/core/`. A vector is the oracle that makes two independent implementations one protocol ([ADR-0015](../../docs/decisions/0015-rust-head-c-firmware.md)).

| File | Chapter | What it holds |
|---|---|---|
| [00-encoding.txt](00-encoding.txt) | [0, section 1](../00-conventions.md) | About 400 messages in and outside the strict form: every example of RFC 8949, Appendices A and F; one value in every encoding CBOR allows; structures of OSCORE, EDHOC and CWT; and the edges of Nona's own rules |
| [01-signatures.txt](01-signatures.txt) | [1, section 1.4](../01-credentials.md) | The borrowed signatures: RFC 6979, the examples of RFC 8392 and of the COSE working group, every case of Wycheproof for ECDSA on P-256 with SHA-256, and public keys that are none |
| [01-credentials.txt](01-credentials.txt) | [1, sections 1 to 4 and 6](../01-credentials.md) | Roots, credentials and the small credentials of a handshake. Most of them have to be refused, and many of these are signed properly |
| [01-making.txt](01-making.txt) | [1, sections 1.4 and 3](../01-credentials.md) | How signatures and credentials are made, byte for byte. So far only the Rust side reads this file, because no program of a node signs anything yet |
| [02-cryptography.txt](02-cryptography.txt) | [2, sections 1.1 and 3.3](../02-session.md) | The borrowed algorithms: the vectors of RFC 5869, RFC 3610 and NIST, the key derivations of RFC 8613, and ciphertexts with one bit changed. Then the key exchange on P-256, with the cases of Wycheproof and public keys that are none |
| [02-coap.txt](02-coap.txt) | [2, section 1.9](../02-session.md) | CoAP messages without their transport header, readable and not |
| [02-oscore.txt](02-oscore.txt) | [2, section 1](../02-session.md) | Stories of one or two nodes: those of RFC 8613, Appendix C, then hostile messages, restarts and limits |
| [02-datagrams.txt](02-datagrams.txt) | [2, section 2.1](../02-session.md) | CoAP messages with their header, readable and not, those of RFC 7252 and RFC 7641 among them |
| [02-blocks.txt](02-blocks.txt) | [2, section 2.8](../02-session.md) | Large bodies: the Block options, cutting a body and putting one together, with the examples of RFC 7959 |
| [02-transport.txt](02-transport.txt) | [2, section 2](../02-session.md) | Stories of one or two nodes, datagram by datagram: those of the figures in RFC 7252, Appendix A, then losses, restarts, hostile messages and a new key |
| [02-edhoc.txt](02-edhoc.txt) | [2, sections 3.1 to 3.5](../02-session.md) | Handshakes message by message: that of the draft for shared keys, Appendix B, then hostile messages, IDs of every kind and limits |
| [02-handshake.txt](02-handshake.txt) | [2, sections 3.6 to 3.12](../02-session.md) | A node and its Head, datagram by datagram: losses, storage that fails, calls, the pace, places that are taken, and strangers |
| [03-node.txt](03-node.txt) | [3](../03-node-interface.md) | Stories about a node: what it is asked, what its board does then, what it answers, and when it reports something |
| [03-head.txt](03-head.txt) | [3](../03-node-interface.md), and [4, section 5](../04-descriptor.md) | What a Head sends, what it makes of the answer, what is new about an event, and what is different in another descriptor. Only the Rust side reads this file, because no node asks another one |
| [04-descriptors.txt](04-descriptors.txt) | [4](../04-descriptor.md) | Descriptors with everything that they say, and others that have to be refused |
| [05-joining.txt](05-joining.txt) | [5](../05-joining.md) | Lines at the cable, whole and broken, the messages of both sides, good ones and hostile ones, the seal of an admission, and stories of a node and its Head. No implementation reads this file yet. That comes with step 6 of [Phase 1](../../docs/roadmap.md#phase-1-the-first-real-node) |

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

## Notation of the files that begin with 01

One case per line: something to do, ` = `, and what comes out. No line depends on another one. A refusal is written as `refused` and the name that the chapter gives it.

| Line | What is done | What comes out |
|---|---|---|
| `verify PUBLIC MESSAGE SIGNATURE` | A signature is checked | `ok`, or `refused not-authentic`, or `refused bad-key` if PUBLIC is no public key |
| `signing-key RANDOM` | The public key is computed that belongs to these bytes, which are the private key | PUBLIC, or `refused not-a-key` |
| `key PUBLIC` | A public key is written as it stands in a record | KEY |
| `id KEY` | A key that has arrived is read and checked | The ID of the node that has it. If KEY does not have the form `key`, the refusal is `malformed`, and if it is no key `bad-key` |
| `root ROOT` | A root is read and checked | `is` and the ID of the realm |
| `check-head ROOT EPOCH WITHDRAWN CREDENTIAL` | A reader checks the credential of a Head. It has stored ROOT, which is a good one, and EPOCH is the highest that it has seen, or 0. WITHDRAWN are the IDs of the withdrawn Extensions and Clients, one behind the other | `is head ID TAGS KEY EPOCH KEYS` |
| `check-admitted ROOT EPOCH WITHDRAWN TIME HEAD CREDENTIAL` | The same for the credential of an Extension or a Client. HEAD is that of the Head which has signed it. TIME is in seconds since 1 January 1970, or `none` if the reader does not know it | `is extension ID TAGS KEY EPOCH`, or `is client ID TAGS KEY EPOCH END` |
| `session-credential ID NAME` | The small credential of this node is written. NAME is that of the first shared key. With more than 8 bytes it is refused as `bad-content` | The bytes |

PUBLIC is a point as in SEC 1, section 2.3.3: `04`, x and y. KEY is the same key as a COSE_Key, and KEYS are several of them one behind the other. TAGS are separated by commas, in the order in which they stand in the credential, and `-` stands for none. The EPOCH that comes out is that of the Head behind the credential: its own, or that of the Head which has signed it. TIME can be any number of 64 bits.

In `01-making.txt` KEYS and RECORDS are several keys in a row, private ones first and public ones after that:

| Line | What is made |
|---|---|
| `sign KEY RANDOM MESSAGE` | A signature. KEY is the private key, and RANDOM goes into the one-time number (section 1.4 of the chapter). In the examples of RFC 6979 there is none. The number s stands there as it was computed. A signer may give n − s in its place, but then the bytes are others. Bytes that make no private key are refused as `not-a-key` |
| `make-root PUBLIC ...` | A root with these keys |
| `make-head KEYS RANDOM REALM PUBLIC TAGS EPOCH RECORDS` | The credential of a Head. KEYS are the private root keys, RANDOM has 32 bytes for each of them, and RECORDS are the public keys for records. If KEYS are not those of REALM, it is refused as `other-realm` |
| `make-extension KEYS RANDOM REALM PUBLIC TAGS SIGNER` | That of an Extension. KEYS are the private keys for records of the Head with the ID SIGNER |
| `make-client KEYS RANDOM REALM PUBLIC TAGS SIGNER END` | That of a Client |

Here the TAGS can come in any order, each of them once. In every refused case only one thing is wrong. If several are, a signer can name any of them.

## Notation of the files that begin with 02

One case per line again: something to do, ` = `, and what comes out. A refusal has the name that the chapter gives it.

```text
hkdf SALT SECRET INFO SIZE = BYTES
chain SALT SECRET INFO INFO SIZE = BYTES
digest BYTES = BYTES
seal KEY NONCE AAD PLAINTEXT = BYTES
unseal KEY NONCE AAD CIPHERTEXT = is PLAINTEXT
pair RANDOM = PUBLIC
encapsulate PUBLIC RANDOM = CIPHERTEXT BYTES
decapsulate RANDOM CIPHERTEXT = BYTES
message BYTES = is CODE OPTIONS PAYLOAD
datagram BYTES = is TYPE ID TOKEN CODE OPTIONS PAYLOAD
```

`chain` is `hkdf` with one step more: the first INFO makes another secret, and the second one makes the bytes from that. In the lines with a key exchange RANDOM is what a private key is made from, and PUBLIC is the x-coordinate of a point on P-256. CIPHERTEXT is the answer to it, which here is another public key. No implementation gives the shared secret away. So BYTES are 32 bytes that HKDF makes from it, without a salt and with an empty INFO.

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
| `came-from NODE ADDRESS` | It learns where the last message of the handshake came from that has made the present key | `ok` |
| `ask NODE MESSAGE` | Its application asks something | `ok` |
| `give-up NODE` | Its application does not want to wait for the answer any more | `ok` |
| `answer NODE TICKET TOPIC MESSAGE` | Its application answers the request with this ticket. TOPIC is a number for the resource, and only matters if a follow begins with this answer | `ok` |
| `tell NODE TOPIC MESSAGE` | Its application says how this resource is now | `sent`, or `later` if another notification is on its way or no number is stored for this one, or `nobody` if nobody follows it |
| `forget NODE FOLLOW` | Its application does not want to follow this any more | `ok` |
| `receive NODE TIME RANDOM ADDRESS BYTES` | A datagram arrives from this address | See below |
| `poll NODE TIME RANDOM` | It is asked what has to be done now | See below |
| `belongs NODE ADDRESS BYTES` | It is asked whether a datagram from this address is for this conversation. That changes nothing | `yes` or `no` |
| `health NODE` | It is asked how the conversation goes under the present key. That changes nothing, either | Seven words, see below |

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

`health` gives seven words:

1. The Recipient ID of the node.
2. How many messages of the other one it has accepted under this key.
3. How many of its own it has given up (sections 2.4 and 2.5). A challenge does not count, and neither does a request that its application has given up, or that has ended with its key.
4. `worn-out` if a limit of section 1.7 is reached, `half-worn` if half of one is, and otherwise `fresh`.
5. `asking` if a request of its own is open, or `promised` if that was acknowledged and only the answer is missing. `open` if anything else is under way, such as a request without an answer or a message without its acknowledgement. Otherwise `quiet`.
6. The address where the last accepted message came from, or `none`.
7. The other address that the node has learned (section 2.2), or `none`.

`poll` gives one thing at a time, and is asked again until it gives `wait` or `idle`. The first one in this order that applies comes out:

1. `send ADDRESS BYTES`: an empty acknowledgement or a reset for the last datagram.
2. `store NUMBER KEY`: fewer than 20 numbers are left, and no other one is on its way to the storage. The number is the one for 100 more messages. This comes once for each number, also if the write fails.
3. `send ADDRESS BYTES`: what the request of the other node needs. First comes an answer or a challenge that goes in an acknowledgement, or once because the request was not confirmable. Then comes the same message for the last copy of the request that has asked for it. Then comes an empty acknowledgement after one second, or an answer that goes by itself.
4. `send ADDRESS BYTES`: the node's own request. Or `no-answer`: it is given up, or it has ended with its key (section 2.10).
5. `send ADDRESS BYTES`: a notification.
6. `behind TOPIC`: this resource has changed, and its notification had to wait. The application says now how it is.
7. `silent FOLLOW`: this follow is over. There was no news for too long, or the key was replaced, or the other node has been restarted. Of several, the one that began first comes out first.
8. `wait TIME`: nothing until then. Or `idle`: nothing until something else happens.

If an answer or a notification is given up, nothing comes out for that, and the list goes on.

A message that is repeated comes out once for each address. First comes the one to which a new message of its kind would go (section 2.2), then that of the last accepted message, the one that the node was given, and the last other one.

In `02-edhoc.txt` a node is one end of a handshake, with the messages of EDHOC and nothing around them. After `wants` comes the ID that the other node wants to have. NAME and KEY are those of a shared key, and the two credentials are that of the node which began and that of the other one, in this order.

| Line | What the node does | What comes out |
|---|---|---|
| `begin NODE ID RANDOM` | It begins and wants to have this ID. RANDOM makes its key pair | Message 1 |
| `message-1 NODE BYTES` | It receives message 1 | `wants ID` |
| `answer-1 NODE ID RANDOM` | It wants to have this ID, and answers | Message 2 |
| `message-2 NODE BYTES` | It receives message 2 | `wants ID` |
| `answer-2 NODE NAME KEY CREDENTIAL CREDENTIAL` | It answers with this shared key | Message 3 |
| `message-3 NODE BYTES` | It receives message 3 | `names NAME`, the name of the shared key |
| `accept-3 NODE NAME KEY CREDENTIAL CREDENTIAL` | It tries this key | `ok` |
| `answer-3 NODE` | It answers | Message 4 |
| `message-4 NODE BYTES` | It receives message 4 | `ok` |
| `export NODE LABEL CONTEXT SIZE` | It derives something from the handshake that is over | The bytes |

In `02-handshake.txt` there are two kinds of names. NODE begins handshakes, and HEAD answers them. NUMBER stands for one of the nodes that a Head knows. TICKET counts from 1 what a Head wants to have stored. TIME is in milliseconds. SESSION is what `health` gives for the present session, the seven words from above. At a node it can be `none`, and what it says at the first look is only the beginning: a node that starts with `0b 7 0` has not accepted anything new. The first word of SESSION is the ID that this side gave itself in the handshake, so at a Head it is that of the Head. At a node nothing depends on that word, but at a Head a SESSION with another ID says nothing about the present one.

Three refusals have to do with the caller and not with a message. `failed`: the random bytes are no private key, or a Head has no place or no free ID. `busy`: a handshake is under way. `bad-parameter`: a key, a name, an ID or a credential cannot be used, or the node knows no address, or the Head has a node with this number already. Whether an ID is free is up to the caller of `node-begin`, and nobody checks it.

| Line | What happens at a node | What comes out |
|---|---|---|
| `node NODE GIVEN SEEN OTHER CREDENTIAL CREDENTIAL LONGEST_SESSION LONGEST_SILENCE` | It starts. GIVEN is the address of the Head that somebody has stated, SEEN the one from which its last message came, and OTHER the other one that the node has learned (section 2.2). Each can be `none`. The credentials are its own and that of the Head. After the first of the two times a session gets another key, and after the second one without a word from the Head it asks something. 0 stands for never | `ok` |
| `node-poll NODE TIME RANDOM SESSION` | It is asked what has to be done now | See below |
| `node-begin NODE NAME KEY ID RANDOM` | It begins a handshake with the shared key from its storage, and wants to have this ID. RANDOM has 44 bytes: 32 for the key pair, two tokens of 4, and two message IDs of 2 | `ok` |
| `node-receive NODE TIME ADDRESS BYTES` | A datagram arrives from this address that belongs to no session: an answer to its handshake, a call, or a protected request | `nothing`, or `finished NAME KEY SECRET SALT SENDER_ID RECIPIENT_ID ADDRESS`: the next shared key, and what `context` takes for the session |
| `node-stored NODE TIME yes` | It has stored both. With `no` the storage has failed, and it has to try the same once more when `node-poll` says `store`. If there is nothing to store, neither of the two changes anything | `ok` |
| `node-asked NODE` | The Head has asked for a handshake under the session | `ok` |
| `node-address NODE ADDRESS` | It is given another address of the Head, or `none` | `ok` |
| `node-may-ask NODE` | It is asked whether it may send a new request under the session | `yes` or `no` |

| Line | What happens at a Head | What comes out |
|---|---|---|
| `head HEAD PLACES` | It starts, with so many places for handshakes, two at least | `ok` |
| `head-add HEAD NUMBER GIVEN SEEN OTHER CREDENTIAL CREDENTIAL NAME KEY` | It learns of a node with this shared key. If there are two, the older one comes first. The addresses are those of the node, as for `node` | `ok` |
| `head-address HEAD NUMBER ADDRESS` | It is given another address of this node, or `none` | `ok` |
| `head-remove HEAD NUMBER` | It forgets this node | `ok` |
| `head-health HEAD TIME NUMBER SESSION` | It hears how the session with this node goes | `ok` |
| `head-receive HEAD TIME ADDRESS BYTES RANDOM` | A datagram arrives from this address that belongs to no session. RANDOM has 40 bytes: 32 for the key pair, and four IDs of 2. It takes the first of them that is free | `nothing`, or `store NUMBER TICKET NAME KEY NAME KEY`: the node has proved who it is, and these two shared keys have to be stored, the older one first |
| `head-stored HEAD TIME NUMBER TICKET yes` | They are stored. With `no` the storage has failed | `session SECRET SALT SENDER_ID RECIPIENT_ID ADDRESS`, or `nothing` |
| `head-poll HEAD TIME` | It is asked what has to be done now | See below |

`node-poll` and `head-poll` give one thing at a time, and are asked again until they give `wait TIME` or `idle`. The first one in this order that applies comes out. At a Head, the caller goes on only after `wait` or `idle`. What goes out because of the next datagram, or of `head-stored`, takes the place of an answer or a call that has not gone out yet.

At a node:

1. `send ADDRESS BYTES`: an empty acknowledgement for the last datagram.
2. `send ADDRESS BYTES`: the request of the handshake that is under way.
3. `store`: it has to try once more to store what the handshake has brought. This comes once, and `node-stored` follows.
4. `begin`: it is time for a handshake. This comes once, and `node-begin` follows. If it does not, `begin` comes again after the shortest wait.
5. `ask`: it has to ask the Head something under the session. This comes again after a while, until it has accepted something or the session is lost.

At a Head:

1. `send ADDRESS BYTES`: the answer to the last datagram, or a call because of it, or message 4 after `head-stored`.
2. `store NUMBER TICKET NAME KEY`: the older key of this node has to go, and only this one stays.
3. `send ADDRESS BYTES`: a call to a node that it knows, and of several that are due to the one that has waited longest. The same bytes come out once for each address of this node: the one of its last message, the other one that the Head has learned, and the one that it was given.
4. `renew NUMBER`: it has to ask this node for a handshake under the session.

At a node the first wait for an answer has 2,000 + RANDOM mod 1,001 milliseconds. RANDOM decides about the pace as well. The shortest wait from one beginning to the next one is 60,000 + RANDOM mod 30,001 milliseconds, with the RANDOM of the `node-poll` that gives `begin`. After a handshake that has failed the first number is twice what it was before, up to 3,840,000, and up to half of it comes on top in the same way, with the RANDOM of the `node-poll` that finds this out. While the addresses have their turns and the reason is urgent, it is the shortest wait.

A message that is repeated comes out once for each address: first the one to which it went at first, then that of the last accepted message, the other one that the node has learned, the one that it was given, and, if the reason for the handshake is urgent, those of calls.

## Notation of the files that begin with 03 and 04

One case per line again. MESSAGE is a message without its transport header, as in `02-coap.txt`, and here it is not protected. DESCRIPTOR is an encoded descriptor. VALUES is an array of CBOR with one item for each value, `null` where there is none, and `-` stands for no values at all.

In `04-descriptors.txt` no line depends on another one:

| Line | What is done | What comes out |
|---|---|---|
| `descriptor DESCRIPTOR` | It is read and checked | `is HASH SHORT_HASH BOARD FIRMWARE LINKS SLEEP NUMBERS`, with the numbers of the capabilities separated by commas |
| `capability DESCRIPTOR NUMBER` | One of its capabilities is shown | `is` and one of the three below |

```text
property TYPE access ACCESS values DATA [tier TIER] [report PAUSE HOLDS [STEP]]
action TYPE arguments DATA results DATA tier TIER repeatable|once [about NUMBER]
event TYPE values DATA report PAUSE HOLDS
```

TYPE is the number of the semantic type. DATA are descriptions of data separated by commas, and `-` stands for none: `truth`, `integer:UNIT:DECIMALS:LOWEST:HIGHEST`, `choice:CHOICES`, `text:LONGEST` and `bytes:LONGEST`. ACCESS, LINKS and CHOICES are the sums that stand in the descriptor.

The C side has no reader for descriptors, because no node needs one. Its tests make the table of a board out of each of them, and the core has to write the same bytes from that.

In `03-node.txt` the cases form stories. TIME is in milliseconds.

| Line | What happens | What comes out |
|---|---|---|
| `offers NODE DESCRIPTOR RANDOM` | A node starts with this descriptor. RANDOM is the number of 64 bits that it has drawn (section 4.2). A node of the same name is replaced | `ok` |
| `board NODE NUMBER VALUES` | From now on this property has these values. Those that are missing at the end are not known, and neither is any before this line | `ok` |
| `outcome NODE OUTCOME VALUES` | From now on every command ends like this: `done`, `unavailable` or `failed`. VALUES are the results of an action. Before this line it is `done`, without results | `ok` |
| `happened NODE TIME NUMBER VALUES` | An event has happened | `ok` |
| `serve NODE TIME MESSAGE` | A request arrives | The answer as a MESSAGE. Behind it stands `follows NUMBER` if somebody follows this capability from now on, or `write NUMBER VALUES` or `invoke NUMBER VALUES` if the board was asked to do that |
| `no-room NODE TIME MESSAGE` | The same, if there is no room for one more follow | The same |
| `reports NODE TIME` | It is asked what it has to report now | `report NUMBER MESSAGE`, and the question comes again until there is something else: `wait TIME` if nothing is due before that, or `idle` if nobody follows anything |
| `turn NODE TIME NUMBER` | A report of this had to wait, and its turn has come (chapter 2, section 2.7) | `report NUMBER MESSAGE`, or `idle` if nobody follows it |
| `report-at NODE NUMBER TIME` | The last report of this could not go out. At this time the next one is due in any case, if it was not due sooner | `ok` |
| `unfollow NODE NUMBER` | Nobody follows this any more | `ok` |

The order of several reports that are due is in chapter 3, section 3.

In `03-head.txt` a Head has stored the descriptor of one node. WHAT is `read`, `follow`, `write` or `invoke`.

| Line | What happens | What comes out |
|---|---|---|
| `knows HEAD DESCRIPTOR` | It stores this one | `ok` |
| `asks HEAD WHAT NUMBER VALUES PROOF` | It wants something from this capability. PROOF is the value of the Echo option, or `none` | The MESSAGE that it sends |
| `hears HEAD WHAT NUMBER MESSAGE` | The answer to that arrives, or a report | See below |
| `fetch HEAD` | It begins to read the descriptor of its node | The MESSAGE that it sends |
| `part HEAD MESSAGE` | An answer to that arrives | `next MESSAGE` if it asks for another block, or `complete DESCRIPTOR`, or `node-refuses` as below |
| `compare DESCRIPTOR DESCRIPTOR` | The node shows the second one, and the first one is stored | `same`, or `firmware` if only the digest of the firmware is different, or `other NUMBERS` with the numbers that have the same meaning in both, separated by commas (chapter 4, section 5) |
| `watches EVENT TIME` | From this time on the Head wants to know of this event. EVENT is a name of its own for each event | `ok` |
| `news EVENT TIME ASKED COUNT SECONDS` | A message of a follow says how this event stands. If the message is the first one of a follow, ASKED is the time at which the request went out, and otherwise `-` | `new` if something has happened since the message before, or `old` (chapter 3, section 2.3) |

| Result | What it means |
|---|---|
| `values VALUES` | The values of a property |
| `event COUNT SECONDS VALUES` | The state of an event, or only `event 0` if it has not happened |
| `done VALUES` | The command is carried out or has begun, with these results |
| `again PROOF` | The node wants the command once more, with this proof |
| `node-refuses CODE REASON` | The node does not do it. The reason has the name from chapter 0, or it is a number that is not in the table there. If there is none, nothing stands behind the code |

Every line about a Head can also end in `refused` and a name. Then nothing goes out, or the answer is not used.

## Notation of 05-joining.txt

One case per line again. SIDE is `node` or `computer`, MESSAGE is what stands in a line between its mark and its check, and NETWORK is the name and the password of a Wi-Fi network with a colon between them, or `none`. In place of what is listed here a line can end in `refused` and a name.

| Line | What is done | What comes out |
|---|---|---|
| `line SIDE BYTES` | This side gets these characters | One result for each line that has an end and is not empty: its message, or the name of a refusal without the word `refused`. `-` if there is none |
| `write SIDE MESSAGE` | It writes a line | The characters, with an end in front and one behind |
| `digits ID` | The ID is shown | Its first 16 digits in groups of four |
| `here MESSAGE` | The computer gets the answer to the first question | `is STAGE KEY NEEDS`, or `version` and the number of another version |
| `question HEAD NUMBER` | The Head with this ID writes the second question | MESSAGE |
| `proof KEY HEAD NUMBER MESSAGE` | This Head has asked with this NUMBER, and gets the answer. KEY was in the answer before | `is HASH FRESH DIGEST`: the hash of the descriptor, the fresh public key of the node, and the digest of the payload that it has signed. Or `reason` and its number if the node cannot do it |
| `admission ROOT HEAD CREDENTIAL NAME KEY ADDRESS NETWORK` | An admission is written. HEAD is the credential of the Head, NAME and KEY are the first shared key | ADMISSION, which is not sealed yet |
| `check-admission ID NEEDS ADMISSION` | The node with this ID checks it. NEEDS is 1 if it needs settings for its network, and otherwise 0 | `is HEAD NAME KEY ADDRESS NETWORK`, where HEAD is the ID of the Head |
| `seal FRESH DIGEST RANDOM NONCE ADMISSION` | The computer seals it for the proof with this fresh key and this digest. RANDOM is its one-time private key. Some of these are only bytes, and no admission | MESSAGE |
| `open RANDOM DIGEST MESSAGE` | A node opens it. RANDOM is the fresh private key of its newest proof, and DIGEST belongs to the same proof | `is ADMISSION` |
| `stored MESSAGE` | The computer gets the answer to the admission | `yes`, or `reason` and its number |

The stories at the end have these lines as well. A NODE and a HEAD there are names. The HEAD is the whole computer, with the program at the cable.

| Line | What happens | What comes out |
|---|---|---|
| `node NODE KEY DESCRIPTOR NEEDS` | A node that belongs to no realm. KEY is what its private key is made from | `ok` |
| `draws NODE RANDOM` | These are the next random bytes that it draws, for the fresh private key of its next proof. If they are none, that proof fails | `ok` |
| `ask NODE MESSAGE` | It gets a question | The MESSAGE of its answer, or `nothing`. It signs without the additional data of RFC 6979 |
| `network NODE STAGE` | Its last try to get into the network has ended at this stage | `ok` |
| `shaken-hands NODE` | It has stored the key from its first handshake | `ok` |
| `starts NODE` | It has lost its power and starts again | `ok` |
| `unreadable NODE PART` | It cannot read this part of its storage any more: its private `key`, its `admission`, the `next-key` that has come from its handshake, or only the `session` beside that, which also covers the number of the session | `ok` |
| `fails NODE PART` | From now on its `cryptography` cannot do its work, or its `storage` takes nothing. With `report` the storage takes everything, and says that it has failed | `ok` |
| `works NODE` | All of that works again | `ok` |
| `reset NODE KEY` | It was reset by hand, and has made another key pair from KEY | `ok` |
| `head HEAD KEY ROOT CREDENTIAL ADDRESS` | A Head that knows no node. KEY is the private one with which it signs records | `ok` |
| `admit HEAD KEY TAGS RANDOM NAME KEY NETWORK` | The owner agrees to the node with the public KEY. RANDOM goes into the signature, as in `01-making.txt`. NAME and the second KEY are what the Head takes for the first shared key if it has none of this node | ADMISSION. A line `seal` comes after it |
| `message-3 HEAD ID NAME KEY NAME KEY` | The Head has accepted message 3 in the name of this node. The first of these keys was used for it, and the second one is the next | `ok` |
| `first-message HEAD ID` | It has accepted the first message under that session | `ok` |
| `withdraw HEAD ID` | The owner withdraws this node | `ok` |

## Where the expected results come from

From the published documents where they state them. The rest are computed from the chapter's text by [separate programs](programs/README.md) that share no code with either implementation, and that take nothing from them. Every refusal, every value and every accepted content is also stated by hand, and the program has to agree. In the stories that goes for every time, address, message ID and token as well. What comes from the program alone are the bytes that a cipher, a hash, a key exchange or a signature makes, often also what stands in front of them in the same message, such as its code and its OSCORE option, and 37 results that are up to chance. In the files that begin with 03 and 04 these are only the hash and the short hash of a descriptor. Then the files were read by hand.

**Nobody changes these files by hand.** Whoever changes a rule or adds a case changes the program, and that writes the file:

```bash
python3 spec/vectors/programs/make.py
```

With `--check` it compares instead. CI does that with every change, so a file and its program cannot drift apart ([ADR-0039](../../docs/decisions/0039-the-programs-behind-the-test-vectors.md)).

## For the chapters to come

- Plain text where one line per case is enough. The C tests read it without a parser that the firmware does not need. Cases with many named fields get their form when the first one is written.
- Each file comes with its program. The [README of the programs](programs/README.md) says how to add one.
- Negative cases sit beside positive ones: a truncated credential, a replayed message, a rule table with an older version. Each names the refusal.
- Borrowed standards bring their own vectors, and those come first, as in the files for chapter 2. An implementation reproduces them before it runs any Nona vector.
- Test keys are published here on purpose and must never be used on a real node.
