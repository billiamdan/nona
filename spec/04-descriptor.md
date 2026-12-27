# 4. Descriptor

**Status (26 December 2026):** draft, protocol version 0. It holds what Phases 0 and 1 need: the record itself, what a reader checks, what a Head does when a node shows another one, and a first registry of semantic types. Streams for live media, and more about nodes that sleep, come later. The reasons behind this chapter are in [ADR-0040](../docs/decisions/0040-how-a-node-describes-itself.md).

The words must, must not, should and may carry the meanings of RFC 2119 and RFC 8174. [04-descriptor.cddl](04-descriptor.cddl) defines the structure.

A **descriptor** is the record in which a node says what it has, and what can be done with it. Each single thing is a **capability**, and there are three kinds: a **property** is something that has a value, such as a temperature. An **action** is something that the node can do, such as sending an infrared code. An **event** is something that happens, such as the press of a button. These are the words of SDF (RFC 9880), and section 7 says how the two belong together.

A Head makes everything out of the descriptor that it needs to know about a node: the tools for a model, what the gate checks requests against, the words of the rule table, and the controls in the app. [Chapter 3](03-node-interface.md) says how the capabilities are used.

## 1. The record

### 1.1 Its three entries

| Entry | Key | What it is |
|---|---|---|
| Version | 0 | The version of the protocol that the node speaks ([chapter 0](00-conventions.md), section 3) |
| Facts | 1 | What there is to know about the node itself (section 1.2) |
| Capabilities | 2 | A map. The key is the number of a capability, from 1 to 255, and the value says what it is (section 2). It can be empty |

**A descriptor has no text in it.** Kinds, units and boards are numbers, and the registries in section 3 say what they stand for. So a Head shows people and models its own words, and a node cannot smuggle in an instruction to a model as the name of something ([ADR-0018](../docs/decisions/0018-capability-descriptors.md)).

**It has exactly the entries that this chapter lists.** A reader must refuse it if one is missing or if there is any other one, as with a credential ([chapter 1](01-credentials.md), section 3.1). New semantic types, units and boards need no new version, because a reader can do without knowing them (section 3). Anything else that is new does.

**A number for which this chapter states no limit** goes from 0 to 4,294,967,295. No board and no semantic type has the number 0. The lowest and the highest value of an integer and its step have 64 bits and a sign, as in chapter 0, section 1.1.

**A set of small numbers** is written as the sum of 2^n for each number n in it, from 0 to 31. The set of 0 and 3 is 9. No set is empty.

**It has at most 4,096 bytes.** The one in section 2.4 has 114, and one for all that the M5StickS3 can do in Phase 1 has 337.

### 1.2 The facts

| Entry | Key | What it means |
|---|---|---|
| Board | 1 | Which hardware this is (section 3.3). An update is made for one board (chapter 8) |
| Firmware | 2 | The SHA-256 digest of the firmware that the node runs, as its platform gives it. 32 bytes |
| Links | 3 | The set of links that this node can use (section 3.4) |
| Sleep | 4 | For how many seconds it may not listen, at most. 0 if it always listens |

## 2. Capabilities

### 2.1 What each kind has

| Entry | Key | Property | Action | Event |
|---|---|---|---|---|
| Kind | 1 | 1 | 2 | 3 |
| Semantic type | 2 | Yes | Yes | Yes |
| Access | 3 | Yes | | |
| Values | 4 | 1 to 4 | | 0 to 4 |
| Tier | 5 | If it can be written | Yes | |
| Report | 6 | If it can be followed | | Yes |
| Arguments | 7 | | 0 to 4 | |
| Results | 8 | | 0 to 4 | |
| Repeatable | 9 | | Yes | |
| About | 10 | | It may be there | |

The kind 4 is reserved for streams ([ADR-0010](../docs/decisions/0010-control-and-files-first.md)). No descriptor of this version has one, and a reader refuses it. What a stream has to state is not decided yet.

**The number of a capability keeps its meaning** for as long as there is firmware for this device. If a capability goes, its number goes with it, and a new one gets a number that was never used. The owner's names, policies and rules refer to it, and otherwise they would suddenly be about something else. If two relays change places, no Head can notice that, because the descriptor says the same about both.

**The semantic type** says what it is: a temperature, a switch, a button. If a node has two of the same type, such as two relays, only their numbers are different. The owner gives them names.

**The access** to a property is the sum of 1 if it can be read, 2 if it can be written, and 4 if it can be followed. What can be followed can also be read. So it is 1, 2, 3, 5 or 7.

**The values** of a property or an event, and the arguments and results of an action, are lists of data (section 2.2). Most properties have one value. An acceleration has three, because they belong together and are measured at the same moment.

**The tier** says how much harm a command can do, as in [ADR-0007](../docs/decisions/0007-ai-proposes-gate-decides.md). A command writes a property or invokes an action. To read and to follow is always tier 0, so no descriptor says that.

| Tier | Meaning |
|---|---|
| 1, routine | It can be taken back, and does no harm: a light, a display |
| 2, consequential | It costs money, comfort or privacy, or is hard to undo: heating, locking a door |
| 3, critical | It is about safety or security: unlocking a door, switching off an alarm |

Whoever writes the firmware sets the tier, and the owner sees it when the node is admitted. The gate decides by it, and the node demands a proof that a command of tier 2 or 3 is new ([chapter 3](03-node-interface.md), section 4.2).

**Repeatable** is `true` if doing it twice is the same as doing it once. Switching something on is, and toggling it is not. Writing a property always is, so no property says that.

**About** is the number of a property that can be read. It is the one that the action changes, or the one in which its progress shows. An action that takes longer than an answer should have it, and a `toggle` must have it (section 3.1).

### 2.2 Data

A description of data is a short array. Its first item is the type.

| Type | Written as | What it holds |
|---|---|---|
| Truth value | `[1]` | `true` or `false` |
| Integer | `[2, unit, decimals, lowest, highest]` | A whole number from lowest to highest, both included |
| Choice | `[3, choices]` | One of up to 32 possibilities. Each has a number from 0 to 31, and `choices` is the set of those that there are. The registry says what they stand for |
| Text | `[4, longest]` | Text of at most so many bytes in UTF-8, from 1 to 255 |
| Bytes | `[5, longest]` | At most so many bytes, from 1 to 255 |

**An integer counts decimal parts of its unit.** `decimals` says how many digits stand behind the decimal point, from 0 to 9. Lowest and highest are counted in the same way. For example, `[2, 1, 1, -400, 1250]` is a temperature in tenths of a degree from −40.0 to 125.0 °C, and 21.5 °C is `215`.

**No text and no byte string has more than 255 bytes.** With at most four of them in a list, every value and every command fits into one datagram ([chapter 2](02-session.md), section 2.1).

**What can be followed has neither text nor bytes in it,** and neither has an event. A node has to remember what it has reported last, and that would take it too much memory.

### 2.3 Reports

What can be followed has a report: `[pause, holds]`, or `[pause, holds, step]` if one of its values is an integer. An event has no step. Chapter 3, section 3, says what a node does with these numbers.

| | Unit | From | To | What it means |
|---|---|---|---|---|
| Pause | Milliseconds | 100 | 3,600,000 | So much time passes between two reports, at least |
| Holds | Seconds | 10 | 3,600 | So much time passes between two reports, at most. It is not shorter than the pause |
| Step | What the integer counts | 1 | | An integer that has changed by less is not reported for that |

**The time for which a report holds is also how long it can take until a Head notices that a node is gone.** For a door contact it should be shorter than for a battery.

**Every report uses up one of the million messages that a key is good for** ([chapter 2](02-session.md), section 1.7). A key is replaced when half of them are gone. A value that changes all the time does that in 6 days with a pause of one second, and in 15 hours with one of 100 milliseconds. All reports of a node together should not be more than six in a second. Then a key lasts for a day, and after that it should be replaced anyway.

**On a slow link the way there and back counts as well,** because only one report of a node is on its way at a time (chapter 2, section 2.7). That time, multiplied by the number of capabilities that are followed, should not be more than half of the shortest time for which one of their reports holds. With ten capabilities and 60 seconds that makes three seconds for the way there and back. If it takes longer, some follows run out although nothing is wrong. That also happens if it takes more than five seconds, however few there are, because a Head does not wait much longer than that for a late report. Each time it costs one more request.

### 2.4 An example

The simulated node of Phase 0 has a temperature, a relay, and an action that toggles the relay. In the diagnostic notation of CBOR:

```text
{
  0: 0,                                      / the version /
  1: {1: 1, 2: h'...', 3: 1, 4: 0},          / simulated, its firmware, UDP, always awake /
  2: {
    1: {1: 1, 2: 1, 3: 5,                    / a temperature, to be read and followed /
        4: [[2, 1, 1, -400, 1250]],
        6: [1000, 60, 2]},                   / once a second at most, for a change of 0.2 degrees /
    2: {1: 1, 2: 2, 3: 7, 4: [[1]],          / a switch, to be read, written and followed /
        5: 1, 6: [100, 60]},
    3: {1: 2, 2: 3, 5: 1, 7: [], 8: [[1]],   / toggles it, and says how it is then /
        9: false, 10: 2}
  }
}
```

## 3. Registries

The numbers below 65,536 are assigned here. Whoever needs one for something of their own chooses one from 65,536 on at random. Then two people hardly ever choose the same.

**An entry never changes.** What needs another meaning, another type or another unit gets another number.

**A reader need not know a number.** A node can be newer than its Head. So a reader takes a semantic type, a unit, a board, a link or a choice that it does not know, and shows it to people as unknown, together with its number, such as "40 (unit 77)". But a Head must not offer a capability to a model if it does not know the semantic type.

### 3.1 Semantic types

| Number | Name | Kind | Values or arguments | Meaning |
|---|---|---|---|---|
| 1 | `temperature` | Property | An integer in Cel | How warm it is at the sensor |
| 2 | `switch` | Property | A truth value | `true` if it is on, or if the contact is closed |
| 3 | `toggle` | Action about a `switch` | No arguments. Its result is a truth value | Switches the `switch` that it is about, and says how that is now |
| 4 | `button` | Event | A choice | Somebody has pressed a button: 1 for a short press, 2 for a long one |
| 5 | `display-text` | Property | A text | What a display shows. It is empty if the display shows nothing |
| 6 | `brightness` | Property | An integer in /100 | Of a display or a lamp. 0 is dark, and 100 is as bright as it can be |
| 7 | `acceleration` | Property | Three integers in m/s2 | Along the axes x, y and z of the device, gravity included |
| 8 | `rotation` | Property | Three integers in deg/s | Around the axes x, y and z of the device |
| 9 | `infrared-send` | Action | A choice and two integers without a unit. No results | Sends a code: the protocol, the address and the command |
| 10 | `infrared-received` | Event | The same | Such a code has arrived |
| 11 | `battery-level` | Property | An integer in %EL | How much is left in the battery. 100 is full |
| 12 | `charging` | Property | A truth value | `true` while the battery is being charged |

The protocols of infrared codes: 1 is NEC, with an address and a command of 16 bits each, the bit that is sent first being the lowest.

If a semantic type is in this table, the kind, the number of values, and the type and unit of each of them must be as it says. So must the semantic type of the property that a `toggle` is about. Everything else is up to the node, such as the range, the decimals, the access and the tier.

### 3.2 Units

| Number | Unit | Name in SenML |
|---|---|---|
| 0 | None: the number counts something, or is only a number | |
| 1 | Degrees Celsius | `Cel` |
| 2 | Per cent of a full battery | `%EL` |
| 3 | Per cent | `/100` |
| 4 | Metres per second squared | `m/s2` |
| 5 | Degrees of an angle per second | None so far. It is written as `deg/s` here |

These are the units of SenML (RFC 8428, section 12.1, and RFC 8798), as RFC 9880 wants it. Only their names are numbers here. A new row takes its unit from the registries of SenML if it is there.

### 3.3 Boards

| Number | Board |
|---|---|
| 1 | The simulated node, a program on a computer |
| 2 | M5Stack StickS3 |
| 3 | M5Stack Cardputer-Adv |

### 3.4 Links

| Number in the set | Link |
|---|---|
| 0 | UDP, over Wi-Fi or Ethernet |
| 1 | USB serial |
| 2 | ESP-NOW |
| 3 | LoRa |
| 4 | RS-485 |
| 5 | CAN |
| 6 | Bluetooth LE |

So a node that has only UDP states 1, and one with UDP and USB serial 3.

## 4. What a reader checks

The first check that fails decides.

| # | Check | Refusal |
|---|---|---|
| 1 | It has at most 4,096 bytes | `too-long` |
| 2 | It is one item in the strict form of chapter 0: a map with the key 0, and an integer there | `malformed` |
| 3 | That integer is the version that the reader speaks | `version` |
| 4 | It has the form `descriptor`, and it keeps the rules below | `bad-content` |
| 5 | Every semantic type that the reader knows is used as section 3.1 says | `registry` |

The rules that the CDDL does not say:

- The lowest value of an integer is not above its highest one.
- A pause is not longer than the time for which the report holds.
- A report has a step if one of the values is an integer, and otherwise none.
- The property that an action is about is there, and can be read.

**A writer goes through the same checks** and hands out nothing that fails them ([chapter 0](00-conventions.md), section 1.2). A node need not have the registry for that. Whoever makes a board checks its descriptor once with a program that has it.

## 5. The hash, and what a Head does with it

**The hash of a descriptor is the SHA-256 digest of its bytes,** as they arrived. Because there is only one way to write a descriptor, two of them have the same hash only if they say the same.

**The short hash** is made of the first three bytes of the hash, written as four characters in the alphabet `base64url` (RFC 4648, section 5). Every request to a capability contains it ([chapter 3](03-node-interface.md), section 1.1). So a request that was made for one descriptor is not carried out under another one. This helps against mistakes, and not against an attacker. By chance, one other descriptor in 16 million has the same.

**When a node is admitted, its Head stores the descriptor** that the owner has approved, together with the node. All requests are made and checked by that one.

**Whenever the Head begins anew with a node, it reads the descriptor again** (chapter 3, section 1.3) and compares it with the stored one:

| What is different | What the Head does |
|---|---|
| Nothing | It goes on. If a refusal was the reason to look, one of the two has a fault, and the Head notes that in its log |
| Only the digest of the firmware | It stores the new descriptor in the place of the old one, notes in its log that the firmware has changed, and goes on |
| Anything else | It sets the node aside, and shows the owner what is different. If the owner approves the new descriptor, it takes the place of the old one, and the Head begins anew |
| It refuses the new descriptor (section 4) | It sets the node aside. There is nothing that the owner could approve: the node needs other firmware, or the Head does |

**If a node is set aside,** its Head sends it no request but the one for its descriptor and the one for a new session, and forgets what it follows there. The node has been started again and has forgotten it, too. So nothing that it reports is used, and after an approval no report from before the change is read by the new descriptor. As soon as one of the first two rows holds, the node is back. So a node that gets its old firmware back is back by itself.

**The owner sees one question for each node,** and another one only if the node shows yet another descriptor. If the node is back, the question is withdrawn. An approval is for one descriptor, and for no other that the node may show by then.

**The second row is a decision of the owner** ([ADR-0040](../docs/decisions/0040-how-a-node-describes-itself.md)). A node only claims which firmware it runs, and nobody can check that. So to ask the owner every time would add no protection. The board, the links and the sleep belong to what the owner approves, and so does the version.

**A number has the same meaning in two descriptors only if these are the same:** its kind, its semantic type, its tier, the type of each of its values, arguments and results with unit and decimals, and the number of the property that it is about. That property must have kept its meaning, too. Whatever the Head has stored about any other number of the old descriptor, such as a name, a policy or a rule, ends when the new one takes its place. The owner sees that before approving it. Otherwise a rule that was made for a lamp could switch a heater one day, because somebody has numbered the capabilities anew, and a rule for 50 per cent could mean 5. The new descriptor and the end of all this go into the storage in one write. With two, a loss of power in between could leave the new descriptor with the old rules, or the old one without a policy that was stricter than it, and no comparison shows that.

**A node must not be able to change its descriptor while it runs.** It states the same one from one start to the next.

## 6. What this does not give

- **Truth.** A node can claim anything about itself. Whoever steals one and gives it other firmware can let it show the same descriptor as before. That node still has only the rights of this one node.
- **The right tier.** Whoever writes the firmware sets it, and can be wrong. The owner should look at it when the node is admitted. A policy can be stricter than the descriptor. That changes what the gate asks for, and not what the node does: only the tier in the descriptor makes it demand a proof that a command is new ([chapter 3](03-node-interface.md), section 4.2).
- **Words for everything.** A Head that is older than its node does not know what a new semantic type means, and can only show its number.
- **Secrecy.** A descriptor says what is in a home. It travels under a session, or over the cable at onboarding, and nobody should publish it.
- **What a sleeping node needs.** One number says how long it may not listen. What else a Head has to know about its sleep is [open](../docs/open-questions.md#to-find-out).

## 7. Relation to SDF

SDF (RFC 9880) is a format for models of things, written in JSON for people and tools. A descriptor says the same about one node, in a form that a small node can store and that fits into a datagram. A program can turn it into an SDF document:

| In a descriptor | In SDF |
|---|---|
| A property, an action or an event with its number | An entry in `sdfProperty`, `sdfAction` or `sdfEvent`. Its given name can be made of the name of the semantic type and the number |
| The semantic type | `sdfRef` to a definition, once there is one for each |
| The access | `readable`, `writable` and `observable`. There all three are `true` if nothing is said, and here each is stated |
| A truth value | `type` `boolean` |
| An integer with its unit, decimals, lowest and highest value | `type` `number`, `unit`, `multipleOf` with 0.1 for one decimal, `minimum` and `maximum`. Without a unit there is no `unit`. For the unit 5 it is a URI that explains it, because that has no name in the registries (RFC 9880, section 4.7) |
| A choice | `sdfChoice`, with a `const` for each number |
| A text of at most n bytes, or bytes | `type` `string`, and for bytes `sdfType` `byte-string`. `maxLength` counts characters and not bytes |
| Several values in a list | `type` `array` for equal ones, and otherwise `object`. Here they have an order and no names |
| Arguments and results | `sdfInputData` and `sdfOutputData` |
| The values of an event | `sdfOutputData` |

Where Nona departs from it:

- **No names and no descriptions,** because no text of a node may reach a model.
- **Whole numbers with decimals,** because the strict form has no floating-point numbers.
- **`null` is always possible in an answer** (chapter 3, section 2.2). In SDF that is `nullable`, which is `true` if nothing is said.
- **Four things that SDF does not have:** the tier, whether an action is repeatable, what it is about, and how often something is reported. RFC 9880, section 2.2.3, mentions the second one and has no word for it.
- **The facts about the node.** SDF describes a kind of thing and not a single one.

## 8. Test vectors

[vectors/04-descriptors.txt](vectors/04-descriptors.txt): good descriptors with everything that they say, among them the one of section 2.4 and one for the M5StickS3, and descriptors that have to be refused. What section 5 says about two descriptors is at the end of [vectors/03-head.txt](vectors/03-head.txt).
