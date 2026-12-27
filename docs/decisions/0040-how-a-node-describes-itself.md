# ADR-0040: A descriptor contains numbers and no text, and only a changed offer needs the owner

**Status:** Accepted (points 1, 8 and 13), Proposed (the rest) · **Date:** 2026-12-26, point 13 accepted 2026-12-27 · **Decided by:** the owner decided that the words "capability" and "descriptor" stay (point 1, "Keep both"), when a node is set aside (point 8, "Only if its offer changed") and that a stream cannot be described yet (point 13, "Only reserve it"); the rest is proposed by the assistant and awaits the owner's review

[ADR-0018](0018-capability-descriptors.md) decided that each node has one descriptor, in the words of SDF (RFC 9880), and that its Head pins it. This record says how. The rules themselves are in [chapter 4 of the specification](../../spec/04-descriptor.md). Point 8 amends ADR-0018, by which every change needs the owner. Point 13 amends [ADR-0010](0010-control-and-files-first.md), by which a node can describe a microphone or a camera now.

## Context

- **Four readers need the same record:** the tools for a model, the gate, the rule table and the app. All of them need types, units and ranges, and the gate also needs to know how much harm something can do.
- **A node is not trusted beyond its own rights** ([threat model](../threat-model.md)). Whatever text it writes about itself could be an instruction to a model.
- **SDF is a published standard since January 2026,** and it is JSON for people and tools. The offer of the first real board takes about 2,000 bytes of it, without a word of description. SDF has no word for the tier of an action, for how often something is reported, or for whether an action can be repeated.
- **The strict form has no floating-point numbers** ([ADR-0029](0029-one-strict-encoding.md)). So somebody has to say what an integer counts.
- **A value that changes all the time wears out a key:** one report in every second uses up a key in 12 days ([open question 38](../open-questions.md#to-find-out), now answered here).
- **During development a node gets new firmware many times a day.** If each of these needs an approval, people approve without looking ([ADR-0007](0007-ai-proposes-gate-decides.md)).

## Decision

1. **The words are capability and descriptor,** and property, action and event for the three kinds. The owner has confirmed the first two. The others are those of SDF.
2. **A descriptor has no text in it.** Semantic types, units and boards are numbers, and the specification has a table for each. So there is nothing that could get to a model as words. New numbers need no new version of the protocol: a reader takes one that it does not know, and shows it to people as unknown. A capability whose semantic type it does not know is offered to no model.
3. **The capabilities are a map by number,** from 1 to 255, with one row of numbers for all three kinds. Then the strict form already sees to the order and to it that no number comes twice, and "capability 3" is enough to name one. A number never gets another meaning.
4. **A capability has exactly the entries of its kind,** as with credentials ([ADR-0037](0037-how-nona-uses-credentials.md)). A reader refuses everything else.
5. **What a value can be is a short array:** a truth value, an integer with its unit, decimals, lowest and highest value, one of 32 choices, text, or bytes. There are at most four in a list, and no text is longer than 255 bytes. So every request and every answer fits into one datagram, and nobody has to add up sizes.
6. **Four things that SDF does not have:** the tier of every command, whether an action can be repeated, the property that an action is about, and how often something is reported. The last one has a pause between two reports, a longest time for which one holds, and a step below which a change does not count.
7. **What can be followed consists of numbers.** A node has to remember what it has reported last. For text and bytes that would cost it more memory than it is worth.
8. **A node is set aside only if its offer has changed.** If nothing but the digest of its firmware is different, its Head notes that and goes on. The owner decided this. A node only claims which firmware it runs, and one that was tampered with can claim the old one. So an approval would not protect anybody. The board, the links, the sleep and the version belong to what the owner approves.
9. **The hash covers all of the descriptor,** the digest of the firmware included. The Head stores the whole record and compares, so it needs no second hash for the offer.
10. **The board keeps its descriptor as a constant table,** and the core writes it down. So what the node checks requests against and what the Head gets are the same by construction.
11. **A node that is set aside gets back by itself** if it shows the approved descriptor again. Its Head looks again whenever the node asks something. So one wrong firmware, taken back a minute later, costs the owner nothing. When it is set aside, its Head forgets what it followed there. Otherwise a report that somebody has held back since before the change could be read by the new descriptor after an approval.
12. **What a Head has stored about a number goes on under a new descriptor only if the number means the same there:** the same kind, semantic type and tier, the same units and decimals, and an action about the same property. Names, policies and rules are stored by number. Whoever writes other firmware may count from 1 again, and then a rule for a lamp would switch a heater. Or a value is counted in tenths from then on, and a rule for 50 per cent would mean 5. The new descriptor and the end of the rest are stored in one write, so that a loss of power cannot leave one without the other.
13. **A stream cannot be described yet.** The number 4 is reserved for this kind, and a reader refuses a descriptor that has one, because nobody has decided yet what a stream has to state. The owner decided this on 27 December 2026. Until live audio and video are designed, a node cannot tell its Head that it has a microphone or a camera, and the format changes when they come.

## Where this departs from the documents

| What they say | What Nona does |
|---|---|
| RFC 9880: definitions have names and descriptions | Numbers from a table in the specification |
| RFC 9880, section 4.7: a unit is a name from the registries of SenML (RFC 8428, RFC 8798) | It is one of those units, and has a number. One unit is not in these registries: degrees per second |
| RFC 9880, section 5.2: a property can be read, written and followed unless the model says otherwise | Each is stated |
| RFC 9880, Appendix C: a value of the type `object` has named parts | The parts are a list in a fixed order, and the registry says what each one means |
| ADR-0018: whatever is different in a descriptor, the owner approves it | Not if only the digest of the firmware is different |
| [ADR-0010](0010-control-and-files-first.md) and ADR-0018: a stream is a fourth kind, so that a microphone or a camera can be described now and served later | The number 4 is reserved, and a reader refuses a descriptor that has one (point 13) |
| [ADR-0022](0022-node-key-protection.md): the descriptor states with which profile a node protects its key | It does not so far. No node has the hardened one before the owner has decided about it ([open question 12](../open-questions.md#for-the-owner-to-decide)). Then the facts get one more entry |

## Alternatives considered

| Option | Why not |
|---|---|
| SDF itself, in CBOR instead of JSON | Its names are text, and it has no place for the four things of point 6. A program can still make an SDF document out of a descriptor: chapter 4, section 7, says how |
| Units by their names in SenML | They are text. A Head would have to compare each with a list before anybody may see it, and then the list can have numbers as well |
| The unit follows from the semantic type, and the descriptor does not state it | It would save a byte for each value. But then a Head could not even show the value of a type that it does not know |
| A separate row of numbers for properties, actions and events | Closer to SDF, with one more part in every path and in every rule |
| A list of values for a property with one value only if there are several | Two forms for one thing. The array around a single value costs one byte |
| A default for what is not stated | One descriptor could be written in two ways, or a reader would have to refuse a stated default |
| Text for the board, such as `m5stack-sticks3` | The only text in the record, and it would come from the node |
| A second hash without the firmware, for the owner's approval | One more thing to store and to confuse with the first one. The Head has both descriptors |
| The descriptor as bytes that a tool makes at build time | Then the table by which a node checks requests could say something else |
| With a new descriptor, everything ends that the Head has stored about the node | After every new sensor the owner would have to give all names and rules anew |

## Consequences

- The simulated node of Phase 0 has a descriptor of 114 bytes, and the M5StickS3 one of 337 for everything that Phase 1 wants from it. Both fit into one datagram.
- **The registries have to be curated.** Every new kind of sensor needs a row in chapter 4 and on both sides. Whoever does not want to wait takes a number of their own from 65,536 on. Then no Head offers it to a model.
- **The tier comes from the firmware,** and the owner sees it at admission. A policy can be stricter.
- A node with a display cannot tell its Head at once that somebody has changed the text there. The Head has to ask.
- **An old Head refuses nothing because of a new sensor,** only because of a new version. Then it sets the node aside until it is brought up to date itself.
- Whoever changes a table in chapter 4 has to change three programs with it: both sides and the one behind the vectors. A test on the Rust side compares its table with the text of the chapter.

## Revisit when

Phase 1 shows that a real board needs more than four values in a list, longer texts, or a text that can be followed. Phase 5 shows that the words of the registry are too poor for a model to choose well. SDF gets a compact form in CBOR. Or live audio and video are designed (point 13).

Evidence: RFC 9880, sections 2.2, 4.7 and 5 and Appendix C; RFC 8428, section 12.1; RFC 8798; the registries of SenML at IANA on 26 December 2026; and what is described in [quality-bar.md](../quality-bar.md#capabilities).
