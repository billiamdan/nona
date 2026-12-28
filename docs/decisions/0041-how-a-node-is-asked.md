# ADR-0041: Every request names the descriptor for which it was made, and a consequential command proves that it is new

**Status:** Proposed · **Date:** 2026-12-26 · **Decided by:** the assistant, for the owner's review

> **Note, 27 December 2026.** While `nonad` was built, six things came out that this record had left open. A Head that doubts whether the node has a session with it begins nothing new by itself. If it cannot read the descriptor to the end, it tries that again after a minute. It may give up a request of its own if somebody wants something, and comes back to it. But people must not be able to keep it from its own requests for good. The wait for a single follow counts from the end of the last attempt. And after a command, what the Head knew about the property is out of date, so it asks the node. The rules are in [chapter 3](../../spec/03-node-interface.md), sections 1.3 and 4.4. Point 10 says that the reasons for a refusal of class 4 are for people. One of them is for the Head as well: if the node shows another descriptor, the Head goes first once ([ADR-0048](0048-how-nonad-works.md), point 2).

[ADR-0018](0018-capability-descriptors.md) and [ADR-0033](0033-how-nona-uses-coap.md) left it to the chapter on the node interface how a Head reads, writes, follows and invokes. This record says how. The rules themselves are in [chapter 3 of the specification](../../spec/03-node-interface.md). It answers the open question 38, and a part of 32 and 36.

## Context

- **A session outlives a restart, and so it outlives new firmware.** The keys are in the flash and the firmware next to them. If somebody flashes a node over the cable, the old session goes on, and the Head may not notice: a node that asks its Head something first need not challenge it ([chapter 2](../../spec/02-session.md), section 1.5). Then "capability 3" could be a lamp to the Head and a heater to the node.
- **A command can be held back.** Rising numbers prove the order and not the age. Whoever can stop everything from some moment on can deliver a command an hour later, when the Head has long said that it did not work. RFC 9175 has an option against that, and names actuators as its first use.
- **After an answer that never came, nobody knows whether a command was carried out.** Then somebody wants to give it again. For "on" that is harmless, and for "the other way round" it is not.
- **A follower learns the latest state and not every one in between.** That is right for a temperature and wrong for a button.
- **A follow can end without the follower noticing.** A node that was started again has forgotten its followers. One that has given up a report has ended the follow, and anybody can end one with a forged reset ([chapter 2](../../spec/02-session.md), sections 2.7 and 2.12). Until the last report has stopped holding, the Head believes that nothing happens.
- **Somebody asks for everything that a node has:** the gate, a rule, an app. A cheap node should not need a program of its own for each.

## Decision

1. **The path of a capability has two parts: the short hash of the descriptor, and the number.** A node with another descriptor refuses the request. The Head then reads the new one. Nobody has to remember to check anything after a restart, a handshake or an update, because every request does it. That costs five bytes in each.
2. **Everything is a list of values.** A payload is an array in the order of the descriptor, for a property, for arguments, for results and for an event. So one function reads all of it, and one writes all of it. `null` says that the node has no value now.
3. **An event has a state: how often it has happened, how many seconds ago the last one was, and what it had to say.** Such a state can be followed like a property. If a message is skipped, the count shows it. The Head finds out what is new by comparing the count with the one before, also across two follows. The seconds tell it whether to act on it: a press of a button from an hour ago does nothing when a Head comes back, and one from a second ago does.
4. **A Head has one way to put things right with a node, and one pace for it.** It begins anew: it reads the descriptor and then follows everything that it wants to follow. The usual reason is that the node has asked something. A node does that after every start, after every handshake and after every message that it has given up, because the session needs it (chapter 2, section 3.10). These are the moments at which it can have lost its followers or have other firmware. So no message is needed that says so. There is one more: a node also asks when it wants to report something and nobody follows it any more. The other reasons are that the Head itself got no answer, and that the two turn out to disagree (point 10). Whoever has asked in vain, the node or the Head, tries again as soon as anything arrives from the other side. Each beginning runs to its end, and ten seconds pass until the next one, so nobody can keep a Head busy by giving it reasons.
5. **The node decides when to report,** with three numbers from its descriptor: a pause, a longest time, and a step. The Head cannot ask for others. This is the answer to question 38.
6. **A command of tier 2 or 3 has to prove that it is new.** The node answers the first try with a value, the Head sends the command again with it, and the value is good for ten seconds. It is made of the clock of the node and a random number of its last start. So the node stores nothing, and a value from before a restart is worthless. This is the answer to question 32 for every command that can do harm.
7. **For tier 1 it stays as it is.** One more way there and back for every light would be felt. A light that somebody switches on an hour late does no harm, and as soon as any newer request has arrived, it is not possible any more.
8. **The descriptor says of each action whether it can be repeated,** and a program never repeats another one by itself if that may have been carried out. Then it says that the outcome is unknown. This is as much of question 36 as Phases 0 and 1 need. Noting a command in the flash before it begins stays open.
9. **A wish is good for ten seconds.** After that a Head does not send a command any more, neither for the first time nor again, whatever it is. A proof shows that a message is new and not that anybody still wants it. If a door has been locked by hand since, a command from a minute ago must not open it.
10. **A refusal of class 4 is a reason to begin anew,** unless the node only wants a proof. The Head has checked the request before, so the two do not agree about what the node has. Which reason the node gives is for people. The Head's own requests for a follow are an exception, or a single capability with a fault would keep it busy without end. What it wants to follow and does not, it simply asks for again after a while.
11. **Both ends check the values by the same rules, and in the same order.** The Head refuses what is impossible before it sends it. The node checks again, because it cannot know who has asked. And the Head checks what the node says, because a node need not keep to its own descriptor.
12. **A node answers at once.** What takes longer has begun when the answer goes out, and shows its progress in a property.

**In the code** the Head's part is the crate `nona-capability`, which also finds out whether an event is new. The node's part is C: `nona/descriptor.h` and `nona/node.h`. The core reads the request, checks everything, and calls one of three functions of the board: read, write, invoke. A board gets only what its descriptor allows. As elsewhere, there is no input or output, no clock and no allocation.

## Where this departs from the documents

| What they say | What Nona does |
|---|---|
| RFC 7252, section 5.5.1: there is a strong expectation that a message names its Content-Format | None does. Everything is CBOR in the strict form, and the path says which structure |
| RFC 7252, section 7.2, and RFC 6690: a node lists its resources at `/.well-known/core` | The descriptor says it. Nobody without a session gets any answer |
| RFC 9175, section 2.4: any request that changes something may need a proof | Only commands of tier 2 and 3 do |
| RFC 9175, Appendix A: a value that is a time should have a tag of its own (a MAC) | It has none. Whoever has one value could work out another. Only the Head gets one, under the session, and it may give commands anyway. Section 2.5.2 of the RFC allows that if the value only has to show that nobody has held the request back |
| draft-ietf-core-conditional-attributes-14: the follower states a shortest time, a longest time and a step in its request | The node has them in its descriptor. The meaning is the same |
| RFC 9880, section 2.2.3: a long action can have a resource of its own, whose address comes with the answer | It names a property in the descriptor that shows how it goes on |
| Architecture, section 10, before this record: one stream for all events of a node | Each event is followed by itself, like a property |

## Alternatives considered

| Option | Why not |
|---|---|
| The Head reads the descriptor again after each handshake and each restart | It cannot see every restart. And a rule that somebody has to remember is weaker than a check in every request |
| A session belongs to one descriptor, and a node with another one makes a new session | Costs no byte. But the program around the core would have to store the hash with the session and compare it at every start. If its author forgets that, nothing shows it |
| The hash in the option If-Match | That option is about the state of the resource itself, not about what it means |
| Names in the path, such as `/temperature` | Longer, and two sensors of one kind need numbers anyway |
| One stream for all events, with the last eight of them | A node would lose no values as long as no more than eight come at once. It needs memory for them, an order between events, and a way to say which ones the Head has seen. The count is enough for a button |
| The proof for every command | One rule less. But on a node that saves power, a way there and back over Wi-Fi can take some tenths of a second, and that would be felt with every light |
| A value to prove newness in every answer, ahead of time (RFC 9175, section 2.3) | Saves a round trip if two commands follow each other within ten seconds. Ten more bytes in every answer |
| Clocks in the nodes, and a time in each command | A cheap node has no clock that goes on without power, and whoever sets it can also turn it back |
| The node remembers the last command by a number that the Head has given it, in its flash | The full answer to question 36. It wears out the flash, and no node of the first two phases needs it |
| The Head may choose how often it gets a report | More to check for the node, and nothing in Phases 0 and 1 wants it |
| Nothing in the first answer of a follow is new (the first draft of the chapter) | Simple, but every press between two follows would be lost. There are two follows whenever the key is replaced, which is once a day, and whenever a link was down for a minute |
| A number in the state of an event that is another one after each start, and no seconds | It would show a restart, but not that a press is an hour old |
| A message of its own with which a node says that it has forgotten its followers | It would go out at the same moments as the question that the session needs anyway |
| Each reason has its own answer: follow again, read the descriptor, or both (the second draft of the chapter) | Fewer messages. But a node with new firmware was not followed until its next question, and there was no limit to how often a faulty node could bring that about |
| A new beginning cuts off the one before (the third draft of the chapter) | The newest reason would count at once. But where a beginning takes longer than ten seconds, that need not end: the Head gives up a follow that the node has just begun, the node finds that nobody follows, asks something, and that is a reason for the next one |
| If there is a reason, the Head gives up a request that has been open for twenty seconds (the fourth draft) | It helps in one case of a thousand, when a node comes back right after the last repetition. But on a link where an answer takes longer than that, beginnings come to nothing |
| The time that a report holds is longer than the time to the next one | A follow would survive a report that is lost several times. But the Head would also notice later that a node is gone, and to begin another follow costs only one request |
| The transport does not repeat a request by itself that carries a proof | Then the Head would hear of every restart, as it does with an action. The repetition brings nothing there anyway, because the value of the challenge takes the place of the proof. But it changes the conversation of chapter 2 on both sides, its stories and its proofs. If that is opened again for another reason, this belongs to it |
| PUT for a repeatable action | Then the library would repeat it by itself after a restart. But PUT replaces something, and an action is no state |

## Consequences

- **A consequential command takes two ways there and back.** On Wi-Fi nobody notices. On LoRa ten seconds can be too short ([open question 45](../open-questions.md#to-find-out)).
- **After ten seconds such a command is settled:** the node has begun, or it never will. The Head can then look how things are.
- **With a written lock the Head sometimes has to say that nobody knows.** The node can have opened it and lost its power right after that, and the transport does not always tell the Head that a node was started again (chapter 3, section 4.1). Once a proof has gone out, the Head can say after a refusal that nothing has come of the command only if every proof was answered with `unavailable`. An action does not have this gap.
- **A light can still be switched late** by somebody on the same network who holds back a command and everything after it.
- Every change of a descriptor gives all capabilities of the node another path. Whoever stores a request, such as a rule on the Head, stores the number and not the path.
- **The program around the core has little left to do:** it hands requests over, sends what comes back, and asks what has to be reported. The headers have the lines for that.
- A board must answer at once, and must be able to say at any time how its properties are.
- Two buttons are two events with a follow each. A follow costs a node 128 bytes: 48 in the conversation, and 80 for what it has reported.
- **After ten quiet minutes a node asks its Head something** (chapter 2, section 3.10), and then the Head begins anew. For a node with ten follows these are 24 messages. What only reports now and then does that all day, about 3,500 messages, which a key bears easily. Where power counts, the ten minutes can be longer.
- **A press that a Head hears of late is a line in the log and nothing more.** Whoever pressed the button has to press it again.

## Revisit when

LoRa arrives, where one more way there and back can cost seconds. A rule or an app needs every single event with its values. Or a node has several Heads at the same time, because then each of them has reports of its own.

Evidence: RFC 7252, sections 5.5 and 5.10; RFC 7641, section 1.3; RFC 9175, sections 2.3 and 2.4; RFC 9880, section 2.2; and what is described in [quality-bar.md](../quality-bar.md#capabilities).
