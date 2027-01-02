# 3. Node interface

**Status (28 December 2026):** draft, protocol version 0. It holds what Phases 0 and 1 need: how a Head reads the descriptor of a node, how it reads, writes and follows a property, invokes an action and hears of events, and how a node refuses something. The lease, the rules and the update have a name here and nothing more. The reasons behind this chapter are in [ADR-0041](../docs/decisions/0041-how-a-node-is-asked.md).

The words must, must not, should and may carry the meanings of RFC 2119 and RFC 8174. [03-node-interface.cddl](03-node-interface.cddl) defines the payloads. What a property, an action and an event are, and what a descriptor says about them, is in [chapter 4](04-descriptor.md).

Here *the node* is the one that has the capabilities, an Extension, and *the Head* is the one that uses them. Everything in this chapter travels under a session, as requests and answers of CoAP ([chapter 2](02-session.md)). Whoever has no session with a node cannot ask it anything, apart from the three questions at its cable ([chapter 5](05-joining.md)).

## 1. Resources

### 1.1 What a node offers

| Path | Methods | What it is |
|---|---|---|
| `d` | GET | The descriptor (section 2.4) |
| `HASH/NUMBER` | GET, PUT, POST | A capability |
| `.well-known/edhoc` | POST | The Head wants a new session. This belongs to chapter 2, section 3.9, which also says what the answer is |
| `l`, `r`, `u` | | Reserved for the lease, the rules and the update (chapters 6, 7 and 8) |

**The path of a capability has two segments:** the short hash of the descriptor ([chapter 4](04-descriptor.md), section 5), and the number of the capability in decimal digits, without a zero in front. For example, `K7rQ/3` is capability 3 of the node whose descriptor has the short hash `K7rQ`.

**So every request names the descriptor for which it was made.** A node that has another one refuses the request. Otherwise capability 3 could be a lamp to the Head, and a heater to the node since its firmware was changed over the cable. The Head cannot rely on noticing that by itself: a session outlives a restart, and a node that asks something first need not challenge anybody after it (chapter 2, section 1.5).

**The path `d` is the same in every version of the protocol** ([chapter 0](00-conventions.md), section 3).

### 1.2 What a Head offers

Nothing so far. A Head answers every request of a node that it does not know with 4.04 and the reason `no-resource`, at once.

With which messages a node learns the credential of another Head, and how it confirms one, is [open](../docs/open-questions.md#to-find-out) (item 49).

### 1.3 Beginning anew

A node can have been started again, it can have other firmware, and it can have forgotten who follows it. The Head often cannot see that, and would only notice a silence, which can take an hour (section 3). So a Head **begins anew** with a node

- **when the node has asked something.** It does that after every start, after every handshake, when it has given up a message, and when it has heard nothing for a while (chapter 2, section 3.10);
- **when the node has refused a request** in a way that shows that the two do not agree about what it has (section 2.5). The Head's own requests, with which it reads the descriptor and begins a follow, do not count here;
- **when the Head has got no answer to such a request of its own,** as soon as it has accepted something from the node after that;
- **when it has given up reading the descriptor,** because somebody wanted something from the node and the answer did not come;
- **when it could not read the descriptor to the end,** because the node has refused that, or because the Head had to refuse an answer. Then the next beginning starts a minute later at the earliest, whatever other reason there is;
- **when the owner** has approved a descriptor of this node, or wants the Head to look again.

Each time it takes these two steps:

1. It reads the descriptor and compares it with the stored one. Chapter 4, section 5, says what follows from that. If the node is set aside then, this is all.
2. It follows everything that it wants to follow there, one capability after the other, the events first. It forgets the old follow of a capability when it sends the request for the new one. If the node refuses one of these requests, the Head notes that in its log and goes on with the others. If the Head has to refuse the answer (section 5.3), the follow has begun all the same, and the Head uses its reports as soon as they pass the checks.

**A beginning runs to its end, and the next one starts ten seconds after that at the earliest.** If there is a reason sooner, it counts then, and there is only one beginning, however many reasons there were. So neither a faulty node nor a stranger can make a Head begin anew all the time, and on a slow link no beginning cuts off the one before. If somebody gives a command while one of these requests is open, it usually goes out before the next one, because it is not good for long (section 4.3). Whatever comes of the command, the beginning goes on.

**A request of the Head's own need not hold anybody up for long.** If somebody wants something, the Head may give it up. Otherwise they could wait for most of a minute for a node that was away and is back. A request to follow something it may give up after two seconds, because then the first copy of it would go out at the earliest (chapter 2, section 2.4). It makes the request again after that, and a beginning goes on with it. The next such request should get more time, or somebody who asks without a pause could keep the Head from following anything on a slow link. A request for the descriptor it may give up after ten seconds, and then the beginning is over. All of this is for a request that the node has not acknowledged. If it has, an answer or a challenge is on its way, and the Head has to wait for it (chapter 2, section 1.5).

**But people must not be able to keep the Head from its own requests for good,** however many of them want one thing after the other. So it must have its turn now and then. That should not happen often, because on a slow link each turn of the Head can make their commands come too late. And now and then it should wait long enough for the answer, also on a slow link.

**If a request of the beginning gets no answer, or if the descriptor cannot be read to the end,** the beginning is over as well.

**What the Head wants to follow and does not, it asks for,** unless the node is set aside (chapter 4, section 5). If it has tried that before, or if the follow has run out (section 3), it waits until the time is over for which a report of this capability holds, counted from the end of the last attempt or from the last report, whichever was later. An attempt that it has given up for somebody does not count. The node may have refused it, or had no room for it. After a command the Head does not wait (section 4.4). This is a single request and no beginning.

**As long as the Head doubts that the node has a session with it** (chapter 2, section 3.10), it does not ask for such a follow, and no beginning starts, whatever the reason is. The Head calls the node, and what the node asks then is a reason, too. A beginning that is under way goes on, and what somebody wants from the node goes out as always. If the two make a new session in the middle of a beginning, that beginning is over.

**A node also asks something when it wants to report and finds that nobody follows this any more.** Then a follow has ended without the node having ended it. Anybody can bring that about with a forged reset (chapter 2, section 2.12).

**The node asks until it gets an answer,** because before that it does not know whether the Head has heard it. That goes for this question and for every one of chapter 2, section 3.10, such as the one after a start. For the session such a question has done its work as soon as the node has accepted anything from the Head (chapter 2, section 3.10). Here that is not enough: if the question itself got no answer, the node then asks again. Only an answer to a question counts that went out after the reason for it.

## 2. Requests and answers

### 2.1 What can be asked

| What the Head wants | Method | Payload of the request | Answer | Payload of the answer |
|---|---|---|---|---|
| Read a property | GET | | 2.05 (Content) | Its values |
| Follow a property | GET with an empty Observe option | | 2.05 with Observe and Max-Age | Its values |
| Write a property | PUT | The new values | 2.04 (Changed) | |
| Invoke an action | POST | Its arguments, if it has any | 2.04 | Its results, if it has any |
| Read an event | GET | | 2.05 | Its state (section 2.3) |
| Follow an event | GET with an empty Observe option | | 2.05 with Observe and Max-Age | Its state |

The descriptor says which of these there are for a capability. To write a property and to invoke an action are **commands.**

**A node answers at once.** The Head sends nothing else until it has the answer (chapter 2, section 2.5). So whatever takes longer is answered when it has begun. How it goes on shows in the property that the action is about.

**No message names its format.** CoAP has the option Content-Format for that. Here everything is CBOR in the strict form, and the path and the method say which structure it is.

### 2.2 Values

A payload is an array with all values in the order of the descriptor, also if there is only one:

| Type | How it stands there |
|---|---|
| Truth value | `true` or `false` |
| Integer | The number, counted as the descriptor says |
| Choice | Its number |
| Text | A text string |
| Bytes | A byte string |

A temperature of 21.5 °C is `[215]`, and an acceleration can be `[12, -35, 981]`.

**`null` in an answer says that the node has no value there at the moment,** for example because a sensor does not respond. It can stand in the place of any value that a node states. A node must also state `null` if what it has is no value that the descriptor allows, such as a measurement outside the range. A command must not contain any.

**No payload is an empty array.** Where there is nothing to say, there is no payload.

### 2.3 Events

The state of an event is an array of these items:

| Item | What it is |
|---|---|
| The count | How often the event has happened since the node was started |
| The seconds | How many seconds ago the last one was, rounded down |
| The values | What the last one had to say, if the event has values |

As long as the event has not happened, the state is `[0]` and has no other items.

So a button that was pressed twice, the last time for long and three seconds ago, has the state `[2, 3, 2]`.

**Whoever follows an event learns how often it has happened, even if a message comes late or is skipped.** A follower learns the latest state and not every one in between (chapter 2, section 2.7). The count shows how many it has missed. Only their values are lost.

**To find out whether something has happened, the Head compares a message with the one before it.** That is the last one that it got about this event, in the same follow or in an earlier one. Something has happened since then if the count is not 0, and one of these holds:

- The count is another one than before.
- The message is the first one of a follow, and the last event was after the message before it had arrived. The node may have been started again in between, and then its count can be the same as before by chance. The Head takes the moment at which it sent the request for this follow, and goes back by the seconds and two more: one because they are rounded down, and one because the two clocks may not be equally fast. If the request went out at 10:00:20 and the state says 5 seconds, the event was after 10:00:13.

If there was no message before, only the second one counts. In the place of that message stands the moment from which on the Head wants to know of this event. Usually that is its own start.

For all of this the Head needs a clock that nobody sets and that goes on while the computer sleeps. The time of day is no such clock. The ten seconds of section 4.3 are measured by it, too.

An answer to a GET that begins no follow does not count here, because it can be older than a report that has arrived before it (chapter 2, section 2.7).

**An event with which somebody wants something is good for ten seconds,** as a command is (section 4.3). That goes for the press of a button and for the code of a remote control. A Head acts on them by itself only if the seconds are less than ten. A press that comes to light after an hour is worth a line in the log, and must not open the garage any more. If there were several, the Head knows only the last one, and acts once.

**What stays true is a property and no event.** Water on the floor is as important after an hour as at once.

### 2.4 The descriptor

The Head reads the descriptor with a GET of `d`. The payload is the descriptor as it is. If it has more than 1,024 bytes, or if the Head asks with a Block2 option, it comes in blocks (chapter 2, section 2.8). They have 1,024 bytes each, or fewer if the Head asks for that. Then the ETag is the first eight bytes of the hash.

A Head reads it when the node is admitted, and whenever it begins anew (section 1.3). It checks each block as chapter 2, section 2.8, says. In addition, an answer must begin where the part begins for which the Head has asked. This comes right after the check `block-size`, and the refusal is `other-block`. Otherwise a node could keep the Head busy by sending the first block again and again.

**If the Head does not get to the end, it has learned nothing,** and the next time it reads from the start. No answer may have come, or one that it had to refuse, or the node has got another descriptor in the middle of it.

### 2.5 Refusals

If a node does not do what it was asked, its answer has a code of class 4 or 5, and the payload is the number of the reason ([chapter 0](00-conventions.md), section 2). Which reasons there are, and which one comes first, is in section 5.1.

| Answer | What the Head does |
|---|---|
| 4.01 with an Echo option, if it was a command (`stale`) | It sends the command once more, with the proof (section 4.2) |
| Any other one of class 4, such as `other-descriptor` | The Head has checked the request before it went out (section 5.2). So the two do not agree about what the node has, or one of them has a fault. Section 1.3 says when the Head begins anew because of that |
| `unavailable` | The node has not begun. The Head can try again after a second or more, as long as the wish is good (section 4.3) |
| `failed`, and any other one of class 5 | It did not work, and nobody knows how far the node got. The Head says so to whoever wanted it |

## 3. Following

**A node decides by itself when it reports something,** with the numbers in its descriptor (chapter 4, section 2.3). The first report is the answer to the request that begins the follow. After that it reports

- **what has changed,** as soon as the pause since its last report is over. A truth value or a choice has changed if it is another one than in the last report. An integer has changed if it differs from that by the step or more. A value has also changed if there was none in the last report and there is one now, or the other way round. An event has changed if its count is higher;
- **in any case,** when the last report has held for the time that the descriptor states.

The last report is always the last one to the same follower. If reports about several capabilities are due, the one whose last report is the oldest goes first, as in chapter 2, section 2.7. If two are equally old, the lower number goes first.

A report always says how things are at the moment when it goes out. If a value has changed and is back again before the pause is over, there is nothing to report.

**Each report says how long it holds,** in its Max-Age option. That is the number from the descriptor. So a follower notices when a node has gone silent. It waits for another 5 to 15 seconds, and then the follow is over (chapter 2, section 2.7). A report that was lost a few times can come later than that. Then the Head has given up a follow that was in order, and begins another one. That costs one request, and nothing gets lost by it.

**If something cannot be followed, or if the node has no room for one more follow,** it answers like a GET without the option, and nobody follows. A follow that takes the place of an older one of the same capability needs no room. Section 1.3 says when the Head tries it again.

**News can be old.** Somebody can hold back a report and deliver it later, and it can still be the newest that the Head has. That also goes for an event: the seconds say how old it was when the report was made. If much depends on something, the Head must ask for it at that moment, and look how long the answer takes. The answer is never older than the request.

## 4. Commands

### 4.1 What the answer says

2.04 says that the node has done it, or that it has begun. If a property was written, it has the new values, or it is on the way there.

A refusal of class 4 says that it has done nothing, and so does the reason `unavailable`. That goes for the request that was refused, and not for one that went out before it for the same wish. The challenge of chapter 2, section 1.5, has a code of class 4 as well, but it is no refusal. It leaves open what the node did before it was started again.

**When a property is written, the Head does not always hear of a challenge.** The transport sends the request once more by itself then (chapter 2, section 2.5), and a refusal is about the second one. The node can have carried out the first one and lost its power right after that, for example because a motor started. So after a refusal the Head says this about such a command:

- **If its tier is 2 or 3,** nothing has come of it as long as no proof has gone out (section 4.2), and also if every proof was answered with `unavailable`. The second request of the transport has no proof in it, so a node that was started again cannot answer that. Otherwise nobody knows.
- **If its tier is 1,** the first request can already have been carried out, and the Head cannot tell. It takes the refusal at its word all the same, because that does no harm. But if a policy is stricter than the descriptor, it says that nobody knows.

If nobody knows, the Head also says how the property is now, if that can be read.

### 4.2 A command that comes late

Every message has a number, and a node accepts rising numbers only. That proves the order of the commands and not their age. Whoever can hold back everything from some moment on can deliver a command later, and the Head has long told its owner that nothing came of it (chapter 2, section 1.10).

**So a command of tier 2 or 3 has to prove that it is new.** It does so with the Echo option, which exists for this purpose (RFC 9175, section 2.4):

1. A node that gets such a command without a proof does nothing. It answers with 4.01 (Unauthorized), the reason `stale`, and an Echo option of 8 bytes.
2. The Head sends the same command once more, with this option in it.
3. The node carries it out if the value stands for the moment at which the command arrives, or for one not more than ten seconds before that. Otherwise it answers as in step 1, with a new value.

**The value is the time of the node.** At every start the node draws a random number of 64 bits. The value is the exclusive or of that number and the number of milliseconds on its clock, with the highest byte first. With a value that comes back the node does the same again, and gets the time at which it was given out. So it has nothing to remember. A value from before its last start gives any time, and hardly ever one of the last ten seconds. To the Head it is just eight bytes. Whoever has one could work out the value for another moment. That does no harm, because only a Head gets one, and a Head may give commands anyway (RFC 9175, section 2.5.2).

**The clock is the one by which a node also times its reports.** It may begin anywhere at a start. After that it is never set back, and it goes on while the node sleeps. Otherwise ten seconds could last for hours.

**The Head sends a value back at once, and only for this command.** If the answer to a proof is `stale` again, the node was started again, or it has a fault. A proof that is only too old does not lead to that: it arrives when the ten seconds of the wish are over as well, and by then the Head has given up (section 4.3). The Head tries again with the new value. After the third `stale` to a proof it stops, and says what it knows about the command (section 4.1).

**After ten seconds the matter is settled,** even if no answer comes: if the node has not begun by then, it never will. The ten seconds count from the moment at which the Head got the last value. After that the Head can ask how things are.

**A command of tier 1 needs no proof,** because that would cost one more way there and back every time. Whoever holds one back can still switch a light with it later, as long as no newer request has arrived.

**Here and in sections 4.1 and 4.3 the tier is always that of the descriptor.** A policy of the Head can be stricter, but the node does not know that. If the descriptor says tier 1, the node carries out a command at once and without a proof, also if somebody has held it back.

The Echo of chapter 2, section 1.5, is something else. It has at most 7 bytes, the transport deals with it, and it proves only that a request is from after the last start. If one is due, it takes the place of the option in the command. Then the node answers with `stale` once more.

### 4.3 A command without an answer

No message is ever carried out twice. But if no answer comes, or if the node was restarted, nobody knows whether the command was carried out (chapter 2, sections 2.5 and 2.12). Then whoever has given it wants to give it again.

**A wish is good for ten seconds.** A Head sends a command only within ten seconds after somebody has wanted it, no matter if that was a person or a rule, and no matter if it goes out for the first time or once more. If a person has to confirm it first, the confirmation is the wish. Later the world can be another one: if somebody has locked the door by hand in the meantime, it must not open because of a command from a minute ago.

When the ten seconds are over, the Head gives up the request (chapter 2, section 2.5), so that it is not repeated any more. It says that nothing has come of it, or that nobody knows, whichever is true (section 4.1). For a command this takes the place of the 15 seconds in chapter 2, section 1.5. If the Head misses a challenge because of that, the next request that is no command brings another one.

Within the ten seconds the Head may

- **write a property again,** because to do that twice is the same as to do it once;
- **invoke a repeatable action again;**
- **invoke any action again that the node has certainly not carried out:** because its tier is 2 or 3 and it had no proof in it (section 4.2), because the node has said `stale` or `unavailable`, or because the node has refused it with another code of class 4 and the Head has got another descriptor since.

**Any other action it must not invoke again by itself.** If the node may have carried it out, the Head says that the outcome is unknown, and also how the property is now that the action is about. Then a person decides.

Whoever makes a board should therefore offer a property or a repeatable action wherever that is possible. "On" can come twice, and "the other way round" cannot.

A node could also note a command in its storage before it begins, and tell the Head later what became of it. No node of Phase 0 or 1 needs that ([open question 36](../docs/open-questions.md#to-find-out)).

### 4.4 What the Head knows after a command

This is about commands that write a property, and about actions of which the descriptor says that they are about one.

**As soon as such a command has gone out, what the Head knows about the property is out of date.** It must not state that as the present state any more. It must not state the written values either, because the node can still be on the way there (section 4.1).

**When the command has ended, only the node can say how the property is,** whatever has come of the command. If the Head wants to follow the property, it asks at once: it begins another follow in the place of the old one (chapter 2, section 2.7), and does not wait as in section 1.3. Only these go before the question: the wish for a new session (chapter 2, section 3.9), a beginning, what people want, and what the Head has wanted for longer. But people must not be able to put it off for good (section 1.3). As long as the Head doubts that the node has a session with it, it only calls, as always. If it does not follow the property, or cannot, it need not ask before somebody wants to know. The answer is younger than the command, and so is every report of the new follow. That is so even if the Head has given up the command: once the node has accepted this request, it does not accept an older one any more (chapter 2, section 1.4).

**Until the Head has that answer, no report counts as the present state.** The node can have made it before the command, and it can arrive after that, because it was lost and went out again, or because somebody has held it up. The Head must not simply wait for a report either. If the command has changed nothing, the node has nothing to say, and the next report may come an hour later.

## 5. What is checked, and in which order

The first check that fails decides. The names are the reasons of chapter 0, section 2, and a node also sends their numbers.

### 5.1 A request that arrives at a node

| # | Check | Reason | Code |
|---|---|---|---|
| 1 | It has no critical option but Uri-Path. If it is about the descriptor, one Block2 may also be there | `bad-option` | 4.02 |
| 2 | Its path is `d`, or it has two segments of which the first has four bytes | `no-resource` | 4.04 |
| 3 | If it has two: the first one is the short hash of the node's descriptor | `other-descriptor` | 4.04 |
| 4 | The second one is the number of a capability that the node has | `no-capability` | 4.04 |
| 5 | The method can be used there: GET for the descriptor, for an event and for a property that can be read, PUT for one that can be written, and POST for an action | `method` | 4.05 |
| 6 | For the descriptor: the Block2 option can be read, and there is such a block | The names of chapter 2, section 2.8 | As stated there |
| 7 | For a command: its payload is an array in the strict form with at least one item, or there is none | `malformed` | 4.00 |
| 8 | There are as many values as the descriptor says | `count` | 4.00 |
| 9 | Each value, from the first to the last, has the type that the descriptor says | `type` | 4.00 |
| 10 | and is one that the descriptor allows | `out-of-range` | 4.00 |
| 11 | If its tier is 2 or 3: it proves that it is new (section 4.2) | `stale` | 4.01 |
| 12 | The node can do it now | `unavailable` | 5.03 |
| 13 | It worked | `failed` | 5.00 |

Checks 9 and 10 come in turn: first both for the first value, then both for the next one. The payload of a GET does not count (RFC 7252, section 5.5), and neither does the bit in a Block2 option that says that more follows (RFC 7959, section 2.2). Options that are not critical and that the node does not know do not count either (chapter 2, section 2.9).

A request for a new session does not go through these checks. Chapter 2, section 3.9, says what becomes of it.

**Every request gets an answer** ([chapter 0](00-conventions.md), section 2.1), and what is refused changes nothing, except with the reason `failed`.

### 5.2 A request that a Head wants to send

A Head checks a request by the descriptor that it has stored before it sends it: checks 4, 5, 8, 9 and 10 above, with the same names. Here check 5 also refuses to follow what the descriptor does not let anybody follow. So a request that is impossible never goes out, whoever has asked for it. A node checks everything again, because it need not trust the Head to have done so.

### 5.3 An answer that arrives at a Head

A Head must not rely on a node to keep to its own descriptor. It checks each answer and each report:

| # | Check | Refusal |
|---|---|---|
| 1 | It has no critical option. If it is about the descriptor, one Block2 may be there | `bad-option` |
| 2 | Its code is the one of section 2.1, or one of class 4 or 5 | `code` |
| 3 | Its payload is an array in the strict form with at least one item, or there is none | `malformed` |
| 4 | There are as many items as section 2 says | `count` |
| 5 | Each item, from the first to the last, has the right type. Each value may also be `null` | `type` |
| 6 | and is one that the descriptor allows. Neither the count nor the seconds are negative | `out-of-range` |

Checks 3 to 6 are for an answer with the code of section 2.1 about a capability. The descriptor has checks of its own (section 2.4, and chapter 4, section 4). Checks 5 and 6 come in turn, as above.

What a Head refuses it does not use, and it notes that this node has a fault. If it was about a property or an event, the Head does not know any more how that is, as if the node had stated `null`. If it was the answer to a command, the command may have been carried out.

With a code of class 4 or 5, the payload should be the number of a reason. If it is anything else, only the code counts. If a command is answered with 4.01 and an Echo option of 8 to 40 bytes, that is the answer of section 4.2, whatever its payload is. Nothing else needs a proof, so there it is a refusal like any other.

**Text and bytes from a node are for people and programs. They must not get to a model,** because a stolen node can write anything there ([ADR-0018](../docs/decisions/0018-capability-descriptors.md)). That goes for everything that a node sends, also for the path of its own requests. Whoever shows such a text to people leaves out the control characters, because a terminal obeys them.

## 6. What this does not give

- **Certainty after an answer that never comes.** Nobody knows then whether a command was carried out, unless it needed a proof and had none in it (section 4.2). One that needs no proof can even be carried out later, as long as no newer request has arrived. When a property is written, a refusal can leave that open, too (section 4.1).
- **Every event.** A follower learns how many there were, and when the last one was and what it had to say. If the node was started again, nobody learns of those that happened before that and were not reported.
- **The time of an event to the second,** if a report was on its way for long (section 3).
- **A press right after a restart of the node,** if the count happens to be the same as before, and the last message had arrived only a few seconds earlier (section 2.3). How many seconds that are depends on how long the messages are on their way.
- **A quick return after a long time without a link.** If the node had something to report in that time, it takes its session for lost, and the pace of chapter 2, section 3.9, says when it makes a new one. After an hour that can take some minutes more. And if a request of the Head was open when the link went down, the Head can wait for its answer for up to a minute and a half. Unless it gives that request up (section 1.3), it sends nothing else to this node until then.
- **Equal clocks.** If the clock of a node is slower than that of its Head, the last event can count as new once more after a night without a link. Nobody acts on it, because it is older than ten seconds.
- **True values.** A node can state anything within the limits of its descriptor.
- **A limit for commands.** How often somebody may give one is up to the gate.
- **Protection from the Head.** Whoever has a session as a Head can use every capability. Chapter 6 will add that only the home Head can.

## 7. Test vectors

- [vectors/03-node.txt](vectors/03-node.txt): stories about a node: what it is asked, what its board does then, what it answers, and when it reports something.
- [vectors/03-head.txt](vectors/03-head.txt): what a Head sends for a request, what it makes of the answer, what is new about an event, and what is different in another descriptor (chapter 4, section 5). Only a Head does that, so only the Rust side reads this file.
