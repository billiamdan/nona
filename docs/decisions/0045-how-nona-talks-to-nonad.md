# ADR-0045: `nona` talks to `nonad` over a socket file that only the owner can open

**Status:** Accepted (a socket file), Proposed (the messages) · **Date:** 2026-12-27 · **Decided by:** the owner, in the question dialog of 27 December 2026; the rest is proposed by the assistant and awaits the owner's review

`nona` is the tool of the owner and has the root key. `nonad` is the Head and knows the nodes. In Phase 0 both run on one computer. This record says how they talk.

## Context

- **No other user of the computer may give commands,** and neither may a page in a browser on it.
- **People on other devices come in Phase 4,** as Clients with a credential and a session of their own ([ADR-0024](0024-human-interfaces.md)). None of that exists yet.

## Decision

1. **It is a Unix socket, the file `socket` in the folder of the Head.** Only the user to whom the folder belongs can open that. Whoever can open the socket counts as the owner. That user could read the keys in the folder as well.
2. **There is one connection for each thing that the owner wants.** `nona` says it, and `nonad` answers once or several times until everything is said. If `nona` is gone before that, `nonad` notices it within a second. What was wanted and has not gone out yet does not go out any more. At most 100 connections are open at the same time, because each needs a file, and the Head needs files for its records.
3. **The messages are in the strict CBOR of [chapter 0](../../spec/00-conventions.md),** with their size in front. They are no part of the specification: both programs come from one build, and a number in each question notices if they do not.
4. **The words for people come from `nona`.** `nonad` answers with numbers. Only its log has sentences, and what it says about a file that it cannot use. `nona` leaves out everything that a terminal would obey (chapter 3, section 5.3).
5. **A command says when it was given,** by the clock that both programs have ([ADR-0044](0044-the-clock-of-a-head.md)). Its ten seconds begin then, and not when the Head gets to it.
6. **Whatever somebody wants from a node passes the gate of `nonad`** ([ADR-0007](0007-ai-proposes-gate-decides.md)), also if it is the owner. `nona` only says earlier what the descriptor rules out anyway. To admit, approve and withdraw a node is up to the owner alone, and whoever can open the socket is the owner.
7. **Neither program opens the files of the other one.** The root key never goes over the socket. The key that a new node shares with the Head does so once, when the node is admitted ([ADR-0047](0047-the-simulated-node-joins-through-a-pipe.md)).

## Alternatives considered

| Option | Why not |
|---|---|
| `nona` is a Client and has a session with the Head | That is how people will come in. Now it would need credentials for Clients, and a chapter for everything that the owner can want. On one computer it protects from nobody who could not read the files |
| HTTP on a port of this computer | Every user and every page in a browser can reach a port. So it needs a password, and a package |
| `nona` works with the files of the Head by itself | Then two programs write the same files. And every command needs the session, which lives in `nonad` |

## Consequences

- **Whoever gets into the account of the owner is the owner,** and that goes for every program that runs there ([threat model](../threat-model.md#outside-the-scope-for-now)).
- **The path of the socket must not be long:** 103 bytes on macOS and 107 on Linux. `nonad` says so if it is.
- The first two programs do not run on Windows this way.

## Revisit when

Somebody wants to give commands from another device. Then the way of the Clients is built, and `nona` can take it, too.

Evidence: the manual page `unix(4)` of macOS and `unix(7)` of Linux; the limit was measured.
