# ADR-0046: A Head keeps its records in small files, and replaces each as a whole

**Status:** Accepted (small files), Proposed (which ones, and how they are written) · **Date:** 2026-12-27 · **Decided by:** the owner, in the question dialog of 27 December 2026; the rest is proposed by the assistant and awaits the owner's review

The specification says at many places what has to be stored before anybody relies on it. This record says where a Head stores it.

## Context

- **Each of these rules is about a single record:** either all of it is new after a loss of power, or all of it is old ([chapter 1](../../spec/01-credentials.md), section 5.1; [chapter 2](../../spec/02-session.md), section 3.6; [chapter 4](../../spec/04-descriptor.md), section 5).
- **There are few records, and they are short.** A node has two of some hundred bytes each. Nobody searches in them.

## Decision

1. **There is one file for each thing that changes as a whole.** All of them lie in the folder of the realm.

   | File | What is in it | When it is written |
   |---|---|---|
   | `owner/realm` | The root key, and the Heads for which it has signed | Before a credential goes out |
   | `head/identity` | The two private keys of the Head | Before anybody sees the public ones |
   | `head/realm` | The root, and the credential of the Head | When the Head joins the realm |
   | `head/withdrawn` | The IDs of the withdrawn nodes | Before the Head joins the realm, when nobody is in it yet, and before anybody hears that a node is withdrawn |
   | `head/nodes/ID` | One node: its name, tags, credential and approved descriptor, whether it is set aside, and the descriptor that waits | Before its credential goes out, and when one of these changes |
   | `head/keys/ID` | The keys that this node shares with the Head, and where it was last | When the node is admitted, after each handshake, and when its address changes |
   | `head/log` | One line for people for whatever happens | At once, but nothing relies on it |

2. **An approval is one write.** The new descriptor, the end of the waiting, and later whatever belongs to single capabilities stand in the same file.
3. **The shared keys stand apart from the registry,** because the registry will go to other Heads one day, and these keys never do (chapter 1, section 6).
4. **A file is replaced in four steps:** write a new one next to it, wait until that is on the disk, let it take the name of the old one, and wait until that is on the disk, too. After a loss of power there is always one that is whole. On the development machine this takes 7 ms.
5. **If one of the first three steps fails, nothing has changed,** and the Head goes on without it. If the last one fails, nobody knows what will be there after a loss of power. Then `nonad` ends. A new start reads what is there.
6. **After every start the Head writes once more what must never go back:** who it is, its credential, and who is withdrawn. It could have read them from a cache.
7. **Only this user can open the folders and the files,** and one program at a time can use a folder. If others can open it, the program does not start. Neither do `nona` and `nonad` if others can change the folder of the realm, in which theirs lie. The programs go by the mode of a folder, and by nothing else. They do not notice if it belongs to another user, and neither if a folder on macOS has a list of rights beside its mode (`ls -le` shows it). One that somebody has shared can have such a list, and what is made inside can take it over. **So a realm belongs in a folder of your own that is not shared,** as in [the guide](../demo.md).
8. **What cannot be read is damaged, and the Head does not go on as if it were not there.** It does not start then, and neither if it belongs to a realm and the set of withdrawn nodes is gone. If only its credential is damaged, the owner erases `head/realm`, and `nona init` brings it back. `nonad` says what to do. If the damaged file is about a single node, the Head starts, and `nona nodes` says so: the node is left out, or the Head has no keys for it. The owner can still withdraw it, also by its ID.
9. **The simulated node keeps its records in the same way,** in C. If a write fails, it goes on without it and tries again later, as the program around the core does on every board.

## Alternatives considered

| Option | Why not |
|---|---|
| `redb`, a database in Rust | One package. It can change several records together, and nothing needs that. The records would be hard to look at |
| SQLite | A large library in C, in the program that has the keys |
| One file for everything | Every report of a new address would write all keys again |

## Consequences

- **Two files never change together.** Whatever has to do so must stand in one file.
- **The keys lie in the files as they are.** Whoever gets the disk or a backup has them. So a backup of `head/` is as secret as the Head, and one of `owner/` as the whole realm.
- **An erased key can still lie somewhere on the disk** ([open question 43](../open-questions.md#to-find-out)).
- **The files have no checksum.** A wrong bit in the set of withdrawn nodes would not be noticed. Such a node still gets no session, because the Head has erased its keys.
- **One node cannot fill the disk or wear it out.** In a minute it can bring about some fifty lines in the log, and 5 handshakes whose result is stored. An honest node seldom needs more. If there are more lines, the log says that they are left out.
- **The log has at most 10 MB,** and so has the one before it, `head/log.old`. What is older is gone. Otherwise a node with a fault could fill the disk, and then the Head could not store a withdrawal any more. A log that nobody can shorten comes with replication.

## Revisit when

Two Heads replicate their registry and a signed log, in Phase 6. Or a home has hundreds of nodes.

Evidence: measured on 27 December 2026 with 600 bytes: half of the writes took less than 7.1 ms, the longest one 9 ms; `redb` 5.0.1, `rusqlite` 0.44.0; the manual page `fcntl(2)` of macOS on `F_FULLFSYNC`.
