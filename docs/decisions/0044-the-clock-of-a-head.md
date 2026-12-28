# ADR-0044: The clock of a Head is a small crate of our own, with the only `unsafe` code

**Status:** Accepted (a small crate of our own), Proposed (which clock on which system) · **Date:** 2026-12-27 · **Decided by:** the owner, in the question dialog of 27 December 2026; the rest is proposed by the assistant and awaits the owner's review

A command is good for ten seconds, and nobody acts on an event that is older. [Chapter 3](../../spec/03-node-interface.md), section 2.3, asks for a clock that nobody sets and that goes on while the computer sleeps. This record says which one that is. It answers the open question 63.

## Context

- **Rust's own library has no such clock.** `Instant` stands still while the computer sleeps, on macOS and on Linux. On the development machine, a Mac, it was 1.57 hours behind after a day and a half. A command from before the sleep would have counted as new after it. `SystemTime` is the time of day, and people and programs set that.
- **The systems have one.** On Linux it is `CLOCK_BOOTTIME`, on macOS `CLOCK_MONOTONIC_RAW`. On macOS `CLOCK_MONOTONIC` goes on during the sleep as well, but it follows corrections of the time of day. The two were ten seconds apart after the same day and a half.
- **To read it takes a call of the C library, and that is `unsafe` in Rust.** So far every crate forbids that ([ADR-0025](0025-repository-layout.md)).

## Decision

1. **The crate `nona-clock` has one function, `now()`.** It gives the milliseconds since some moment before the program began. `nonad` takes every wait and every age from it, and `nona` says by it when somebody has given a command.
2. **It has the only `unsafe` block of the workspace,** and that is the one call. Every other crate goes on forbidding it, and a test looks at each of them for that.
3. **The call goes to the package `libc`** (MIT or Apache-2.0). It was in `Cargo.lock` already, because the ciphers need it.
4. **On a system that nobody has looked at, the crate does not compile.**
5. **The simulated node takes the same clocks,** in `firmware/ports/posix`.
6. **The time of day is only for people,** in the log. A Head will also need it for the end of a Client's credential ([chapter 1](../../spec/01-credentials.md), section 4.2), and there are no Clients yet.

## Alternatives considered

| Option | Why not |
|---|---|
| The package `rustix` | It brings at least four more packages. On macOS it only offers `CLOCK_MONOTONIC`, which follows the time of day |
| `Instant` | Wrong after every sleep, on every system |
| `Instant`, and the time of day next to it to notice a sleep | Somebody who sets the time looks the same as a sleep. Two clocks that disagree need rules of their own |
| Never sleep | A Head should not, and the first one is a laptop |

## Consequences

- **No test can show that the clock goes on during a sleep,** because no test can let the computer sleep. The manual pages of the systems say so, and it was measured once on the development machine.
- A new system needs somebody who looks up its clocks.

## Revisit when

Rust's library offers such a clock, or another place needs `unsafe` code.

Evidence: the manual pages `clock_gettime(3)` of macOS and `clock_gettime(2)` of Linux; the documentation of `std::time::Instant`; `rustix` 1.1.6; measured on 27 December 2026.
