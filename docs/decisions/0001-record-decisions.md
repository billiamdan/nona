# ADR-0001: Record every decision as a short Markdown record

**Status:** Accepted · **Date:** 2026-12-12 · **Decided by:** the owner; a practice carried over from the earlier design

## Context

One developer works on Nona with an AI assistant. Decisions are made in conversation, and a conversation is lost when its session ends. The project has already been restarted once. The restart could be done cleanly because the earlier design had a record for each decision: every old choice could be looked up and either carried over, replaced or dropped ([ADR-0002](0002-restart-as-a-perimeter-project.md)).

## Decision

- Every choice that shapes the protocol, the stack, the hardware or the way of working gets a record in `docs/decisions/`, with the next free number and a row in the [index](README.md).
- A record states the context, the decision, the alternatives that were considered, the consequences, the condition that should reopen it, and its evidence.
- A record is **Accepted** when the owner decided it and **Proposed** when it is a recommendation awaiting the owner's review. A record can be both, part by part.
- A decision is changed by a new record that supersedes the old one. The old record keeps its text and gets the status "Superseded by ADR-NNNN".

## Alternatives considered

| Option | Why not |
|---|---|
| Keep decisions in the conversation history | It is not part of the repository and is not read by the next session |
| One design document that is edited in place | It shows what was decided and loses why, and what else was considered |
| An issue tracker | It lives outside the repository and needs a service to read |

## Consequences

- A few minutes of writing per decision.
- A person or an assistant who joins later can read why the design is what it is, and what was rejected.
- The index is the entry point to the design.

## Revisit when

Records stop being read, or writing them becomes ceremony that delays decisions instead of capturing them.
