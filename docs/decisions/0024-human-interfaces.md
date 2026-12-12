# ADR-0024: A command-line tool first, then a web app served by a Head

**Status:** Accepted (the order) · Proposed (the mechanics) · **Date:** 2026-12-12 · **Decided by:** the owner, in the design questions; mechanics proposed by the assistant

## Context

People have to operate the system, and the gate needs people to be identifiable: a confirmation must come from an authenticated person on a separate channel ([ADR-0007](0007-ai-proposes-gate-decides.md)). The owner was asked which interface comes first after the command-line tool and chose a web app served by a Head. This carries over the earlier design's choice of a web app before any native app.

The earlier research on apps still applies. An installable web app works on iPhone and Android without an app store. Distributing a native iOS app outside the store needs a paid developer account or frequent re-signing.

## Decision

- **`nona`, the command-line tool, is the first interface.** It creates a realm, admits nodes, reads and invokes capabilities, edits policy and shows the log. It remains the administrator's tool.
- **A web app served by a Head comes next**, in Phase 4. It can be installed on a phone's home screen. Its controls are generated from descriptors ([ADR-0018](0018-capability-descriptors.md)). It shows the log and the confirmations that are waiting.
- **Every person's device is a Client with its own credential** ([ADR-0017](0017-credentials-and-revocation.md)). The app acts as that person, and confirmations are delivered to it and answered from it.
- **The Head serves the app.** No app store, no account and no outside service is involved.
- **Native apps, wall panels and voice come later.**

## Alternatives considered

| Option | Why not |
|---|---|
| Native phone apps first | Two code bases and the stores' accounts and rules, before the protocol works |
| An existing dashboard, such as Home Assistant's | It has its own notion of users, outside the perimeter's credentials |
| Control through a messenger bot | A third-party service would sit in the control path |
| The command-line tool only | Other members of a household need something they can use |

## Consequences

- A browser cannot speak CoAP over UDP, so the app reaches its Head over HTTPS. How the browser holds a Client's key, and how a Head serves a certificate for a local name without warnings, are not designed yet ([open questions](../open-questions.md), item 21).
- Delivering a confirmation prompt to a phone that is not looking at the app, without a third party's push service, is a known difficulty.
- What the app shows is generated, so a new kind of node needs no change to it.

## Revisit when

Phase 4 shows that a browser cannot hold a Client credential safely enough, or that confirmations cannot reach a phone reliably.

Evidence: [app and remote access notes](../../research_notes/Local%20smart%20home%20stack%20options/app_remote_security.md), sections 1 to 4.
