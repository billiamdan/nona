# ADR-0002: Restart as a perimeter project; what was kept and what was removed

**Status:** Accepted · **Date:** 2026-12-12 · **Decided by:** the owner, in the restart request and the design questions of that day

## Context

Until 25 November 2026 Nona was a design for one rented apartment: a Python hub on an MQTT bus, ESPHome nodes, Zigbee2MQTT, and local models on a laptop. It was documentation only; no code existed. On 12 December 2026 the owner removed the remote repository and asked to start from scratch with a wider aim: software for assembling secure, lean and extendable smart environments, with Head and Extension nodes inside a secure perimeter that can span several networks and households ([project brief](../project-brief.md)).

The owner asked that the earlier local work be reviewed and that everything redundant be removed. The remote repository had been created again, empty apart from one commit. The owner chose to start the history again and keep a backup of the old one.

## Decision

- The project restarts with the scope in the [project brief](../project-brief.md). Decision records are numbered from 0001 again.
- The old history (two commits, 39 files) is kept by the owner as a git bundle outside this repository, `nona-old-history.bundle`. Anything removed can be restored from it.
- The local repository continues from the new remote's first commit.

### What became of the old decision records

| Old record | Subject | Now |
|---|---|---|
| 0000 | Record every decision | Carried over as [ADR-0001](0001-record-decisions.md) |
| 0001 | Local only: no cloud, no subscription, no account | Restated: nothing may need an outside service to operate, and a site stands alone. Egress under policy is now allowed ([ADR-0011](0011-egress-through-a-head.md)) |
| 0002 | Own hub, reused edge | Replaced. The Head core and the Extension firmware are both ours; bought devices enter through bridges ([ADR-0012](0012-interoperability-order.md), [ADR-0016](0016-firmware-foundation.md)) |
| 0003 | The laptop as host, tiered compute | Dropped. The first always-on Head is an [open question](../open-questions.md) |
| 0004 | Mains safety: certified parts only | Kept as a constraint of the owner's site in the [project brief](../project-brief.md). It is not a software decision |
| 0005 | Reversible installation | Kept in the same place |
| 0006 | Voice in English and Russian | An [open question](../open-questions.md); voice is later |
| 0007 | Voice input in four stages | Dropped; voice is later ([ADR-0010](0010-control-and-files-first.md)) |
| 0008 | Cameras later | Carried into [ADR-0010](0010-control-and-files-first.md) |
| 0009 | A Python hub | Replaced by [ADR-0015](0015-rust-head-c-firmware.md) |
| 0010 | A web app first | Carried into [ADR-0024](0024-human-interfaces.md), after a command-line tool |
| 0011 | Phased purchasing, first round within €100 | The practice stays in the [roadmap](../roadmap.md): nothing is bought ahead of its phase. The budget figure was not restated |
| 0012 | MQTT as the control bus | Replaced by [ADR-0014](0014-protocol-strategy.md). MQTT may still appear inside a bridge |
| 0013 | Self-describing devices | Carried into [ADR-0018](0018-capability-descriptors.md) |
| 0014 | ESPHome first for firmware | Replaced by [ADR-0016](0016-firmware-foundation.md) |
| 0015 | Radio strategy | Replaced by [ADR-0009](0009-links.md) and [ADR-0012](0012-interoperability-order.md) |
| 0016 | Deterministic core | Carried into [ADR-0007](0007-ai-proposes-gate-decides.md) |
| 0017 | Declarative rules, virtual sensors | Rules on the node are [ADR-0006](0006-extension-autonomy.md). Rules on the Head and perception are not designed yet |
| 0018 | Model runtime and tiers | Not carried over. Models are replaceable services beside the Head; the choice is made in Phase 5 |
| 0019 | A few narrow agents | Not carried over; Phase 5 |
| 0020 | Voice pipeline and speech stack | Not carried over; voice is later |
| 0021 | Network and security baseline | Replaced by [ADR-0008](0008-threats-in-scope.md), [ADR-0014](0014-protocol-strategy.md), [ADR-0017](0017-credentials-and-revocation.md) and [ADR-0020](0020-inter-site-connectivity.md) |
| 0022 | Repository layout and deployment | Replaced by [ADR-0025](0025-repository-layout.md) |
| 0023 | Safety policy for actions a model starts | Carried into [ADR-0007](0007-ai-proposes-gate-decides.md) and [ADR-0011](0011-egress-through-a-head.md) |

### What became of the old files

| Files | Now |
|---|---|
| The old brief, architecture, roadmap, shopping list, open questions and 24 decision records | Removed. All described the single-apartment design |
| The November report, "Local smart home stack options" | Removed. Its recommendations no longer apply |
| The November note on actuators and a shopping list | Removed. Nothing in the new design cites it |
| Five November notes: platforms, radios and controllers, local models, speech, remote access | Kept as background evidence, because the December research cites them ([research notes](../../research_notes/README.md)) |
| `README.md`, `CLAUDE.md` | Rewritten |

## Alternatives considered

| Option | Why not |
|---|---|
| Evolve the old design in place | Its centre (one hub, one bus, one network) is what the new aim replaces. Most records would have been superseded one by one |
| Keep the old history under the new work | The remote had been created again from nothing, and the owner chose a clean start with a backup |
| Remove the November notes as well | The December notes and report cite five of them for facts about hardware, models and speech |

## Consequences

- Readers see one design, not two.
- Facts in the kept November notes may describe parts that are no longer planned. The [research notes index](../../research_notes/README.md) says how to read them.
- The repository on GitHub was created with the SHA-256 object format, and the local repository matches it ([ADR-0025](0025-repository-layout.md)).

## Revisit when

Not expected. If a removed document is needed, restore it from the bundle.
