# ADR-0023: Updates use the platform's two slots and are confirmed only after the session returns

**Status:** Proposed · **Date:** 2026-12-12 · **Decided by:** proposed by the assistant from the research; awaits the owner's review

> **Note, 23 December 2026.** [ADR-0028](0028-two-signatures-on-long-lived-records.md) amends the signature format of this record.

## Context

Nodes will be updated often during development and must never be left dead or outside the perimeter by a bad image. ESP-IDF already provides the mechanics: two application slots, rollback unless the new image confirms itself, and optional protection against downgrades in the chip's fuses. The IETF's manifest format for updates, SUIT, is still an Internet-Draft.

## Decision

- **The platform's own mechanism installs the image.** On ESP-IDF that is the two-slot update with rollback. Nona does not write a bootloader.
- **The image and a manifest arrive over the session** from the home Head, by CoAP's block-wise transfer. An Extension fetches nothing from anywhere else.
- **The manifest is a signed record** in the same format as other signed records ([ADR-0017](0017-credentials-and-revocation.md)). It names the image's hash, its version, the board it is for and the lowest version it may replace. The node verifies the signature against a key it received at onboarding, and refuses a manifest for another board or with an older version.
- **A new image confirms itself only after the node has re-established its session with its home Head.** An update that breaks the perimeter therefore undoes itself at the next restart.
- **Downgrade protection in fuses belongs to the hardened profile only** ([ADR-0022](0022-node-key-protection.md)).
- **The SUIT manifest replaces ours once it is published as an RFC**, if it fits.
- **An update changes the firmware hash in the descriptor.** If capabilities changed as well, the owner approves the new descriptor ([ADR-0018](0018-capability-descriptors.md)).

## Alternatives considered

| Option | Why not |
|---|---|
| Updates over the cable only | Unworkable once a node is mounted somewhere |
| Let the node download from a URL | The node would talk to something other than its Head, which the design forbids |
| Adopt the SUIT draft now | It is still changing; a small manifest of our own is enough until it settles |
| MCUboot everywhere | It is Zephyr's natural bootloader and was not researched. It is a question for the Zephyr port |

## Consequences

- A node needs free flash for a second slot, which halves the room for the application.
- An image cannot realistically travel over LoRa. A node whose only link is that narrow needs a cable or another link to be updated.
- Who holds the key that signs manifests (a Head, or the developer's machine with a credential for that purpose) is to be settled in Phase 2.

## Revisit when

The SUIT manifest becomes an RFC, or the Zephyr port brings a different bootloader.

Evidence: [report](../../reports/Secure%20perimeter%20protocol%20and%20stack%20options.md), section "A signed rule table comes first, and sandboxed programs wait for larger chips"; [perimeter and transport notes](../../research_notes/Secure%20perimeter%20protocol%20and%20stack%20options/perimeter_security_and_transport.md), section 7; [Extension node notes](../../research_notes/Secure%20perimeter%20protocol%20and%20stack%20options/extension_node_messaging_and_firmware.md), section 7.
