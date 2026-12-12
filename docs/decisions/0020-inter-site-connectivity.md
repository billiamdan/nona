# ADR-0020: Only Heads join sites, over three carriers the owner controls

**Status:** Accepted (the three carriers, and no third-party relay) · Proposed (the mechanics) · **Date:** 2026-12-12 · **Decided by:** the owner, in the design questions; mechanics proposed by the assistant

## Context

The perimeter is not limited to one local network. Two Heads behind home routers have to find and reach each other. Behind address translation that takes a machine both can reach, unless one site has usable IPv6 or can forward a port. Every overlay network examined needs such a machine somewhere.

The owner was asked how sites may find each other and chose three ways: a forwarded port or public IPv6, a relay on a server the owner rents, and Tor onion services. The owner did not choose relays run by a third party.

Two findings shape the mechanics. VPN clients for microcontrollers are alpha or community code, so an Extension should never be an endpoint between sites. And the common pattern of a WireGuard tunnel to a rented server ends the tunnel on that server, which then reads everything; only an inner end-to-end layer makes a relay acceptable.

## Decision

- **Only Heads and Clients cross between sites.** An Extension never joins a carrier.
- **A carrier is an untrusted path.** Two Heads run the same authenticated session over it, with their realm credentials ([ADR-0014](0014-protocol-strategy.md)). Whatever sits in the middle forwards ciphertext.
- **Three carriers behind one interface:**

| Carrier | What it needs | Notes |
|---|---|---|
| Direct | A forwarded port or public IPv6 at one of the two sites | No third machine. An address that changes needs a name the owner controls |
| The owner's relay | A small rented server | Both Heads dial out to it. Candidate: iroh, which dials by key, tries a direct path first and falls back to a relay that can be self-hosted (version 1.7.0 on crates.io on 12 December 2026) |
| Onion service | Tor at each Head | No public address and no rented server. Slower, and it needs the Tor network to be reachable from both sites |

- **No relay run by a third party** is used, the public relays of any project included.
- **A Head publishes its carrier addresses** in its realm's registry, and to another realm when a grant is exchanged.
- **Every site works with every carrier down.** A carrier adds reach and is never needed to operate ([ADR-0011](0011-egress-through-a-head.md)).
- **Proposed order:** direct, then the relay, then the onion service. Spike S4 tests all three behind real home routers.

## Alternatives considered

| Option | Why not |
|---|---|
| Tailscale's hosted service | A company's coordination server and login become a dependency |
| Headscale | Serves one network with one owner; it has no notion of two households |
| Nebula | A sound IP overlay whose relays cannot read traffic. It joins networks, not Heads. The fallback if iroh disappoints |
| NetBird, ZeroTier | Server components under AGPLv3 and a commercial licence |
| A WireGuard tunnel to a rented server, alone | The server would read the traffic |
| Free public relays | The owner declined: a third party would be in the path and would see who talks to whom |

## Consequences

- A perimeter of two sites needs at least one of: a public address at a site, a rented server with its recurring fee, or Tor.
- A relay learns which Heads talk, when and how much, though not what.
- iroh is the youngest of the candidates, and Tor was outside the research. Both are for S4 to judge.
- Whether one session profile is good enough for replication and files between Heads is also S4's question.

## Revisit when

Spike S4 shows that a carrier fails behind common home routers, or that the session is too slow for replication between Heads.

Evidence: [report](../../reports/Secure%20perimeter%20protocol%20and%20stack%20options.md), section "Only Heads join sites, and one machine must be publicly reachable"; [perimeter and transport notes](../../research_notes/Secure%20perimeter%20protocol%20and%20stack%20options/perimeter_security_and_transport.md), section 3; [remote access notes](../../research_notes/Local%20smart%20home%20stack%20options/app_remote_security.md), section 5.
