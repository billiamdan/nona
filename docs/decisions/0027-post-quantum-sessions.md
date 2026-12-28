# ADR-0027: Sessions start from a pre-shared key, and a hybrid post-quantum exchange joins in the same method

**Status:** Accepted · Superseded by [ADR-0037](0037-how-nona-uses-credentials.md) (the introduction by the home Head) · **Date:** 2026-12-22, accepted 2026-12-23 · **Decided by:** the owner, on a proposal by the assistant after the owner named post-quantum protection a likely requirement

> **Note, 26 December 2026.** The owner decided on this day that a home Head does not introduce its node to another Head. Of the two ways below only the full handshake with credentials remains ([ADR-0037](0037-how-nona-uses-credentials.md), point 15). The reason is the weak moment of an introduction (see the consequences), which can last long. By [ADR-0005](0005-home-head-and-leases.md) the two make no handshake before a takeover, so nothing replaces their first key until then. If the Head that has introduced them turns or is stolen before that, it can sit between the two, even after it was withdrawn. A handshake right after the introduction would make the moment short. But it does not help if that Head has turned already.
>
> **Note, 27 December 2026.** Spike S1 is done. It has kept the provisional limits below, if the code is counted on top of Wi-Fi and the memory without the stack. [ADR-0043](0043-limits-of-the-session-profiles.md) has the answers to the three questions and proposes limits that say what they count.

> **Note, 27 December 2026.** The owner decided to build `nona-1` at the beginning of Phase 2 and not in Phase 3, before the first realm that is to last ([ADR-0049](0049-nothing-rests-on-an-elliptic-curve-alone.md)). That record also proposes `nona-1` for every handshake on ESP-NOW, and the cable for the first handshake of a node on a slow link.

This replaces the profile `nona-0` and the thresholds of spike S1 in [ADR-0014](0014-protocol-strategy.md). The strategy of that record stays.

## Context

ADR-0014 proposed EDHOC method 3, where both sides hold static Diffie-Hellman keys, and recorded post-quantum protection as a gap. The [notes of 22 December](../../research_notes/Own%20protocol%20libraries%20and%20post-quantum/post_quantum.md) show:

- **Method 3 is a dead end.** The draft that brings ML-KEM to EDHOC excludes every method that authenticates with Diffie-Hellman.
- **The pre-shared-key method is not.** Recorded traffic and authentication withstand a quantum computer as long as the shared key stays secret, and its handshake is the smallest of all: 92 bytes. Its draft is finished in the working group.
- **A full post-quantum handshake takes 1.6 to 9 KB.** That is a few packets on Wi-Fi and minutes of waiting on LoRa. The cost is air time, not computing time.
- **Guidelines differ, and one choice fits both.** NIST recommends ML-KEM-768 by default. Germany's BSI recommends it only together with a classical exchange.
- Message protection with OSCORE is symmetric and needs no change.

No code exists yet, so changing the profile costs nothing today.

## Decision

- **Method 3 is dropped** before anything is built on it.
- **The everyday handshake is EDHOC with a pre-shared key (method 4).** Each pair of node and Head has its own key of 256 random bits, created in the onboarding ceremony over the cable ([ADR-0021](0021-onboarding.md)). This is not a shared network key: a key opens one pair and nothing else ([ADR-0008](0008-threats-in-scope.md)).
- **Credentials stay** ([ADR-0017](0017-credentials-and-revocation.md)). They say who a node is and what it may do. The shared key only takes the place of the key pair in the everyday handshake.
- **Two profiles share that method, its messages and its code:**

| Profile | Key exchange beside the shared key | Handshake | From |
|---|---|---|---|
| `nona-0` | P-256 (cipher suite 2) | 92 bytes | Phase 0 |
| `nona-1` | P-256 and ML-KEM-768 together | about 2.4 KB | Phase 3, with fragmentation |

- **`nona-1` uses a cipher suite number from the private range** until the working group registers a hybrid suite. It combines published algorithms only, and it keeps SHA-256, because a shared key may be used only with suites that have the same hash.
- **Which profile runs where:** `nona-1` on Wi-Fi, on cables and between Heads. On ESP-NOW and LoRa, `nona-0` for each reconnection and `nona-1` now and then, at a pace the link can afford. The rule is a setting made at onboarding, not something the two sides negotiate, so nobody on the path can talk a node down to the weaker profile.
- **After every handshake the shared key is replaced and the old one erased,** the first one included. Both sides keep the previous key only until the new one is confirmed, so that a power cut cannot lock a node out.
- **Nothing crosses between sites under a purely classical key exchange,** from the first release that joins two sites (Phase 7). Traffic on the internet is the easiest to record today and break later.
- **A node meets another Head in one of two ways.** Its home Head introduces them over an existing session, as soon as a Head joins the realm. Or the two run a full handshake with realm credentials ([ADR-0017](0017-credentials-and-revocation.md)). For the second way, authentication with ML-KEM keys is preferred (3.2 to 4.6 KB) and signatures are the alternative (6.4 to 8.9 KB). The choice is made before Phase 6, when the drafts are further along.
- **Nothing above the session sees the method, the suite or a key's length.**

**Spike S1 now asks three things:**

1. On the StickS3: how long do P-256 and ML-KEM-768 take, and how much memory do they need at the peak?
2. Do lakers and libedhoc, the test partners of [ADR-0026](0026-own-protocol-libraries.md), complete the pre-shared-key handshake with each other? On paper they do: from the same example values both expect the same bytes. A live run is still missing.
3. Does the session layer fit? Provisional limits: 100 KB of code without ML-DSA; 16 KB of RAM in normal running; 24 KB more during a `nona-1` handshake; under one second of computing for either profile.

**The fallback stays Noise.** Its post-quantum variant has a published security proof, and the thin layer above the session does not depend on EDHOC.

## Alternatives considered

| Option | Why not |
|---|---|
| Build method 3 now and change later | The handshake and everything that provisions it would be thrown away |
| Wait until the standards are finished | The everyday method is nearly finished, and the design has to choose a shape now |
| ML-KEM-512, as the draft's small suites use | Saves about 0.8 KB. It is not NIST's default, not on BSI's list, and has no hybrid suite |
| ML-KEM alone, without P-256 | Simpler. If the younger mathematics or its code fails, nothing is left. Adding P-256 costs 130 bytes |
| Signatures or ML-KEM authentication for every handshake | 35 to 97 times the bytes on every reconnection |
| TLS 1.3 or DTLS 1.3 with its hybrid exchange | Ready today, and still a candidate between Heads and for browsers. Too heavy for the radio links, and it ends at each hop |
| A pre-shared key only, for good | A node could not judge a Head it was never introduced to |

## Consequences

- The first handshake Nona builds is also the simplest: no signature, no certificate, four short messages.
- **The Head stores a secret for every node.** A stolen Head exposes them, as it already exposes control of those nodes. A stolen node exposes only its own pair.
- **With `nona-0` alone, one loss remains:** whoever records the traffic, steals the current shared key and later has a quantum computer can read the sessions made from that key. Replacing the key limits this to the newest ones. That is our reading of the draft and goes on the list for the outside review.
- **An introduction has a weak moment:** the Head that introduces two others knows their first shared key until their first handshake replaces it.
- `nona-1` is our combination until a standard suite exists, so nobody else can speak it. Changing the number later is a version step in the specification.
- No proof covers EDHOC with ML-KEM yet. With the shared key and P-256 underneath, a flaw there would leave `nona-1` no weaker than `nona-0`, provided the three are combined as the drafts say.
- Large first messages could be used to fill a Head's memory. The link contract must limit unfinished handshakes. Nodes are safer by design: they start handshakes and never accept one unasked.

## Revisit when

The working group registers a hybrid or ML-KEM-768 suite; the draft on ML-KEM authentication gains a proof or becomes an RFC; or spike S1 exceeds a limit.

Evidence: [post-quantum notes](../../research_notes/Own%20protocol%20libraries%20and%20post-quantum/post_quantum.md), with the size calculation beside them.
