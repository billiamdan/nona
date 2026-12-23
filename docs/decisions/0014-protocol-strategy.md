# ADR-0014: IETF building blocks with a thin Nona layer

**Status:** Accepted (the strategy) · Superseded by [ADR-0026](0026-own-protocol-libraries.md) (the libraries) and [ADR-0027](0027-post-quantum-sessions.md) (the profile, the test and its thresholds) · **Date:** 2026-12-12 · **Decided by:** the owner, in the design questions; profile proposed by the assistant

> **Note, 23 December 2026.** [ADR-0026](0026-own-protocol-libraries.md) and [ADR-0027](0027-post-quantum-sessions.md) replace this record's libraries, its profile `nona-0` and the limits of spike S1. The strategy stays. Two statements below turned out to be incomplete: lakers' unreleased main branch does more than static-key authentication, and a working-group draft with post-quantum suites exists. See the [library audit](../../research_notes/Own%20protocol%20libraries%20and%20post-quantum/library_audit.md) and the [post-quantum notes](../../research_notes/Own%20protocol%20libraries%20and%20post-quantum/post_quantum.md).

## Context

The research found two handshake families that fit a session which must cross links that are not IP: Noise, and the IETF's stack for constrained devices (EDHOC for the handshake, OSCORE for message protection, CoAP for the messages). The [report](../../reports/Secure%20perimeter%20protocol%20and%20stack%20options.md) was written before the owner answered this question. It recommended Noise first with EDHOC as a later second suite, because Noise is already measured in production firmware on ESP32 and the research had not verified the CoAP family in detail.

The owner chose the IETF building blocks with a thin Nona layer on top. The case for that choice:

- **It is a public standard.** A third party can implement Nona from the RFCs and a thin specification. With Noise, Nona would have to specify framing, messaging and resumption itself.
- **It is compact.** RFC 9528 counts 101 bytes for the three handshake messages when both sides use static Diffie-Hellman keys and name their credentials by key identifier.
- **OSCORE already defines what would otherwise be designed.** Protection that holds end to end across intermediaries, replay protection, what to do with sequence numbers after a loss of state (Appendix B.1), and both ends acting as client and server under one context (section 3.1).
- **CoAP already defines the messaging.** Requests and responses, Observe for following a value, block-wise transfer for files.
- **The surrounding drafts point where Nona will need to go:** the group mode of OSCORE for messages between nodes, the SUIT manifest for updates, the ACE framework for delegated authorization.

The risks are real. There is no ready stack, only libraries. The Rust EDHOC library, lakers, documents static-key authentication and cipher suite 2 only, and its latest release on crates.io is dated February 2025. The Rust OSCORE crate is a wrapper around a C library. No footprint figure for an ESP32 was found; a C library's own benchmark puts the handshake's compute time on an ESP32 at 0.29 to 0.40 seconds and its flash use at about 41 KB on a Nordic chip. The standards facts in this record were checked against the RFC texts on 12 December 2026.

## Decision

**The stack.** CoAP (RFC 7252) with Observe (RFC 7641) and block-wise transfer (RFC 7959) for messages; CBOR (RFC 8949) specified in CDDL (RFC 8610) for payloads; OSCORE (RFC 8613) for protection; EDHOC (RFC 9528, with RFC 9668) for key establishment; CBOR Web Tokens (RFC 8392, RFC 8747) signed with COSE (RFC 9052, RFC 9053) for credentials; the vocabulary of SDF (RFC 9880) for capabilities. The [architecture](../architecture.md#5-the-protocol-stack) shows what Nona adds at each layer.

**The thin layer.** Nona specifies eight things the standards do not: the realm credential, grants, onboarding, the lease, the rule table, the descriptor, the link contract and the gates' records. It designs no cipher, no handshake and no encoding.

**The first profile, `nona-0` (proposed).**

- EDHOC method 3: both sides authenticate with a static Diffie-Hellman key.
- Cipher suite 2: P-256 for key agreement, ES256 for signatures, AES-CCM-16-64-128, SHA-256. One curve serves the handshake and the signatures on credentials.
- Credentials are CBOR Web Tokens ([ADR-0017](0017-credentials-and-revocation.md)), sent whole at onboarding and named by key identifier afterwards.
- The Extension is the EDHOC Initiator and the CoAP client of the handshake. The OSCORE context is derived from EDHOC as RFC 9528 specifies. The combined request of RFC 9668, which saves a round trip, is optional.

**The test (spike S1).** The strategy stands if all of this holds; the thresholds are provisional:

1. Both sides reproduce the EDHOC traces of RFC 9529 and the OSCORE vectors of RFC 8613.
2. The Rust Head and the C node complete a handshake and exchange protected requests in both directions.
3. On the ESP32-S3 the handshake computes in under one second, and EDHOC, OSCORE, CoAP and CBOR together fit in about 100 KB of flash and 16 KB of RAM.

**The fallback.** If S1 fails, the session becomes a Noise handshake with credentials in its payload and a small CBOR message set, as the report describes. To keep that switch cheap, the chapters on credentials, descriptor, lease, rules and grants must not depend on EDHOC, OSCORE or CoAP.

## Alternatives considered

| Option | Why not |
|---|---|
| Noise first, as the report recommended | Simpler, and measured on ESP32 for a shared-key pattern. Nona would have to specify framing, messaging, replay and resumption itself, and third parties would implement a Nona invention instead of a standard. Kept as the fallback |
| TLS 1.3 or DTLS 1.3 | TLS costs about 42 KB of heap per connection on an ESP32 and needs TCP. DTLS 1.3 on ESP-IDF was not evidenced. Both protect one hop, not the path through a gateway |
| MQTT 5 with TLS | Needs TCP and a broker; protection ends at the broker |
| Matter | Needs IPv6 and mDNS on a LAN and the alliance's certificate hierarchy; no federation between households |
| Zenoh | No encryption of its own; static access lists |

## Consequences

- Two protocol families must be learned and profiled: CoAP, and OSCORE with EDHOC.
- The libraries are the main risk, and S1 exists to face it first.
- There is no post-quantum suite. That is a known gap in the [threat model](../threat-model.md).
- The drafts at the edges should be re-examined in mid-2027, before any format is frozen.

## Revisit when

Spike S1 fails a criterion, or the libraries this depends on stop being maintained.

Evidence: [report](../../reports/Secure%20perimeter%20protocol%20and%20stack%20options.md), section "Noise carries the session now, and EDHOC stays a drop-in"; [perimeter and transport notes](../../research_notes/Secure%20perimeter%20protocol%20and%20stack%20options/perimeter_security_and_transport.md), section 2; RFC 9528 (section 1.2 for message sizes, section 3.2 for methods, section 10.2 for cipher suites); RFC 8613 (sections 1 and 3.1, Appendix B.1); RFC 9668.
