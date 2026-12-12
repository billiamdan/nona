# Test vectors

Files that both implementations must reproduce byte for byte: the Rust Head in `crates/` and the C node core in `firmware/core/`. A vector is the oracle that makes two independent implementations one protocol ([ADR-0015](../../docs/decisions/0015-rust-head-c-firmware.md)).

No vector exists yet. The first ones arrive in Phase 0 of the [roadmap](../../docs/roadmap.md).

## Planned shape

- One file per case, named `<chapter>-<case>.json`, for example `credential-extension-minimal.json`.
- Each file gives the inputs (keys, claims, messages as hexadecimal strings), the expected output bytes, and a one-line description. Test keys are published here on purpose and must never be used on a real node.
- Negative cases sit beside positive ones: a truncated credential, a replayed message, a rule table with an older version. Each names the error the implementation must report.
- Borrowed standards bring their own vectors, and those come first: the EDHOC traces of RFC 9529 and the OSCORE test vectors in Appendix C of RFC 8613. An implementation reproduces them before it runs any Nona vector.

JSON is used for the vector files only because every language reads it. Nothing in the protocol itself is JSON.
