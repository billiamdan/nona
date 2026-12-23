// SPDX-License-Identifier: MIT OR Apache-2.0

//! Whatever a partner sends and whatever a caller asks for, the library gives an
//! answer: any panic fails the test. What the answers have to be is up to the
//! test vectors and to the comparison with the other implementation.
//!
//! `NONA_ODDITIES` and `NONA_SEED` change how many stories there are and which.

mod common;
mod oddities;

use std::collections::HashMap;

use nona_testkit::setting;
use oddities::Oddities;

#[test]
fn everything_gets_an_answer() {
    let seed = setting("NONA_SEED", 1);
    let mut results: HashMap<String, u32> = HashMap::new();
    for story in 0..setting("NONA_ODDITIES", 10_000) {
        let story = Oddities::new(seed.wrapping_mul(1 << 32).wrapping_add(story), 60);
        for (step, result) in &story.log {
            let step = step.split(' ').next().expect("a command");
            let result = match result.split_once(' ') {
                Some(("refused", refusal)) => refusal,
                Some((result, _)) => result,
                None if step.starts_with("verify") => result,
                None => "done",
            };
            *results.entry(format!("{step}: {result}")).or_default() += 1;
        }
    }
    // Stories in which something no longer happens would not test it.
    for expected in [
        "context: bad-parameter",
        "reserve: worn-out",
        "protect-request: done",
        "protect-request: bad-content",
        "protect-request: too-long",
        "protect-request: worn-out",
        "protect-request: store-first",
        "protect-request: unreadable",
        "protect-response: done",
        "protect-response: bad-content",
        "protect-response: too-long",
        "protect-response: store-first",
        "protect-response: unreadable",
        "challenge: done",
        "verify-request: accepted",
        "verify-request: unproven",
        "verify-request: not-protected",
        "verify-request: malformed",
        "verify-request: unknown-context",
        "verify-request: too-long",
        "verify-request: store-first",
        "verify-request: not-new",
        "verify-request: not-authentic",
        "verify-request: bad-content",
        "verify-request: unreadable",
        "verify-response: accepted",
        "verify-response: not-protected",
        "verify-response: malformed",
        "verify-response: too-long",
        "verify-response: not-new",
        "verify-response: not-authentic",
        "verify-response: bad-content",
        "verify-response: unreadable",
    ] {
        let count = results.get(expected).copied().unwrap_or(0);
        assert!(count > 40, "{expected}: {count} of {results:#?}");
    }
}
