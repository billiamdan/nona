// SPDX-License-Identifier: MIT OR Apache-2.0

//! Whatever a partner sends and whatever a caller asks for, the library gives an answer: any
//! panic fails the test. What the answers have to be is up to the test vectors and to the
//! comparison with the other implementation.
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
    for story in 0..setting("NONA_ODDITIES", 6_000) {
        let story = Oddities::new(seed.wrapping_mul(1 << 32).wrapping_add(story));
        for (step, result) in &story.log {
            let step = step.split(' ').next().expect("a command");
            let result = match result.split_once(' ') {
                Some(("refused", refusal)) => refusal,
                _ => "done",
            };
            *results.entry(format!("{step}: {result}")).or_default() += 1;
        }
    }
    // Stories in which something no longer happens would not test it.
    for expected in [
        "begin: done",
        "begin: bad-parameter",
        "begin: failed",
        "message-1: done",
        "message-1: too-long",
        "message-1: malformed",
        "message-1: method",
        "message-1: suite",
        "message-1: bad-key",
        "message-1: bad-id",
        "message-1: critical",
        "answer-1: done",
        "answer-1: bad-parameter",
        "answer-1: failed",
        "message-2: done",
        "message-2: too-long",
        "message-2: malformed",
        "message-2: bad-key",
        "message-2: bad-content",
        "message-2: bad-id",
        "message-2: critical",
        "answer-2: done",
        "answer-2: bad-parameter",
        "message-3: done",
        "message-3: too-long",
        "message-3: malformed",
        "message-3: bad-content",
        "accept-3: done",
        "accept-3: bad-parameter",
        "accept-3: unknown-key",
        "accept-3: not-authentic",
        "accept-3: bad-content",
        "accept-3: critical",
        "answer-3: done",
        "message-4: done",
        "message-4: too-long",
        "message-4: malformed",
        "message-4: not-authentic",
        "message-4: bad-content",
        "message-4: critical",
        "export: done",
        "export: bad-parameter",
    ] {
        let count = results.get(expected).copied().unwrap_or(0);
        assert!(count > 20, "{expected}: {count} of {results:#?}");
    }
}
