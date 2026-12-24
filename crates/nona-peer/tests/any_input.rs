// SPDX-License-Identifier: MIT OR Apache-2.0

//! Whatever a partner sends and whatever a caller asks for, the library gives an
//! answer: any panic fails the test. What the answers have to be is up to the test
//! vectors, the random worlds, and the comparison with the other implementation.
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
    for story in 0..setting("NONA_ODDITIES", 5_000) {
        let story = Oddities::new(seed.wrapping_mul(1 << 32).wrapping_add(story), 100);
        for (step, result) in &story.log {
            let step = step.split(' ').next().expect("a command");
            let result = match result.split_once(' ') {
                Some(("refused" | "unreadable", refusal)) => refusal,
                Some((result, _)) => result,
                None => result,
            };
            *results.entry(format!("{step}: {result}")).or_default() += 1;
        }
    }
    // Stories in which something no longer happens would not test it.
    for expected in [
        "ask: ok",
        "ask: busy",
        "ask: no-address",
        "ask: no-room",
        "ask: too-long",
        "ask: bad-content",
        "ask: store-first",
        "answer: ok",
        "answer: gone",
        "answer: no-room",
        "answer: too-long",
        "answer: bad-content",
        "tell: sent",
        "tell: later",
        "tell: nobody",
        "tell: too-long",
        "tell: bad-content",
        "receive: request",
        "receive: answer",
        "receive: follow",
        "receive: news",
        "receive: end",
        "receive: restarted",
        "receive: nothing",
        "receive: unexpected",
        "receive: store-first",
        "receive: not-new",
        "receive: not-authentic",
        "receive: not-protected",
        "poll: send",
        "poll: store",
        "poll: no-answer",
        "poll: behind",
        "poll: silent",
        "poll: wait",
        "poll: idle",
    ] {
        let count = results.get(expected).copied().unwrap_or(0);
        assert!(count > 20, "{expected}: {count} of {results:#?}");
    }
    // Whoever has accepted a request can answer it.
    for impossible in ["answer: store-first", "answer: worn-out"] {
        assert!(!results.contains_key(impossible), "{impossible}");
    }
}
