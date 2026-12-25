// SPDX-License-Identifier: MIT OR Apache-2.0

//! Whatever arrives and whatever a caller does, the library gives an answer: any panic fails
//! the test. What the answers have to be is up to the test vectors and to the comparison with
//! the other implementation.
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
    for story in 0..setting("NONA_ODDITIES", 3_000) {
        let story = Oddities::new(seed.wrapping_mul(1 << 32).wrapping_add(story), 150);
        for (step, result) in &story.log {
            let step = step.split(' ').next().expect("a command");
            let mut words = result.split(' ');
            let result = match words.next().expect("a result") {
                "refused" => words.next().expect("a name"),
                other => other,
            };
            *results.entry(format!("{step}: {result}")).or_default() += 1;
        }
    }
    // Stories in which something no longer happens would not test it.
    for expected in [
        "node-poll: send",
        "node-poll: begin",
        "node-poll: ask",
        "node-poll: store",
        "node-poll: wait",
        "node-poll: idle",
        "node-begin: ok",
        "node-begin: busy",
        "node-begin: bad-parameter",
        "node-receive: nothing",
        "node-receive: finished",
        "node-receive: unexpected",
        "node-receive: error",
        "node-receive: unreadable",
        "node-receive: malformed",
        "node-receive: bad-key",
        "node-receive: bad-content",
        "node-receive: not-authentic",
        "head-receive: nothing",
        "head-receive: store",
        "head-receive: unexpected",
        "head-receive: unreadable",
        "head-receive: error",
        "head-receive: unknown-handshake",
        "head-receive: too-old",
        "head-receive: malformed",
        "head-receive: too-long",
        "head-receive: suite",
        "head-receive: method",
        "head-receive: bad-key",
        "head-receive: bad-id",
        "head-receive: bad-content",
        "head-receive: unknown-key",
        "head-receive: not-authentic",
        "head-receive: failed",
        "head-stored: session",
        "head-stored: nothing",
        "head-poll: send",
        "head-poll: store",
        "head-poll: renew",
        "head-poll: wait",
        "head-poll: idle",
    ] {
        let count = results.get(expected).copied().unwrap_or(0);
        assert!(count > 20, "{expected}: {count} of {results:#?}");
    }
}
