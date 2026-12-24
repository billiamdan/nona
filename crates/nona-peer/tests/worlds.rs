// SPDX-License-Identifier: MIT OR Apache-2.0

//! The promises of the transport, with everything that can go wrong around it: many
//! random worlds. `src/every_order.rs` has the small ones, and all of them.
//!
//! `NONA_WORLDS` and `NONA_SEED` change how many there are and which.

mod common;
mod world;

use std::collections::HashMap;

use nona_testkit::setting;
use world::World;

#[test]
fn every_promise_is_kept() {
    let seed = setting("NONA_SEED", 1);
    let mut counts: HashMap<String, u32> = HashMap::new();
    let worlds = setting("NONA_WORLDS", 10_000);
    // In a short story there is time for everything to come to its end.
    let long = (0..worlds).map(|world| (world, 150));
    let short = (worlds..4 * worlds).map(|world| (world, 20));
    for (world, steps) in long.chain(short) {
        let mut world = World::new(seed.wrapping_mul(1 << 32).wrapping_add(world));
        world.run(steps);
        for (what, count) in world.counts {
            *counts.entry(what).or_default() += count;
        }
    }
    // A world where something no longer happens would not test it.
    for expected in [
        "no-answer",
        "give-up",
        "silent",
        "behind",
        "challenge",
        "tell: sent",
        "tell: later",
        "tell: nobody",
        "answer: ok",
        "answer: refused gone",
        "answer: refused no-room",
        "receive: request",
        "receive: answer",
        "receive: follow",
        "receive: news",
        "receive: end",
        "receive: restarted",
        "receive: nothing",
        "receive: unexpected",
        "receive: not-new",
        "receive: store-first",
        "receive: not-authentic",
        "receive: unknown-context",
        "receive: malformed",
        "receive: truncated",
        "receive: version",
        "receive: type",
        "receive: token-size",
        "receive: worn-out",
        "a key is worn out",
        "all follows are alive",
    ] {
        let count = counts.get(expected).copied().unwrap_or(0);
        assert!(count >= 10, "{expected}: {count} of {counts:#?}");
    }
    // This takes a chain of accidents. There is a story for it in the vectors, too.
    assert!(counts.contains_key("a follow ends with a challenge"));
}
