// SPDX-License-Identifier: MIT OR Apache-2.0

//! Replay protection through restarts, with an attacker in between: many random
//! worlds. `src/every_order.rs` has the small ones, and all of them.
//!
//! `NONA_WORLDS` and `NONA_SEED` change how many there are and which.

mod common;
mod world;

use std::collections::HashMap;

use nona_testkit::setting;
use world::World;

#[test]
fn nothing_gets_through_twice() {
    let seed = setting("NONA_SEED", 1);
    let mut results: HashMap<String, u32> = HashMap::new();
    for world in 0..setting("NONA_WORLDS", 4_000) {
        let mut world = World::new(seed.wrapping_mul(1 << 32).wrapping_add(world));
        world.run(300);
        for (step, result) in &world.log {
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
    // A world where something no longer happens would not test it.
    for expected in [
        "reserve: worn-out",
        "protect-request: store-first",
        "protect-request: worn-out",
        "protect-request: bad-content",
        "protect-response: store-first",
        "challenge: done",
        "verify-request: accepted",
        "verify-request: unproven",
        "verify-request: store-first",
        "verify-request: not-new",
        "verify-request: not-authentic",
        "verify-request: unknown-context",
        "verify-request: malformed",
        "verify-response: accepted",
        "verify-response: not-new",
        "verify-response: not-authentic",
        "verify-response: malformed",
    ] {
        let count = results.get(expected).copied().unwrap_or(0);
        assert!(count > 40, "{expected}: {count} of {results:#?}");
    }
}
