// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rust against C: both sides live through the same stories and must do the same at
//! every step, to the last byte and the last millisecond (ADR-0033).
//!
//! The C side runs as a program of its own, `session_judge`, so the C core has to
//! be built first. That is why the test is ignored unless it is asked for:
//!
//! ```text
//! cmake -S firmware/core -B build/firmware-core && cmake --build build/firmware-core
//! cargo test --workspace -- --ignored
//! ```
//!
//! `NONA_WORLDS`, `NONA_ODDITIES` and `NONA_SEED` change how many stories there
//! are and which.

mod common;
mod oddities;
mod world;

use nona_testkit::{compare_with_c, setting};
use oddities::Oddities;
use world::World;

#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn rust_and_c_agree() {
    let seed = setting("NONA_SEED", 2).wrapping_mul(1 << 32);
    let worlds = (0..setting("NONA_WORLDS", 600)).map(move |story| {
        let mut world = World::new(seed.wrapping_add(story));
        world.run(150);
        world.log
    });
    let oddities = (0..setting("NONA_ODDITIES", 1_500))
        .map(move |story| Oddities::new(seed.wrapping_add(story), 100).log);
    let compared = compare_with_c("session_judge", worlds.chain(oddities));
    println!("the same result at {compared} steps");
    assert!(compared > 0);
}
