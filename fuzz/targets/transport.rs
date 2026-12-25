// SPDX-License-Identifier: MIT OR Apache-2.0

//! The random stories of `crates/nona-peer/tests/oddities`, with the choices of the fuzzer.

#![no_main]

#[path = "../../crates/nona-peer/tests/common/mod.rs"]
mod common;
#[path = "../../crates/nona-peer/tests/oddities/mod.rs"]
mod oddities;

use libfuzzer_sys::fuzz_target;
use nona_testkit::Random;
use oddities::Oddities;

fuzz_target!(|data: &[u8]| {
    let choices = Random::from_choices(data);
    shared::compare(&Oddities::with(choices, 60).log);
});
