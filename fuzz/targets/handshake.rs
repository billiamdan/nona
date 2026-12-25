// SPDX-License-Identifier: MIT OR Apache-2.0

//! The random stories of `crates/nona-handshake/tests/oddities`, with the choices of the fuzzer.

#![no_main]

#[path = "../../crates/nona-handshake/tests/common/mod.rs"]
mod common;
#[path = "../../crates/nona-handshake/tests/oddities/mod.rs"]
mod oddities;

use libfuzzer_sys::fuzz_target;
use nona_testkit::Random;
use oddities::Oddities;

fuzz_target!(|data: &[u8]| {
    let choices = Random::from_choices(data);
    shared::compare(&Oddities::with(choices, 60).log);
});
