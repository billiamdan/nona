// SPDX-License-Identifier: MIT OR Apache-2.0

//! Credentials. The first byte says what the others are: a root, a key, the credential of a Head or
//! that of a node, just as they may arrive. Or they make the choices in the random questions of
//! `crates/nona-credential/tests/oddities`. There everything is signed after it was changed, which
//! a fuzzer cannot do.

#![no_main]

#[path = "../../crates/nona-credential/tests/common/mod.rs"]
mod common;
#[path = "../../crates/nona-credential/tests/oddities/mod.rs"]
mod oddities;

use libfuzzer_sys::fuzz_target;
use nona_testkit::{Random, hex};

const VECTORS: &str = include_str!("../../spec/vectors/01-credentials.txt");

/// The first question of this kind in the test vectors, without the credential at its end. The
/// inputs with which the fuzzer begins are credentials of the same realm.
fn beginning(command: &str) -> &'static str {
    let line = VECTORS.lines().find(|line| line.starts_with(command));
    let question = line.and_then(|line| line.split_once(" = "));
    let (beginning, _) = question
        .and_then(|(question, _)| question.rsplit_once(' '))
        .unwrap();
    beginning
}

fuzz_target!(|data: &[u8]| {
    let Some((&kind, bytes)) = data.split_first() else {
        return;
    };
    let question = match kind {
        0 => format!("root {}", hex(bytes)),
        1 => format!("id {}", hex(bytes)),
        2 => format!("{} {}", beginning("check-head "), hex(bytes)),
        3 => format!("{} {}", beginning("check-admitted "), hex(bytes)),
        _ => oddities::random_question(&mut Random::from_choices(bytes)),
    };
    let answer = common::answer(&question);
    shared::compare(&[(question, answer)]);
});
