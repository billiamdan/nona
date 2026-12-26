// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rust against C: both get the same credentials, honest and hostile ones, and must say the same
//! about each, down to the last byte.
//!
//! ```text
//! cmake -S firmware/core -B build/firmware-core && cmake --build build/firmware-core
//! cargo test --workspace -- --ignored
//! ```
//!
//! `NONA_QUESTIONS=100000` makes it try that many, and `NONA_SEED` makes it try others.

mod common;
mod oddities;

use std::collections::BTreeMap;

use nona_testkit::{Random, compare_with_c, setting};

#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn rust_and_c_agree() {
    let mut random = Random::new(setting("NONA_SEED", 1));
    let questions = setting("NONA_QUESTIONS", 2_000);
    let (sender, results) = std::sync::mpsc::channel();
    let asked = (0..questions).map(move |_| {
        let question = oddities::random_question(&mut random);
        let answer = common::answer(&question);
        let kind = question.split(' ').next().unwrap_or_default();
        let result = match answer.split_once(' ') {
            Some(("refused", name)) => name,
            _ => "accepted",
        };
        _ = sender.send(format!("{kind}: {result}"));
        vec![(question, answer)]
    });
    let compared = compare_with_c("session_judge", asked);
    let mut counts = BTreeMap::new();
    for result in results {
        *counts.entry(result).or_insert(0) += 1;
    }
    println!("{compared} answers: {counts:?}");
    // It has to get as far as every row of the table, or it says little.
    for name in [
        "accepted",
        "too-long",
        "malformed",
        "kind",
        "bad-content",
        "other-realm",
        "role",
        "other-signer",
        "signatures",
        "not-authentic",
        "bad-key",
        "withdrawn",
        "no-clock",
        "expired",
    ] {
        let name = format!("check-admitted: {name}");
        assert!(counts.contains_key(&name), "nothing was {name}");
    }
    assert!(counts.contains_key("check-head: old-epoch"));
}
