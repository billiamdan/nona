// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rust against C: both judge the same descriptors, good ones and others, and both let the same
//! node be asked, by a Head and by somebody who sends whatever they like. They must say the same,
//! down to the last byte. The node in Rust is that of these tests, and in C that of the product.
//!
//! What the Head in Rust refuses to send, the node in C has to refuse as well, for the same reason.
//! And whatever the node answers, the Head has to understand.
//!
//! ```text
//! cmake -S firmware/core -B build/firmware-core && cmake --build build/firmware-core
//! cargo test --workspace -- --ignored
//! ```
//!
//! `NONA_STORIES=100000` makes it try that many, and `NONA_SEED` makes it try others.

mod common;
mod node;
mod oddities;

use std::collections::BTreeMap;

use nona_testkit::{Random, compare_with_c, setting};

#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn rust_and_c_agree() {
    let mut random = Random::new(setting("NONA_SEED", 1));
    let stories = setting("NONA_STORIES", 3_000);
    let (sender, results) = std::sync::mpsc::channel();
    let told = (0..stories).map(move |_| {
        if random.one_in(2) {
            let story = oddities::about_a_descriptor(&mut random);
            let result = story[0].1.split(' ').take(2).collect::<Vec<_>>().join(" ");
            let result = result
                .strip_prefix("is")
                .map_or(result.as_str(), |_| "good");
            _ = sender.send(format!("descriptor {result}"));
            return story;
        }
        let steps = random.below(60);
        let mut story = oddities::Story::new(&mut random);
        for _ in 0..steps {
            _ = sender.send(story.go_on());
        }
        story.lines
    });
    let compared = compare_with_c("session_judge", told);
    let mut counts = BTreeMap::new();
    for result in results {
        *counts.entry(result).or_insert(0) += 1;
    }
    println!("{compared} answers: {counts:#?}");
    // It has to get as far as every row of the tables, or it says little.
    for name in [
        "descriptor good",
        "descriptor refused too-long",
        "descriptor refused malformed",
        "descriptor refused version",
        "descriptor refused bad-content",
        "descriptor refused registry",
        "both refuse no-capability",
        "both refuse method",
        "both refuse count",
        "both refuse type",
        "both refuse out-of-range",
        "read instead of followed",
        "values",
        "event",
        "done",
        "again with a high tier",
        "done with a high tier",
        "node-refuses 5.03 unavailable",
        "node-refuses 5.00 failed",
        "odd: answered",
        "odd: bad-option",
        "odd: no-resource",
        "odd: other-descriptor",
        "odd: malformed",
        "odd: block-size",
        "odd: block-length",
        "odd: no-such-block",
        "report",
        "wait",
        "idle",
        "report-at",
        "turn",
        "unfollow",
        "happened",
    ] {
        assert!(counts.contains_key(name), "nothing was \"{name}\"");
    }
}
