// SPDX-License-Identifier: MIT OR Apache-2.0

//! The test vectors of the specification, among them the examples of RFC 7252.

mod common;

use common::Story;
use nona_testkit::vector_lines;

const VECTORS: &str = include_str!("../../../spec/vectors/02-transport.txt");

#[test]
fn every_story_goes_as_stated() {
    let mut title = "";
    let mut story = Story::default();
    for line in vector_lines(VECTORS, |line| line.contains(" = ")) {
        if let Some(new) = line.strip_prefix("story ") {
            (title, story) = (new, Story::default());
            continue;
        }
        let (step, expected) = line.split_once(" = ").expect("a step has a result");
        assert_eq!(story.run(step), expected, "in \"{title}\": {step}");
    }
}
