// SPDX-License-Identifier: MIT OR Apache-2.0

//! The test vectors of the specification.

mod common;
mod node;

use nona_testkit::vector_lines;

const DESCRIPTORS: &str = include_str!("../../../spec/vectors/04-descriptors.txt");
const HEAD: &str = include_str!("../../../spec/vectors/03-head.txt");
const NODE: &str = include_str!("../../../spec/vectors/03-node.txt");

#[test]
fn every_descriptor_gets_the_stated_result() {
    for line in vector_lines(DESCRIPTORS, |_| true) {
        let (question, expected) = line.split_once(" = ").expect("a case has a result");
        assert_eq!(common::answer(question), expected, "{line}");
    }
}

/// Runs the stories of a file. Nothing carries over from one to the next.
fn run<T: Default>(file: &str, mut answer: impl FnMut(&mut T, &str) -> String) {
    let mut state = T::default();
    let mut story = "";
    for line in vector_lines(file, |line| !line.starts_with("story ")) {
        if let Some(title) = line.strip_prefix("story ") {
            state = T::default();
            story = title;
            continue;
        }
        let (question, expected) = line.split_once(" = ").expect("a case has a result");
        assert_eq!(answer(&mut state, question), expected, "{story}: {line}");
    }
}

#[test]
fn a_head_asks_and_hears_as_stated() {
    run(HEAD, common::Heads::answer);
}

/// The node of these tests. That of the product is written in C, and reads the same file.
#[test]
fn the_node_of_the_tests_answers_as_stated() {
    run(NODE, node::Nodes::answer);
}
