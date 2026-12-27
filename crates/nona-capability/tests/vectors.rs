// SPDX-License-Identifier: MIT OR Apache-2.0

//! The test vectors of the specification.

mod common;
mod node;

use nona_capability::Descriptor;
use nona_testkit::{unhex, vector_lines};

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

/// A Head reads the descriptor of a node for each message, and only the first time by all rules. That
/// must not make a difference.
#[test]
fn a_descriptor_is_the_same_when_it_is_read_again() {
    let mut count = 0;
    let words = DESCRIPTORS.lines().flat_map(|line| line.split(' '));
    for word in words.filter(|it| {
        it.len() > 8 && it.len().is_multiple_of(2) && it.bytes().all(|it| it.is_ascii_hexdigit())
    }) {
        let encoded = unhex(word);
        let Ok(first) = Descriptor::read(&encoded) else {
            // Whatever comes of these, it is no panic.
            _ = Descriptor::read_again(&encoded).map(|it| it.capabilities().count());
            continue;
        };
        let again = Descriptor::read_again(&encoded).expect("it was read before");
        assert_eq!((again.hash(), again.facts()), (first.hash(), first.facts()));
        let all: Vec<_> = first.capabilities().collect();
        assert!(again.capabilities().eq(all.iter().copied()));
        for number in 0..=u8::MAX {
            let found = all.iter().find(|(other, _)| *other == number);
            assert_eq!(again.capability(number), found.map(|(_, it)| *it));
        }
        count += 1;
    }
    assert!(count > 50, "{count}");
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
