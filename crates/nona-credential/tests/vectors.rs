// SPDX-License-Identifier: MIT OR Apache-2.0

//! The test vectors of the specification.

mod common;

use nona_testkit::vector_lines;

const CREDENTIALS: &str = include_str!("../../../spec/vectors/01-credentials.txt");
/// The lines that begin with "sign" belong to nona-crypto, and are run there.
const MAKING: &str = include_str!("../../../spec/vectors/01-making.txt");

#[test]
fn every_credential_gets_the_stated_result() {
    for line in vector_lines(CREDENTIALS, |_| true) {
        let (question, expected) = line.split_once(" = ").expect("a case has a result");
        assert_eq!(common::answer(question), expected, "{line}");
    }
}

#[test]
fn a_head_makes_the_stated_bytes() {
    let mut cases = 0;
    for line in vector_lines(MAKING, |_| true) {
        let (question, expected) = line.split_once(" = ").expect("a case has a result");
        if !question.starts_with("sign ") {
            assert_eq!(common::make(question), expected, "{line}");
            cases += 1;
        }
    }
    assert!(cases > 15, "there are cases about credentials");
}
