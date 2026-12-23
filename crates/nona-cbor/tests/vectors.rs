// SPDX-License-Identifier: MIT OR Apache-2.0

//! The test vectors of the specification.

mod common;

use common::{Form, verdict};
use nona_testkit::{unhex, vector_lines};

const VECTORS: &str = include_str!("../../../spec/vectors/00-encoding.txt");

#[test]
fn every_vector_gets_the_stated_verdict() {
    for line in vector_lines(VECTORS, |_| true) {
        let mut words = line.splitn(3, ' ');
        let form = match words.next() {
            Some("item") => Form::Item,
            Some("sequence") => Form::Sequence,
            _ => panic!("a line begins with item or sequence: {line}"),
        };
        let message = unhex(words.next().expect("the bytes come second"));
        let expected = words.next().expect("the verdict comes third");
        // Nothing stands after "is" for an empty sequence.
        assert_eq!(verdict(form, &message).trim_end(), expected, "{line}");
    }
}
