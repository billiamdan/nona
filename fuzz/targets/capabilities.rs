// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a node offers, and how it is asked. The first byte says what the others are: a descriptor,
//! a request to a node, or the answer of one, just as they may arrive. Or they make the choices in
//! the random questions and stories of `crates/nona-capability/tests/oddities`.

#![no_main]

#[path = "../../crates/nona-capability/tests/common/mod.rs"]
mod common;
#[path = "../../crates/nona-capability/tests/node/mod.rs"]
mod node;
#[path = "../../crates/nona-capability/tests/oddities/mod.rs"]
mod oddities;

use libfuzzer_sys::fuzz_target;
use nona_capability::{Descriptor, Fetch, Heard, Kind, Request, Value};
use nona_coap::Message;
use nona_testkit::{Random, hex, unhex};

const VECTORS: &str = include_str!("../../spec/vectors/03-head.txt");

/// The longest descriptor in the test vectors for a Head, which is that of the node with the most to
/// it. The inputs with which the fuzzer begins are requests to it and its answers.
fn descriptor() -> &'static str {
    let lines = VECTORS.lines().filter(|line| line.starts_with("knows "));
    let line = lines.max_by_key(|line| line.len()).unwrap();
    line.split(' ').nth(2).unwrap()
}

/// A node gets this message, and nothing has happened before.
fn ask_a_node(message: &[u8]) {
    // Bytes that are no message do not get to a node.
    if Message::read(message).is_err() {
        return;
    }
    let mut nodes = node::Nodes::default();
    let lines = [
        format!("offers n {} 7", descriptor()),
        format!("serve n 5000 {}", hex(message)),
    ];
    shared::compare(&lines.map(|line| (line.clone(), nodes.answer(&line))));
}

/// A Head takes nothing out of an answer that the descriptor of its node does not allow. Only the
/// Rust side can be a Head.
fn answer_a_head(answer: &[u8]) {
    let Ok(answer) = Message::read(answer) else {
        return;
    };
    _ = Fetch::new(&mut [0; 100]).hear(&answer);
    let descriptor = unhex(descriptor());
    let descriptor = Descriptor::read(&descriptor).unwrap();
    for (number, capability) in descriptor.capabilities() {
        for request in [
            Request::Read(number),
            Request::Write(number, &[]),
            Request::Invoke(number, &[]),
        ] {
            let (values, wanted) = match (descriptor.hear(&request, &answer), capability.kind) {
                (Ok(Heard::Values(values)), Kind::Property(it)) => (values, it.values),
                (Ok(Heard::Event { count, values, .. }), Kind::Event(it)) if count > 0 => {
                    (values, it.values)
                }
                (Ok(Heard::Done(values)), Kind::Action(it)) => (values, it.results),
                _ => continue,
            };
            assert_eq!(values.len(), wanted.len());
            for (value, data) in values.iter().zip(wanted.iter()) {
                assert!(value == Value::Nothing || data.check(&value).is_ok());
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&kind, bytes)) = data.split_first() else {
        return;
    };
    match kind {
        0 => {
            let question = format!("descriptor {}", hex(bytes));
            let result = common::answer(&question);
            shared::compare(&[(question, result)]);
        }
        1 => ask_a_node(bytes),
        2 => answer_a_head(bytes),
        3 => {
            let mut choices = Random::from_choices(bytes);
            shared::compare(&oddities::about_a_descriptor(&mut choices));
        }
        _ => {
            let mut choices = Random::from_choices(bytes);
            let mut story = oddities::Story::new(&mut choices);
            for _ in 0..40 {
                story.go_on();
            }
            shared::compare(&story.lines);
        }
    }
});
