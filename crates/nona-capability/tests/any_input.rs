// SPDX-License-Identifier: MIT OR Apache-2.0

//! Whatever a node sends, nothing here panics, and what is accepted keeps the rules.

mod common;
mod node;
mod oddities;

use nona_capability::{Descriptor, Fetch, Heard, Kind, Request, Value};
use nona_coap::Message;
use nona_testkit::{Random, unhex};

/// Good messages of a node, and what somebody has made of them.
#[test]
fn a_damaged_answer_never_panics() {
    let mut random = Random::new(3);
    let mut accepted = 0;
    for _ in 0..400 {
        let mut story = oddities::Story::new(&mut random);
        for _ in 0..20 {
            story.go_on();
        }
        let lines = story.lines;
        let descriptor = lines[0].0.split(' ').nth(2).expect("the first line has it");
        let descriptor = unhex(descriptor);
        let descriptor = Descriptor::read(&descriptor).expect("it is good");
        // A time looks like a message.
        let is_answer = |(_, result): &&(String, String)| !result.starts_with("wait ");
        for (_, result) in lines.iter().filter(is_answer) {
            let is_message =
                |word: &&str| word.len() > 5 && word.bytes().all(|byte| byte.is_ascii_hexdigit());
            let Some(word) = result.split(' ').find(is_message) else {
                continue;
            };
            let mut answer = unhex(word);
            random.damage(&mut answer);
            let Ok(message) = Message::read(&answer) else {
                continue;
            };
            _ = Fetch::new(&mut [0; 50]).hear(&message);
            for (number, capability) in descriptor.capabilities() {
                for request in [
                    Request::Read(number),
                    Request::Write(number, &[]),
                    Request::Invoke(number, &[]),
                ] {
                    let heard = descriptor.hear(&request, &message);
                    let (values, wanted) = match (heard, capability.kind) {
                        (Ok(Heard::Values(values)), Kind::Property(it)) => (values, it.values),
                        (Ok(Heard::Event { values, .. }), Kind::Event(it)) => (values, it.values),
                        (Ok(Heard::Done(values)), Kind::Action(it)) => (values, it.results),
                        _ => continue,
                    };
                    accepted += 1;
                    for (value, data) in values.iter().zip(wanted.iter()) {
                        assert!(value == Value::Nothing || data.check(&value).is_ok());
                    }
                }
            }
        }
    }
    // Now and then somebody changes a value into another one that is allowed, too.
    assert!(accepted > 200, "{accepted}");
}

#[test]
fn any_bytes_are_a_descriptor_or_none() {
    let mut random = Random::new(4);
    for _ in 0..20_000 {
        let size = random.below(40);
        _ = Descriptor::read(&random.bytes(size));
        // Most of these are damaged ones. Every good one is written again there and compared.
        _ = oddities::about_a_descriptor(&mut random);
    }
}
