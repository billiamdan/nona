// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bytes as they may arrive: as an item of CBOR, as a message or a datagram of CoAP, and as each
//! message of a handshake, for a node that waits for just that. Or they make the choices in a
//! story about a large body in blocks. The first byte says as what.

#![no_main]

#[path = "../../crates/nona-coap/tests/oddities/mod.rs"]
mod blocks;
#[path = "../../crates/nona-cbor/tests/common/mod.rs"]
mod cbor;
#[path = "../../crates/nona-coap/tests/common/mod.rs"]
mod coap;
#[path = "../../crates/nona-edhoc/tests/common/mod.rs"]
mod edhoc;
#[path = "../../crates/nona-handshake/tests/common/mod.rs"]
mod handshake;

use libfuzzer_sys::fuzz_target;
use nona_testkit::{Random, hex};

const KEY: &str = "0731 4242424242424242424242424242424242424242424242424242424242424242";
/// The credentials of the node and of the Head.
const PAIR: &str = "616e 6168";

/// These have to make a key, and may be the same every time here.
fn random(byte: &str, size: usize) -> String {
    byte.repeat(size)
}

/// What one line gives, and the story so far.
struct Told<'s> {
    run: &'s mut dyn FnMut(&str) -> String,
    story: Vec<(String, String)>,
}

impl Told<'_> {
    fn step(&mut self, line: String) -> String {
        let result = (self.run)(&line);
        self.story.push((line, result.clone()));
        result
    }
}

/// A handshake up to the message with this number, and then these bytes instead.
fn shake_hands(told: &mut Told<'_>, number: u8, bytes: &str) {
    let (one, other) = (random("01", 32), random("02", 32));
    let mut message = told.step(format!("begin n 0a {one}"));
    if number == 1 {
        let result = told.step(format!("message-1 h {bytes}"));
        if result.starts_with("wants") {
            told.step(format!("answer-1 h 0b0c {other}"));
        }
        return;
    }
    told.step(format!("message-1 h {message}"));
    message = told.step(format!("answer-1 h 0b0c {other}"));
    if number == 2 {
        let result = told.step(format!("message-2 n {bytes}"));
        if result.starts_with("wants") {
            told.step(format!("answer-2 n {KEY} {PAIR}"));
        }
        return;
    }
    told.step(format!("message-2 n {message}"));
    message = told.step(format!("answer-2 n {KEY} {PAIR}"));
    if number == 3 {
        let result = told.step(format!("message-3 h {bytes}"));
        if result.starts_with("names") {
            told.step(format!("accept-3 h {KEY} {PAIR}"));
        }
        return;
    }
    told.step(format!("message-3 h {message}"));
    told.step(format!("message-4 n {bytes}"));
}

/// The same with datagrams.
fn send_datagrams(told: &mut Told<'_>, number: u8, bytes: &str) {
    let (one, other) = (random("01", 44), random("02", 40));
    let sent = |result: String| result.rsplit(' ').next().unwrap_or("-").to_owned();
    told.step(format!("node n 0a none none {PAIR} 0 0"));
    told.step("node-poll n 0 0 none".into());
    told.step(format!("node-begin n {KEY} 0a {one}"));
    let first = sent(told.step("node-poll n 0 0 none".into()));
    told.step("head h 2".into());
    told.step(format!("head-add h 7 0b none none {PAIR} {KEY}"));
    if number == 1 {
        told.step(format!("head-receive h 0 0b {bytes} {other}"));
        told.step("head-poll h 0".into());
        return;
    }
    told.step(format!("head-receive h 0 0b {first} {other}"));
    let second = sent(told.step("head-poll h 0".into()));
    if number == 2 {
        told.step(format!("node-receive n 0 0a {bytes}"));
        told.step("node-poll n 0 0 none".into());
        return;
    }
    told.step(format!("node-receive n 0 0a {second}"));
    let third = sent(told.step("node-poll n 0 0 none".into()));
    if number == 3 {
        told.step(format!("head-receive h 0 0b {bytes} {other}"));
        told.step("head-poll h 0".into());
        return;
    }
    told.step(format!("head-receive h 0 0b {third} {other}"));
    told.step("head-stored h 0 7 1 yes".into());
    told.step(format!("node-receive n 0 0a {bytes}"));
    told.step("node-poll n 0 0 none".into());
}

fuzz_target!(|data: &[u8]| {
    let Some((&kind, bytes)) = data.split_first() else {
        return;
    };
    let text = hex(bytes);
    let story = match kind {
        0..=3 => {
            let form = [cbor::Form::Item, cbor::Form::Sequence][usize::from(kind % 2)];
            let line = format!("{} {text}", form.name());
            vec![(line, cbor::verdict(form, bytes))]
        }
        4..=5 => vec![(format!("message {text}"), coap::answer_to_message(bytes))],
        6..=7 => vec![(format!("datagram {text}"), coap::answer_to_datagram(bytes))],
        32..=35 => blocks::random_story(&mut Random::from_choices(bytes)),
        8..=15 => {
            let mut story = edhoc::Story::default();
            let mut told = Told {
                run: &mut |line| story.run(line),
                story: Vec::new(),
            };
            shake_hands(&mut told, 1 + kind % 4, &text);
            told.story
        }
        _ => {
            let mut story = handshake::Story::default();
            let mut told = Told {
                run: &mut |line| story.run(line),
                story: Vec::new(),
            };
            send_datagrams(&mut told, 1 + kind % 4, &text);
            told.story
        }
    };
    shared::compare(&story);
});
