// SPDX-License-Identifier: MIT OR Apache-2.0

//! What must hold for any message, tried on many of them.

mod common;

use std::collections::HashMap;

use common::{Form, Source, judge, short_messages};
use nona_cbor::{Item, Refusal};

/// The judge itself checks that the writer reproduces what the reader
/// accepted, and any panic fails the test.
#[test]
fn short_messages_are_read_and_written_alike() {
    let mut accepted = 0;
    for message in short_messages() {
        for form in [Form::Item, Form::Sequence] {
            accepted += u32::from(judge(form, &message).is_ok());
        }
    }
    assert!(accepted > 10_000, "only {accepted} messages were accepted");
}

#[test]
fn random_messages_are_read_and_written_alike() {
    let mut source = Source::new(1);
    let mut verdicts: HashMap<&str, u32> = HashMap::new();
    for _ in 0..60_000 {
        let message = source.message();
        let verdict = match judge(Form::Item, &message) {
            Ok(_) => "accepted",
            Err(refusal) => refusal.name(),
        };
        *verdicts.entry(verdict).or_default() += 1;
        _ = judge(Form::Sequence, &message);
    }
    // A source that no longer reaches some rule would test nothing there.
    assert_eq!(verdicts.len(), 10, "{verdicts:?}");
    assert!(verdicts.values().all(|&count| count >= 50), "{verdicts:?}");
}

/// No accepted item is the beginning of another one. A message that was cut
/// short, or that carries something more, is always noticed.
#[test]
fn an_item_has_one_end() {
    let mut source = Source::new(2);
    let mut items = 0;
    while items < 3_000 {
        let mut message = source.message();
        if message.len() > 400 || Item::read(&message).is_err() {
            continue;
        }
        items += 1;
        for size in 0..message.len() {
            assert_eq!(
                Item::read(&message[..size]).unwrap_err(),
                Refusal::Truncated,
                "{} without its end",
                nona_testkit::hex(&message)
            );
        }
        for more in [0x00, 0xf6, 0xff] {
            message.push(more);
            assert_eq!(Item::read(&message).unwrap_err(), Refusal::Trailing);
            message.pop();
        }
    }
}
