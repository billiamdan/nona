// SPDX-License-Identifier: MIT OR Apache-2.0

//! What dcbor, a library by other people, thinks of a message. This belongs to
//! `cbor_outside.py`, which says how to build and run it. It reads lines such
//! as `item 1864` and answers each with the value, or with `no` if the message
//! is not in the strict form.
//!
//! dcbor checks the encoding by itself: shortest forms, the order of map keys,
//! repeated keys, UTF-8. This file adds only what ADR-0029 leaves out: the
//! types, the range of integers, the number of levels. In one point dcbor is
//! stricter. It wants text in the Unicode form NFC, and the answer for a
//! message that breaks this is `not-nfc`.

use dcbor::{CBOR, CBORCase, Error, Simple};

fn text(content: &str) -> String {
    let mut shown = String::from("\"");
    for c in content.chars() {
        match c {
            '"' | '\\' => shown.extend(['\\', c]),
            ' '..='~' => shown.push(c),
            _ => {
                for unit in c.encode_utf16(&mut [0; 2]) {
                    shown += &format!("\\u{unit:04x}");
                }
            }
        }
    }
    shown + "\""
}

/// The value in words, or `None` if something in it is not permitted.
fn show(item: &CBOR, level: u32) -> Option<String> {
    let shown = match item.as_case() {
        CBORCase::Unsigned(number) => i64::try_from(*number).ok()?.to_string(),
        CBORCase::Negative(number) => (-1 - i64::try_from(*number).ok()?).to_string(),
        CBORCase::ByteString(content) => {
            let digits: String = content.data().iter().map(|b| format!("{b:02x}")).collect();
            format!("h'{digits}'")
        }
        CBORCase::Text(content) => text(content),
        CBORCase::Array(items) if level <= 16 => {
            let items: Option<Vec<_>> = items.iter().map(|i| show(i, level + 1)).collect();
            format!("[{}]", items?.join(", "))
        }
        CBORCase::Map(map) if level <= 16 => {
            let entries: Option<Vec<_>> = map
                .iter()
                .map(|(key, value)| match key.as_case() {
                    CBORCase::Unsigned(_) | CBORCase::Negative(_) | CBORCase::Text(_) => Some(
                        format!("{}: {}", show(key, level)?, show(value, level + 1)?),
                    ),
                    _ => None,
                })
                .collect();
            format!("{{{}}}", entries?.join(", "))
        }
        CBORCase::Simple(Simple::True) => "true".into(),
        CBORCase::Simple(Simple::False) => "false".into(),
        CBORCase::Simple(Simple::Null) => "null".into(),
        _ => return None,
    };
    Some(shown)
}

fn main() {
    for line in std::io::stdin().lines() {
        let line = line.expect("a line of text");
        let digits = line
            .strip_prefix("item ")
            .expect("an item")
            .trim_matches('-');
        let message: Vec<u8> = (0..digits.len() / 2)
            .map(|i| u8::from_str_radix(&digits[2 * i..2 * i + 2], 16).expect("hexadecimal"))
            .collect();
        let answer = match CBOR::try_from_data(&message) {
            // Writing the value again has to give the same bytes.
            Ok(item) if item.to_cbor_data() == message => show(&item, 1),
            Err(Error::NonCanonicalString) => Some("not-nfc".into()),
            _ => None,
        };
        println!("{}", answer.as_deref().unwrap_or("no"));
    }
}
