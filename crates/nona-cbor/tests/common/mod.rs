// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the tests share: a judge that says everything about a message in one
//! line of text, and a source of messages that are nearly right.

// Each test file uses its own part of this module.
#![allow(dead_code)]

use std::fmt::Write as _;

use nona_cbor::{Item, Items, Refusal, Value, Writer};
use nona_testkit::{Random, hex};

/// How a message is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    Item,
    Sequence,
}

impl Form {
    pub fn name(self) -> &'static str {
        match self {
            Form::Item => "item",
            Form::Sequence => "sequence",
        }
    }
}

/// Reads a message and returns its value in the notation of
/// `spec/vectors/README.md`, or the refusal. Every accepted message is also
/// written again from its value, which must give the same bytes.
pub fn judge(form: Form, message: &[u8]) -> Result<String, Refusal> {
    let mut text = String::new();
    let mut buffer = vec![0; message.len()];
    let mut writer = Writer::new(&mut buffer);
    let written = match form {
        Form::Item => {
            let item = Item::read(message)?;
            assert_eq!(item.encoded(), message);
            describe(&item, &mut text);
            copy(&item, &mut writer);
            writer.finish().map(|item| item.encoded().to_vec())
        }
        Form::Sequence => {
            let mut size = 0;
            for (i, item) in Items::read(message)?.enumerate() {
                if i > 0 {
                    text.push_str(", ");
                }
                describe(&item, &mut text);
                copy(&item, &mut writer);
                size += item.encoded().len();
            }
            assert_eq!(size, message.len(), "items add up to the sequence");
            writer
                .finish_sequence()
                .map(|items| items.flat_map(|item| item.encoded().to_vec()).collect())
        }
    };
    assert_eq!(
        written.as_deref(),
        Ok(message),
        "the writer reproduces {}",
        hex(message)
    );
    Ok(text)
}

/// The line that `spec/vectors/00-encoding.txt` would have for a message.
pub fn verdict(form: Form, message: &[u8]) -> String {
    match judge(form, message) {
        Ok(text) => format!("is {text}"),
        Err(refusal) => format!("refused {}", refusal.name()),
    }
}

fn describe(item: &Item<'_>, text: &mut String) {
    match item.value() {
        Value::Int(value) => write!(text, "{value}").unwrap(),
        Value::Bytes(content) => {
            text.push_str("h'");
            for byte in content {
                write!(text, "{byte:02x}").unwrap();
            }
            text.push('\'');
        }
        Value::Text(content) => {
            text.push('"');
            for c in content.chars() {
                match c {
                    '"' | '\\' => text.extend(['\\', c]),
                    ' '..='~' => text.push(c),
                    _ => {
                        for unit in c.encode_utf16(&mut [0; 2]) {
                            write!(text, "\\u{unit:04x}").unwrap();
                        }
                    }
                }
            }
            text.push('"');
        }
        Value::Array(items) => {
            text.push('[');
            for (i, item) in items.enumerate() {
                text.push_str(if i > 0 { ", " } else { "" });
                describe(&item, text);
            }
            text.push(']');
        }
        Value::Map(entries) => {
            text.push('{');
            for (i, (key, value)) in entries.enumerate() {
                text.push_str(if i > 0 { ", " } else { "" });
                describe(&key, text);
                text.push_str(": ");
                describe(&value, text);
            }
            text.push('}');
        }
        Value::Bool(value) => write!(text, "{value}").unwrap(),
        Value::Null => text.push_str("null"),
    }
}

fn copy(item: &Item<'_>, writer: &mut Writer<'_>) {
    match item.value() {
        Value::Int(value) => _ = writer.int(value),
        Value::Bytes(content) => _ = writer.bytes(content),
        Value::Text(content) => _ = writer.text(content),
        Value::Array(items) => {
            writer.array(items.clone().count());
            items.for_each(|item| copy(&item, writer));
        }
        Value::Map(entries) => {
            writer.map(entries.clone().count());
            for (key, value) in entries {
                copy(&key, writer);
                copy(&value, writer);
            }
        }
        Value::Bool(value) => _ = writer.bool(value),
        Value::Null => _ = writer.null(),
    }
}

/// Every message of up to two bytes, and every one of up to four bytes that
/// consists of first bytes and lengths where the rules change.
pub fn short_messages() -> impl Iterator<Item = Vec<u8>> {
    const EDGES: &[u8] = &[
        0x00, 0x01, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x20, 0x38, 0x40, 0x41, 0x60, 0x61, 0x62,
        0x80, 0x81, 0x82, 0x98, 0x9f, 0xa0, 0xa1, 0xa2, 0xbf, 0xc0, 0xc3, 0xed, 0xf4, 0xf6, 0xf7,
        0xf9, 0xff,
    ];
    let all: Vec<u8> = (0..=255).collect();
    (0..=2)
        .flat_map(move |size| words(&all, size))
        .chain((3..=4).flat_map(|size| words(EDGES, size)))
}

/// Every message of `size` bytes from `alphabet`.
fn words(alphabet: &[u8], size: u32) -> impl Iterator<Item = Vec<u8>> + use<> {
    let alphabet = alphabet.to_vec();
    (0..alphabet.len().pow(size)).map(move |mut number| {
        (0..size)
            .map(|_| {
                let byte = alphabet[number % alphabet.len()];
                number /= alphabet.len();
                byte
            })
            .collect()
    })
}

/// A source of random messages, the same ones for the same seed. Most are
/// built by the rules and then damaged, because plain random bytes are
/// refused at the first or second byte and test little.
///
/// It writes the bytes itself and does not use the library's writer, which is
/// under test too.
pub struct Source {
    random: Random,
}

impl Source {
    pub fn new(seed: u64) -> Self {
        Source {
            random: Random::new(seed),
        }
    }

    /// One message.
    pub fn message(&mut self) -> Vec<u8> {
        let mut message = Vec::new();
        match self.random.below(40) {
            // As deep as allowed, one level more, or one less.
            0 => {
                let levels = 14 + self.random.below(4);
                for _ in 0..levels {
                    message.extend_from_slice(if self.random.one_in(2) {
                        &[0x81]
                    } else {
                        &[0xa1, 0x00]
                    });
                }
                self.item(0, &mut message);
            }
            // Several items in a row.
            1..=5 => (0..self.random.below(5)).for_each(|_| self.item(3, &mut message)),
            _ => self.item(4, &mut message),
        }
        if self.random.one_in(2) {
            for _ in 0..=self.random.below(3) {
                self.random.damage(&mut message);
            }
        }
        message
    }

    /// An item with at most `levels` levels inside it.
    fn item(&mut self, levels: usize, message: &mut Vec<u8>) {
        match self.random.below(if levels > 0 { 20 } else { 12 }) {
            0..=3 => {
                let first = if self.random.one_in(2) { 0x00 } else { 0x20 };
                let number = self.number();
                self.head(first, number, message);
            }
            4..=5 => {
                let size = self.size();
                self.head(0x40, size as u64, message);
                message.extend((0..size).map(|_| self.random.number() as u8));
            }
            6..=8 => self.text(message),
            9 => message.push(0xf4),
            10 => message.push([0xf5, 0xf6][self.random.below(2)]),
            // Not in the strict form, but not always damaged either.
            11 if self.random.one_in(4) => message.extend_from_slice(
                [
                    &[0xf7][..],
                    &[0xf9, 0x3e, 0x00],
                    &[0xc1, 0x00],
                    &[0x9f, 0xff],
                    &[0xf8, 0xff],
                    &[0x5f, 0x40, 0xff],
                ][self.random.below(6)],
            ),
            11 => message.push(0x00),
            12..=15 => {
                let count = self.count();
                self.head(0x80, count as u64, message);
                (0..count).for_each(|_| self.item(levels - 1, message));
            }
            _ => self.map(levels, message),
        }
    }

    fn map(&mut self, levels: usize, message: &mut Vec<u8>) {
        let mut keys: Vec<Vec<u8>> = (0..self.count())
            .map(|_| {
                let mut key = Vec::new();
                match self.random.below(40) {
                    0 => self.item(0, &mut key),
                    1..=12 => self.text(&mut key),
                    _ => {
                        let first = if self.random.one_in(3) { 0x20 } else { 0x00 };
                        let number = self.number() % 300;
                        self.head(first, number, &mut key);
                    }
                }
                key
            })
            .collect();
        // Now and then the order is wrong or a key comes twice.
        if !self.random.one_in(8) {
            keys.sort();
            if !self.random.one_in(8) {
                keys.dedup();
            }
        }
        self.head(0xa0, keys.len() as u64, message);
        for key in keys {
            message.extend(key);
            self.item(levels - 1, message);
        }
    }

    fn text(&mut self, message: &mut Vec<u8>) {
        // Both ends of every length that UTF-8 has, and some ordinary letters.
        const LETTERS: &[char] = &[
            'a',
            'b',
            'z',
            ' ',
            '"',
            '\\',
            '\0',
            '\u{1f}',
            '\u{7f}',
            '\u{80}',
            '\u{7ff}',
            '\u{800}',
            '\u{d7ff}',
            '\u{e000}',
            '\u{ffff}',
            '\u{10000}',
            '\u{10ffff}',
        ];
        let letters = if self.random.one_in(3) {
            LETTERS.len()
        } else {
            3
        };
        let text: String = (0..self.size())
            .map(|_| LETTERS[self.random.below(letters)])
            .collect();
        self.head(0x60, text.len() as u64, message);
        message.extend(text.bytes());
    }

    /// The length of a string: mostly short, sometimes where the length of
    /// the head changes.
    fn size(&mut self) -> usize {
        match self.random.below(400) {
            0 => 65_534 + self.random.below(4),
            1..=8 => 254 + self.random.below(4),
            9..=40 => 22 + self.random.below(4),
            _ => self.random.below(6),
        }
    }

    /// The count of an array or a map.
    fn count(&mut self) -> usize {
        match self.random.below(100) {
            0 => 22 + self.random.below(4),
            _ => self.random.below(4),
        }
    }

    /// A number near a place where its form changes, or a small one.
    fn number(&mut self) -> u64 {
        const EDGES: [u64; 7] = [0, 24, 1 << 8, 1 << 16, 1 << 32, 1 << 63, u64::MAX];
        if self.random.one_in(3) {
            self.random.number() % 100
        } else {
            let edge = EDGES[self.random.below(EDGES.len())];
            edge.wrapping_add(self.random.number() % 5).wrapping_sub(2)
        }
    }

    /// The head of an item, now and then longer than it needs to be.
    fn head(&mut self, first: u8, number: u64, message: &mut Vec<u8>) {
        let shortest = match number {
            0..=23 => 0,
            24..=0xff => 1,
            0x100..=0xffff => 2,
            0x1_0000..=0xffff_ffff => 3,
            _ => 4,
        };
        let form = if self.random.one_in(60) {
            shortest + self.random.below(5 - shortest)
        } else {
            shortest
        };
        match form {
            0 => message.push(first | number as u8),
            1 => message.extend([first | 24, number as u8]),
            _ => {
                message.push(first | (23 + form as u8));
                let width = 1 << (form - 1);
                message.extend_from_slice(&number.to_be_bytes()[8 - width..]);
            }
        }
    }
}
