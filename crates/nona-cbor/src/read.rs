// SPDX-License-Identifier: MIT OR Apache-2.0

//! The reader. The numbers in the comments are the rows of the table in
//! `spec/00-conventions.md`, section 1.3, and the code follows their order.
//!
//! It calls itself for the items inside an array or a map, at most
//! [`MAX_LEVELS`] deep. The C reader in `firmware/core/src/cbor.c` keeps a
//! stack instead: the two are meant to differ (ADR-0029).

#[cfg(kani)]
pub(crate) mod proofs;

use core::fmt;
use core::iter::FusedIterator;

/// How many arrays and maps may stand inside one another.
pub const MAX_LEVELS: usize = 16;

/// Why a message is not in the strict form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// The message ends too early, or announces more than it can hold.
    Truncated,
    /// Something that is no part of the strict form, such as a tag, a
    /// floating-point number, an indefinite length or a reserved value.
    NotAllowed,
    /// A map key that is neither an integer nor text.
    KeyType,
    /// An array or a map deeper than [`MAX_LEVELS`].
    TooDeep,
    /// An integer, a length or a count that has a shorter form.
    NotShortest,
    /// An integer that does not fit in 64 bits with a sign.
    Range,
    /// Text that is not valid UTF-8.
    Text,
    /// A map key that is not greater than the key before it.
    KeyOrder,
    /// More bytes after the item.
    Trailing,
}

impl Refusal {
    /// The name that the specification and the test vectors use.
    pub const fn name(self) -> &'static str {
        match self {
            Refusal::Truncated => "truncated",
            Refusal::NotAllowed => "not-allowed",
            Refusal::KeyType => "key-type",
            Refusal::TooDeep => "too-deep",
            Refusal::NotShortest => "not-shortest",
            Refusal::Range => "range",
            Refusal::Text => "text",
            Refusal::KeyOrder => "key-order",
            Refusal::Trailing => "trailing",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "not in the strict form: {}", self.name())
    }
}

impl core::error::Error for Refusal {}

/// What an item holds.
///
/// `Debug` shows the type and the size but never the content, because the
/// content can be a key.
#[derive(Clone)]
pub enum Value<'a> {
    /// An integer.
    Int(i64),
    /// A byte string.
    Bytes(&'a [u8]),
    /// A text string.
    Text(&'a str),
    /// An array.
    Array(Items<'a>),
    /// A map.
    Map(Entries<'a>),
    /// `true` or `false`.
    Bool(bool),
    /// `null`.
    Null,
}

impl fmt::Debug for Value<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Int(_) => f.write_str("Int"),
            Value::Bytes(content) => write!(f, "Bytes({} bytes)", content.len()),
            Value::Text(content) => write!(f, "Text({} bytes)", content.len()),
            Value::Array(items) => write!(f, "Array({} bytes)", items.rest.len()),
            Value::Map(entries) => write!(f, "Map({} bytes)", entries.items.rest.len()),
            Value::Bool(_) => f.write_str("Bool"),
            Value::Null => f.write_str("Null"),
        }
    }
}

/// One item that has passed the check.
#[derive(Clone, Debug)]
pub struct Item<'a> {
    encoded: Encoded<'a>,
    value: Value<'a>,
}

impl<'a> Item<'a> {
    /// Checks that `message` is exactly one item in the strict form.
    pub fn read(message: &'a [u8]) -> Result<Self, Refusal> {
        match read_one(message, MAX_LEVELS, false)? {
            (item, []) => Ok(item),
            _ => Err(Refusal::Trailing),
        }
    }

    /// The bytes of the item as they arrived. This is what a signature or a
    /// hash covers.
    pub fn encoded(&self) -> &'a [u8] {
        self.encoded.0
    }

    /// What the item holds.
    pub fn value(&self) -> Value<'a> {
        self.value.clone()
    }
}

/// The bytes of an item, kept out of debug output.
#[derive(Clone)]
struct Encoded<'a>(&'a [u8]);

impl fmt::Debug for Encoded<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} bytes", self.0.len())
    }
}

/// Items in a row that have passed the check: a sequence, or the content of
/// an array.
#[derive(Clone)]
pub struct Items<'a> {
    rest: &'a [u8],
}

impl<'a> Items<'a> {
    /// Checks that `message` is a sequence of items in the strict form
    /// (RFC 8742). A sequence may be empty.
    pub fn read(message: &'a [u8]) -> Result<Self, Refusal> {
        let mut rest = message;
        while !rest.is_empty() {
            (_, rest) = read_one(rest, MAX_LEVELS, false)?;
        }
        Ok(Items { rest: message })
    }

    /// Whether no item is left.
    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// The bytes of the items that are left, as they arrived.
    pub fn encoded(&self) -> &'a [u8] {
        self.rest
    }
}

impl<'a> Iterator for Items<'a> {
    type Item = Item<'a>;

    fn next(&mut self) -> Option<Item<'a>> {
        // Everything here has passed the check, so this fails only at the end.
        let (item, rest) = read_one(self.rest, MAX_LEVELS, false).ok()?;
        self.rest = rest;
        Some(item)
    }
}

impl FusedIterator for Items<'_> {}

impl fmt::Debug for Items<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Items({} bytes)", self.rest.len())
    }
}

/// The entries of a map that has passed the check, in ascending order of
/// their keys.
#[derive(Clone)]
pub struct Entries<'a> {
    items: Items<'a>,
}

impl Entries<'_> {
    /// Whether no entry is left.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

impl<'a> Iterator for Entries<'a> {
    type Item = (Item<'a>, Item<'a>);

    fn next(&mut self) -> Option<(Item<'a>, Item<'a>)> {
        Some((self.items.next()?, self.items.next()?))
    }
}

impl FusedIterator for Entries<'_> {}

impl fmt::Debug for Entries<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Entries({} bytes)", self.items.rest.len())
    }
}

enum Kind {
    Unsigned,
    Negative,
    Bytes,
    Text,
    Array,
    Map,
    False,
    True,
    Null,
}

/// Reads the item at the start of `input` and returns it with the bytes that
/// follow it.
///
/// `levels` is how many more arrays and maps may be opened. `key` says that
/// the item stands in the place of a map key.
fn read_one(input: &[u8], levels: usize, key: bool) -> Result<(Item<'_>, &[u8]), Refusal> {
    // 1
    let (&first, rest) = input.split_first().ok_or(Refusal::Truncated)?;
    // 2
    let kind = match first {
        0x00..=0x1b => Kind::Unsigned,
        0x20..=0x3b => Kind::Negative,
        0x40..=0x5b => Kind::Bytes,
        0x60..=0x7b => Kind::Text,
        0x80..=0x9b => Kind::Array,
        0xa0..=0xbb => Kind::Map,
        0xf4 => Kind::False,
        0xf5 => Kind::True,
        0xf6 => Kind::Null,
        _ => return Err(Refusal::NotAllowed),
    };
    // 3
    if key && !matches!(kind, Kind::Unsigned | Kind::Negative | Kind::Text) {
        return Err(Refusal::KeyType);
    }
    // 4
    let inside = match kind {
        Kind::Array | Kind::Map => levels.checked_sub(1).ok_or(Refusal::TooDeep)?,
        _ => levels,
    };
    // 5 and 6
    let (number, rest) = read_number(first & 0x1f, rest)?;

    let (value, rest) = match kind {
        // 7
        Kind::Unsigned => (Value::Int(signed(number)?), rest),
        // -1 is written as 0, -2 as 1 and so on.
        Kind::Negative => (Value::Int(!signed(number)?), rest),
        Kind::Bytes => {
            let (content, rest) = split(rest, number)?;
            (Value::Bytes(content), rest)
        }
        Kind::Text => {
            let (content, rest) = split(rest, number)?;
            (Value::Text(text(content)?), rest)
        }
        Kind::Array => {
            let count = announced(number, rest.len())?;
            let after = skip_items(rest, count, inside)?;
            let items = Items {
                rest: before(rest, after),
            };
            (Value::Array(items), after)
        }
        Kind::Map => {
            let count = announced(number, rest.len() / 2)?;
            let after = skip_entries(rest, count, inside)?;
            let items = Items {
                rest: before(rest, after),
            };
            (Value::Map(Entries { items }), after)
        }
        Kind::False => (Value::Bool(false), rest),
        Kind::True => (Value::Bool(true), rest),
        Kind::Null => (Value::Null, rest),
    };
    let encoded = Encoded(before(input, rest));
    Ok((Item { encoded, value }, rest))
}

/// Checks `count` items in a row and returns the bytes that follow them.
fn skip_items(input: &[u8], count: usize, levels: usize) -> Result<&[u8], Refusal> {
    let mut rest = input;
    for _ in 0..count {
        (_, rest) = read_one(rest, levels, false)?;
    }
    Ok(rest)
}

/// Checks `count` entries of a map and returns the bytes that follow them.
fn skip_entries(input: &[u8], count: usize, levels: usize) -> Result<&[u8], Refusal> {
    let mut rest = input;
    let mut last: &[u8] = &[];
    for _ in 0..count {
        let (key, value) = read_one(rest, levels, true)?;
        // 10: slices compare byte by byte, and no key is empty.
        if key.encoded() <= last {
            return Err(Refusal::KeyOrder);
        }
        last = key.encoded();
        (_, rest) = read_one(value, levels, false)?;
    }
    Ok(rest)
}

/// Reads the number in the head of an item. `short` is the low five bits of
/// the first byte: the number itself, or how many bytes hold it.
fn read_number(short: u8, rest: &[u8]) -> Result<(u64, &[u8]), Refusal> {
    let (number, least, rest) = match short {
        24 => {
            let (bytes, rest) = rest.split_first_chunk().ok_or(Refusal::Truncated)?;
            (u64::from(u8::from_be_bytes(*bytes)), 24, rest)
        }
        25 => {
            let (bytes, rest) = rest.split_first_chunk().ok_or(Refusal::Truncated)?;
            (u64::from(u16::from_be_bytes(*bytes)), 0x100, rest)
        }
        26 => {
            let (bytes, rest) = rest.split_first_chunk().ok_or(Refusal::Truncated)?;
            (u64::from(u32::from_be_bytes(*bytes)), 0x1_0000, rest)
        }
        27 => {
            let (bytes, rest) = rest.split_first_chunk().ok_or(Refusal::Truncated)?;
            (u64::from_be_bytes(*bytes), 0x1_0000_0000, rest)
        }
        _ => return Ok((u64::from(short), rest)),
    };
    if number < least {
        return Err(Refusal::NotShortest);
    }
    Ok((number, rest))
}

/// Row 7. The limit is the same on both sides of zero, because -1 is
/// written as 0.
fn signed(number: u64) -> Result<i64, Refusal> {
    i64::try_from(number).map_err(|_| Refusal::Range)
}

/// Row 8. What an item announces, if `room` can hold it.
fn announced(number: u64, room: usize) -> Result<usize, Refusal> {
    match usize::try_from(number) {
        Ok(count) if count <= room => Ok(count),
        _ => Err(Refusal::Truncated),
    }
}

/// Splits off the content of a string.
fn split(rest: &[u8], size: u64) -> Result<(&[u8], &[u8]), Refusal> {
    rest.split_at_checked(announced(size, rest.len())?)
        .ok_or(Refusal::Truncated)
}

/// Row 9.
fn text(content: &[u8]) -> Result<&str, Refusal> {
    core::str::from_utf8(content).map_err(|_| Refusal::Text)
}

/// The part of `whole` that comes before `rest`, which is its end.
fn before<'a>(whole: &'a [u8], rest: &[u8]) -> &'a [u8] {
    whole
        .get(..whole.len().saturating_sub(rest.len()))
        .unwrap_or_default()
}
