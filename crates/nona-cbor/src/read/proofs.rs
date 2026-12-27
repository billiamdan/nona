// SPDX-License-Identifier: MIT OR Apache-2.0

//! Proofs for Kani: whatever arrives, the reader does not panic, nothing in it
//! overflows, and it comes to an end. They hold for every message of up to
//! [`LONGEST`] bytes.
//!
//! The reader calls itself for what is inside an array or a map. So each part is
//! proved with the parts that it calls replaced by what they promise, and each
//! promise is proved for the real one. What is inside may open fewer levels each
//! time ([`LEVELS`]), so no message can make the reader call itself more often than
//! [`MAX_LEVELS`] times. The check of UTF-8 belongs to the standard library and is
//! taken as given.

use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use super::*;
use crate::Writer;

/// The proofs grow with it, and the longest head of an item has nine bytes.
const LONGEST: usize = 16;

/// How many levels may be opened by the call that a proof is about. A static is the
/// only way to tell a stand-in.
static LEVELS: AtomicUsize = AtomicUsize::new(MAX_LEVELS);

fn any_levels() -> usize {
    let levels = kani::any();
    LEVELS.store(levels, Relaxed);
    levels
}

/// `rest` is the end of `input`, and at least so many bytes shorter.
fn is_end(rest: &[u8], input: &[u8], least: usize) -> bool {
    rest.as_ptr_range().end == input.as_ptr_range().end
        && input
            .len()
            .checked_sub(rest.len())
            .is_some_and(|skipped| skipped >= least)
}

/// Any bytes that end where `input` ends, and at least so many fewer.
fn any_end(input: &[u8], least: usize) -> Result<&[u8], Refusal> {
    let skipped = kani::any();
    if skipped < least {
        return Err(Refusal::NotAllowed);
    }
    input.get(skipped..).ok_or(Refusal::Truncated)
}

/// Stands in for [`Item::read`] in the proofs of those who use this crate. It
/// checks nothing.
pub fn any_item<'a: 'a>(input: &'a [u8]) -> Result<Item<'a>, Refusal> {
    if kani::any() {
        return Err(Refusal::NotAllowed);
    }
    Ok(Item {
        encoded: Encoded(input),
        value: Value::Null,
    })
}

/// Stands in for [`Items::read`] in the same way.
pub fn any_sequence<'a: 'a>(input: &'a [u8]) -> Result<Items<'a>, Refusal> {
    if kani::any() {
        return Err(Refusal::NotAllowed);
    }
    Ok(Items { rest: input })
}

/// Items of which nobody has checked anything, and one such item, and entries of a map.
pub fn items_of(encoded: &[u8]) -> Items<'_> {
    Items { rest: encoded }
}

/// See [`items_of`].
pub fn item_of(encoded: &[u8]) -> Item<'_> {
    Item {
        encoded: Encoded(encoded),
        value: Value::Null,
    }
}

/// See [`items_of`].
pub fn entries_of(encoded: &[u8]) -> Entries<'_> {
    Entries {
        items: items_of(encoded),
    }
}

/// Stands in for the next one of [`Items`]. It takes any number of bytes, one at least, and
/// holds an integer, the end of these bytes, or something else.
pub fn any_next<'a: 'a>(items: &mut Items<'a>) -> Option<Item<'a>> {
    let size: usize = kani::any();
    kani::assume(size > 0);
    let (encoded, rest) = items.rest.split_at_checked(size)?;
    items.rest = rest;
    let content = encoded
        .get(kani::any()..)
        .filter(|c| c.len() < encoded.len());
    let value = match (kani::any(), content) {
        (0_u8, _) => Value::Int(kani::any()),
        (1, Some(content)) => Value::Bytes(content),
        (2, Some(content)) => Value::Array(Items { rest: content }),
        _ => Value::Bool(kani::any()),
    };
    Some(Item {
        encoded: Encoded(encoded),
        value,
    })
}

/// Stands in for the next one of [`Items`] as well, but every byte is an item here, and always the
/// same one. So whoever counts them first finds as many afterwards.
pub fn next_byte<'a: 'a>(items: &mut Items<'a>) -> Option<Item<'a>> {
    let (encoded, rest) = items.rest.split_at_checked(1)?;
    items.rest = rest;
    let value = match encoded.first()? {
        0x80 => Value::Null,
        0x81 => Value::Bool(true),
        0x82 => Value::Text("text"),
        0x83 => Value::Bytes(encoded),
        0x84 => Value::Array(Items { rest: &[] }),
        number => Value::Int(i64::from(*number) - 100),
    };
    Some(Item {
        encoded: Encoded(encoded),
        value,
    })
}

// What stands in for each part

fn any_one(input: &[u8], levels: usize, _: bool) -> Result<(Item<'_>, &[u8]), Refusal> {
    assert_eq!(levels, LEVELS.load(Relaxed));
    let rest = any_end(input, 1)?;
    let item = Item {
        encoded: Encoded(before(input, rest)),
        value: Value::Null,
    };
    Ok((item, rest))
}

fn any_items(input: &[u8], count: usize, levels: usize) -> Result<&[u8], Refusal> {
    assert!(levels < LEVELS.load(Relaxed), "it may go on forever");
    any_end(input, count)
}

fn any_entries(input: &[u8], count: usize, levels: usize) -> Result<&[u8], Refusal> {
    assert!(levels < LEVELS.load(Relaxed), "it may go on forever");
    any_end(input, count.checked_mul(2).expect("it was announced"))
}

fn any_text(_: &[u8]) -> Result<&str, Refusal> {
    if kani::any() {
        Ok("")
    } else {
        Err(Refusal::Text)
    }
}

// The promises

#[kani::proof]
#[kani::stub(skip_items, any_items)]
#[kani::stub(skip_entries, any_entries)]
#[kani::stub(text, any_text)]
fn one_item() {
    let message: [u8; LONGEST] = kani::any();
    let input = kani::slice::any_slice_of_array(&message);
    if let Ok((item, rest)) = read_one(input, any_levels(), kani::any()) {
        assert!(is_end(rest, input, 1));
        assert_eq!(item.encoded().as_ptr(), input.as_ptr());
        assert!(is_end(rest, input, item.encoded().len()));
        kani::cover!(matches!(item.value(), Value::Map(entries) if !entries.is_empty()));
        kani::cover!(matches!(item.value(), Value::Text(_)));
    }
}

#[kani::proof]
#[kani::stub(read_one, any_one)]
#[kani::unwind(17)]
fn items_in_a_row() {
    let message: [u8; LONGEST] = kani::any();
    let input = kani::slice::any_slice_of_array(&message);
    let count = kani::any();
    kani::assume(count <= input.len());
    if let Ok(rest) = skip_items(input, count, any_levels()) {
        assert!(is_end(rest, input, count));
        kani::cover!(count > 3);
    }
}

#[kani::proof]
#[kani::stub(read_one, any_one)]
#[kani::unwind(17)]
fn entries_in_a_row() {
    let message: [u8; LONGEST] = kani::any();
    let input = kani::slice::any_slice_of_array(&message);
    let count = kani::any();
    kani::assume(count <= input.len() / 2);
    if let Ok(rest) = skip_entries(input, count, any_levels()) {
        assert!(is_end(rest, input, 2 * count));
        kani::cover!(count > 3);
    }
}

// What the caller sees

#[kani::proof]
#[kani::stub(read_one, any_one)]
#[kani::unwind(18)]
fn a_message() {
    let message: [u8; LONGEST] = kani::any();
    let input = kani::slice::any_slice_of_array(&message);
    if let Ok(item) = Item::read(input) {
        assert_eq!(item.encoded().as_ptr_range(), input.as_ptr_range());
        kani::cover!();
    }
    if let Ok(items) = Items::read(input) {
        assert_eq!(items.rest.as_ptr_range(), input.as_ptr_range());
        kani::cover!(input.len() > 3);
    }
}

#[kani::proof]
#[kani::stub(read_one, any_one)]
fn the_next_item() {
    let message: [u8; LONGEST] = kani::any();
    let mut items = Items {
        rest: kani::slice::any_slice_of_array(&message),
    };
    let input = items.rest;
    match items.next() {
        Some(item) => {
            assert_eq!(item.encoded().as_ptr(), input.as_ptr());
            assert!(is_end(items.rest, input, item.encoded().len()));
            kani::cover!();
        }
        None => assert_eq!(items.rest.as_ptr_range(), input.as_ptr_range()),
    }
    let mut entries = Entries { items };
    let input = entries.items.rest;
    if entries.next().is_some() {
        assert!(is_end(entries.items.rest, input, 2));
        kani::cover!();
    }
}

// Reading and writing together

#[kani::proof]
#[kani::stub(skip_items, any_items)]
#[kani::stub(skip_entries, any_entries)]
#[kani::stub(text, any_text)]
#[kani::unwind(17)]
fn there_and_back() {
    let mut buffer = [0; 1 + LONGEST];
    let content: [u8; LONGEST] = kani::any();
    let content = kani::slice::any_slice_of_array(&content);
    let (number, flag) = (kani::any(), kani::any());
    let kind: u8 = kani::any();
    let mut writer = Writer::new(&mut buffer);
    match kind {
        0 => writer.int(number),
        1 => writer.bool(flag),
        2 => writer.null(),
        _ => writer.bytes(content),
    };
    let item = writer.finish().expect("it is accepted");
    match (kind, item.value()) {
        (0, Value::Int(same)) => {
            assert_eq!(same, number);
            kani::cover!(number < -1000);
        }
        (1, Value::Bool(same)) => assert_eq!(same, flag),
        (2, Value::Null) => {}
        (3.., Value::Bytes(same)) => {
            assert!(same == content);
            kani::cover!(content.len() == LONGEST);
        }
        _ => panic!("it is something else"),
    }
}
