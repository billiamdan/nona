// SPDX-License-Identifier: MIT OR Apache-2.0

//! Small helpers for taking an item apart. Each gives nothing if the item is something else.

use nona_cbor::{Entries, Item, Items, Value};

/// What stands in a map under this label.
pub(crate) fn get<'a>(map: &Item<'a>, label: i64) -> Option<Item<'a>> {
    entries(map)?.find_map(|(key, value)| match key.value() {
        Value::Int(found) if found == label => Some(value),
        _ => None,
    })
}

pub(crate) fn entries<'a>(item: &Item<'a>) -> Option<Entries<'a>> {
    match item.value() {
        Value::Map(entries) => Some(entries),
        _ => None,
    }
}

pub(crate) fn array<'a>(item: &Item<'a>) -> Option<Items<'a>> {
    match item.value() {
        Value::Array(items) => Some(items),
        _ => None,
    }
}

/// These items, if there are exactly three.
pub(crate) fn three<'a>(mut items: Items<'a>) -> Option<[Item<'a>; 3]> {
    let three = [items.next()?, items.next()?, items.next()?];
    items.is_empty().then_some(three)
}

/// These items, if there are exactly four.
pub(crate) fn four<'a>(mut items: Items<'a>) -> Option<[Item<'a>; 4]> {
    let four = [items.next()?, items.next()?, items.next()?, items.next()?];
    items.is_empty().then_some(four)
}

pub(crate) fn int(item: &Item<'_>) -> Option<i64> {
    match item.value() {
        Value::Int(value) => Some(value),
        _ => None,
    }
}

pub(crate) fn bytes<'a>(item: &Item<'a>) -> Option<&'a [u8]> {
    match item.value() {
        Value::Bytes(content) => Some(content),
        _ => None,
    }
}

pub(crate) fn text<'a>(item: &Item<'a>) -> Option<&'a str> {
    match item.value() {
        Value::Text(content) => Some(content),
        _ => None,
    }
}

/// Whether it is a map with nothing in it.
pub(crate) fn is_empty_map(item: &Item<'_>) -> bool {
    entries(item).is_some_and(|entries| entries.is_empty())
}
