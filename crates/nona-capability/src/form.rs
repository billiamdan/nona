// SPDX-License-Identifier: MIT OR Apache-2.0

//! Small helpers for taking an item apart. Each gives nothing if the item is something else.

use nona_cbor::{Entries, Item, Items, Value};

/// What stands in a map under this label.
pub(crate) fn get<'a>(map: &Item<'a>, label: i64) -> Option<Item<'a>> {
    entries(map)?.find_map(|(key, value)| (int(&key) == Some(label)).then_some(value))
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

pub(crate) fn int(item: &Item<'_>) -> Option<i64> {
    match item.value() {
        Value::Int(value) => Some(value),
        _ => None,
    }
}

/// The same for a number of another type, if it fits.
pub(crate) fn number<T: TryFrom<i64>>(item: &Item<'_>) -> Option<T> {
    T::try_from(int(item)?).ok()
}

pub(crate) fn bytes<'a>(item: &Item<'a>) -> Option<&'a [u8]> {
    match item.value() {
        Value::Bytes(content) => Some(content),
        _ => None,
    }
}

pub(crate) fn boolean(item: &Item<'_>) -> Option<bool> {
    match item.value() {
        Value::Bool(value) => Some(value),
        _ => None,
    }
}
