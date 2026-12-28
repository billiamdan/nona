// SPDX-License-Identifier: MIT OR Apache-2.0

//! Small records in the strict form of CBOR (`spec/00-conventions.md`, section 1): an array whose
//! parts have a fixed order.
//!
//! None of them is a part of the specification. They stay on this computer, and the program that
//! reads one is from the same build as the one that has written it, or a later one.

use nona_cbor::{Item, Items, Value, WriteError, Writer};

use crate::Secret;

/// Writes one item. The space for it is as large as it has to be, so that a secret does not move
/// and leave copies behind.
///
/// # Panics
///
/// If what is written is no item. That is a mistake in this program.
pub fn write(put: impl Fn(&mut Writer<'_>)) -> Secret {
    let mut writer = Writer::new(&mut []);
    put(&mut writer);
    let size = match writer.finish() {
        Err(WriteError::NoSpace { needed }) => needed,
        _ => 0,
    };
    let mut encoded = Secret::new(size);
    let mut writer = Writer::new(&mut encoded);
    put(&mut writer);
    let written = writer.finish().map(|_| ());
    written.expect("a record is one item in the strict form");
    encoded
}

/// The parts of an array, one after the other. Everything here is `None` if the part is not there,
/// or is something else.
#[derive(Debug, Clone)]
pub struct Parts<'a>(Items<'a>);

impl<'a> Parts<'a> {
    /// The parts of a record that is by itself.
    pub fn read(encoded: &'a [u8]) -> Option<Self> {
        Self::of(&Item::read(encoded).ok()?)
    }

    fn of(item: &Item<'a>) -> Option<Self> {
        match item.value() {
            Value::Array(items) => Some(Parts(items)),
            _ => None,
        }
    }

    fn value(&mut self) -> Option<Value<'a>> {
        self.0.next().map(|item| item.value())
    }

    /// The next part as it is.
    pub fn item(&mut self) -> Option<Item<'a>> {
        self.0.next()
    }

    /// An integer that fits into this type.
    pub fn int<T: TryFrom<i64>>(&mut self) -> Option<T> {
        match self.value()? {
            Value::Int(value) => value.try_into().ok(),
            _ => None,
        }
    }

    /// Bytes.
    pub fn bytes(&mut self) -> Option<&'a [u8]> {
        match self.value()? {
            Value::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    /// Exactly so many bytes.
    pub fn exact<const SIZE: usize>(&mut self) -> Option<&'a [u8; SIZE]> {
        self.bytes()?.try_into().ok()
    }

    /// A text.
    pub fn text(&mut self) -> Option<&'a str> {
        match self.value()? {
            Value::Text(text) => Some(text),
            _ => None,
        }
    }

    /// `true` or `false`.
    pub fn truth(&mut self) -> Option<bool> {
        match self.value()? {
            Value::Bool(truth) => Some(truth),
            _ => None,
        }
    }

    /// Another array.
    pub fn parts(&mut self) -> Option<Parts<'a>> {
        Self::of(&self.0.next()?)
    }

    /// Something that is an array by itself, or `null` if it is not there.
    pub fn maybe<T>(&mut self, read: impl FnOnce(Parts<'a>) -> Option<T>) -> Option<Option<T>> {
        let item = self.0.next()?;
        match item.value() {
            Value::Null => Some(None),
            _ => Some(Some(read(Self::of(&item)?)?)),
        }
    }

    /// An array in which all parts are read in the same way.
    pub fn list<T>(&mut self, mut read: impl FnMut(&mut Parts<'a>) -> Option<T>) -> Option<Vec<T>> {
        let mut parts = self.parts()?;
        let mut all = Vec::new();
        while !parts.0.is_empty() {
            all.push(read(&mut parts)?);
        }
        Some(all)
    }

    /// Nothing is left.
    pub fn end(self) -> Option<()> {
        self.0.is_empty().then_some(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Parts, write};

    #[test]
    fn a_record_can_be_read_again() {
        let encoded = write(|writer| {
            writer.array(6).int(-7).bytes(b"abc").text("lamp").null();
            writer.array(1).bool(true).array(2).int(1).int(2);
        });
        let mut parts = Parts::read(&encoded).unwrap();
        assert_eq!(parts.int::<i8>(), Some(-7));
        assert_eq!(parts.exact::<3>(), Some(b"abc"));
        assert_eq!(parts.text(), Some("lamp"));
        assert_eq!(parts.maybe(|mut it| it.truth()), Some(None));
        assert_eq!(parts.maybe(|mut it| it.truth()), Some(Some(true)));
        assert_eq!(parts.clone().list(|it| it.int::<u8>()), Some(vec![1, 2]));
        assert_eq!(parts.clone().list(|it| it.text()), None);
        assert_eq!(parts.clone().end(), None, "something is left");
        _ = parts.parts();
        assert_eq!(parts.end(), Some(()));
    }

    #[test]
    fn whatever_is_something_else_is_none() {
        let encoded = write(|writer| _ = writer.array(1).int(300));
        assert_eq!(Parts::read(&encoded).unwrap().int::<u8>(), None);
        assert_eq!(Parts::read(&encoded).unwrap().text(), None);
        assert!(Parts::read(&write(|writer| _ = writer.int(1))).is_none());
        assert!(Parts::read(b"\x81").is_none());
        assert!(Parts::read(b"").is_none());
    }
}
