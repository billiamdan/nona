// SPDX-License-Identifier: MIT OR Apache-2.0

//! The writer.

#[cfg(kani)]
mod proofs;

use core::fmt;

use crate::{Item, Items, Refusal};

/// Builds an item or a sequence in a buffer that the caller provides.
///
/// Each method appends one item. After [`array`](Writer::array) and
/// [`map`](Writer::map) the content follows with further calls; a map takes
/// each key and then its value.
///
/// Nothing fails on the way. [`finish`](Writer::finish) says whether
/// everything fitted, and it reads the result back, so that a forgotten item
/// or a key out of order is an error here and not at the other end.
pub struct Writer<'a> {
    buffer: &'a mut [u8],
    /// How many bytes the items need, which can be more than the buffer has.
    size: usize,
}

impl<'a> Writer<'a> {
    /// Starts at the beginning of `buffer`.
    pub fn new(buffer: &'a mut [u8]) -> Self {
        Writer { buffer, size: 0 }
    }

    /// Appends an integer.
    pub fn int(&mut self, value: i64) -> &mut Self {
        if value < 0 {
            // -1 is written as 0, -2 as 1 and so on.
            self.head(0x20, (!value).unsigned_abs())
        } else {
            self.head(0x00, value.unsigned_abs())
        }
    }

    /// Appends a byte string.
    pub fn bytes(&mut self, content: &[u8]) -> &mut Self {
        self.head(0x40, content.len() as u64).put(content)
    }

    /// Appends a text string.
    pub fn text(&mut self, content: &str) -> &mut Self {
        self.head(0x60, content.len() as u64)
            .put(content.as_bytes())
    }

    /// Begins an array of `count` items.
    pub fn array(&mut self, count: usize) -> &mut Self {
        self.head(0x80, count as u64)
    }

    /// Begins a map of `count` entries.
    pub fn map(&mut self, count: usize) -> &mut Self {
        self.head(0xa0, count as u64)
    }

    /// Appends `true` or `false`.
    pub fn bool(&mut self, value: bool) -> &mut Self {
        self.put(if value { &[0xf5] } else { &[0xf4] })
    }

    /// Appends `null`.
    pub fn null(&mut self) -> &mut Self {
        self.put(&[0xf6])
    }

    /// Appends an item that has been read or written before, as it is.
    pub fn item(&mut self, item: &Item<'_>) -> &mut Self {
        self.put(item.encoded())
    }

    /// Ends the message, which must be exactly one item.
    pub fn finish(self) -> Result<Item<'a>, WriteError> {
        Ok(Item::read(self.written()?)?)
    }

    /// Ends the message, which may be any number of items.
    pub fn finish_sequence(self) -> Result<Items<'a>, WriteError> {
        Ok(Items::read(self.written()?)?)
    }

    fn written(self) -> Result<&'a [u8], WriteError> {
        let needed = self.size;
        let buffer: &'a [u8] = self.buffer;
        buffer.get(..needed).ok_or(WriteError::NoSpace { needed })
    }

    /// Appends the first byte of an item and the shortest form of its number.
    fn head(&mut self, first: u8, number: u64) -> &mut Self {
        if let Ok(number) = u8::try_from(number) {
            if number < 24 {
                self.put(&[first | number])
            } else {
                self.put(&[first | 24, number])
            }
        } else if let Ok(number) = u16::try_from(number) {
            self.put(&[first | 25]).put(&number.to_be_bytes())
        } else if let Ok(number) = u32::try_from(number) {
            self.put(&[first | 26]).put(&number.to_be_bytes())
        } else {
            self.put(&[first | 27]).put(&number.to_be_bytes())
        }
    }

    fn put(&mut self, bytes: &[u8]) -> &mut Self {
        let end = self.size.saturating_add(bytes.len());
        // Once something did not fit, `size` is past the end and stays there.
        if let Some(place) = self.buffer.get_mut(self.size..end) {
            for (to, from) in place.iter_mut().zip(bytes) {
                *to = *from;
            }
        }
        self.size = end;
        self
    }
}

impl fmt::Debug for Writer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Writer({} of {} bytes)", self.size, self.buffer.len())
    }
}

/// Why a writer could not finish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteError {
    /// The buffer is too small.
    NoSpace {
        /// The size that would have been enough.
        needed: usize,
    },
    /// The calls did not add up to a message in the strict form: a count was
    /// wrong, or the keys of a map were not in order.
    Refused(Refusal),
}

impl From<Refusal> for WriteError {
    fn from(refusal: Refusal) -> Self {
        WriteError::Refused(refusal)
    }
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WriteError::NoSpace { needed } => write!(f, "the message needs {needed} bytes"),
            WriteError::Refused(refusal) => refusal.fmt(f),
        }
    }
}

impl core::error::Error for WriteError {}
