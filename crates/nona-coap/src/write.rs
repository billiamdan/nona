// SPDX-License-Identifier: MIT OR Apache-2.0

//! The writer.

#[cfg(kani)]
mod proofs;

use core::fmt;

use crate::read::MARKER;
use crate::{Code, Message, Unreadable};

/// Builds a message in a buffer that the caller provides.
///
/// Options are appended in ascending order of their numbers, then the payload.
///
/// Nothing fails on the way. [`finish`](Writer::finish) says whether
/// everything fitted and whether the result is a message.
pub struct Writer<'a> {
    buffer: &'a mut [u8],
    /// How many bytes the message needs, which can be more than the buffer has.
    size: usize,
    /// The number of the last option.
    number: u16,
    /// Something cannot be expressed: options out of order, a value that is too
    /// long, or anything after the payload.
    impossible: bool,
    /// The payload has been written.
    closed: bool,
}

impl<'a> Writer<'a> {
    /// Starts at the beginning of `buffer`, with the code.
    pub fn new(buffer: &'a mut [u8], code: Code) -> Self {
        let mut writer = Writer {
            buffer,
            size: 0,
            number: 0,
            impossible: false,
            closed: false,
        };
        writer.put(&[code.0]);
        writer
    }

    /// Appends an option. Its number must not be lower than the one before.
    pub fn option(&mut self, number: u16, value: &[u8]) -> &mut Self {
        let (Some(difference), Ok(size), false) = (
            number.checked_sub(self.number),
            u32::try_from(value.len()),
            self.closed,
        ) else {
            self.impossible = true;
            return self;
        };
        let (Some(difference), Some(size)) = (Half::of(difference.into()), Half::of(size)) else {
            self.impossible = true;
            return self;
        };
        self.number = number;
        self.put(&[difference.half << 4 | size.half]);
        self.put(difference.more());
        self.put(size.more());
        self.put(value)
    }

    /// Appends the payload. If it is empty, nothing is appended.
    pub fn payload(&mut self, content: &[u8]) -> &mut Self {
        if let Some(space) = self.payload_space(content.len()) {
            for (to, from) in space.iter_mut().zip(content) {
                *to = *from;
            }
        }
        self
    }

    /// Appends a payload of this size and returns the place where it has to be
    /// written, or `None` if it does not fit into the buffer.
    pub fn payload_space(&mut self, size: usize) -> Option<&mut [u8]> {
        if self.closed {
            self.impossible = true;
            return None;
        }
        self.closed = true;
        if size > 0 {
            self.put(&[MARKER]);
        }
        let start = self.size;
        self.size = start.saturating_add(size);
        self.buffer.get_mut(start..self.size)
    }

    /// Ends the message.
    pub fn finish(self) -> Result<Message<'a>, WriteError> {
        let needed = self.size;
        if self.impossible {
            return Err(WriteError::Impossible);
        }
        let buffer: &'a [u8] = self.buffer;
        let written = buffer.get(..needed).ok_or(WriteError::NoSpace { needed })?;
        Ok(Message::read(written)?)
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

/// One half of an option's first byte, with the bytes that extend it.
struct Half {
    half: u8,
    extension: [u8; 2],
}

impl Half {
    fn of(value: u32) -> Option<Self> {
        let (half, extension) = match value {
            0..=12 => (u8::try_from(value).ok()?, 0),
            13..=268 => (13, u16::try_from(value.checked_sub(13)?).ok()?),
            _ => (14, u16::try_from(value.checked_sub(269)?).ok()?),
        };
        Some(Half {
            half,
            extension: extension.to_be_bytes(),
        })
    }

    fn more(&self) -> &[u8] {
        match (self.half, &self.extension) {
            (13, [_, low]) => core::slice::from_ref(low),
            (14, both) => both,
            _ => &[],
        }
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
    /// The calls did not add up to a message: options out of order, an option
    /// value above 65,804 bytes, or something after the payload.
    Impossible,
}

impl From<Unreadable> for WriteError {
    /// What the writer wrote is always readable, so this is never needed.
    fn from(_: Unreadable) -> Self {
        WriteError::Impossible
    }
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WriteError::NoSpace { needed } => write!(f, "the message needs {needed} bytes"),
            WriteError::Impossible => f.write_str("these calls do not make a CoAP message"),
        }
    }
}

impl core::error::Error for WriteError {}
