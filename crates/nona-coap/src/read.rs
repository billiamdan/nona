// SPDX-License-Identifier: MIT OR Apache-2.0

//! The reader.

#[cfg(kani)]
pub(crate) mod proofs;

use core::fmt;

use crate::Code;

/// The byte between the options and the payload.
pub(crate) const MARKER: u8 = 0xff;

/// A message that has passed the check.
///
/// It borrows from the bytes it was read from and copies nothing.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Message<'a> {
    encoded: &'a [u8],
    code: Code,
    options: Options<'a>,
    payload: &'a [u8],
}

impl<'a> Message<'a> {
    /// Checks a whole message: its code, its options, and its payload if there
    /// is one.
    pub fn read(encoded: &'a [u8]) -> Result<Self, Unreadable> {
        let (&code, rest) = encoded.split_first().ok_or(Unreadable::Truncated)?;
        let (options, payload) = split(rest)?;
        Ok(Message {
            encoded,
            code: Code(code),
            options,
            payload,
        })
    }

    /// The message as it arrived.
    pub fn encoded(&self) -> &'a [u8] {
        self.encoded
    }

    /// What the message asks for or says.
    pub fn code(&self) -> Code {
        self.code
    }

    /// The options, in ascending order of their numbers.
    pub fn options(&self) -> Options<'a> {
        self.options
    }

    /// The value of the first option with this number.
    pub fn option(&self, number: u16) -> Option<&'a [u8]> {
        self.options()
            .find(|option| option.number == number)
            .map(|option| option.value)
    }

    /// The payload. It is empty if there is none; a message cannot have an
    /// empty one.
    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }
}

/// Checks everything that follows the code of a message, and takes it apart into
/// the options and the payload.
pub(crate) fn split(rest: &[u8]) -> Result<(Options<'_>, &[u8]), Unreadable> {
    let mut left = rest;
    let mut number = 0;
    loop {
        match left {
            [] | [MARKER, _, ..] => break,
            [MARKER] => return Err(Unreadable::EmptyPayload),
            _ => {
                let (option, after) = take(left, number)?;
                number = option.number;
                left = after;
            }
        }
    }
    let size = rest.len().saturating_sub(left.len());
    let options = Options {
        left: rest.get(..size).unwrap_or(rest),
        number: 0,
    };
    let payload = left.split_first().map_or(&[][..], |(_, payload)| payload);
    Ok((options, payload))
}

/// Shows the sizes only: the content may be confidential.
impl fmt::Debug for Message<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Message({}, {} bytes of options, {} bytes of payload)",
            self.code,
            self.options.left.len(),
            self.payload.len()
        )
    }
}

/// One option of a message.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CoapOption<'a> {
    /// Which option it is.
    pub number: u16,
    /// What it says.
    pub value: &'a [u8],
}

/// Shows the size only: the content may be confidential.
impl fmt::Debug for CoapOption<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "option {} ({} bytes)", self.number, self.value.len())
    }
}

/// Options in a row that have passed the check, taken one after the other.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct Options<'a> {
    left: &'a [u8],
    /// The number of the option before.
    number: u16,
}

impl<'a> Options<'a> {
    /// Checks options that stand alone, without a code before them or a
    /// payload behind.
    pub fn read(encoded: &'a [u8]) -> Result<Self, Unreadable> {
        let options = Options {
            left: encoded,
            number: 0,
        };
        let mut left = encoded;
        let mut number = 0;
        while !left.is_empty() {
            let (option, after) = take(left, number)?;
            number = option.number;
            left = after;
        }
        Ok(options)
    }

    /// The first critical option, one with an odd number, that is not among these
    /// (RFC 7252, section 5.4.1). A node must not act on a request with such an
    /// option, and cannot use an answer with one.
    pub fn unknown_critical(self, known: &[u16]) -> Option<u16> {
        self.map(|option| option.number)
            .find(|number| number % 2 == 1 && !known.contains(number))
    }
}

impl<'a> Iterator for Options<'a> {
    type Item = CoapOption<'a>;

    fn next(&mut self) -> Option<CoapOption<'a>> {
        if self.left.is_empty() {
            return None;
        }
        // It has been checked, so this does not fail.
        let (option, left) = take(self.left, self.number).ok()?;
        self.left = left;
        self.number = option.number;
        Some(option)
    }
}

impl fmt::Debug for Options<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(*self).finish()
    }
}

/// Takes one option off the front of bytes that are not empty. `before` is the
/// number of the option before it.
fn take(bytes: &[u8], before: u16) -> Result<(CoapOption<'_>, &[u8]), Unreadable> {
    let (&first, rest) = bytes.split_first().ok_or(Unreadable::Truncated)?;
    let (difference, size) = (first >> 4, first & 15);
    if difference == 15 || size == 15 {
        return Err(Unreadable::Reserved);
    }
    let (difference, rest) = extend(difference, rest)?;
    let number = u32::from(before)
        .checked_add(difference)
        .and_then(|number| u16::try_from(number).ok())
        .ok_or(Unreadable::Number)?;
    let (size, rest) = extend(size, rest)?;
    let (value, rest) = usize::try_from(size)
        .ok()
        .and_then(|size| rest.split_at_checked(size))
        .ok_or(Unreadable::Truncated)?;
    Ok((CoapOption { number, value }, rest))
}

/// The full value of one half of an option's first byte: 13 and 14 announce
/// one and two more bytes.
fn extend(half: u8, rest: &[u8]) -> Result<(u32, &[u8]), Unreadable> {
    match (half, rest) {
        (13, &[more, ref rest @ ..]) => Ok((u32::from(more).saturating_add(13), rest)),
        (14, &[high, low, ref rest @ ..]) => Ok((
            u32::from(u16::from_be_bytes([high, low])).saturating_add(269),
            rest,
        )),
        (13 | 14, _) => Err(Unreadable::Truncated),
        _ => Ok((u32::from(half), rest)),
    }
}

/// Why bytes are not a message, or not a datagram with one. The names are those
/// of `spec/02-session.md`, sections 1.9 and 2.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Unreadable {
    /// It ends too early.
    Truncated,
    /// An option begins with a value that CoAP reserves.
    Reserved,
    /// The number of an option is above 65,535.
    Number,
    /// It announces a payload and has none.
    EmptyPayload,
    /// The datagram is longer than 1,152 bytes.
    TooLong,
    /// It has another version than 1.
    Version,
    /// The token is longer than 8 bytes.
    TokenSize,
    /// The code does not go with the type.
    Type,
    /// An empty message has something after its message ID.
    NotEmpty,
}

impl Unreadable {
    /// The name in the specification.
    pub const fn name(self) -> &'static str {
        match self {
            Unreadable::Truncated => "truncated",
            Unreadable::Reserved => "reserved",
            Unreadable::Number => "number",
            Unreadable::EmptyPayload => "empty-payload",
            Unreadable::TooLong => "too-long",
            Unreadable::Version => "version",
            Unreadable::TokenSize => "token-size",
            Unreadable::Type => "type",
            Unreadable::NotEmpty => "not-empty",
        }
    }
}

impl fmt::Display for Unreadable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "not a CoAP message: {}", self.name())
    }
}

impl core::error::Error for Unreadable {}
