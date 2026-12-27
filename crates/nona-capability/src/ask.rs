// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a Head sends (`spec/03-node-interface.md`, sections 2 and 5.2). The numbers in the comments
//! are the rows of the table in section 5.1 there.

#[cfg(kani)]
pub(crate) mod proofs;

use core::fmt;

use nona_cbor::Writer as CborWriter;
use nona_coap::{Code, Message, Writer, option};

use crate::data::check_all;
use crate::{Capability, Descriptor, MOST_VALUES, Refusal, Value};

/// No value has more bytes in a payload: 255 of a text, and two in front of them.
const LONGEST_VALUE: usize = 257;
/// No payload of a command is longer: an array with four of these.
const LONGEST_PAYLOAD: usize = 1 + MOST_VALUES * LONGEST_VALUE;

/// What somebody wants from a capability, which is named by its number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request<'a> {
    /// The value of a property, or the state of an event.
    Read(u8),
    /// The same, and every change from now on.
    Follow(u8),
    /// A property gets these values.
    Write(u8, &'a [Value<'a>]),
    /// The node does something, with these arguments.
    Invoke(u8, &'a [Value<'a>]),
}

impl Request<'_> {
    /// The number of the capability.
    pub const fn number(&self) -> u8 {
        match *self {
            Request::Read(number)
            | Request::Follow(number)
            | Request::Write(number, _)
            | Request::Invoke(number, _) => number,
        }
    }

    /// Whether it changes something. To read and to follow are harmless.
    pub const fn is_command(&self) -> bool {
        matches!(self, Request::Write(..) | Request::Invoke(..))
    }
}

/// What a node has given out, so that the next command can prove that it is new (section 4.2). To a
/// Head it is just some bytes. They go back at once, only to this node, and only for the command
/// that was refused.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Proof {
    bytes: [u8; Self::LONGEST],
    size: usize,
}

impl Proof {
    const SHORTEST: usize = 8;
    const LONGEST: usize = 40;

    /// `None` if it has fewer than 8 bytes or more than 40.
    pub fn new(value: &[u8]) -> Option<Self> {
        let mut bytes = [0; Self::LONGEST];
        if value.len() < Self::SHORTEST {
            return None;
        }
        bytes.get_mut(..value.len())?.copy_from_slice(value);
        Some(Proof {
            bytes,
            size: value.len(),
        })
    }

    /// Its bytes.
    pub fn as_slice(&self) -> &[u8] {
        self.bytes.get(..self.size).unwrap_or_default()
    }
}

impl fmt::Debug for Proof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Proof({} bytes)", self.size)
    }
}

/// A number from 0 to 255 in decimal digits, without a zero in front.
struct Digits([u8; 3]);

impl Digits {
    fn of(number: u8) -> Self {
        let digit = |value: u8| b'0'.wrapping_add(value % 10);
        Digits([digit(number / 100), digit(number / 10), digit(number)])
    }

    fn as_slice(&self) -> &[u8] {
        match &self.0 {
            [b'0', b'0', last] => core::slice::from_ref(last),
            [b'0', rest @ ..] => rest,
            all => all,
        }
    }
}

impl Descriptor<'_> {
    /// Whether the node offers this, and whether the values are allowed. **What this refuses must
    /// not be sent.** The gate asks this before it asks anything else, and learns here which
    /// capability it is about.
    pub fn check(&self, request: &Request<'_>) -> Result<Capability, Refusal> {
        // 4
        let found = self.capability(request.number());
        let capability = found.ok_or(Refusal::NoCapability)?;
        // 5, and behind it 8 to 10
        match *request {
            Request::Read(_) if capability.is_readable() => {}
            Request::Follow(_) if capability.report().is_some() => {}
            Request::Read(_) | Request::Follow(_) => return Err(Refusal::Method),
            Request::Write(_, values) => check_all(capability.wanted_by_command(true)?, values)?,
            Request::Invoke(_, values) => check_all(capability.wanted_by_command(false)?, values)?,
        }
        Ok(capability)
    }

    /// Writes the request as a message, if it passes the check. 1,088 bytes of space are always
    /// enough.
    ///
    /// A command of tier 2 or 3 goes out without a proof at first. The answer to that is
    /// [`Heard::Again`](crate::Heard::Again), and brings one.
    pub fn ask<'b>(
        &self,
        request: &Request<'_>,
        proof: Option<&Proof>,
        buffer: &'b mut [u8],
    ) -> Result<Message<'b>, Refusal> {
        self.check(request)?;
        let (code, values) = match *request {
            Request::Read(_) | Request::Follow(_) => (Code::GET, &[][..]),
            Request::Write(_, values) => (Code::PUT, values),
            Request::Invoke(_, values) => (Code::POST, values),
        };
        let mut payload = [0; LONGEST_PAYLOAD];
        let mut payload = CborWriter::new(&mut payload);
        if !values.is_empty() {
            payload.array(values.len());
            values.iter().for_each(|value| value.put(&mut payload));
        }
        let payload = payload.finish_sequence()?;

        let mut writer = Writer::new(buffer, code);
        if matches!(request, Request::Follow(_)) {
            writer.option(option::OBSERVE, &[]);
        }
        writer.option(option::URI_PATH, self.short_hash().as_str().as_bytes());
        writer.option(option::URI_PATH, Digits::of(request.number()).as_slice());
        if let Some(proof) = proof {
            writer.option(option::ECHO, proof.as_slice());
        }
        writer.payload(payload.encoded());
        Ok(writer.finish()?)
    }
}
