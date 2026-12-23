// SPDX-License-Identifier: MIT OR Apache-2.0

//! The value of the OSCORE option (RFC 8613, section 6.1).

#[cfg(kani)]
mod proofs;

use crate::Refusal;
use crate::bytes::{Few, Shortest};

const NUMBER_SIZE: u8 = 0b0000_0111;
const HAS_KID: u8 = 0b0000_1000;
const HAS_ID_CONTEXT: u8 = 0b0001_0000;
const RESERVED: u8 = 0b1110_0000;

/// The most bytes that a number can have here.
pub(crate) const MAX_NUMBER_SIZE: usize = 5;

/// What the option states. What is `None` is not stated.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Header<'a> {
    pub(crate) number: Option<u64>,
    pub(crate) id_context: Option<&'a [u8]>,
    /// The ID of the node that protected the message.
    pub(crate) kid: Option<&'a [u8]>,
}

impl<'a> Header<'a> {
    pub(crate) fn read(value: &'a [u8]) -> Result<Self, Refusal> {
        let Some((&flags, rest)) = value.split_first() else {
            return Ok(Header::default());
        };
        let size = usize::from(flags & NUMBER_SIZE);
        // If nothing is stated, the value has to be empty.
        if flags == 0 || flags & RESERVED != 0 || size > MAX_NUMBER_SIZE {
            return Err(Refusal::Malformed);
        }
        let (number, rest) = rest.split_at_checked(size).ok_or(Refusal::Malformed)?;
        let number = match number {
            [] => None,
            [0, _, ..] => return Err(Refusal::Malformed),
            bytes => Some(
                bytes
                    .iter()
                    .fold(0, |number, &byte| number << 8 | u64::from(byte)),
            ),
        };
        let (id_context, rest) = if flags & HAS_ID_CONTEXT != 0 {
            let (&size, rest) = rest.split_first().ok_or(Refusal::Malformed)?;
            let (id_context, rest) = rest
                .split_at_checked(size.into())
                .ok_or(Refusal::Malformed)?;
            (Some(id_context), rest)
        } else {
            (None, rest)
        };
        let kid = match (flags & HAS_KID != 0, rest) {
            (true, kid) => Some(kid),
            (false, []) => None,
            (false, _) => return Err(Refusal::Malformed),
        };
        Ok(Header {
            number,
            id_context,
            kid,
        })
    }

    /// `N` has to be large enough for all of it.
    pub(crate) fn write<const N: usize>(&self) -> Result<Few<N>, Refusal> {
        let number = self.number.map(Shortest::partial_iv);
        let number = number.as_ref().map_or(&[][..], Shortest::as_slice);
        let mut flags = u8::try_from(number.len()).map_err(|_| Refusal::Failed)?;
        let mut size = None;
        if let Some(id_context) = self.id_context {
            flags |= HAS_ID_CONTEXT;
            size = Some(u8::try_from(id_context.len()).map_err(|_| Refusal::Failed)?);
        }
        if self.kid.is_some() {
            flags |= HAS_KID;
        }
        // If nothing is stated, the value is empty.
        let flags = (flags != 0).then_some(flags);
        Few::join(&[
            flags.as_slice(),
            number,
            size.as_slice(),
            self.id_context.unwrap_or(&[]),
            self.kid.unwrap_or(&[]),
        ])
        .ok_or(Refusal::Failed)
    }
}
