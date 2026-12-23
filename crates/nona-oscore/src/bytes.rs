// SPDX-License-Identifier: MIT OR Apache-2.0

//! Two small helpers for bytes.

#[cfg(kani)]
mod proofs;

use core::fmt;

/// A few bytes, at most `N`.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Hash))]
pub(crate) struct Few<const N: usize> {
    bytes: [u8; N],
    size: usize,
}

impl<const N: usize> Few<N> {
    pub(crate) const NONE: Self = Few {
        bytes: [0; N],
        size: 0,
    };

    /// Copies all these parts, one after the other. `None` if they do not fit.
    pub(crate) fn join(parts: &[&[u8]]) -> Option<Self> {
        let mut few = Self::NONE;
        for part in parts {
            let end = few.size.checked_add(part.len())?;
            let place = few.bytes.get_mut(few.size..end)?;
            for (to, from) in place.iter_mut().zip(*part) {
                *to = *from;
            }
            few.size = end;
        }
        Some(few)
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        self.bytes.get(..self.size).unwrap_or(&[])
    }
}

impl<const N: usize> fmt::Debug for Few<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_slice().fmt(f)
    }
}

/// A number with the highest byte first and without leading zeros.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Shortest {
    bytes: [u8; 8],
    zeros: usize,
}

impl Shortest {
    /// As a CoAP integer (RFC 7252, section 3.2): 0 is no bytes at all.
    pub(crate) fn integer(number: u64) -> Self {
        Shortest {
            bytes: number.to_be_bytes(),
            zeros: number.leading_zeros() as usize / 8,
        }
    }

    /// As a Partial IV (RFC 8613, section 5): 0 is one byte.
    pub(crate) fn partial_iv(number: u64) -> Self {
        let integer = Self::integer(number);
        Shortest {
            zeros: integer.zeros.min(7),
            ..integer
        }
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        self.bytes.get(self.zeros..).unwrap_or(&[])
    }
}
