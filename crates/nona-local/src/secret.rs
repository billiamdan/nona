// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bytes that can hold a secret.

use std::fmt;
use std::ops::{Deref, DerefMut};

/// Bytes that are wiped when this is dropped. They get their size once and never move, because a
/// `Vec` that grows leaves a copy behind that nobody wipes.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Vec<u8>);

impl Secret {
    /// So many zeros, to be written over.
    pub fn new(size: usize) -> Self {
        Secret(vec![0; size])
    }
}

/// A copy.
impl From<&[u8]> for Secret {
    fn from(bytes: &[u8]) -> Self {
        Secret(bytes.to_vec())
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        nona_crypto::wipe(&mut self.0);
    }
}

impl Deref for Secret {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl DerefMut for Secret {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

/// Without the bytes.
impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret({} bytes)", self.0.len())
    }
}

#[cfg(test)]
mod tests {
    use super::Secret;

    #[test]
    fn debug_output_shows_the_size_only() {
        let secret = Secret::from(&b"abc"[..]);
        assert_eq!(format!("{secret:?}"), "Secret(3 bytes)");
        assert_eq!(*secret, *b"abc");
        assert_eq!(*Secret::new(2), [0, 0]);
    }
}
