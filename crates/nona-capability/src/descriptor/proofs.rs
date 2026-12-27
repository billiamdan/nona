// SPDX-License-Identifier: MIT OR Apache-2.0

//! The proof for Kani about the short hash of a descriptor.

use super::*;

/// The number that a character of base64url stands for (RFC 4648, section 5).
fn letter(character: u8) -> Option<u32> {
    let number = match character {
        b'A'..=b'Z' => character - b'A',
        b'a'..=b'z' => character - b'a' + 26,
        b'0'..=b'9' => character - b'0' + 52,
        b'-' => 62,
        b'_' => 63,
        _ => return None,
    };
    Some(number.into())
}

#[kani::proof]
#[kani::unwind(6)]
fn a_short_hash() {
    let hash: [u8; 3] = kani::any();
    let short = ShortHash::of(hash);
    assert_eq!(short.as_str().len(), 4);
    let read = short
        .0
        .iter()
        .try_fold(0, |sum, &character| Some(sum * 64 + letter(character)?));
    let [first, second, third] = hash;
    assert_eq!(read, Some(u32::from_be_bytes([0, first, second, third])));
    kani::cover!(short.0 == *b"Az-_");
}

/// A descriptor for proofs that do not look into it.
pub(crate) fn some_descriptor() -> Descriptor<'static> {
    Descriptor {
        encoded: &[],
        facts: Facts {
            board: Board(1),
            firmware: [0; 32],
            links: Links(1),
            sleep: 0,
        },
        capabilities: nona_cbor::entries_of(&[]),
        hash: [0; 32],
    }
}
