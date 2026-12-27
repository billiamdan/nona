// SPDX-License-Identifier: MIT OR Apache-2.0

//! Proofs for Kani about the form of a key and of a name, and stand-ins for keys.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};

use super::*;

/// Every pair of digits stands for the byte at its place.
#[kani::proof]
#[kani::unwind(33)]
fn a_name_as_text() {
    let id = Id(kani::any());
    let digits = id.digits();
    let at: usize = kani::any();
    kani::assume(at < Id::SIZE);
    let value = |digit: u8| match digit {
        b'0'..=b'9' => digit - b'0',
        b'a'..=b'f' => digit - b'a' + 10,
        _ => panic!("it is no digit in lower case"),
    };
    assert_eq!(
        value(digits[2 * at]) << 4 | value(digits[2 * at + 1]),
        id.0[at]
    );
}

/// Whether every key that was checked was a good one, and how many checks there were.
pub(crate) static IS_ONE_BAD: AtomicBool = AtomicBool::new(false);
pub(crate) static CHECKS: AtomicU32 = AtomicU32::new(0);

fn any_check() -> Result<(), Refusal> {
    _ = CHECKS.fetch_add(1, Relaxed);
    if kani::any() {
        return Ok(());
    }
    IS_ONE_BAD.store(true, Relaxed);
    Err(Refusal::BadKey)
}

/// Stands in for [`Key::verifying`].
pub(crate) fn any_verifying<'a: 'a>(_: &Key<'a>) -> Result<VerifyingKey, Refusal> {
    any_check().map(|()| kani::any())
}

/// Stands in for [`Keys::check`].
pub(crate) fn any_checks<'a: 'a>(_: &Keys<'a>) -> Result<(), Refusal> {
    any_check()
}

/// Stands in for [`Key::find`] where it is certain that the item is a key.
pub(crate) fn some_key<'a: 'a>(item: &Item<'a>) -> Option<Key<'a>> {
    Some(key_of(item.encoded()))
}

pub(crate) fn key_of(encoded: &[u8]) -> Key<'_> {
    Key {
        encoded,
        algorithm: Signature::Esp256,
        x: encoded,
        y: encoded,
    }
}

pub(crate) fn any_keys(encoded: &[u8]) -> Keys<'_> {
    Keys(nona_cbor::items_of(encoded))
}

/// Tells lists of keys apart.
pub(crate) fn place_of(keys: &Keys<'_>) -> usize {
    keys.0.encoded().as_ptr().addr()
}

/// Stands in for [`Id::of`]. The first byte of what was digested says whose name it is.
pub(crate) fn some_id(encoded: &[u8]) -> Id {
    let mut id = [0; Id::SIZE];
    id[0] = encoded.first().copied().unwrap_or_default();
    Id(id)
}

pub(crate) fn root_of<'a>(encoded: &'a [u8], realm: Id) -> Root<'a> {
    Root {
        encoded,
        keys: any_keys(encoded),
        realm,
    }
}
