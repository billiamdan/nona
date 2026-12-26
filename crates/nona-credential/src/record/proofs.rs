// SPDX-License-Identifier: MIT OR Apache-2.0

//! A proof for Kani: a record is right only if it has one signature for each key, and all of them
//! are right. It holds for up to three of each. The keys, the signatures and the cryptography
//! are stand-ins.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering::Relaxed};

use nona_crypto::{NotAuthentic, VerifyingKey};

use super::*;
use crate::key::proofs::{any_keys, any_verifying, some_key};

const LONGEST: usize = 3;

/// How many signatures have been taken from the record, how many of these before the first one was
/// checked, and how many were right.
static TAKEN: AtomicU32 = AtomicU32::new(0);
static BEFORE: AtomicU32 = AtomicU32::new(0);
static RIGHT: AtomicU32 = AtomicU32::new(0);

fn any_signed<'a: 'a>(item: &Item<'a>) -> Option<Signed<'a>> {
    _ = TAKEN.fetch_add(1, Relaxed);
    kani::any::<bool>().then(|| Signed {
        header: item.clone(),
        algorithm: if kani::any() { -9 } else { -7 },
        signature: &[],
    })
}

fn any_verdict(_: &VerifyingKey, parts: &[&[u8]], _: &[u8]) -> Result<(), NotAuthentic> {
    assert_eq!(parts.len(), 5);
    if RIGHT.load(Relaxed) == 0 {
        // This is the second time that the first one was taken.
        BEFORE.store(TAKEN.load(Relaxed).saturating_sub(1), Relaxed);
    }
    if kani::any() {
        return Err(NotAuthentic);
    }
    _ = RIGHT.fetch_add(1, Relaxed);
    Ok(())
}

#[kani::proof]
#[kani::stub(<nona_cbor::Items as core::iter::Iterator>::next, nona_cbor::any_next)]
#[kani::stub(Signed::find, any_signed)]
#[kani::stub(Key::find, some_key)]
#[kani::stub(Key::verifying, any_verifying)]
#[kani::stub(nona_crypto::VerifyingKey::verify, any_verdict)]
#[kani::unwind(6)]
fn every_key_has_signed() {
    let [signatures, keys]: [[u8; LONGEST]; 2] = kani::any();
    let record = Record {
        header: nona_cbor::item_of(&[0x40]),
        payload: nona_cbor::item_of(&[0x40]),
        content: &[],
        signatures: nona_cbor::items_of(kani::slice::any_slice_of_array(&signatures)),
    };
    let result = record.verify(any_keys(kani::slice::any_slice_of_array(&keys)));
    if result.is_ok() {
        let (right, before) = (RIGHT.load(Relaxed), BEFORE.load(Relaxed));
        assert!(right > 0 && right == TAKEN.load(Relaxed) - before);
        kani::cover!(right == 2);
    }
    kani::cover!(result == Err(Refusal::Signatures));
    kani::cover!(result == Err(Refusal::NotAuthentic));
}

/// Whether the signatures were right, and with whose keys they were checked.
pub(crate) static IS_SIGNED: AtomicBool = AtomicBool::new(false);
pub(crate) static SIGNERS: AtomicUsize = AtomicUsize::new(0);

/// Stands in for [`Record::read`].
pub(crate) fn any_record<'a: 'a>(
    encoded: &'a [u8],
    _: &str,
    most: usize,
) -> Result<Record<'a>, Refusal> {
    assert_eq!(most, 1024);
    match kani::any() {
        0_u8 => Ok(Record {
            header: nona_cbor::item_of(&[0x40]),
            payload: nona_cbor::item_of(&[0x40]),
            content: encoded,
            signatures: nona_cbor::items_of(&[]),
        }),
        1 => Err(Refusal::Kind),
        _ => Err(Refusal::Malformed),
    }
}

/// Stands in for [`Record::verify`].
pub(crate) fn any_signatures<'a: 'a>(_: &Record<'a>, keys: Keys<'_>) -> Result<(), Refusal> {
    SIGNERS.store(crate::key::proofs::place_of(&keys), Relaxed);
    let is_signed = kani::any();
    IS_SIGNED.store(is_signed, Relaxed);
    if is_signed {
        Ok(())
    } else {
        Err(Refusal::NotAuthentic)
    }
}
