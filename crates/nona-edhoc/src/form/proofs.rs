// SPDX-License-Identifier: MIT OR Apache-2.0

//! Proofs for Kani: whatever arrives, the readers do not panic, nothing in them overflows, and
//! they come to an end. They hold for every message of up to [`LONGEST`] bytes. The check of
//! CBOR is proved in its own crate. Here any bytes stand for any items that fit into them.

use nona_cbor::Items;

use super::*;

const LONGEST: usize = 8;

/// An ID or a name stands in a message as RFC 9528, section 3.3.2, says: a single byte that is
/// a small integer by itself, and anything else as a byte string. This holds for every ID.
#[kani::proof]
#[kani::stub(nona_cbor::Item::read, nona_cbor::any_item)]
#[kani::unwind(9)]
fn an_id_and_its_form() {
    let bytes: [u8; Id::MAX_SIZE] = kani::any();
    let id = kani::slice::any_slice_of_array(&bytes);
    let mut buffer = [0; Id::MAX_SIZE + 1];
    let mut writer = Writer::new(&mut buffer);
    put_short(&mut writer, id);
    let Ok(written) = writer.finish() else {
        return;
    };
    let is_integer = matches!(id, [0..=0x17 | 0x20..=0x37]);
    let (head, content) = written.encoded().split_first().unwrap();
    match is_integer {
        true => assert!(*head == id[0] && content.is_empty()),
        false => assert!(usize::from(*head) == 0x40 + id.len() && content == id),
    }
    assert!(Id::new(id).is_some_and(|same| same.as_slice() == id));
    kani::cover!(is_integer);
    kani::cover!(!is_integer && id.len() == 1);
    kani::cover!(id.len() == Id::MAX_SIZE);
}

/// Stands in for [`read_string`], with the message as its content.
pub(crate) fn any_string(message: &[u8], _: usize) -> Result<&[u8], Refusal> {
    match kani::any() {
        0_u8 => Err(Refusal::TooLong),
        1 => Err(Refusal::Malformed),
        _ => Ok(message),
    }
}

/// Stands in for [`write_string`]. What it writes does not matter.
pub(crate) fn any_writing<'o>(_: &[u8], out: &'o mut [u8]) -> Result<&'o [u8], Refusal> {
    match kani::any() {
        0_u8 => Err(Refusal::NoSpace { needed: 0 }),
        1 => Err(Refusal::Failed),
        _ => Ok(out),
    }
}

/// Stands in for [`check_rest`].
pub(crate) fn any_rest(_: &[u8]) -> Result<(), Refusal> {
    match kani::any() {
        0_u8 => Err(Refusal::BadContent),
        1 => Err(Refusal::Critical),
        _ => Ok(()),
    }
}

fn any_message(bytes: &[u8; LONGEST]) -> &[u8] {
    kani::slice::any_slice_of_array(bytes)
}

#[kani::proof]
#[kani::stub(nona_cbor::Items::read, nona_cbor::any_sequence)]
#[kani::stub(<nona_cbor::Items as core::iter::Iterator>::next, nona_cbor::any_next)]
#[kani::unwind(10)]
fn any_message_1() {
    let bytes = kani::any();
    let message = any_message(&bytes);
    let read = Message1::read(Suite::Suite2, message);
    assert!(read.is_err() || message.len() >= 4);
    kani::cover!(read.is_ok());
    kani::cover!(matches!(read, Err(Refusal::Suite)));
}

#[kani::proof]
#[kani::stub(nona_cbor::Items::read, nona_cbor::any_sequence)]
#[kani::stub(<nona_cbor::Items as core::iter::Iterator>::next, nona_cbor::any_next)]
#[kani::unwind(10)]
fn what_was_encrypted() {
    let bytes = kani::any();
    let plaintext = any_message(&bytes);
    let read = Plaintext2::read(plaintext);
    kani::cover!(read.is_ok());
    let read = read_plaintext_3(plaintext);
    assert!(read.is_err() || plaintext.len() >= 2);
    kani::cover!(read.is_ok());
    let rest = check_rest(plaintext);
    kani::cover!(rest.is_ok() && !plaintext.is_empty());
    kani::cover!(rest == Err(Refusal::Critical));
}
