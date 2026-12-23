// SPDX-License-Identifier: MIT OR Apache-2.0

//! Proofs for Kani: whatever arrives, the reader does not panic, nothing in it
//! overflows, and it comes to an end. They hold for every message of up to
//! [`LONGEST`] bytes.
//!
//! Where options are taken in a row, [`any_option`] stands in for [`take`]. It
//! gives whatever `take` promises, and that promise is proved for `take` itself.

use super::*;
use crate::Writer;

/// The proofs grow with it, and the longest head of an option has five bytes.
const LONGEST: usize = 16;

pub(crate) fn any_option(bytes: &[u8], before: u16) -> Result<(CoapOption<'_>, &[u8]), Unreadable> {
    let (used, size) = (kani::any(), kani::any());
    if used == 0 {
        return Err(Unreadable::Reserved);
    }
    let after = bytes.get(used..).ok_or(Unreadable::Truncated)?;
    let (value, rest) = after.split_at_checked(size).ok_or(Unreadable::Truncated)?;
    let number = kani::any();
    kani::assume(number >= before);
    Ok((CoapOption { number, value }, rest))
}

#[kani::proof]
fn one_option() {
    let message: [u8; LONGEST] = kani::any();
    let bytes = kani::slice::any_slice_of_array(&message);
    let before = kani::any();
    if let Ok((option, rest)) = take(bytes, before) {
        // First come at least one byte, then the value, then the rest.
        assert!(option.value.as_ptr() > bytes.as_ptr());
        assert_eq!(option.value.as_ptr_range().end, rest.as_ptr());
        assert_eq!(rest.as_ptr_range().end, bytes.as_ptr_range().end);
        assert!(option.number >= before);
        kani::cover!(option.value.len() > 3 && rest.len() > 3);
    }
}

#[kani::proof]
#[kani::stub(take, any_option)]
#[kani::unwind(17)]
fn a_message() {
    let message: [u8; LONGEST] = kani::any();
    let bytes = kani::slice::any_slice_of_array(&message);
    if let Ok(message) = Message::read(bytes) {
        let (options, payload) = (message.options.left, message.payload);
        assert_eq!(message.encoded().as_ptr_range(), bytes.as_ptr_range());
        assert_eq!(message.code().0, bytes[0]);
        // One byte is the code, and one is the marker if there is a payload.
        let others = 1 + usize::from(!payload.is_empty());
        assert_eq!(others + options.len() + payload.len(), bytes.len());
        kani::cover!(options.len() > 3 && payload.len() > 3);
    }
}

#[kani::proof]
#[kani::stub(take, any_option)]
#[kani::unwind(17)]
fn options_alone() {
    let message: [u8; LONGEST] = kani::any();
    let bytes = kani::slice::any_slice_of_array(&message);
    if let Ok(options) = Options::read(bytes) {
        assert_eq!(options.left.as_ptr_range(), bytes.as_ptr_range());
        kani::cover!(bytes.len() > 3);
    }
}

#[kani::proof]
#[kani::stub(take, any_option)]
#[kani::unwind(18)]
fn one_after_the_other() {
    let message: [u8; LONGEST] = kani::any();
    let left = kani::slice::any_slice_of_array(&message);
    let options = Options { left, number: 0 };
    let mut count = 0;
    for option in options {
        assert!(option.value.len() < left.len());
        count += 1;
    }
    assert!(count <= left.len());
    kani::cover!(count > 3);
}

#[kani::proof]
#[kani::unwind(17)]
fn there_and_back() {
    let mut buffer = [0; 1 + 5 + LONGEST];
    let content: [u8; LONGEST] = kani::any();
    let value = kani::slice::any_slice_of_array(&content);
    let number = kani::any();
    let mut writer = Writer::new(&mut buffer, crate::Code::GET);
    writer.option(number, value);
    let written = writer.finish().expect("it is a message");
    let mut options = written.options();
    let option = options.next().expect("it has an option");
    assert_eq!(option.number, number);
    assert!(option.value == value);
    assert!(options.next().is_none() && written.payload().is_empty());
    kani::cover!(number > 1000 && value.len() == LONGEST);
}
