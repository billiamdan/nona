// SPDX-License-Identifier: MIT OR Apache-2.0

//! Proofs for Kani: whatever arrives, the reader does not panic, nothing in it
//! overflows, and it comes to an end. They hold for every value of up to
//! [`LONGEST`] bytes, and for every number.

use super::*;

const LONGEST: usize = 16;

/// Two different values never say the same.
#[kani::proof]
#[kani::unwind(17)]
fn there_is_one_form() {
    let value: [u8; LONGEST] = kani::any();
    let value = kani::slice::any_slice_of_array(&value);
    if let Ok(header) = Header::read(value) {
        let same = header.write::<LONGEST>().expect("it can be written");
        assert!(same.as_slice() == value);
        assert!(header.number.is_none_or(|number| number < 1 << 40));
        kani::cover!(
            header.number.is_some_and(|number| number > 1000)
                && header
                    .id_context
                    .is_some_and(|id_context| id_context.len() > 1)
                && header.kid.is_some_and(|kid| kid.len() > 1)
        );
    }
}

/// What is written says the same when it is read.
#[kani::proof]
#[kani::unwind(17)]
fn there_and_back() {
    let (id_context, kid): ([u8; 4], [u8; 4]) = kani::any();
    let header = Header {
        number: kani::any(),
        id_context: kani::any::<bool>().then(|| kani::slice::any_slice_of_array(&id_context)),
        kid: kani::any::<bool>().then(|| kani::slice::any_slice_of_array(&kid)),
    };
    kani::assume(header.number.is_none_or(|number| number < 1 << 40));
    let written = header.write::<LONGEST>().expect("there is room");
    let same = Header::read(written.as_slice()).expect("it can be read");
    assert_eq!(same.number, header.number);
    assert!(same.id_context == header.id_context);
    assert!(same.kid == header.kid);
    kani::cover!(written.as_slice().len() == 15);
}
