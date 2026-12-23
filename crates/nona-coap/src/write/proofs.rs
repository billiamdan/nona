// SPDX-License-Identifier: MIT OR Apache-2.0

//! Proofs for Kani: whatever is written, the writer does not panic, nothing in it
//! overflows, and it comes to an end. They hold for values and buffers of up to
//! [`LONGEST`] bytes, for every option number, and for one call after any others.
//!
//! That what is written reads back the same is proved with the reader.

use super::*;
use crate::read::proofs::any_option;

const LONGEST: usize = 16;

/// How many bytes follow the first one of an option because of this value in it.
fn extension(value: usize) -> usize {
    match value {
        0..=12 => 0,
        13..=268 => 1,
        _ => 2,
    }
}

#[kani::proof]
#[kani::unwind(17)]
fn one_call() {
    let mut memory: [u8; LONGEST] = kani::any();
    let capacity = kani::any();
    kani::assume(capacity <= LONGEST);
    let (size, number, closed) = (kani::any(), kani::any(), kani::any());
    let mut writer = Writer {
        buffer: &mut memory[..capacity],
        size,
        number,
        impossible: false,
        closed,
    };
    let content: [u8; LONGEST] = kani::any();
    let content = kani::slice::any_slice_of_array(&content);
    let bytes = match kani::any() {
        0 => {
            let next: u16 = kani::any();
            writer.option(next, content);
            assert_eq!(writer.impossible, closed || next < number);
            assert!(writer.impossible || writer.number == next);
            1 + extension(next.saturating_sub(number).into())
                + extension(content.len())
                + content.len()
        }
        1 => {
            writer.payload(content);
            assert!(writer.closed && writer.impossible == closed);
            usize::from(!content.is_empty()) + content.len()
        }
        _ => {
            let wanted = kani::any();
            let place = writer.payload_space(wanted).map(|place| place.len());
            assert!(place.is_none_or(|place| place == wanted));
            assert!(writer.closed && writer.impossible == closed);
            wanted.saturating_add((wanted > 0).into())
        }
    };
    // All bytes count, also those that do not fit. So once something did not fit,
    // nothing after it ever does.
    let bytes = if writer.impossible { 0 } else { bytes };
    assert_eq!(writer.size, size.saturating_add(bytes));
    kani::cover!(writer.size > size && writer.size == capacity);
    kani::cover!(writer.size > capacity);
}

/// A message that did not fit is never handed out, and neither is an impossible one.
#[kani::proof]
#[kani::stub(crate::read::take, any_option)]
#[kani::unwind(17)]
fn the_end() {
    let mut memory: [u8; LONGEST] = kani::any();
    let (size, impossible) = (kani::any(), kani::any());
    let buffer = kani::slice::any_slice_of_array_mut(&mut memory);
    let room = buffer.len();
    let writer = Writer {
        buffer,
        size,
        number: kani::any(),
        impossible,
        closed: kani::any(),
    };
    match writer.finish() {
        Ok(message) => {
            assert!(!impossible && size <= room && message.encoded().len() == size);
            kani::cover!(size > 3);
        }
        Err(WriteError::NoSpace { needed }) => assert!(needed == size && size > room),
        Err(WriteError::Impossible) => assert!(impossible || size <= room),
    }
}

#[kani::proof]
fn half_a_byte() {
    let value = kani::any();
    match Half::of(value) {
        Some(half) => {
            assert!(value <= 269 + u32::from(u16::MAX));
            assert!(half.half < 15 && half.more().len() <= 2);
        }
        None => assert!(value > 269 + u32::from(u16::MAX)),
    }
    kani::cover!(value > 269);
}
