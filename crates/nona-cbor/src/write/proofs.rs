// SPDX-License-Identifier: MIT OR Apache-2.0

//! Proofs for Kani: whatever is written, the writer does not panic, nothing in it
//! overflows, and it comes to an end. They hold for content and buffers of up to
//! [`LONGEST`] bytes, for every number, and for one call after any others.
//!
//! Every item consists of a head, and for some of them of content after it. That
//! what is written reads back the same is proved with the reader.

use super::*;

const LONGEST: usize = 16;

/// Lets `append` do its work after any others, in a buffer of any size. It returns
/// how many bytes that should take. All of them count, also those that do not fit.
/// So once something did not fit, nothing after it ever does.
fn after_any_others(append: impl FnOnce(&mut Writer<'_>) -> usize) {
    let mut memory: [u8; LONGEST] = kani::any();
    let capacity = kani::any();
    kani::assume(capacity <= LONGEST);
    let size = kani::any();
    let mut writer = Writer {
        buffer: &mut memory[..capacity],
        size,
    };
    let bytes = append(&mut writer);
    assert_eq!(writer.size, size.saturating_add(bytes));
    kani::cover!(writer.size > size && writer.size == capacity);
    kani::cover!(writer.size > capacity);
}

#[kani::proof]
#[kani::unwind(9)]
fn a_head() {
    after_any_others(|writer| {
        let number = kani::any();
        writer.head(kani::any(), number);
        match number {
            0..24 => 1,
            24..0x100 => 2,
            0x100..0x1_0000 => 3,
            0x1_0000..0x1_0000_0000 => 5,
            _ => 9,
        }
    });
}

#[kani::proof]
#[kani::unwind(17)]
fn some_content() {
    let content: [u8; LONGEST] = kani::any();
    after_any_others(|writer| {
        let content = kani::slice::any_slice_of_array(&content);
        writer.put(content);
        content.len()
    });
}

/// A message that did not fit is never handed out. Both ways to end one begin with
/// this, and then the reader checks what they got.
#[kani::proof]
fn the_end() {
    let mut memory: [u8; LONGEST] = kani::any();
    let size = kani::any();
    let buffer = kani::slice::any_slice_of_array_mut(&mut memory);
    let room = buffer.len();
    match (Writer { buffer, size }).written() {
        Ok(written) => {
            assert!(size <= room && written.len() == size);
            kani::cover!(size > 3);
        }
        Err(WriteError::NoSpace { needed }) => assert!(needed == size && size > room),
        Err(WriteError::Refused(_)) => panic!("nothing has been checked yet"),
    }
}
