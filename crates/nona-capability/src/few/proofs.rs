// SPDX-License-Identifier: MIT OR Apache-2.0

//! The proof for Kani that a short list keeps what is put into it, in its order.

use super::*;

/// One more than there is room for.
const TOO_MANY: usize = MOST_VALUES + 1;

/// Any list with one part from each call.
pub(crate) fn any_few<T: Copy>(any: impl Fn() -> T) -> Few<T> {
    let count: usize = kani::any();
    kani::assume(count <= MOST_VALUES);
    let mut few = Few::EMPTY;
    for _ in 0..count {
        few.push(any());
    }
    few
}

#[kani::proof]
#[kani::unwind(6)]
fn a_list() {
    let items: [u8; TOO_MANY] = kani::any();
    let items = kani::slice::any_slice_of_array(&items);
    match Few::new(items) {
        Some(few) => {
            assert_eq!(few.len(), items.len());
            assert_eq!(few.is_empty(), items.is_empty());
            let place: usize = kani::any();
            assert_eq!(few.get(place), items.get(place).copied());
            assert_eq!(few.first(), items.first().copied());
            assert_eq!(few.iter().nth(1), items.get(1).copied());
            kani::cover!(few.len() == MOST_VALUES);
        }
        None => assert_eq!(items.len(), TOO_MANY),
    }
}
