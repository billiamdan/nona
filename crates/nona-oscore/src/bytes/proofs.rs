// SPDX-License-Identifier: MIT OR Apache-2.0

//! Proofs for Kani.

use super::*;

/// The number that these bytes stand for.
fn read(bytes: &[u8]) -> u64 {
    let step = |number, &byte| number << 8 | u64::from(byte);
    bytes.iter().fold(0, step)
}

/// It holds for every number.
#[kani::proof]
#[kani::unwind(9)]
fn the_shortest_form() {
    let number = kani::any();
    let (integer, partial_iv) = (Shortest::integer(number), Shortest::partial_iv(number));
    let (integer, partial_iv) = (integer.as_slice(), partial_iv.as_slice());
    assert_eq!(read(integer), number);
    assert!(integer.first() != Some(&0));
    if number == 0 {
        assert!(partial_iv == [0]);
    } else {
        assert!(partial_iv == integer);
    }
    kani::cover!(integer.len() == 3);
}

/// It holds for two parts of up to eight bytes, and not more than eight in all.
#[kani::proof]
#[kani::unwind(9)]
fn joined_parts() {
    let (first, second): ([u8; 8], [u8; 8]) = kani::any();
    let first = kani::slice::any_slice_of_array(&first);
    let second = kani::slice::any_slice_of_array(&second);
    match Few::<8>::join(&[first, second]) {
        Some(few) => {
            let (start, end) = few.as_slice().split_at(first.len());
            assert!(start == first && end == second);
            kani::cover!(first.len() > 1 && second.len() > 1);
        }
        None => assert!(first.len() + second.len() > 8),
    }
}
