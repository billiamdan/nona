// SPDX-License-Identifier: MIT OR Apache-2.0

//! Proofs for Kani: bodies are cut and put together without a gap, an overlap or a
//! byte outside, for every size of a body and of a block, and for every value of an
//! option. Nothing panics, and nothing overflows.

use super::*;

/// The longest value of an option, and the longest mark, that the proofs look at.
const LONGEST: usize = Token::MAX_SIZE + 1;

fn any_size() -> BlockSize {
    let exponent = kani::any();
    kani::assume(exponent <= BlockSize::LARGEST.exponent);
    BlockSize { exponent }
}

fn any_block() -> Block {
    let number = kani::any();
    kani::assume(number <= MAX_NUMBER);
    Block {
        number,
        more: kani::any(),
        size: any_size(),
    }
}

/// All that a block can be.
fn is_block(block: Block) -> bool {
    block.number <= MAX_NUMBER && block.size <= BlockSize::LARGEST
}

fn any_mark() -> Option<Token> {
    let bytes: [u8; Token::MAX_SIZE] = kani::any();
    let mark = Token::new(kani::slice::any_slice_of_array(&bytes));
    if kani::any() { mark } else { None }
}

#[kani::proof]
fn a_value() {
    let bytes: [u8; LONGEST] = kani::any();
    let value = kani::slice::any_slice_of_array(&bytes);
    match Block::read(value) {
        Ok(block) => {
            assert!(value.len() <= 3 && is_block(block));
            kani::cover!(block.number == MAX_NUMBER && block.more);
        }
        Err(BadBlock::Length) => assert!(value.len() > 3),
        Err(reason) => {
            assert!(value.len() <= 3 && reason == BadBlock::Size);
            kani::cover!();
        }
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn there_and_back() {
    let block = any_block();
    let value = block.value();
    let value = value.as_slice();
    assert!(value.len() <= 3 && value.first() != Some(&0));
    assert_eq!(Block::read(value), Ok(block));
    kani::cover!(value.len() == 3);
}

/// Every size of a block, and no other.
#[kani::proof]
#[kani::unwind(9)]
fn a_size() {
    let bytes = kani::any();
    match BlockSize::new(bytes) {
        Some(size) => {
            assert!(size.bytes() == bytes && (16..=1024).contains(&bytes));
            kani::cover!(bytes == 1024);
        }
        None => assert!(!bytes.is_power_of_two() || bytes < 16 || bytes > 1024),
    }
}

/// Whatever is asked for, the part is one of the body.
#[kani::proof]
fn a_part() {
    let (total, largest, asked) = (kani::any(), any_size(), kani::any());
    let asked = if asked { Some(any_block()) } else { None };
    let Ok(part) = Part::cut(total, largest, asked) else {
        // The first block is always there.
        assert!(asked.is_some_and(|asked| asked.number > 0));
        return;
    };
    assert!(part.begin <= total && part.size <= total - part.begin);
    let Some(block) = part.block else {
        assert!(asked.is_none() && part.begin == 0 && part.size == total);
        kani::cover!(total == 1024);
        return;
    };
    assert!(is_block(block) && block.size <= largest && part.begin == block.begin());
    if let Some(asked) = asked {
        assert!(block.size <= asked.size && part.begin == asked.begin());
    }
    let left = total - part.begin;
    if block.more {
        assert!(part.size == block.size.bytes() && part.size < left);
        kani::cover!(part.begin > 0);
    } else {
        assert!(part.size <= block.size.bytes() && part.size == left);
        kani::cover!(part.begin > 0);
    }
}

/// The next one begins where this one ends.
#[kani::proof]
fn the_next_block() {
    let (sent, confirmed) = (any_block(), any_block());
    if let Ok(next) = sent.after(confirmed) {
        assert!(is_block(next) && confirmed.number == sent.number);
        assert_eq!(next.begin(), sent.begin() + sent.size.bytes());
        assert!(next.size <= sent.size && next.size <= confirmed.size);
        kani::cover!(next.size < sent.size);
    }
}

/// One block, after any others.
#[kani::proof]
#[kani::unwind(10)]
fn a_body() {
    let limit = kani::any();
    let next: Option<usize> = kani::any();
    kani::assume(next.is_none_or(|next| next <= limit));
    let mut body = Body {
        limit,
        next,
        mark: any_mark(),
    };
    let before = body.clone();
    let block = if kani::any() { Some(any_block()) } else { None };
    let bytes: [u8; LONGEST] = kani::any();
    let mark = kani::slice::any_slice_of_array(&bytes);
    let mark = if kani::any() { Some(mark) } else { None };
    let size = kani::any();

    match body.put(block, mark, size) {
        Ok((begin, is_complete)) => {
            assert!(begin <= limit && size <= limit - begin && body.limit == limit);
            // The next one comes after it, or there is none.
            assert_eq!(body.next, (!is_complete).then(|| begin + size));
            if begin > 0 {
                // There is no gap in front of it, and it belongs to the same body.
                assert!(before.next == Some(begin) && before.mark == body.mark);
            }
            kani::cover!(begin > 0 && is_complete);
            kani::cover!(begin == 0 && !is_complete);
        }
        Err(_) => {
            assert!(body.next == before.next && body.mark == before.mark);
            kani::cover!();
        }
    }
}

/// What one side cuts, the other side puts together, whatever the sizes that both
/// want.
#[kani::proof]
#[kani::unwind(10)]
fn a_whole_body() {
    let (total, largest) = (kani::any(), any_size());
    let asked = if kani::any() { Some(any_block()) } else { None };
    let Ok(part) = Part::cut(total, largest, asked) else {
        return;
    };
    // All parts before this one have arrived.
    let mut body = Body {
        limit: total,
        next: Some(part.begin),
        mark: None,
    };
    let is_last = part.begin + part.size == total;
    let put = body.put(part.block, None, part.size);
    assert_eq!(put, Ok((part.begin, is_last)));
    if is_last {
        kani::cover!(part.begin > 0);
        return;
    }
    let block = part.block.expect("the whole body would be the last part");
    match block.after(block) {
        Ok(next) => assert_eq!(body.next, Some(next.begin())),
        Err(_) => assert_eq!(block.number, MAX_NUMBER),
    }
    kani::cover!(part.begin > 0);
}
