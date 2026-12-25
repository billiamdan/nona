// SPDX-License-Identifier: MIT OR Apache-2.0

//! Large bodies: the test vectors, whole transfers, and the comparison with the C
//! side.

mod oddities;

use std::collections::HashMap;

use nona_coap::{BadBlock, Block, BlockSize, Body, Code, Part};
use nona_testkit::{Random, compare_with_c, hex, setting, vector_lines};
use oddities::{SIZES, Story, random_story};

const VECTORS: &str = include_str!("../../../spec/vectors/02-blocks.txt");

#[test]
fn every_vector_has_the_stated_result() {
    let mut story = Story::default();
    for line in vector_lines(VECTORS, |line| line.contains(" = ")) {
        if line.starts_with("story ") {
            story = Story::default();
            continue;
        }
        let (step, expected) = line.split_once(" = ").expect("a step has a result");
        assert_eq!(story.run(step), expected, "{step}");
    }
}

#[test]
fn every_value_is_read_and_written_alike() {
    for value in 0..1_u32 << 24 {
        let [_, bytes @ ..] = value.to_be_bytes();
        let zeros = bytes.iter().take_while(|&&byte| byte == 0).count();
        match Block::read(&bytes) {
            Ok(block) => {
                assert_eq!(block.value().as_slice(), &bytes[zeros..]);
                assert_eq!(Block::read(&bytes[zeros..]), Ok(block));
                assert_eq!(block.begin(), (value as usize >> 4) << (4 + (value & 7)));
            }
            Err(refusal) => assert_eq!((refusal, value & 7), (BadBlock::Size, 7)),
        }
    }
}

/// Every body of up to 200 bytes in every combination of sizes, in both directions.
#[test]
fn whole_bodies_get_across() {
    let mut messages = 0;
    for total in 0..=200 {
        for sender in SIZES.map(|size| BlockSize::new(size).unwrap()) {
            for receiver in SIZES.map(|size| BlockSize::new(size).unwrap()) {
                // The receiver asks, first without a size and then with one.
                for asks in [false, true] {
                    let mut body = Body::new(total);
                    let first = Part::cut(1 << 20, receiver, None).unwrap().block;
                    let (mut asked, mut end) = (first.filter(|_| asks), 0);
                    loop {
                        messages += 1;
                        let part = Part::cut(total, sender, asked).unwrap();
                        assert_eq!(part.begin, end);
                        end += part.size;
                        let put = body.put(part.block, Some(b"mark"), part.size);
                        assert_eq!(put, Ok((part.begin, end == total)));
                        if end == total {
                            break;
                        }
                        let block = part.block.expect("more follows");
                        asked = Some(block.after(block).unwrap());
                    }
                }
                // The sender sends, and the receiver may want smaller blocks.
                let mut body = Body::new(total);
                let (mut next, mut end) = (None, 0);
                loop {
                    messages += 1;
                    let part = Part::cut(total, sender, next).unwrap();
                    let (begin, is_complete) = body.put(part.block, None, part.size).unwrap();
                    assert_eq!(begin, end);
                    end += part.size;
                    if is_complete {
                        break;
                    }
                    let sent = part.block.expect("more follows");
                    let [low] = [sent.value().as_slice().last().unwrap() & 0xf0 | 8];
                    let mut confirmed = sent.value().as_slice().to_vec();
                    let exponent = SIZES.iter().position(|&s| s == receiver.bytes()).unwrap();
                    *confirmed.last_mut().unwrap() = low | exponent as u8;
                    next = Some(sent.after(Block::read(&confirmed).unwrap()).unwrap());
                }
                assert_eq!(end, total);
            }
        }
    }
    assert!(messages > 50_000);
}

#[test]
fn random_steps_reach_every_refusal() {
    let mut results: HashMap<String, u32> = HashMap::new();
    let mut random = Random::new(1);
    for (_, result) in (0..5_000).flat_map(|_| random_story(&mut random)) {
        let first = match result.split_once(' ') {
            Some(("refused", refusal)) => refusal.to_string(),
            Some(("at", rest)) if rest.ends_with("complete") => "complete".into(),
            Some((first, _)) => first.into(),
            None => "done".into(),
        };
        *results.entry(first).or_default() += 1;
    }
    for expected in [
        "at",
        "complete",
        "block-length",
        "block-size",
        "block-payload",
        "incomplete",
        "too-large",
        "no-such-block",
        "other-block",
    ] {
        let count = results.get(expected).copied().unwrap_or(0);
        assert!(count > 100, "{expected}: {results:?}");
    }
}

/// See messages.rs.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn rust_and_c_agree() {
    let mut random = Random::new(setting("NONA_SEED", 2));
    let values = (0..=u16::MAX).map(|value| {
        let line = format!("block {}", hex(&value.to_be_bytes()));
        let result = Story::default().run(&line);
        vec![(line, result)]
    });
    let stories = (0..setting("NONA_STORIES", 5_000)).map(move |_| random_story(&mut random));
    assert!(compare_with_c("session_judge", values.chain(stories)) > 65_536);
}

#[test]
fn a_refusal_has_an_answer() {
    let answers = [
        (BadBlock::Length, Code(0x82)),
        (BadBlock::Size, Code(0x80)),
        (BadBlock::Payload, Code(0x80)),
        (BadBlock::Incomplete, Code(0x88)),
        (BadBlock::TooLarge, Code(0x8d)),
        (BadBlock::NoSuchBlock, Code(0x80)),
    ];
    for (refusal, code) in answers {
        assert_eq!(refusal.answer(), code);
    }
}

#[test]
fn sizes() {
    let sizes: Vec<usize> = (0..3000)
        .filter_map(BlockSize::new)
        .map(BlockSize::bytes)
        .collect();
    assert_eq!(sizes, SIZES);
    assert_eq!(BlockSize::LARGEST.bytes(), 1024);
}
