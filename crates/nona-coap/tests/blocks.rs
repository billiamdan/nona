// SPDX-License-Identifier: MIT OR Apache-2.0

//! Large bodies: the test vectors, whole transfers, and the comparison with the C
//! side.

use std::collections::HashMap;

use nona_coap::{BadBlock, Block, BlockSize, Body, Code, Part};
use nona_testkit::{Random, compare_with_c, hex, setting, unhex, vector_lines};

const VECTORS: &str = include_str!("../../../spec/vectors/02-blocks.txt");

/// Runs the notation of `spec/vectors/README.md` for `02-blocks.txt`.
#[derive(Default)]
struct Story {
    bodies: HashMap<String, Body>,
}

impl Story {
    fn run(&mut self, line: &str) -> String {
        self.try_run(line)
            .unwrap_or_else(|refusal| format!("refused {}", refusal.name()))
    }

    fn try_run(&mut self, line: &str) -> Result<String, BadBlock> {
        let read = |value: &str| match value {
            "none" => Ok(None),
            value => Block::read(&unhex(value)).map(Some),
        };
        let show = |block: Block| hex(block.value().as_slice());
        let number = |word: &str| word.parse::<usize>().expect("a number");
        let words: Vec<&str> = line.split(' ').collect();
        Ok(match words[..] {
            ["block", value] => {
                let block = Block::read(&unhex(value))?;
                let more = if block.more() { "more" } else { "last" };
                let (number, size) = (block.number(), block.size().bytes());
                format!("is {number} {more} {size} as {}", show(block))
            }
            ["cut", total, largest, asked] => {
                let largest = BlockSize::new(number(largest)).expect("a size");
                let part = Part::cut(number(total), largest, read(asked)?)?;
                let value = part.block.map_or("none".into(), show);
                format!("{value} {} {}", part.begin, part.size)
            }
            ["after", sent, confirmed] => {
                let [sent, confirmed] = [sent, confirmed].map(|value| read(value).transpose());
                show(sent.unwrap()?.after(confirmed.unwrap()?)?)
            }
            ["body", name, limit] => {
                self.bodies.insert(name.into(), Body::new(number(limit)));
                "ok".into()
            }
            ["put", name, value, mark, size] => {
                let mark = (mark != "none").then(|| unhex(mark));
                let body = self.bodies.get_mut(name).expect("a body");
                let (begin, is_complete) = body.put(read(value)?, mark.as_deref(), number(size))?;
                format!("at {begin}{}", if is_complete { " complete" } else { "" })
            }
            _ => panic!("not a step of a story: {line}"),
        })
    }
}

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

const SIZES: [usize; 7] = [16, 32, 64, 128, 256, 512, 1024];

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

/// Steps that mostly make sense.
fn random_story(random: &mut Random) -> Vec<(String, String)> {
    let mut story = Story::default();
    let mut log = Vec::new();
    let mut step = |line: String| {
        let result = story.run(&line);
        log.push((line, result.clone()));
        result
    };
    let limit = *random.choose(&[0, 40, 300, 5000]);
    step(format!("body b {limit}"));
    let (mut begin, mut size) = (0, *random.choose(&SIZES));
    let marks = ["none", "-", "a1", "0102030405060708", "010203040506070809"];
    let mut mark = *random.choose(&marks);
    for _ in 0..12 {
        if random.one_in(6) && size > 16 {
            size /= 2;
        }
        if random.one_in(15) {
            mark = *random.choose(&marks);
        }
        let more = !random.one_in(6);
        let number = match random.below(12) {
            0 => 0,
            1 => random.below(1 << 20),
            2 => begin / size + 1,
            _ => begin / size,
        };
        let value = number << 4 | usize::from(more) << 3 | (size / 16).trailing_zeros() as usize;
        let mut value = (value as u32).to_be_bytes()[1..].to_vec();
        while value.first() == Some(&0) && !random.one_in(9) {
            value.remove(0);
        }
        if random.one_in(12) {
            random.damage(&mut value);
        }
        let payload = match random.below(12) {
            0 => random.below(1200),
            _ if more => size,
            _ => random.below(size + 1),
        };
        let value = match random.below(20) {
            0 => "none".into(),
            _ => hex(&value),
        };
        let result = step(format!("put b {value} {mark} {payload}"));
        begin = match result.strip_prefix("at ") {
            Some(at) if !at.contains(' ') => at.parse::<usize>().unwrap() + payload,
            Some(_) => 0,
            None => begin,
        };
        step(format!("block {}", hex(&random.bytes(3))));
        let total = *random.choose(&[0, 16, 100, 1000, 70_000, 2_000_000_000]);
        let largest = *random.choose(&SIZES);
        step(format!("cut {total} {largest} {value}"));
        if value != "none" {
            let other = match random.below(4) {
                0 => hex(&random.bytes(2)),
                _ => value.clone(),
            };
            step(format!("after {value} {other}"));
        }
    }
    log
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
