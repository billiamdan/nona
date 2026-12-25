// SPDX-License-Identifier: MIT OR Apache-2.0

//! Large bodies in the notation of `spec/vectors/README.md`, and random stories about them.

use std::collections::HashMap;

use nona_coap::{BadBlock, Block, BlockSize, Body, Part};
use nona_testkit::{Random, hex, unhex};

pub const SIZES: [usize; 7] = [16, 32, 64, 128, 256, 512, 1024];

/// Runs the notation of `spec/vectors/README.md` for `02-blocks.txt`.
#[derive(Default)]
pub struct Story {
    bodies: HashMap<String, Body>,
}

impl Story {
    pub fn run(&mut self, line: &str) -> String {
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

/// Steps that mostly make sense.
pub fn random_story(random: &mut Random) -> Vec<(String, String)> {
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
