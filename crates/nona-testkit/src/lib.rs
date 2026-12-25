// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the tests of several crates share: hexadecimal, the files with test
//! vectors, random numbers that can be repeated, and the C side's answers.
//!
//! Nothing here is ever part of a node. Where something is wrong it panics,
//! because that is how a test fails.

use std::fmt::Write as _;
use std::io::{BufRead as _, BufReader, BufWriter, Write as _};
use std::process::{Command, Stdio};

/// Bytes in lower-case hexadecimal, and `-` for no bytes, as in the files with
/// test vectors.
pub fn hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".into();
    }
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").expect("a string takes everything");
        text
    })
}

/// The reverse of [`hex`].
pub fn unhex(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    let digits: Vec<u8> = text
        .chars()
        .map(|c| match c {
            '0'..='9' | 'a'..='f' => c.to_digit(16).expect("a digit") as u8,
            _ => panic!("not hexadecimal: {text}"),
        })
        .collect();
    assert!(
        !digits.is_empty() && digits.len().is_multiple_of(2),
        "two digits for each byte: {text}"
    );
    digits
        .chunks(2)
        .map(|pair| pair[0] << 4 | pair[1])
        .collect()
}

/// The lines of a file with test vectors that are not empty and not comments.
/// The last one, `cases` and a number, is checked and left out. Only lines for
/// which `is_case` holds are counted.
pub fn vector_lines(file: &str, is_case: impl Fn(&str) -> bool) -> Vec<&str> {
    let mut lines: Vec<&str> = file
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    let stated = lines
        .pop()
        .and_then(|line| line.strip_prefix("cases "))
        .expect("the last line gives the number of cases")
        .parse();
    let cases = lines.iter().filter(|line| is_case(line)).count();
    assert_eq!(stated, Ok(cases), "every case was read");
    lines
}

/// Random numbers, the same ones for the same seed: SplitMix64. Or somebody else makes the
/// first choices, such as a fuzzer.
#[derive(Debug, Clone)]
pub struct Random {
    state: u64,
    /// One byte for each choice, the last one first.
    choices: Vec<u8>,
}

impl Random {
    /// Begins with a seed.
    pub fn new(seed: u64) -> Self {
        Random {
            state: seed,
            choices: Vec::new(),
        }
    }

    /// Takes the first choices from these bytes. After that it goes on as with the seed 0.
    pub fn from_choices(choices: &[u8]) -> Self {
        Random {
            state: 0,
            choices: choices.iter().rev().copied().collect(),
        }
    }

    /// Any number.
    pub fn number(&mut self) -> u64 {
        if let Some(choice) = self.choices.pop() {
            // Any number has to be possible, and a small one as likely as a large one.
            let size = usize::from(choice % 9);
            let bytes = self
                .choices
                .split_off(self.choices.len().saturating_sub(size));
            return bytes
                .iter()
                .fold(0, |number, &byte| number << 8 | u64::from(byte));
        }
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number from 0 to `limit - 1`.
    pub fn below(&mut self, limit: usize) -> usize {
        match self.choices.pop() {
            Some(choice) if limit <= 256 => usize::from(choice) % limit,
            Some(choice) => {
                self.choices.push(choice);
                (self.number() % limit as u64) as usize
            }
            None => (self.number() % limit as u64) as usize,
        }
    }

    /// True once in `n` times.
    pub fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    /// One of these.
    pub fn choose<'a, T>(&mut self, from: &'a [T]) -> &'a T {
        &from[self.below(from.len())]
    }

    /// This many bytes.
    pub fn bytes(&mut self, count: usize) -> Vec<u8> {
        let one = |_| match self.choices.pop() {
            Some(choice) => choice,
            None => self.number() as u8,
        };
        (0..count).map(one).collect()
    }

    /// Changes, removes or inserts one byte, or cuts the message short.
    pub fn damage(&mut self, message: &mut Vec<u8>) {
        let at = self.below(message.len() + 1);
        let byte = self.number() as u8;
        match self.below(6) {
            0 => message.truncate(at),
            1 => message.insert(at, byte),
            2 => message.push(byte),
            _ if at == message.len() => {}
            3 => _ = message.remove(at),
            4 => message[at] = byte,
            _ => message[at] ^= 1 << (byte % 8),
        }
    }
}

/// A number from the environment, or the default.
pub fn setting(name: &str, default: u64) -> u64 {
    match std::env::var(name) {
        Ok(text) => text
            .parse()
            .unwrap_or_else(|_| panic!("{name} is a number")),
        Err(_) => default,
    }
}

/// Puts questions, one line each, to a program that the build of the C core
/// makes, and compares its answers with those of the Rust side.
///
/// Each story is a list of questions that belong together, with the answers of
/// the Rust side. If the two sides differ, the story up to that point is shown.
/// Returns how many answers were compared.
pub fn compare_with_c(
    program: &str,
    stories: impl Iterator<Item = Vec<(String, String)>> + Send + 'static,
) -> usize {
    let path = format!(
        "{}/../../build/firmware-core/{program}",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut c = Command::new(&path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("build the C core first ({path}: {error})"));

    // One thread asks while this one listens, so that neither side has to wait
    // for a full pipe.
    let mut pipe = BufWriter::new(c.stdin.take().expect("a pipe to the program"));
    let (sender, asked) = std::sync::mpsc::channel();
    let asking = std::thread::spawn(move || {
        for story in stories {
            let questions: Vec<String> = story.iter().map(|(line, _)| line.clone()).collect();
            if sender.send(story).is_err() {
                return; // The other thread has found a difference.
            }
            for question in questions {
                writeln!(pipe, "{question}").expect("the program listens");
            }
        }
    });
    let mut answers = BufReader::new(c.stdout.take().expect("a pipe from the program")).lines();
    let mut compared = 0;
    for story in asked {
        for (i, (question, rust)) in story.iter().enumerate() {
            let c = answers
                .next()
                .expect("one answer for each question")
                .expect("an answer in text");
            if *rust != c {
                let before: String = story[..i]
                    .iter()
                    .map(|(question, answer)| format!("{question} = {answer}\n"))
                    .collect();
                panic!("the two sides differ:\n{before}{question}\nRust: {rust}\n   C: {c}");
            }
            compared += 1;
        }
    }
    asking.join().expect("every question was asked");
    assert!(answers.next().is_none(), "one answer for each question");
    assert!(c.wait().expect("the program ends").success());
    compared
}
