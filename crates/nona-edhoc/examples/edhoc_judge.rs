// SPDX-License-Identifier: MIT OR Apache-2.0

//! A tool for the tests: it reads lines in the notation of `spec/vectors/README.md` for
//! `02-edhoc.txt`, without their results, and answers each with one line. That is what
//! `session_judge` does on the C side. `firmware/core/tests/edhoc_outside.py` lets both of
//! them talk to implementations by other people.

#[path = "../tests/common/mod.rs"]
mod common;

use std::io::{BufRead as _, Write as _};

fn main() -> std::io::Result<()> {
    let mut story = common::Story::default();
    for line in std::io::stdin().lock().lines() {
        println!("{}", story.run(&line?));
        // Whoever asks may wait for the answer.
        std::io::stdout().flush()?;
    }
    Ok(())
}
