// SPDX-License-Identifier: MIT OR Apache-2.0

//! A tool for the tests: it reads lines in the notation of `spec/vectors/README.md` for
//! `01-credentials.txt` and `01-making.txt`, without their results, and answers each with one line.
//! That is what `session_judge` does on the C side, except for the lines about making.
//! `firmware/core/tests/credential_outside.py` lets both of them deal with implementations by other
//! people.

#[path = "../tests/common/mod.rs"]
mod common;

use std::io::{BufRead as _, Write as _};

fn main() -> std::io::Result<()> {
    for line in std::io::stdin().lock().lines() {
        let line = line?;
        let answer = match line.starts_with("make-") {
            true => common::make(&line),
            false => common::answer(&line),
        };
        println!("{answer}");
        // Whoever asks may wait for the answer.
        std::io::stdout().flush()?;
    }
    Ok(())
}
