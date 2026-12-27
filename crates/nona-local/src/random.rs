// SPDX-License-Identifier: MIT OR Apache-2.0

//! Random bytes that nobody can predict.

use std::fs::File;
use std::io::{self, Read as _};

/// The random number generator of the system. It is good enough for keys.
#[derive(Debug)]
pub struct Random(File);

impl Random {
    /// Opens it.
    pub fn open() -> io::Result<Self> {
        // On Linux the other one, urandom, also answers when the computer has just started and has
        // not gathered enough yet. This one waits for that. Only before version 5.6 of Linux it can
        // wait again later.
        File::open("/dev/random").map(Random)
    }

    /// Fills this. The bytes are written where they are wanted, because they can be a private key:
    /// a result would leave copies behind.
    ///
    /// # Panics
    ///
    /// If the system does not give any. Then no key would be a secret.
    pub fn fill(&mut self, bytes: &mut [u8]) {
        let filled = self.0.read_exact(bytes);
        filled.expect("the system always has random numbers");
    }
}

#[cfg(test)]
mod tests {
    use super::Random;

    #[test]
    fn no_two_are_the_same() {
        let mut random = Random::open().unwrap();
        let [mut one, mut other] = [[0; 32]; 2];
        random.fill(&mut one);
        random.fill(&mut other);
        assert!(one != other && one != [0; 32]);
    }
}
