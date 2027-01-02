// SPDX-License-Identifier: MIT OR Apache-2.0

//! How the simulated node joins the realm: `nona` starts its program, and the two talk through its
//! input and output (ADR-0047).
//!
//! **This is not the ceremony of ADR-0021.** That one has no chapter in the specification yet, and
//! comes with the first real node. What is missing here above all: the node does not prove that it
//! has the private key of its name (open question 55), and one that is admitted already cannot come
//! back this way (open question 59). A pipe between two programs of one user can do without both.
//!
//! Every line has a word and then bytes in hexadecimal, a number or an address. The node begins:
//!
//! ```text
//! stand-in 2             this way of joining, and its version
//! key HEX                its public key, as it stands in a record
//! descriptor HEX         what it offers
//! ```
//!
//! If the owner agrees, `nona` answers. Otherwise it closes the pipe.
//!
//! ```text
//! root HEX               the root of the realm
//! head HEX               the credential of the Head
//! credential HEX         that of the node
//! shared HEX HEX         the name of the key that the two share, and the key
//! address ADDRESS:PORT   where the Head listens, such as 127.0.0.1:5683
//! ```
//!
//! The node checks all of it, stores it, says `admitted` and ends. Or it says `refused` and why.

use std::io::{BufRead as _, BufReader, Write as _};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::Duration;

use nona_local::Secret;
use nona_local::talk::Admission;

use crate::connection::Failure;
use crate::words::{for_terminal, hex, unhex};

/// A program that is no node may say nothing at all. A node needs a moment to make its keys.
const PATIENCE: Duration = Duration::from_secs(10);

/// A program that is a node, and that wants to join a realm.
pub struct Newcomer {
    program: Child,
    tell: ChildStdin,
    hear: Receiver<String>,
    /// Its public key, as it stands in a record.
    pub key: Vec<u8>,
    pub descriptor: Vec<u8>,
}

impl Newcomer {
    /// Starts it, and hears who it is and what it offers.
    pub fn start(words: &[String]) -> Result<Self, String> {
        let [program, arguments @ ..] = words else {
            return Err("say which program the node is".into());
        };
        let mut child = Command::new(program)
            .args(arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|error| format!("{program}: {error}"))?;
        let mut newcomer = Newcomer {
            tell: child.stdin.take().ok_or("there is no pipe")?,
            hear: lines_of(child.stdout.take().ok_or("there is no pipe")?),
            program: child,
            key: Vec::new(),
            descriptor: Vec::new(),
        };
        let version = newcomer.line("stand-in")?;
        if version != "2" {
            return Err("this node joins a realm in another way".into());
        }
        let bytes = |text: String| unhex(&text).ok_or("the node does not say who it is");
        newcomer.key = bytes(newcomer.line("key")?)?;
        newcomer.descriptor = bytes(newcomer.line("descriptor")?)?;
        Ok(newcomer)
    }

    /// The next line, which has to begin with this word, and what stands behind that.
    fn line(&mut self, word: &str) -> Result<String, String> {
        let line = self.hear.recv_timeout(PATIENCE);
        let line = line.map_err(|error| match error {
            RecvTimeoutError::Timeout => "this program says nothing. Is it a node?",
            RecvTimeoutError::Disconnected => "the node has ended",
        })?;
        match line.split_once(' ') {
            Some((first, rest)) if first == word => Ok(rest.into()),
            _ => Err(said(&line)),
        }
    }

    /// Hands over what the Head has given for it, and waits until the node has stored that.
    pub fn joins(mut self, admission: &Admission) -> Result<(), Failure> {
        // The shared key is written where it does not move, and it is wiped with this.
        let key = hex_of(&admission.key);
        let told = (|| {
            writeln!(self.tell, "root {}", hex(&admission.root))?;
            writeln!(self.tell, "head {}", hex(&admission.head))?;
            writeln!(self.tell, "credential {}", hex(&admission.credential))?;
            write!(self.tell, "shared {} ", hex(&admission.key_name))?;
            self.tell.write_all(&key)?;
            writeln!(self.tell, "\naddress {}", admission.address)?;
            self.tell.flush()
        })();
        // Without the last line no node joins.
        told.map_err(|error: std::io::Error| format!("the node has ended: {error}"))?;
        // But from now on it can belong to the realm, unless it says that it does not.
        let what = match self.hear.recv_timeout(PATIENCE) {
            Ok(line) if line == "admitted" => return Ok(()),
            Ok(line) => return Err(said(&line).into()),
            Err(RecvTimeoutError::Timeout) => "the node says nothing any more",
            Err(RecvTimeoutError::Disconnected) => "the node has ended",
        };
        Err(Failure {
            text: format!(
                "{what}. Start the node now. If it says that it belongs to no realm, admit it once \
                 more"
            ),
            nobody_knows: true,
        })
    }
}

/// Whatever a node says is shown to people without what a terminal obeys.
fn said(line: &str) -> String {
    let some: String = for_terminal(line).chars().take(200).collect();
    format!("the node says: {some}")
}

/// Nobody else would end the program that was started for this. If the node has said that it is
/// admitted, it has nothing more to do.
impl Drop for Newcomer {
    fn drop(&mut self) {
        _ = self.program.kill();
        _ = self.program.wait();
    }
}

/// Everything that a program says, line by line. Only so can somebody wait for it for a while.
fn lines_of(output: ChildStdout) -> Receiver<String> {
    let (sender, lines) = channel();
    std::thread::spawn(move || {
        for line in BufReader::new(output).lines().map_while(Result::ok) {
            if sender.send(line).is_err() {
                return;
            }
        }
    });
    lines
}

/// The digits of a secret, which are as secret as itself.
fn hex_of(secret: &[u8]) -> Secret {
    let mut digits = Secret::new(2 * secret.len());
    for (pair, byte) in digits.chunks_mut(2).zip(secret) {
        for (digit, half) in pair.iter_mut().zip([byte >> 4, byte & 15]) {
            *digit = b"0123456789abcdef"[usize::from(half)];
        }
    }
    digits
}

#[cfg(test)]
mod tests {
    use super::hex_of;

    #[test]
    fn a_secret_has_the_same_digits_as_other_bytes() {
        let bytes: Vec<u8> = (0..=255).collect();
        assert_eq!(*hex_of(&bytes), *crate::words::hex(&bytes).as_bytes());
    }
}
