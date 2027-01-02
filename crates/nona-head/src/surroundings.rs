// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a Head needs from the computer on which it runs.

use std::net::SocketAddr;

use nona_local::Secret;
use nona_local::talk::Reply;

/// Everything that the decisions of a Head need from outside, apart from the time, which comes with
/// each call. So the tests can run them with a clock of their own, and with a storage that loses
/// its power in the middle of something.
pub trait Surroundings {
    /// Fills this with random bytes that nobody can predict. A private key can be made of them, so
    /// nobody else may keep them.
    fn random(&mut self, bytes: &mut [u8]);

    /// What is in this file, or `None` if there is none. The name can have a folder in front.
    fn read(&mut self, name: &str) -> Result<Option<Secret>, String>;

    /// The names of all files in this folder.
    fn names(&mut self, folder: &str) -> Result<Vec<String>, String>;

    /// Puts this into the file, in the place of what was there.
    ///
    /// `true` says that it is there after a loss of power. `false` says that nothing has changed,
    /// and that nothing of it can get there any more. **If nobody can say which of the two it is,
    /// this does not return,** and the program ends. After the next start it reads what there is.
    fn store(&mut self, name: &str, content: &[u8]) -> bool;

    /// Erases the file, if it is there. The result is as above.
    fn erase(&mut self, name: &str) -> bool;

    /// Sends a datagram. It can get lost, and the Head does not hear of that.
    fn send(&mut self, to: SocketAddr, datagram: &[u8]);

    /// Tells something to whoever has asked over this connection. `false` if nobody is there any
    /// more.
    fn tell(&mut self, client: u64, reply: Reply) -> bool;

    /// Adds a line to the log. It is for people, and nothing relies on it: after a loss of power
    /// the last lines can be gone.
    fn log(&mut self, line: &str);

    /// The last lines of the log, so many at most.
    fn last_lines(&mut self, count: usize) -> Vec<String>;
}
