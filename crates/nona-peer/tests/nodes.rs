// SPDX-License-Identifier: MIT OR Apache-2.0

//! One conversation from the shared key to a followed value, over UDP on this machine: two
//! programs that know nothing of each other but the key, each with a folder for what has to
//! survive a loss of power. One is a node and the other one its Head, and each can be the Rust
//! side (`examples/coap_node.rs`) or the C side (`firmware/core/tests/coap_node.c`). And what
//! each of the two does when something has happened to its files.
//!
//! The C side has to be built first. That is why the tests are ignored unless they are asked for:
//!
//! ```text
//! cmake -S firmware/core -B build/firmware-core && cmake --build build/firmware-core
//! cargo test --workspace -- --ignored
//! ```

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

/// More than anything here takes, also on a computer that is busy.
const PATIENCE: Duration = Duration::from_secs(100);
/// As long as such a key can be, 64 bytes. The ones that take its place have 32.
const FIRST_KEY: &str = concat!(
    "key 0731 ",
    "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
    "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a\n",
);

/// A program that is ended when this goes away.
struct Running {
    program: Child,
    tell: ChildStdin,
    lines: Receiver<String>,
    port: String,
}

impl Running {
    /// `role` is also the name of the folder. The port is 0 if any will do.
    fn new(program: &Path, role: &str, place: &Path, port: &str, other: Option<&str>) -> Self {
        let mut program = Command::new(program)
            .args([role, place.join(role).to_str().expect("a name"), port])
            .args(other)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|error| panic!("build the C core first ({program:?}: {error})"));
        let (sender, lines) = channel();
        let output = BufReader::new(program.stdout.take().expect("a pipe"));
        std::thread::spawn(move || {
            output
                .lines()
                .map_while(Result::ok)
                .try_for_each(|line| sender.send(line))
        });
        let mut running = Running {
            tell: program.stdin.take().expect("a pipe"),
            program,
            lines,
            port: String::new(),
        };
        running.port = running.expect("ready ");
        running
    }

    /// The next line that begins like this, and what stands behind that. Others may come
    /// before it, but not one that says that something is wrong.
    fn expect(&self, beginning: &str) -> String {
        loop {
            let line = self.lines.recv_timeout(PATIENCE);
            let line = line.unwrap_or_else(|_| panic!("no line with {beginning:?}"));
            if let Some(rest) = line.strip_prefix(beginning) {
                return rest.into();
            }
            let is_harmless = ["news", "silent", "session"]
                .iter()
                .any(|w| line.starts_with(w));
            assert!(is_harmless, "{line:?} instead of {beginning:?}");
        }
    }

    fn ask(&mut self, line: &str, beginning: &str) -> String {
        writeln!(self.tell, "{line}").expect("the program listens");
        self.expect(beginning)
    }

    /// Follows the temperature until it has changed three times.
    fn follow(&mut self) {
        let first = self.ask("follow temperature", "follow ");
        let (number, first) = first.split_once(" 2.05 ").expect("a number and a value");
        let mut values = vec![first.to_string()];
        for _ in 0..3 {
            values.push(self.expect(&format!("news {number} 2.05 ")));
        }
        assert!(values.is_sorted_by(|a, b| a < b), "{values:?}");
    }
}

impl Drop for Running {
    /// As if the power had failed.
    fn drop(&mut self) {
        _ = self.program.kill();
        _ = self.program.wait();
    }
}

/// The C side and the Rust side.
fn programs() -> [PathBuf; 2] {
    let c = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../build/firmware-core/coap_node");
    // Cargo builds the examples together with the tests, and puts them next to these.
    let here = std::env::current_exe().expect("this program has a place");
    let folder = here.ancestors().nth(2).expect("a folder");
    [c, folder.join("examples/coap_node")]
}

fn converse(name: &str, node_program: &Path, head_program: &Path) {
    let place = std::env::temp_dir().join(format!("nona-{}-{name}", std::process::id()));
    for role in ["node", "head"] {
        std::fs::create_dir_all(place.join(role)).expect("a folder");
        std::fs::write(place.join(role).join("state"), FIRST_KEY).expect("a file");
    }
    let state = |role: &str| {
        let text = std::fs::read_to_string(place.join(role).join("state"));
        text.expect("the state is there")
            .lines()
            .map(String::from)
            .collect::<Vec<_>>()
    };
    // The Head erases the older key when it has heard the node under the new session. That can
    // take a moment.
    let keys = |role: &str| {
        let mut lines = state(role);
        lines.retain(|line| line.starts_with("key"));
        lines
    };
    let both_have_the_same_key = || {
        let is_so = || keys("head") == keys("node") && keys("node").len() == 1;
        (0..1000).any(|_| {
            is_so() || {
                std::thread::sleep(Duration::from_millis(20));
                false
            }
        })
    };

    let mut head = Running::new(head_program, "head", &place, "0", None);
    let mut node = Running::new(node_program, "node", &place, "0", Some(&head.port));
    node.expect("session");
    node.follow();
    let after_one = state("node");
    assert_ne!(after_one[0], FIRST_KEY.trim_end(), "the first key is gone");
    let seen = format!("seen {} 0", head.port);
    assert!(after_one.len() == 3 && after_one[1].starts_with("session "));
    assert_eq!(after_one[2], seen, "where the Head was");
    assert!(
        both_have_the_same_key(),
        "{after_one:?} {:?}",
        state("head")
    );

    // The node has its session in the storage, and goes on with it.
    let (node_port, head_port) = (node.port.clone(), head.port.clone());
    drop(node);
    node = Running::new(node_program, "node", &place, &node_port, Some(&head_port));
    node.follow();
    assert_eq!(state("node"), after_one, "that was no handshake");

    // The Head has lost its own. It calls, and the node finds out and makes another one.
    drop(head);
    head = Running::new(head_program, "head", &place, &head_port, Some(&node_port));
    node.expect("session");
    node.follow();
    assert_ne!(state("node")[0], after_one[0], "that was a handshake");
    assert!(
        both_have_the_same_key(),
        "{:?} {:?}",
        state("node"),
        state("head")
    );

    drop((node, head));
    std::fs::remove_dir_all(&place).expect("the folder goes");
}

#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn from_the_shared_key_to_a_followed_value() {
    let [c, rust] = programs();
    std::thread::scope(|scope| {
        scope.spawn(|| converse("c-rust", &c, &rust));
        scope.spawn(|| converse("rust-c", &rust, &c));
        scope.spawn(|| converse("c-c", &c, &c));
        scope.spawn(|| converse("rust-rust", &rust, &rust));
    });
}

/// What a node says that begins with these files, or `None` if it does not begin. If it does, it
/// ends without an error, because nobody tells it anything.
fn begins(program: &Path, state: &str, number: Option<&str>) -> Option<String> {
    let folder = std::env::temp_dir().join(format!("nona-{}-files", std::process::id()));
    std::fs::create_dir_all(&folder).expect("a folder");
    let file = folder.join("state");
    std::fs::write(&file, state).expect("a file");
    let which = || std::fs::metadata(&file).expect("a file").ino();
    let before = which();
    if let Some(number) = number {
        std::fs::write(folder.join("number-1"), number).expect("a file");
    }
    let words = ["node", folder.to_str().expect("a name"), "0"];
    let ended = Command::new(program).args(words).output();
    let is_new = which() != before;
    std::fs::remove_dir_all(&folder).expect("the folder goes");
    let ended =
        ended.unwrap_or_else(|error| panic!("build the C core first ({program:?}: {error})"));
    let begins = ended.status.success();
    // What it has read may not have reached the disk, so it writes that once more.
    assert!(is_new || !begins, "{program:?}");
    begins.then(|| String::from_utf8(ended.stdout).expect("a text"))
}

/// Whether a node begins with a key that is set by hand, and with this in the file for its numbers.
fn begins_by_hand(program: &Path, number: &str) -> bool {
    let file = std::env::temp_dir().join(format!("nona-{}-by-hand", std::process::id()));
    std::fs::write(&file, number).expect("a file");
    let name = file.to_str().expect("a name");
    let secret = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a";
    let words = [secret, "-", "01", "02", name, "known", "0"];
    let ended = Command::new(program).args(words).output();
    std::fs::remove_file(&file).expect("the file goes");
    ended.expect("the program is there").status.success()
}

/// A program that took them for something else could use numbers twice, or another key than the
/// other node has. Without its numbers, a session is of no use any more, and the node has to make
/// another one (section 3.9). Without the shared key it can do nothing.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn nobody_goes_on_with_damaged_files() {
    let session = "session 2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a 2a2a2a2a2a2a2a2a 01 02 1\n";
    let state = format!("{FIRST_KEY}{session}");
    let is_cut = state.trim_end();
    let is_too_long = &state.replacen("2a", "2a2a", 1);
    for program in &programs() {
        // Without a file for its numbers, the session is new.
        for number in [None, Some("100\n")] {
            let says = begins(program, &state, number).expect("it begins");
            assert!(!says.contains("no-session"), "{program:?} {number:?}");
        }
        assert!(begins_by_hand(program, "100\n"), "{program:?}");
        // In C, strtoull makes 100 of the last one.
        let minus = "-18446744073709551516\n";
        for number in ["", "\0\0\0\0", "100", "100abc\n", "100 200\n", minus] {
            let says = begins(program, &state, Some(number)).expect("it begins");
            assert!(says.contains("no-session"), "{program:?} {number:?}");
            assert!(!begins_by_hand(program, number), "{program:?} {number:?}");
        }
        for state in ["", is_cut, is_too_long, session] {
            let says = begins(program, state, None);
            assert_eq!(says, None, "{program:?} {state:?}");
        }
    }
}
