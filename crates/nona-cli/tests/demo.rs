// SPDX-License-Identifier: MIT OR Apache-2.0

//! The exit demo of Phase 0 (`docs/roadmap.md`), with the real programs: `nonad`, `nona` and the
//! simulated node, from an empty folder to the request that is refused. `docs/demo.md` says how to
//! play it by hand.
//!
//! The node is in C and has to be built first, and `nonad` comes from another crate. That is why
//! the test is ignored unless it is asked for:
//!
//! ```text
//! cmake -S firmware/core -B build/firmware-core && cmake --build build/firmware-core
//! cargo test --workspace -- --ignored
//! ```

use std::cell::RefCell;
use std::collections::HashSet;
use std::io::{self, BufRead as _, BufReader, ErrorKind, Write as _};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nona_capability::{Descriptor, Request};
use nona_coap::{Code, Datagram, Kind, Token, option};
use nona_local::talk::{self, Ask};
use nona_testkit::unhex;

const NONA: &str = env!("CARGO_BIN_EXE_nona");
const NODE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../build/firmware-core/simulated-node"
);
/// Nothing in here takes longer. If both the Head and the node are started again, it is 15 seconds.
const PATIENCE: Duration = Duration::from_secs(60);
const READ: [&str; 3] = ["read", "lamp", "temperature"];

/// A folder that goes away with the test.
struct Place(PathBuf);

impl Drop for Place {
    fn drop(&mut self) {
        _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A program that goes on until somebody stops it.
struct Program {
    name: &'static str,
    child: Child,
    input: ChildStdin,
    lines: Receiver<String>,
}

impl Program {
    fn start(name: &'static str, path: &Path, command: &mut Command) -> Self {
        let child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn();
        let mut child = child
            .unwrap_or_else(|error| panic!("build everything first ({}: {error})", path.display()));
        let output = BufReader::new(child.stdout.take().expect("a pipe"));
        let (sender, lines) = channel();
        std::thread::spawn(move || {
            for line in output.lines().map_while(Result::ok) {
                println!("{name:>6} | {line}");
                if sender.send(line).is_err() {
                    return;
                }
            }
        });
        Program {
            name,
            input: child.stdin.take().expect("a pipe"),
            child,
            lines,
        }
    }

    /// Waits for a line that begins with this, and returns what stands behind it.
    fn says(&self, words: &str) -> String {
        let end = Instant::now() + PATIENCE;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) => {
                    if let Some(rest) = line.strip_prefix(words) {
                        return rest.to_owned();
                    }
                }
                Err(_) => panic!("{} does not say {words:?}", self.name),
            }
        }
    }

    fn hears(&mut self, line: &str) {
        writeln!(self.input, "{line}").expect("it listens");
    }
}

/// It loses its power, so to speak.
impl Drop for Program {
    fn drop(&mut self) {
        _ = self.child.kill();
        _ = self.child.wait();
    }
}

/// Everything between the node and the Head goes through here, over the loopback interface, and is
/// written down.
struct Wire {
    /// The node takes this for the port of the Head.
    port: u16,
    /// Where the Head really is. In here it has another port after every start.
    head: Arc<Mutex<Option<SocketAddr>>>,
    taken: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Wire {
    fn new() -> Self {
        let open = || Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port"));
        let (to_node, to_head) = (open(), open());
        let port = to_node.local_addr().expect("an address").port();
        let taken: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let head: Arc<Mutex<Option<SocketAddr>>> = Arc::default();
        // The node has another port after every start as well, and says so by sending something.
        let node: Arc<Mutex<Option<SocketAddr>>> = Arc::default();

        let pass_on = |from: Arc<UdpSocket>, to: Arc<UdpSocket>, goes_to_head: bool| {
            let (taken, head, node) = (taken.clone(), head.clone(), node.clone());
            std::thread::spawn(move || {
                let mut buffer = [0; 2000];
                loop {
                    let Ok((size, sender)) = from.recv_from(&mut buffer) else {
                        continue;
                    };
                    let datagram = &buffer[..size];
                    taken.lock().expect("a list").push(datagram.to_vec());
                    if goes_to_head {
                        *node.lock().expect("an address") = Some(sender);
                    }
                    let receiver = if goes_to_head { &head } else { &node };
                    if let Some(address) = *receiver.lock().expect("an address") {
                        // If nobody is there, it is lost.
                        _ = to.send_to(datagram, address);
                    }
                }
            });
        };
        pass_on(to_node.clone(), to_head.clone(), true);
        pass_on(to_head, to_node, false);
        Wire { port, head, taken }
    }

    fn taken(&self) -> Vec<Vec<u8>> {
        self.taken.lock().expect("a list").clone()
    }
}

/// A realm in a folder of its own, and the wire between its Head and its node.
struct Demo {
    place: Place,
    wire: Wire,
    /// The public key of the node, and what it offers.
    introduction: RefCell<[Vec<u8>; 2]>,
    /// Every file that was there when somebody looked, with its name.
    files_so_far: RefCell<Vec<(String, Vec<u8>)>>,
}

impl Demo {
    fn new(name: &str) -> Self {
        // The path of a socket must not be long.
        let folder = format!("nona-{name}-{}", std::process::id());
        Demo {
            place: Place(std::env::temp_dir().join(folder)),
            wire: Wire::new(),
            introduction: RefCell::default(),
            files_so_far: RefCell::default(),
        }
    }

    fn folder(&self, name: &str) -> PathBuf {
        self.place.0.join(name)
    }

    /// Starts the Head.
    fn head(&self) -> Program {
        // Cargo puts it next to nona if it builds the whole workspace.
        let path = Path::new(NONA).with_file_name("nonad");
        let mut command = Command::new(&path);
        command.env("NONA_FOLDER", &self.place.0);
        let head = Program::start("nonad", &path, command.args(["--port", "0"]));
        let address = head.says("Listening at ").parse().expect("an address");
        *self.wire.head.lock().expect("an address") = Some(address);
        head
    }

    /// Starts the node with this firmware.
    fn node(&self, firmware: &str) -> Program {
        let mut command = Command::new(NODE);
        command.arg(self.folder("lamp"));
        command.args(["--head", &self.wire.port.to_string()]);
        command.args(["--firmware", firmware]);
        let node = Program::start("node", Path::new(NODE), &mut command);
        node.says("ready at the port ");
        node
    }

    /// The owner makes the realm, and admits the node to it.
    fn begins(&self) {
        let lamp = self.folder("lamp");
        let lamp = lamp.to_str().expect("a text");
        let admit = [
            "admit", "lamp", "--tag", "kitchen", "--yes", NODE, lamp, "--admit",
        ];
        self.fails(&admit, "nona init");
        self.done(&["init", "--yes"]);
        // Whoever was interrupted says it again, and the root key is written once more.
        let root_key = || std::fs::metadata(self.folder("owner/realm")).map(|it| it.ino());
        let before = root_key().expect("a file");
        self.done(&["init", "--yes"]);
        assert_ne!(root_key().expect("a file"), before);

        // This is what the node says to whoever wants to admit it.
        let mut command = Command::new(NODE);
        let node = Program::start("node", Path::new(NODE), command.args([lamp, "--admit"]));
        let introduction = ["key ", "descriptor "].map(|word| unhex(&node.says(word)));
        drop(node);
        *self.introduction.borrow_mut() = introduction;
        assert!(self.done(&admit).contains("lamp is admitted"));
        self.fails(&admit, "the node has ended");
        self.look_at_files();
    }

    fn command(&self, words: &[&str]) -> Command {
        let mut command = Command::new(NONA);
        command.env("NONA_FOLDER", &self.place.0).args(words);
        command
    }

    /// The owner says something, and gets this number and these words.
    fn nona(&self, words: &[&str]) -> (Option<i32>, String) {
        let done = self.command(words).output().expect("it runs");
        let text = [done.stdout, done.stderr].concat();
        let text = String::from_utf8(text).expect("a text");
        (done.status.code(), text)
    }

    /// The same if it has to work.
    fn done(&self, words: &[&str]) -> String {
        self.ends(words, 0)
    }

    fn ends(&self, words: &[&str], with: i32) -> String {
        let (code, text) = self.nona(words);
        println!("\n$ nona {}\n{text}", words.join(" "));
        assert_eq!(code, Some(with), "{words:?}");
        text
    }

    /// The same if it has to fail with these words.
    fn fails(&self, words: &[&str], why: &str) {
        let text = self.ends(words, 1);
        assert!(text.contains(why), "{words:?}");
    }

    /// Says the same again and again until that works and the answer contains this.
    fn until(&self, words: &[&str], contains: &str) {
        let begun = Instant::now();
        loop {
            let (code, text) = self.nona(words);
            if code == Some(0) && text.contains(contains) {
                let waited = begun.elapsed().as_secs_f32();
                return println!("\n$ nona {} (after {waited:.1} s)\n{text}", words.join(" "));
            }
            assert!(begun.elapsed() < PATIENCE, "{words:?}: {text}");
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// Somebody who hears of every change.
    fn follows(&self, what: &str) -> Program {
        println!("\n$ nona follow lamp {what}");
        let mut command = self.command(&["follow", "lamp", what]);
        Program::start("follow", Path::new(NONA), &mut command)
    }

    /// Remembers what is in the files now.
    fn look_at_files(&self) {
        let files = self.files().into_iter();
        let some = files.filter(|(_, content)| !content.is_empty());
        let named = some.map(|(path, content)| (path.display().to_string(), content));
        self.files_so_far.borrow_mut().extend(named);
    }

    /// All files of the realm and of the node. The programs go on meanwhile, and a new file gets its
    /// name only when it is whole. So one that was there a moment ago can be gone. Then this looks at
    /// everything once more.
    fn files(&self) -> Vec<(PathBuf, Vec<u8>)> {
        let begun = Instant::now();
        loop {
            match self.files_now() {
                Ok(files) => return files,
                Err(error) => assert!(
                    error.kind() == ErrorKind::NotFound && begun.elapsed() < PATIENCE,
                    "{error}"
                ),
            }
        }
    }

    fn files_now(&self) -> io::Result<Vec<(PathBuf, Vec<u8>)>> {
        let mut folders = vec![self.place.0.clone()];
        let mut files = Vec::new();
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(folder)? {
                let path = entry?.path();
                let metadata = std::fs::metadata(&path)?;
                if metadata.is_dir() {
                    folders.push(path);
                } else if metadata.is_file() {
                    let mode = metadata.permissions().mode();
                    assert_eq!(mode & 0o077, 0, "others can open {}", path.display());
                    let content = std::fs::read(&path)?;
                    files.push((path, content));
                }
            }
        }
        Ok(files)
    }
}

fn is_temperature(text: &str) -> bool {
    let number = text.trim_end().strip_suffix(" °C");
    number
        .and_then(|number| number.parse::<f64>().ok())
        .is_some_and(|number| (20.5..=22.5).contains(&number))
}

/// Some of what the Head asks the node.
const REQUESTS: [(&str, Request<'static>); 3] = [
    ("reading the temperature", Request::Read(1)),
    ("following the relay", Request::Follow(2)),
    ("toggling the relay", Request::Invoke(3, &[])),
];

/// Whether these bytes occur anywhere in the others.
fn occurs(bytes: &[u8], among: &[u8]) -> bool {
    among.windows(bytes.len()).any(|window| window == bytes)
}

/// Eight bytes in a row are enough to recognise something.
const PIECE: usize = 8;

/// Which of these things an outsider can read in the datagrams: a short one as a whole, and any
/// piece of a longer one, because that can travel in parts.
fn readable<'a>(datagrams: &[Vec<u8>], things: &'a [(String, Vec<u8>)]) -> Vec<&'a str> {
    let pieces: HashSet<&[u8]> = datagrams.iter().flat_map(|it| it.windows(PIECE)).collect();
    let is_there = |content: &[u8]| match content.len() < PIECE {
        true => datagrams.iter().any(|datagram| occurs(content, datagram)),
        false => content.windows(PIECE).any(|piece| pieces.contains(piece)),
    };
    let found = things.iter().filter(|(_, content)| is_there(content));
    found.map(|(name, _)| &name[..]).collect()
}

/// What a datagram looks like from outside (`spec/02-session.md`, sections 1.1, 2.3 and 3.7).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Looks {
    /// Four bytes that say that something has arrived.
    Empty,
    /// One of the few messages with which the two agree on a key, or a call.
    Handshake,
    Protected,
}

fn looks(datagram: &[u8]) -> Option<Looks> {
    let read = Datagram::read(datagram).ok()?;
    if read.code == Code::EMPTY {
        return Some(Looks::Empty);
    }
    let options: Vec<(u16, &[u8])> = read.options().map(|it| (it.number, it.value)).collect();
    let numbers: Vec<u16> = options.iter().map(|(number, _)| *number).collect();
    let protected = [Code::POST, Code::CHANGED];
    let followed = [Code::FETCH, Code::CONTENT];
    let path = [&b".well-known"[..], b"edhoc"].map(|word| (option::URI_PATH, word));
    match &numbers[..] {
        [option::OSCORE] if protected.contains(&read.code) => Some(Looks::Protected),
        [option::OBSERVE, option::OSCORE] if followed.contains(&read.code) => {
            Some(Looks::Protected)
        }
        // The answers to a handshake say so in their format.
        [option::CONTENT_FORMAT] if read.code == Code::CHANGED => Some(Looks::Handshake),
        _ if read.code == Code::POST && options.starts_with(&path) => Some(Looks::Handshake),
        _ => None,
    }
}

/// Nobody can read what the Head and the node have said to each other.
fn look_at_the_wire(demo: &Demo) {
    let taken = demo.wire.taken();
    let mut counts = [0; 3];
    for datagram in &taken {
        let looks = looks(datagram).unwrap_or_else(|| panic!("what is this? {datagram:02x?}"));
        counts[looks as usize] += 1;
    }
    let [empty, handshake, protected] = counts;
    println!("{empty} empty datagrams, {handshake} of handshakes, {protected} protected ones");
    // Four messages make a session.
    assert!(handshake >= 4 && protected > 20);

    // The names that the owner has given, whatever stood in any file at any time, and what the Head
    // has asked. If somebody sent all that as it is, it would look like this.
    let mut things = vec![("the name".to_owned(), b"lamp".to_vec())];
    things.push(("the tag".to_owned(), b"kitchen".to_vec()));
    things.extend(demo.files_so_far.borrow().iter().cloned());
    let mut open: Vec<Vec<u8>> = things.iter().map(|(_, content)| content.clone()).collect();
    let [_, descriptor] = demo.introduction.borrow().clone();
    let descriptor = Descriptor::read(&descriptor).expect("a good one");
    for (name, request) in REQUESTS {
        let mut space = [0; 100];
        let message = descriptor.ask(&request, None, &mut space).expect("offered");
        let token = Token::new(b"1234").expect("a token");
        let mut space = [0; Datagram::MAX_SIZE];
        let datagram = Datagram::write(Kind::Confirmable, 1, token, &message, &mut space);
        let datagram = datagram.expect("it fits").to_vec();
        assert_eq!(looks(&datagram), None);
        open.push(datagram);
        // The first byte stands in front of the token there.
        things.push((name.to_owned(), message.encoded()[1..].to_vec()));
    }
    assert_eq!(readable(&taken, &things), [""; 0]);
    assert_eq!(readable(&open, &things).len(), things.len());
}

/// Everybody can end their program whenever they like, and that does no harm to the others.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn a_program_can_end_at_any_time() {
    let demo = Demo::new("ends");
    let head = demo.head();
    demo.begins();
    // The node does not run, so nothing ever happens that these could hear of. All of them go away.
    let (node, number) = ("lamp".into(), None);
    let follow = Ask::Follow { node, number }.write();
    for _ in 0..500 {
        // The Head does not take all of them. That is as it should be.
        match UnixStream::connect(demo.folder("head/socket")) {
            Ok(mut stream) => _ = talk::send(&mut stream, &follow),
            Err(_) => std::thread::sleep(Duration::from_millis(10)),
        }
    }
    demo.until(&["nodes"], "not connected");
    demo.done(&["log", "2000"]);
    demo.follows("switch").says("switch: not known yet");

    // Whoever forgets the last word gets a node that runs, and not one that wants to join. It must
    // not stay behind without anybody who sees it.
    let lamp = demo.folder("lamp");
    let lamp = lamp.to_str().expect("a text");
    demo.fails(&["admit", "other", NODE, lamp], "the node says: ready");
    drop(demo.node("1"));

    // The last word of a node gets lost. So nobody can know whether it has joined, and it has.
    let other = demo.folder("other");
    let other = other.to_str().expect("a text");
    let cut_off = format!("'{NODE}' '{other}' --admit | head -3");
    let admit = ["admit", "--yes", "other", "sh", "-c", &cut_off];
    let said = demo.ends(&admit, 3);
    assert!(said.contains("NOBODY KNOWS"), "{said}");
    let again = ["admit", "--yes", "other", NODE, other, "--admit"];
    demo.fails(&again, "this node belongs to a realm already");
    // An ID with a wrong digit is nobody's.
    let nobody = demo.done(&["withdraw", &"5a".repeat(32), "--yes"]);
    assert!(nobody.contains("does not know"), "{nobody}");

    // The Head ends while somebody waits. They cannot know what has come of it.
    let mut invoke = demo.command(&["invoke", "lamp", "toggle"]);
    let waiting = invoke.stderr(Stdio::piped()).spawn().expect("it runs");
    std::thread::sleep(Duration::from_millis(500));
    drop(head);
    let done = waiting.wait_with_output().expect("it ends");
    let said = String::from_utf8(done.stderr).expect("a text");
    assert_eq!(done.status.code(), Some(3), "{said}");
    assert!(said.contains("NOBODY KNOWS"), "{said}");
}

/// Somebody erases the folder of a node that still runs, and admits another node in the same place.
/// The old program must not write there. Otherwise a number of the new node could go down, and it
/// would use numbers twice (`spec/02-session.md`, section 1.3).
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn an_old_node_stays_out_of_a_new_folder() {
    let demo = Demo::new("erased");
    let _head = demo.head();
    demo.begins();
    let old = demo.node("1");
    old.says("a new session with the Head");
    let folder = demo.folder("lamp");
    let content = || {
        let mut all: Vec<_> = demo.files();
        all.retain(|(path, _)| path.starts_with(&folder));
        all.sort();
        all
    };
    let first = content();
    std::fs::remove_dir_all(&folder).expect("it is there");
    let place = folder.to_str().expect("a text");
    demo.done(&["admit", "--yes", "second", NODE, place, "--admit"]);
    let new = content();
    assert!(new != first && new.len() > 1);
    // A node stores its next number after eighty messages, and a few have gone out already. Because it
    // cannot do that here, it is silent after a hundred.
    for _ in 0..80 {
        assert_eq!(demo.nona(&READ).0, Some(0));
    }
    assert!(
        content() == new,
        "the old node has written into the new folder"
    );
}

/// Who has which key: the root key is only with the owner's program, and what the Head and the node
/// share is only with these two.
fn look_at_the_keys(demo: &Demo) {
    let files = demo.files();
    let content = |folder: &str| {
        let folder = demo.folder(folder);
        let file = files.iter().find(|(path, _)| path.starts_with(&folder));
        &file.expect("a file").1
    };
    let who_has = |secret: &[u8]| -> Vec<&str> {
        let all = files.iter().filter(|(_, content)| occurs(secret, content));
        let all = all.map(|(path, _)| path.strip_prefix(&demo.place.0).expect("it is in there"));
        let mut all: Vec<&str> = all.map(|path| path.to_str().expect("a text")).collect();
        all.sort();
        all
    };
    // The files are in CBOR. There a string of 32 bytes begins like this.
    let secrets = |content: &[u8]| -> Vec<Vec<u8>> {
        let places = (0..content.len()).filter(|&at| content[at..].starts_with(b"\x58\x20"));
        let strings = places.filter_map(|at| content.get(at + 2..at + 34));
        strings.map(<[u8]>::to_vec).collect()
    };
    let root = &secrets(content("owner/realm"))[0];
    assert_eq!(who_has(root), ["owner/realm"]);
    let shared = secrets(content("head/keys"));
    assert_eq!(shared.len(), 1);
    let who = who_has(&shared[0]);
    assert!(
        who[0].starts_with("head/keys/") && who[1..] == ["lamp/session"],
        "{who:?}"
    );
}

/// The node reads a simulated temperature and toggles a simulated relay. The traffic between the
/// two is unreadable. Withdrawing the credential of the node makes the next request fail.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn the_exit_demo_of_phase_0() {
    let demo = Demo::new("exit");
    let mut head = demo.head();
    demo.begins();
    look_at_the_keys(&demo);
    let mut node = demo.node("1");
    node.says("a new session with the Head");

    let temperature = demo.done(&READ);
    assert!(is_temperature(&temperature), "{temperature}");
    assert_eq!(demo.done(&["invoke", "lamp", "toggle"]), "done: on\n");
    assert_eq!(node.says("the relay is "), "ON");
    assert_eq!(demo.done(&["read", "lamp", "switch"]), "on\n");
    let follower = demo.follows("switch");
    // The Head may not know it yet, and says so then.
    follower.says("switch: on");
    assert_eq!(demo.done(&["write", "lamp", "switch", "off"]), "done\n");
    assert_eq!(node.says("the relay is "), "OFF");
    follower.says("switch: off");
    drop(follower);
    // Whoever looks right after a command does not see how it was before, however quick they are.
    for (now, before) in [("on", "off"), ("on", "off"), ("off", "on")] {
        demo.done(&["write", "lamp", "switch", now]);
        let shown = demo.done(&["show", "lamp"]);
        assert!(!shown.contains(&format!("now: {before}")), "{shown}");
        demo.until(&["show", "lamp"], &format!("now: {now}"));
    }
    demo.look_at_files();

    // Both lose their power, and find each other again. Nobody does anything for that, although the
    // node has other firmware now, because that offers the same.
    drop((head, node));
    demo.fails(&READ, "nonad does not run for the realm in");
    head = demo.head();
    node = demo.node("2");
    demo.until(&READ, "°C");
    assert_eq!(demo.done(&["invoke", "lamp", "toggle"]), "done: on\n");
    assert_eq!(node.says("the relay is "), "ON");

    demo.look_at_files();
    demo.done(&["withdraw", "lamp", "--yes"]);
    demo.fails(&READ, "this node is withdrawn");
    // For good.
    drop(head);
    head = demo.head();
    demo.fails(&["invoke", "lamp", "toggle"], "this node is withdrawn");
    let keys = std::fs::read_dir(demo.folder("head/keys")).expect("a folder");
    assert_eq!(keys.count(), 0, "the shared keys are gone");
    demo.done(&["log", "100"]);
    drop((head, node));
    look_at_the_wire(&demo);
}

/// A node that offers something else gets nothing to do until the owner has approved that.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn a_changed_offer_waits_for_the_owner() {
    let demo = Demo::new("offer");
    let _head = demo.head();
    demo.begins();
    let mut node = demo.node("1");
    demo.until(&READ, "°C");

    drop(node);
    node = demo.node("3");
    demo.until(&["nodes"], "SET ASIDE");
    demo.fails(&READ, "nona approve");
    let shown = demo.done(&["approve", "lamp", "--yes"]);
    for line in ["-   2  switch", "+   2  switch", "+   4  button"] {
        assert!(shown.contains(line), "{line} in {shown}");
    }
    demo.until(&READ, "°C");
    // A command has to prove now that it is new. And there is a button.
    assert_eq!(demo.done(&["write", "lamp", "switch", "on"]), "done\n");
    assert_eq!(node.says("the relay is "), "ON");
    let follower = demo.follows("button");
    follower.says("button: has not happened");
    node.hears("long");
    follower.says("button: a long press, ");
    demo.look_at_files();
    look_at_the_wire(&demo);
}
