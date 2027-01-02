// SPDX-License-Identifier: MIT OR Apache-2.0

//! The exit demo of Phase 0 (`docs/roadmap.md`), with the real programs: `nonad`, `nona` and the
//! simulated node, from an empty folder to the request that is refused. `docs/demo.md` says how to
//! play it by hand. And an attacker who records all of it and sends it again
//! (`attacker/attacker.py`).
//!
//! The node is in C and has to be built first, and `nonad` comes from another crate. That is why
//! the test is ignored unless it is asked for. The attacker needs Python 3.9 or later:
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
use nona_testkit::{hex, unhex};

const NONA: &str = env!("CARGO_BIN_EXE_nona");
const NODE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../build/firmware-core/simulated-node"
);
const ATTACKER: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../attacker/attacker.py");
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

    /// How often the relay of the node was switched since the last time that somebody has asked, and
    /// how many datagrams have arrived since its start. The node answers every line of its input. So
    /// nothing that it has said before is still on its way.
    fn counts(&mut self) -> (usize, usize) {
        self.hears("count");
        let mut switched = 0;
        loop {
            let line = self.lines.recv_timeout(PATIENCE).expect("an answer");
            if let Some(count) = line.strip_suffix(" datagrams have arrived") {
                return (switched, count.parse().expect("a number"));
            }
            switched += usize::from(line.starts_with("the relay is "));
        }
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

    /// Starts the Head with these words, and returns where it listens.
    fn head_with(&self, words: &[&str]) -> (Program, String) {
        // Cargo puts it next to nona if it builds the whole workspace.
        let path = Path::new(NONA).with_file_name("nonad");
        let mut command = Command::new(&path);
        command.env("NONA_FOLDER", &self.place.0).args(words);
        let head = Program::start("nonad", &path, &mut command);
        let address = head.says("Listening at ");
        (head, address)
    }

    /// Starts the Head, and the wire leads to it.
    fn head(&self) -> Program {
        let (head, address) = self.head_with(&["--port", "0"]);
        let address = address.parse().expect("an address");
        *self.wire.head.lock().expect("an address") = Some(address);
        head
    }

    /// Starts the node with these words, and returns where it is.
    fn node_with(&self, words: &[&str]) -> (Program, String) {
        let mut command = Command::new(NODE);
        command.arg(self.folder("lamp")).args(words);
        let node = Program::start("node", Path::new(NODE), &mut command);
        let ready = node.says("ready at ");
        let (address, _) = ready.split_once(',').expect("and something else");
        (node, address.to_owned())
    }

    /// Starts the node with this firmware at the end of the wire.
    fn node(&self, firmware: &str) -> Program {
        let head = format!("127.0.0.1:{}", self.wire.port);
        self.node_with(&["--head", &head, "--firmware", firmware]).0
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

/// Whoever mistypes an address hears that, and no node runs somewhere else. If they make no mistake,
/// the node finds its Head where that was when the node was admitted.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn a_node_is_where_it_was_told_to_be() {
    let demo = Demo::new("where");
    // On Linux a computer has all addresses that begin with 127.
    let (here, there) = match cfg!(target_os = "linux") {
        true => ("127.0.0.2", "127.0.0.3"),
        false => ("127.0.0.1", "127.0.0.1"),
    };
    let (_head, address) = demo.head_with(&["--address", here, "--port", "0"]);
    assert!(address.starts_with(here));
    demo.begins();

    let refused = |words: [&str; 2], why: &str| {
        let mut command = Command::new(NODE);
        let done = command.arg(demo.folder("lamp")).args(words).output();
        let done = done.expect("it runs");
        let said = String::from_utf8(done.stderr).expect("a text");
        assert!(
            done.status.code() == Some(1) && said.contains(why),
            "{said}"
        );
    };
    // It is for documentation (RFC 5737), so this computer does not have it.
    refused(["--address", "192.0.2.7"], "it cannot be at 192.0.2.7");
    for many in ["0.0.0.0", "255.255.255.255", "224.0.0.1", "239.1.2.3"] {
        refused(["--address", many], "behind --address stands ");
        refused(["--head", &format!("{many}:5683")], "behind --head stands ");
    }
    for wrong in [
        "localhost",
        "127.0.0",
        "127.0.0.1:",
        "127.0.0.1:0",
        "::1",
        "",
    ] {
        refused(["--address", wrong], "behind --address stands ");
        refused(["--head", wrong], "behind --head stands ");
    }
    refused(["--head", "127.0.0.1"], "with its port");
    refused(["--head", "127.0.0.1:65536"], "with its port");

    let (node, own) = demo.node_with(&["--address", there]);
    assert!(own.starts_with(there));
    node.says("a new session with the Head");
    demo.done(&READ);
}

/// The attacker of `attacker/attacker.py` with these words.
fn attacker(words: &[&str]) -> Command {
    let mut command = Command::new("python3");
    command.args(["-I", ATTACKER]).args(words);
    command
}

/// The attacker has sent everything once more. Returns how many datagrams went to the node. Many of
/// those to the Head have to come back with an answer, or nothing has arrived there and nobody has
/// shown anything.
fn sent_to_node(attacker: &Program) -> usize {
    let said = attacker.says("That was everything: ");
    let numbers = said.split(' ').filter_map(|word| word.parse().ok());
    let numbers: Vec<usize> = numbers.collect();
    let [to_head, to_node, from_head, _] = numbers[..] else {
        panic!("how many? {said}");
    };
    assert!(to_head > 50 && to_node > 50 && from_head > 5, "{said}");
    to_node
}

/// Everything that has arrived here. All of it was sent before, so nothing else comes.
fn taken_at(socket: &UdpSocket) -> Vec<Vec<u8>> {
    let patience = Some(Duration::from_millis(300));
    socket.set_read_timeout(patience).expect("a time");
    let mut all = Vec::new();
    let mut buffer = [0; 2000];
    while let Ok((size, _)) = socket.recv_from(&mut buffer) {
        all.push(buffer[..size].to_vec());
    }
    all
}

/// These datagrams were sent once, and the attacker has sent them again: in order, backwards, mixed and
/// each three times, and twice with another bit changed in each.
fn look_at_copies(sent: &[Vec<u8>], copies: &[Vec<u8>]) {
    let count = sent.len();
    assert_eq!(copies.len(), 7 * count);
    let (in_order, rest) = copies.split_at(count);
    let (backwards, rest) = rest.split_at(count);
    let (mixed, changed) = rest.split_at(3 * count);
    assert_eq!(in_order, sent);
    assert!(backwards.iter().eq(sent.iter().rev()));
    let three_times = [sent, sent, sent].concat();
    assert_ne!(mixed, three_times, "that is not mixed");
    let sorted = |all: &[Vec<u8>]| {
        let mut all = all.to_vec();
        all.sort();
        all
    };
    assert_eq!(sorted(mixed), sorted(&three_times));
    for (copy, before) in changed.iter().zip(sent.iter().cycle()) {
        assert_eq!(copy.len(), before.len());
        let bits = copy
            .iter()
            .zip(before)
            .map(|(one, other)| (one ^ other).count_ones());
        assert_eq!(bits.sum::<u32>(), 1);
    }
}

/// An attacker who leaves something out would make every other test here worth less. So this one is the
/// Head and the node itself, and looks at each datagram that it gets.
#[test]
#[ignore = "needs Python"]
fn the_attacker_leaves_nothing_out() {
    let place = Place(std::env::temp_dir().join(format!("nona-copies-{}", std::process::id())));
    std::fs::create_dir(&place.0).expect("a folder");
    let recording = place.0.join("recording.pcap");
    let recording = recording.to_str().expect("a text");
    let open = || {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        socket.set_read_timeout(Some(PATIENCE)).expect("a time");
        let address = socket.local_addr().expect("an address").to_string();
        (socket, address)
    };
    let ((head, head_at), (node, node_at)) = (open(), open());
    let more = ["--head", &head_at, "--rounds", "2"];
    let mut relay = attacker(&[&["relay", recording][..], &more].concat());
    let mut relay = Program::start("relay", Path::new("python3"), &mut relay);
    let between = relay.says("The node finds its Head at ");

    // Each datagram is another one, and every third one gets an answer.
    let message = |number: u8, is_answer: bool| {
        let size = 4 + usize::from(number);
        vec![number ^ if is_answer { 0x80 } else { 0 }; size]
    };
    let (mut to_head, mut to_node) = (Vec::new(), Vec::new());
    let mut buffer = [0; 2000];
    // Nobody reads the copies before all of them are there, so there must not be too many. Linux has
    // room for about 240.
    for number in 0..20 {
        let question = message(number, false);
        node.send_to(&question, &between).expect("it goes out");
        let (size, from) = head.recv_from(&mut buffer).expect("it is passed on");
        assert_eq!(buffer[..size], question);
        to_head.push(question);
        if number % 3 == 0 {
            let answer = message(number, true);
            head.send_to(&answer, from).expect("it goes out");
            let (size, from) = node.recv_from(&mut buffer).expect("it is passed on");
            assert!(buffer[..size] == answer && from.to_string() == between);
            to_node.push(answer);
        }
    }
    let look = |attacker: &Program| {
        attacker.says("That was everything: 140 to the Head and 49 to the node. ");
        look_at_copies(&to_head, &taken_at(&head));
        look_at_copies(&to_node, &taken_at(&node));
    };
    relay.hears("");
    look(&relay);
    let mut replay = attacker(&[&["replay", recording, "--node", &node_at][..], &more].concat());
    let mut replay = Program::start("replay", Path::new("python3"), &mut replay);
    look(&replay);
    // Nobody has answered, so it must not look as if everything was in order.
    assert_eq!(replay.child.wait().expect("it ends").code(), Some(1));
}

/// The Head has to be as careful as the node. Somebody sends it all reports again that it has got from
/// a button, and it does not take a single press for a new one.
#[test]
#[ignore = "needs the C core in build/firmware-core, and Python"]
fn nobody_presses_a_button_with_an_old_report() {
    let demo = Demo::new("press");
    let (_head, address) = demo.head_with(&["--port", "0"]);
    demo.done(&["init", "--yes"]);
    let folder = demo.folder("lamp");
    let folder = folder.to_str().expect("a text");
    let admit = ["admit", "--yes", "lamp", NODE, folder, "--admit"];
    demo.done(&[&admit[..], &["--firmware", "3"]].concat());
    let recording = demo.folder("recording.pcap");
    let recording = recording.to_str().expect("a text");
    let mut relay = attacker(&["relay", recording, "--head", &address]);
    let mut relay = Program::start("relay", Path::new("python3"), &mut relay);
    let between = relay.says("The node finds its Head at ");
    let (mut node, own) = demo.node_with(&["--head", &between, "--firmware", "3"]);
    node.says("a new session with the Head");

    let follower = demo.follows("button");
    follower.says("button: has not happened");
    for (press, heard) in [("press", "a short press"), ("long", "a long press")] {
        node.hears(press);
        follower.says(&format!("button: {heard}"));
    }
    relay.hears("");
    let mut stranger = attacker(&["replay", recording, "--head", &address, "--node", &own]);
    let stranger = Program::start("replay", Path::new("python3"), &mut stranger);
    _ = sent_to_node(&relay) + sent_to_node(&stranger);

    // The next line of the follower is about the next press. None came before that.
    demo.until(&READ, "°C");
    node.hears("press");
    let line = follower.lines.recv_timeout(PATIENCE).expect("a line");
    let is_third = line.starts_with("button: a short press") && line.contains("3 times");
    assert!(is_third, "an old press counts: {line}");
}

/// Somebody stands between the Head and the node, records everything, and can read none of it. Then
/// they send all of it again: in order, backwards, mixed and with changed bits. Once it comes from
/// the addresses that the two take for each other, and once from a stranger. They do the same right
/// after the node was started again, and right after both were. The relay does not switch a single
/// time, and the Head takes no old report for news.
#[test]
#[ignore = "needs the C core in build/firmware-core, and Python"]
fn whatever_somebody_sends_again_changes_nothing() {
    let demo = Demo::new("again");
    // The Head comes back to the same port. So it must be none that a system gives to others meanwhile:
    // on Linux those begin with 32,768, and on macOS with 49,152.
    let port = (20_000 + std::process::id() % 10_000).to_string();
    let (mut head, address) = demo.head_with(&["--port", &port]);
    demo.begins();
    let recording = demo.folder("recording.pcap");
    let recording = recording.to_str().expect("a text");
    let mut relay = attacker(&["relay", recording, "--head", &address]);
    let mut relay = Program::start("relay", Path::new("python3"), &mut relay);
    let between = relay.says("The node finds its Head at ");
    let (mut node, mut own) = demo.node_with(&["--head", &between]);
    node.says("a new session with the Head");

    // So nearly every command would switch something if it came once more.
    let follower = demo.follows("switch");
    demo.done(&["invoke", "lamp", "toggle"]);
    for (value, before) in [("off", "on"), ("on", "off"), ("off", "on")] {
        follower.says(&format!("switch: {before}"));
        demo.done(&["write", "lamp", "switch", value]);
    }
    follower.says("switch: off");
    assert_eq!(node.counts().0, 4);
    demo.done(&READ);

    // Nobody can read anything. But the path of a handshake is open, so the search does find what
    // can be read.
    let request = |request| {
        let [_, descriptor] = demo.introduction.borrow().clone();
        let descriptor = Descriptor::read(&descriptor).expect("a good one");
        let mut space = [0; 100];
        let message = descriptor.ask(&request, None, &mut space).expect("offered");
        format!("0x{}", hex(&message.encoded()[1..]))
    };
    let mut things = vec!["lamp".to_owned(), "kitchen".to_owned()];
    things.extend(REQUESTS.map(|(_, it)| request(it)));
    for folder in ["head", "owner", "lamp"] {
        let folder = demo.folder(folder);
        things.extend([
            "--pieces-of".to_owned(),
            folder.to_str().expect("a text").to_owned(),
        ]);
    }
    let search = |more: &[&str]| {
        let mut search = attacker(&["search", recording, "--port", &port]);
        let done = search.args(&things).args(more).output().expect("it runs");
        let said = String::from_utf8([done.stdout, done.stderr].concat()).expect("a text");
        println!("{said}");
        (done.status.code(), said)
    };
    let (code, said) = search(&[]);
    assert!(code == Some(0) && said.contains(" 0 open\n0 of "), "{said}");
    let (code, said) = search(&[".well-known"]);
    assert!(
        code == Some(1) && said.contains("CAN READ THIS: .well-known\n1 of "),
        "{said}"
    );

    let mut follower = Some(follower);
    for restarts in ["nobody", "the node", "both"] {
        println!("\nEverything again, and before that {restarts} was started again");
        if restarts != "nobody" {
            drop(node);
            if restarts == "both" {
                drop((follower.take(), head));
                (head, _) = demo.head_with(&["--port", &port]);
            }
            (node, own) = demo.node_with(&["--head", &between]);
        }
        let (_, arrived_before) = node.counts();
        // Both at the same time, and the programs go on with whatever they have to do.
        relay.hears("");
        let mut stranger = attacker(&["replay", recording, "--head", &address, "--node", &own]);
        let stranger = Program::start("replay", Path::new("python3"), &mut stranger);
        let sent = sent_to_node(&relay) + sent_to_node(&stranger);

        demo.until(&READ, "°C");
        let (switched, arrived) = node.counts();
        assert_eq!(switched, 0, "the relay has switched");
        // If the node stands still for a moment, a few can get lost.
        let arrived = arrived - arrived_before;
        assert!(10 * arrived >= 9 * sent, "{arrived} of {sent} have arrived");
        assert_eq!(demo.done(&["read", "lamp", "switch"]), "off\n");
        let news = follower.iter().flat_map(|it| it.lines.try_iter());
        let news: Vec<String> = news.collect();
        assert!(!news.iter().any(|it| it.ends_with(": on")), "{news:?}");
    }

    // And the two still do what their owner wants, each thing once.
    assert_eq!(demo.done(&["invoke", "lamp", "toggle"]), "done: on\n");
    assert_eq!(node.counts().0, 1);
    let log = demo.done(&["log", "1000"]);
    let commands = log
        .lines()
        .filter(|it| it.contains("wants to invoke") || it.contains("wants to write"));
    assert_eq!(commands.count(), 5);
    drop((head, node));
}
