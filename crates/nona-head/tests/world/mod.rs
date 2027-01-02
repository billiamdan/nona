// SPDX-License-Identifier: MIT OR Apache-2.0

//! A Head, a node and an owner in a world whose time, network and storage belong to the test. A day
//! passes in a moment there, any datagram can get lost, and the power can fail at any write.
//!
//! The Head is the one of `nonad`. The node is the simulated one, in C: the program
//! `firmware/extension/judge.c`, which gets everything from here. Only the owner is made up.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader, Write as _};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::panic::{AssertUnwindSafe, catch_unwind, panic_any};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::rc::Rc;
use std::sync::Once;

use nona_capability::Descriptor;
use nona_coap::{Datagram, Kind, option};
use nona_credential::{Draft, DraftHolder, Id, Key, MAX_SIZE, Root, Signer};
use nona_crypto::{Signature, SigningKey};
use nona_head::{Head, Surroundings};
use nona_local::Secret;
use nona_local::talk::{Admission, Ask, HeadView, Reply, Standing, State, Want, Why};
use nona_testkit::{Random, hex, unhex};

const HEAD_PORT: u16 = 5683;
/// Where the Head listens. In this world everybody has the same address, and only the ports differ.
const HEAD: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, HEAD_PORT);
/// The port of somebody between the two.
const MIDDLE_PORT: u16 = 39_999;
/// Some of the numbers in `nona_extension_status`.
pub const NOT_ADMITTED: i64 = 1;
const ADMITTED: i64 = 2;
pub const NOT_MINE: i64 = 3;
pub const DAMAGED: i64 = 4;
const NOT_STORED: i64 = 5;
pub const SECOND: u64 = 1000;
pub const MINUTE: u64 = 60 * SECOND;

/// The capabilities of the simulated node.
pub const TEMPERATURE: u8 = 1;
pub const RELAY: u8 = 2;
pub const TOGGLE: u8 = 3;
pub const BUTTON: u8 = 4;

/// What is left of the write at which a program ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Left {
    /// The power has failed, and it is on the disk.
    All,
    /// The power has failed, and everything is as before.
    Nothing,
    /// Somebody has killed the program. The next one reads the new file, but that is not on the
    /// disk yet. If the power fails before it was written once more, the old one is back.
    ForNow,
}

/// A storage that survives, and what happens to the next writes.
#[derive(Default)]
pub struct Disk {
    pub files: BTreeMap<String, Vec<u8>>,
    pub writes: usize,
    /// The writes at which the program ends, by their place among all of them.
    pub cuts: BTreeMap<usize, Left>,
    /// What is on the disk itself, if a file reads as something else.
    behind: BTreeMap<String, Option<Vec<u8>>>,
    /// These writes fail, and nothing changes: from this one on, and so many.
    pub refuses: Option<(usize, usize)>,
    /// So does the next write of this file.
    pub refuses_file: Option<&'static str>,
}

/// What comes of a write.
enum Written {
    Yes,
    No,
    PowerFails,
}

impl Disk {
    fn write(&mut self, name: &str, content: Option<&[u8]>) -> Written {
        let place = self.writes;
        self.writes += 1;
        if self
            .refuses
            .is_some_and(|(first, count)| (first..first + count).contains(&place))
        {
            return Written::No;
        }
        if self.refuses_file == Some(name) {
            self.refuses_file = None;
            return Written::No;
        }
        let cut = self.cuts.get(&place).copied();
        if cut == Some(Left::Nothing) {
            self.power_fails();
            return Written::PowerFails;
        }
        let before = match content {
            Some(content) => self.files.insert(name.into(), content.into()),
            None => self.files.remove(name),
        };
        if cut == Some(Left::ForNow) {
            self.behind.entry(name.into()).or_insert(before);
            return Written::PowerFails;
        }
        self.behind.remove(name);
        match cut {
            Some(_) => {
                self.power_fails();
                Written::PowerFails
            }
            None => Written::Yes,
        }
    }

    /// Whatever is not on the disk itself is gone.
    pub fn power_fails(&mut self) {
        for (name, content) in std::mem::take(&mut self.behind) {
            match content {
                Some(content) => _ = self.files.insert(name, content),
                None => _ = self.files.remove(&name),
            }
        }
    }
}

/// Everything around the Head that is still there when it has lost its power.
struct Outside {
    disk: Disk,
    random: Random,
    sent: Vec<(SocketAddr, Vec<u8>)>,
    replies: BTreeMap<u64, Vec<Reply>>,
    log: Vec<String>,
    /// The Head as it has shown itself, and whether the owner has seen that the node is withdrawn.
    shown: Option<HeadView>,
    is_withdrawn: bool,
}

impl Outside {
    /// Whatever the Head has shown somebody must never go back.
    fn look_at(&mut self, reply: &Reply) {
        match reply {
            Reply::Head(view) => {
                if let Some(before) = &self.shown {
                    assert_eq!(
                        (&view.key, &view.record_key),
                        (&before.key, &before.record_key)
                    );
                    let is_free = before.membership.is_none();
                    assert!(is_free || view.membership == before.membership);
                }
                self.shown = Some(view.clone());
            }
            Reply::Node(view) => {
                let is_withdrawn = view.standing == Standing::Withdrawn;
                assert!(is_withdrawn || !self.is_withdrawn, "the node is back");
                self.is_withdrawn = is_withdrawn;
            }
            Reply::Refused(Why::Withdrawn) => self.is_withdrawn = true,
            _ => {}
        }
    }
}

#[derive(Clone)]
struct Around(Rc<RefCell<Outside>>);

/// Ends the Head in the middle of whatever it does.
struct PowerFails;

impl Around {
    fn write(&mut self, name: &str, content: Option<&[u8]>) -> bool {
        let written = self.0.borrow_mut().disk.write(name, content);
        match written {
            Written::Yes => true,
            Written::No => false,
            Written::PowerFails => panic_any(PowerFails),
        }
    }
}

impl Around {
    /// How many sessions the Head has had so far, as its log says.
    fn sessions(&self) -> usize {
        let is_session = |line: &&String| line.ends_with("a new session");
        self.0.borrow().log.iter().filter(is_session).count()
    }
}

impl Surroundings for Around {
    fn random(&mut self, bytes: &mut [u8]) {
        let random = self.0.borrow_mut().random.bytes(bytes.len());
        bytes.copy_from_slice(&random);
    }

    fn read(&mut self, name: &str) -> Result<Option<Secret>, String> {
        let outside = self.0.borrow();
        Ok(outside.disk.files.get(name).map(|it| Secret::from(&it[..])))
    }

    fn names(&mut self, folder: &str) -> Result<Vec<String>, String> {
        let folder = format!("{folder}/");
        let outside = self.0.borrow();
        let names = outside.disk.files.keys();
        Ok(names
            .filter_map(|name| name.strip_prefix(&folder).map(String::from))
            .collect())
    }

    fn store(&mut self, name: &str, content: &[u8]) -> bool {
        self.write(name, Some(content))
    }

    fn erase(&mut self, name: &str) -> bool {
        self.write(name, None)
    }

    fn send(&mut self, to: SocketAddr, datagram: &[u8]) {
        self.0.borrow_mut().sent.push((to, datagram.into()));
    }

    fn tell(&mut self, client: u64, reply: Reply) -> bool {
        let mut outside = self.0.borrow_mut();
        outside.look_at(&reply);
        outside.replies.entry(client).or_default().push(reply);
        true
    }

    fn log(&mut self, line: &str) {
        self.0.borrow_mut().log.push(line.into());
    }

    fn last_lines(&mut self, _: usize) -> Vec<String> {
        self.0.borrow().log.clone()
    }
}

/// The simulated node, as a program that asks this one for everything.
struct Judge {
    program: Child,
    tell: ChildStdin,
    hear: BufReader<ChildStdout>,
    disk: Disk,
}

/// What it has said, and the number behind `done`. `None` if its power has failed.
type Said = (Vec<String>, Option<i64>);

impl Judge {
    fn new(seed: u64) -> Self {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/firmware-core/node_judge"
        );
        let mut program = Command::new(path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|error| panic!("build the C core first ({path}: {error})"));
        let mut judge = Judge {
            tell: program.stdin.take().expect("a pipe"),
            hear: BufReader::new(program.stdout.take().expect("a pipe")),
            program,
            disk: Disk::default(),
        };
        judge.obey(&format!("seed {seed}"));
        judge
    }

    fn say(&mut self, line: &str) {
        writeln!(self.tell, "{line}").expect("the node listens");
    }

    fn obey(&mut self, line: &str) -> Said {
        self.say(line);
        let mut said = Vec::new();
        loop {
            let mut answer = String::new();
            let read = self.hear.read_line(&mut answer).expect("a text");
            assert!(read > 0, "the node has ended at {line:?}");
            let answer = answer.trim_end();
            let mut words = answer.split(' ');
            match (words.next(), words.next().unwrap_or_default()) {
                (Some("done"), "-2") => return (said, None),
                (Some("done"), number) => {
                    return (said, Some(number.parse().expect("a number")));
                }
                (Some("load"), name) => {
                    let content = self.disk.files.get(name).cloned();
                    self.say(&hex(&content.unwrap_or_default()));
                }
                (Some("store"), name) => {
                    let content = unhex(words.next().expect("something to store"));
                    let answer = match self.disk.write(name, Some(&content)) {
                        Written::Yes => "yes",
                        Written::No => "no",
                        Written::PowerFails => "cut",
                    };
                    self.say(answer);
                }
                (Some("erase"), name) => _ = self.disk.files.remove(name),
                _ => said.push(answer.to_owned()),
            }
        }
    }
}

impl Drop for Judge {
    fn drop(&mut self) {
        _ = self.program.kill();
        _ = self.program.wait();
    }
}

/// What goes wrong on the way between the two.
#[derive(Debug, Clone, Copy, Default)]
pub struct Trouble {
    /// One datagram in so many is lost. 0 is none.
    pub lost: usize,
    /// One in so many arrives twice.
    pub twice: usize,
    /// How long a datagram can be on its way at most, on top of the next number.
    pub slow: usize,
    /// How long each of them is on its way at least.
    pub way: u64,
}

/// Says of a datagram whether it gets lost.
type Loses = Box<dyn FnMut(Side, &[u8]) -> bool>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Side {
    Head,
    Node,
}

pub struct World {
    pub now: u64,
    around: Around,
    head: Option<Head<Around>>,
    head_until: u64,
    /// When it gets its power back.
    head_returns: Option<u64>,
    /// Which program stands still, until when, and what has arrived there since: from which port.
    stands_still: Option<(Side, u64)>,
    waiting_there: Vec<(u16, Vec<u8>)>,
    judge: Judge,
    node_is_on: bool,
    node_until: u64,
    node_returns: Option<u64>,
    firmware: u8,
    /// It has another one after every start, unless it keeps the first one.
    node_port: u16,
    pub keeps_port: bool,
    /// Where the Head is, as somebody tells the node at each start. 0 is nothing.
    pub stated_port: u16,
    /// The version of the descriptor that the node shows after its next starts.
    pub shows_version: u8,
    /// Datagrams on their way: when each arrives, where, and from which port.
    ways: Vec<(u64, Side, u16, Vec<u8>)>,
    pub trouble: Trouble,
    pub loses: Option<Loses>,
    /// Somebody between the two passes on every datagram. So each of them takes this one's address
    /// for that of the other one.
    pub is_passed_on: bool,
    /// How often the Head has ended, with everything that was in its memory.
    pub head_stops: usize,
    /// The Head doubts that the node has its session, and who waits for something meanwhile.
    is_in_doubt: bool,
    waiting: Vec<u64>,
    random: Random,
    clients: u64,
    /// Everything that went over the wire, and where to.
    pub taken: Vec<(Side, Vec<u8>)>,
    /// The public key of the node, once it was at the pipe.
    pub node_key: Vec<u8>,
    /// How often the relay was switched in the lives of the node before the present one.
    deeds: i64,
    /// What the node has protected with each number of each of its sessions.
    numbers: BTreeMap<(String, Vec<u8>), Vec<u8>>,
    root: (SigningKey, Vec<u8>),
}

/// The number of the key of the root. In this world it is always the same.
pub const ROOT: u8 = 7;

/// A key pair for each number, the public one as it stands in a record.
pub fn public_key(number: u8) -> (SigningKey, Vec<u8>) {
    let mut public = [0; 65];
    let key = SigningKey::from_random(Signature::Esp256, &[number; 32], &mut public).unwrap();
    let mut space = [0; Key::MAX_SIZE];
    let public = Key::write(Signature::Esp256, &public, &mut space).unwrap();
    (key, public.encoded().to_vec())
}

/// A root with this key.
fn root(number: u8) -> (SigningKey, Vec<u8>) {
    let (key, public) = public_key(number);
    let mut space = [0; Root::MAX_SIZE];
    let root = Root::write(&[Key::read(&public).unwrap()], &mut space).unwrap();
    (key, root.encoded().to_vec())
}

/// The node says until when it has nothing to do.
fn time_in(line: Option<String>) -> u64 {
    let line = line.expect("the node says it at the end");
    let time = line.strip_prefix("until ").expect("a time");
    time.parse().expect("a number")
}

/// Whether a datagram is protected.
pub fn is_protected(datagram: &[u8]) -> bool {
    let read = Datagram::read(datagram).expect("both write what can be read");
    read.options().any(|it| it.number == option::OSCORE)
}

/// The value of the option that every protected message has.
fn option_with(datagram: &[u8]) -> Vec<u8> {
    let read = Datagram::read(datagram).expect("both write what can be read");
    let option = read.options().find(|it| it.number == option::OSCORE);
    option.expect("it is protected").value.to_vec()
}

/// Whether it is a request under the session.
pub fn is_request(datagram: &[u8]) -> bool {
    let read = Datagram::read(datagram).expect("both write what can be read");
    read.code.is_request() && is_protected(datagram)
}

fn local(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

/// A power cut is no reason to print anything.
fn keep_quiet_about_the_power() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let before = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if !info.payload().is::<PowerFails>() {
                before(info);
            }
        }));
    });
}

impl World {
    pub fn new(seed: u64) -> Self {
        Self::with_disk(seed, Disk::default())
    }

    /// The Head has this storage from its first start on.
    pub fn with_disk(seed: u64, disk: Disk) -> Self {
        keep_quiet_about_the_power();
        let mut random = Random::new(seed);
        let outside = Outside {
            disk,
            random: Random::new(random.number()),
            sent: Vec::new(),
            replies: BTreeMap::new(),
            log: Vec::new(),
            shown: None,
            is_withdrawn: false,
        };
        let mut world = World {
            now: 1_000_000,
            around: Around(Rc::new(RefCell::new(outside))),
            head: None,
            head_until: u64::MAX,
            head_returns: None,
            stands_still: None,
            waiting_there: Vec::new(),
            judge: Judge::new(random.number()),
            node_is_on: false,
            node_until: u64::MAX,
            node_returns: None,
            firmware: 1,
            node_port: 40_000,
            keeps_port: false,
            stated_port: 0,
            shows_version: 0,
            ways: Vec::new(),
            trouble: Trouble::default(),
            loses: None,
            is_passed_on: false,
            head_stops: 0,
            is_in_doubt: true,
            waiting: Vec::new(),
            random,
            clients: 0,
            taken: Vec::new(),
            node_key: Vec::new(),
            deeds: 0,
            numbers: BTreeMap::new(),
            root: root(ROOT),
        };
        world.start_head();
        world
    }

    // The power

    /// The storage of the Head.
    pub fn head_disk<T>(&self, look: impl FnOnce(&mut Disk) -> T) -> T {
        look(&mut self.around.0.borrow_mut().disk)
    }

    pub fn node_disk(&mut self) -> &mut Disk {
        &mut self.judge.disk
    }

    pub fn log(&self) -> Vec<String> {
        self.around.0.borrow().log.clone()
    }

    /// Does something with the Head. If its power fails, it is gone, and comes back after a while.
    fn with_head(&mut self, what: impl FnOnce(&mut Head<Around>, u64)) {
        let Some(head) = &mut self.head else { return };
        let now = self.now;
        let around = self.around.clone();
        let sessions = around.sessions();
        let done = catch_unwind(AssertUnwindSafe(|| {
            what(head, now);
            let until = head.poll(now);
            // Everything that is due has been done.
            let sent = around.0.borrow().sent.len();
            assert_eq!(head.poll(now), until, "it is due at another time now");
            assert_eq!(
                around.0.borrow().sent.len(),
                sent,
                "something was still due"
            );
            until
        }));
        // Whatever it has sent was sent before its power failed.
        self.is_in_doubt |= self.around.sessions() > sessions;
        let sent = std::mem::take(&mut self.around.0.borrow_mut().sent);
        for (to, datagram) in sent {
            self.look_at_doubt(&datagram);
            // Whatever goes to another port finds nobody.
            let is_there = self.is_passed_on && to.port() == MIDDLE_PORT;
            if is_there || to.port() == self.node_port {
                self.goes(Side::Node, HEAD_PORT, datagram);
            }
        }
        match done {
            Ok(until) => {
                self.head_until = until.unwrap_or(u64::MAX);
                assert!(self.head_until > now, "the Head has nothing to do now");
            }
            Err(reason) if reason.is::<PowerFails>() => self.loses_head(),
            Err(reason) => std::panic::resume_unwind(reason),
        }
    }

    /// Whether the Head starts with what is in its files now, or why not. Nothing comes of it.
    pub fn would_start(&mut self) -> Result<(), String> {
        let around = self.around.clone();
        Head::start(around, self.now, HEAD).map(|_| ())
    }

    pub fn start_head(&mut self) {
        let around = self.around.clone();
        let now = self.now;
        let started = catch_unwind(AssertUnwindSafe(|| Head::start(around, now, HEAD)));
        self.head_returns = None;
        match started {
            Ok(Ok(head)) => {
                self.head = Some(head);
                self.with_head(|_, _| {});
            }
            // Its storage takes nothing, and somebody starts it again.
            Ok(Err(error)) if error.ends_with("cannot be written") => self.loses_head(),
            Ok(Err(error)) => panic!("the Head does not start: {error}"),
            Err(reason) if reason.is::<PowerFails>() => self.loses_head(),
            Err(reason) => std::panic::resume_unwind(reason),
        }
    }

    /// After every handshake the Head asks nothing by itself until it has accepted something under
    /// the new session (`spec/03-node-interface.md`, section 1.3).
    fn look_at_doubt(&mut self, datagram: &[u8]) {
        if self.is_in_doubt && is_request(datagram) {
            let mut waiting = std::mem::take(&mut self.waiting);
            waiting.retain(|&it| !self.heard(it).last().is_some_and(Reply::is_last));
            self.waiting = waiting;
            assert!(!self.waiting.is_empty(), "the Head asks although it doubts");
        }
    }

    /// The Head loses its power, and gets it back two seconds later.
    pub fn stop_head(&mut self) {
        self.head_disk(Disk::power_fails);
        self.loses_head();
    }

    fn loses_head(&mut self) {
        self.head = None;
        self.head_stops += 1;
        self.is_in_doubt = true;
        self.waiting.clear();
        self.head_until = u64::MAX;
        self.head_returns = Some(self.now + 2 * SECOND);
        self.is_gone(Side::Head);
    }

    /// The node loses its power, and has this firmware when it comes back.
    pub fn stop_node(&mut self, firmware: u8) {
        self.judge.obey("stop");
        self.node_disk().power_fails();
        self.loses_node(firmware);
    }

    fn loses_node(&mut self, firmware: u8) {
        self.deeds += self.judge.obey("board").1.expect("a number");
        self.firmware = firmware;
        self.node_is_on = false;
        self.node_until = u64::MAX;
        self.node_returns = Some(self.now + 2 * SECOND);
        self.is_gone(Side::Node);
    }

    /// Somebody puts older files into the storage of the node. No honest node does that, and this
    /// one uses numbers twice now.
    pub fn brings_back(&mut self, files: &BTreeMap<String, Vec<u8>>) {
        self.node_disk().files = files.clone();
        self.numbers.clear();
    }

    /// The status with which the node would start now. Nothing comes of it.
    pub fn node_would_start(&mut self) -> i64 {
        let line = format!("start {} {} 0", self.now, self.firmware);
        let status = self.judge.obey(&line).1.expect("the power is there");
        self.judge.obey("stop");
        status
    }

    /// The Head gets its power back only after this time.
    pub fn lets_head_rest(&mut self, time: u64) {
        self.head_returns = Some(self.now + time);
    }

    /// The node gets its power back only after this time.
    pub fn lets_node_rest(&mut self, time: u64) {
        self.node_returns = Some(self.now + time);
    }

    pub fn start_node(&mut self) {
        self.node_returns = None;
        if !self.keeps_port {
            self.node_port = self.node_port.checked_add(1).unwrap_or(40_000);
        }
        let line = format!("start {} {} {}", self.now, self.firmware, self.stated_port);
        match self.judge.obey(&line).1 {
            Some(0) => {
                self.judge.obey(&format!("version {}", self.shows_version));
                self.node_is_on = true;
                self.node_goes_on();
            }
            // Its storage takes nothing.
            Some(NOT_STORED) => self.loses_node(self.firmware),
            Some(status) => panic!("the node does not start: {status}"),
            None => self.loses_node(self.firmware),
        }
    }

    fn node_goes_on(&mut self) {
        let line = format!("go-on {}", self.now);
        let (mut said, change) = self.judge.obey(&line);
        let Some(change) = change else {
            return self.loses_node(self.firmware);
        };
        let until = time_in(said.pop());
        // Everything that is due has been done, and the node has not said too late a time. It may
        // wake up for nothing.
        let (mut more, _) = self.judge.obey(&line);
        let next = time_in(more.pop());
        assert!(
            more.is_empty() && until <= next,
            "still due: {more:?}, {until} {next}"
        );
        assert!(until > self.now, "the node has nothing to do now");
        self.node_until = until.min(change as u64);
        self.node_says(said);
    }

    /// Every line is a datagram that the node sends.
    fn node_says(&mut self, said: Vec<String>) {
        for line in said {
            let words: Vec<&str> = line.split(' ').collect();
            let ["send", port, datagram, session] = words[..] else {
                panic!("the node says {line}");
            };
            let datagram = unhex(datagram);
            self.look_at_number(session, &datagram);
            let is_there = self.is_passed_on && port == MIDDLE_PORT.to_string();
            if is_there || port == HEAD_PORT.to_string() {
                self.goes(Side::Head, self.node_port, datagram);
            }
        }
    }

    /// No number may protect two different messages under the same key.
    fn look_at_number(&mut self, session: &str, datagram: &[u8]) {
        let read = Datagram::read(datagram).expect("it can be read");
        let option = read.options().find(|it| it.number == option::OSCORE);
        // The first byte says how long the number behind it is (RFC 8613, section 6.1).
        let Some([flags, rest @ ..]) = option.map(|it| it.value) else {
            return;
        };
        let number = rest[..usize::from(flags & 7)].to_vec();
        let protected = read.payload().to_vec();
        let key = (session.to_owned(), number);
        let before = self.numbers.entry(key).or_insert_with(|| protected.clone());
        assert_eq!(*before, protected, "a number was used twice");
    }

    // The network

    /// The last protected message that the node has sent, with a number that it has not used yet.
    /// The Head finds out only from the tag that this is forged.
    pub fn forged(&self) -> Vec<u8> {
        let to_head = self.taken.iter().filter(|(to, _)| *to == Side::Head);
        let protected = to_head.filter_map(|(_, datagram)| {
            let read = Datagram::read(datagram).expect("it can be read");
            let mut options = read.options();
            let value = options.find(|it| it.number == option::OSCORE)?.value;
            Some((datagram, value))
        });
        let mut protected = protected.rev();
        let (datagram, value) = protected.next().expect("there is one");
        let mut windows = datagram.windows(value.len());
        let at = windows.position(|it| it == value).expect("it is there");
        let mut forged = datagram.clone();
        let size = usize::from(value[0] & 7);
        forged[at + 1..=at + size].fill(0xff);
        forged
    }

    /// If a report is on its way to the Head, somebody who sees it says in the name of the Head
    /// that this one knows nothing of it. Nobody needs a key for that.
    pub fn somebody_resets_a_report(&mut self) -> bool {
        let mut ways = self.ways.iter();
        let id = ways.find_map(|(_, to, _, datagram)| {
            let read = Datagram::read(datagram).expect("both write what can be read");
            let mut options = read.options();
            let is_report = *to == Side::Head && options.any(|it| it.number == option::OBSERVE);
            is_report.then_some(read.id)
        });
        let Some(id) = id else { return false };
        let reset = hex(&Datagram::empty(Kind::Reset, id));
        let line = format!("receive {} {HEAD_PORT} {reset}", self.now);
        self.judge.obey(&line);
        self.node_goes_on();
        true
    }

    /// Somebody who sees the messages sends one in the name of the node.
    pub fn somebody_sends_to_head(&mut self, datagram: &[u8]) {
        let from = local(self.node_port);
        self.with_head(|head, now| head.receive(now, from, datagram));
    }

    /// The last request of the node, and the ID of the session in it. The Head has chosen that.
    pub fn question(&self) -> (Vec<u8>, Vec<u8>) {
        let mut to_head = self.taken.iter().rev().filter(|(to, _)| *to == Side::Head);
        let (_, question) = to_head
            .find(|(_, it)| is_request(it))
            .expect("there is one");
        let value = option_with(question);
        // The first byte says how long the number before the ID is (RFC 8613, section 6.1).
        let id = value[1 + usize::from(value[0] & 7)..].to_vec();
        (question.clone(), id)
    }

    /// The same, with a message of a session that nobody has. So the Head doubts whether the node
    /// has the one of the two.
    pub fn somebody_sends_another_session(&mut self) {
        let (mut stray, id) = self.question();
        let mark = option_with(&stray);
        let mut windows = stray.windows(mark.len());
        let at = windows.position(|it| it == mark).expect("it is there");
        // The ID is at the end.
        stray[at + mark.len() - id.len()] ^= 0x55;
        self.somebody_sends_to_head(&stray);
        self.is_in_doubt = true;
        self.waiting.clear();
    }

    /// The reports of the node hold for so many seconds now, whatever its descriptor says.
    pub fn lets_node_lie(&mut self, seconds: u32) {
        self.judge.obey(&format!("lie {seconds}"));
    }

    /// Somebody sends something to the node.
    pub fn somebody_sends_to_node(&mut self, datagram: &[u8]) {
        self.ways
            .push((self.now + 1, Side::Node, 1234, datagram.into()));
    }

    fn goes(&mut self, to: Side, from: u16, datagram: Vec<u8>) {
        self.taken.push((to, datagram.clone()));
        if self.loses.as_mut().is_some_and(|it| it(to, &datagram)) {
            return;
        }
        let from = if self.is_passed_on { MIDDLE_PORT } else { from };
        let trouble = self.trouble;
        let mut times = 1;
        if trouble.lost > 0 && self.random.one_in(trouble.lost) {
            times = 0;
        } else if trouble.twice > 0 && self.random.one_in(trouble.twice) {
            times = 2;
        }
        for _ in 0..times {
            let slower = self.random.below(trouble.slow + 1) as u64;
            let arrives = self.now + trouble.way.max(1) + slower;
            self.ways.push((arrives, to, from, datagram.clone()));
        }
    }

    /// Lets time pass, and everything happen that is due until then.
    pub fn run(&mut self, time: u64) {
        let end = self.now + time;
        while self.step(end) {}
        self.now = end;
    }

    /// One of the two takes in everything that has arrived there, and then does what is due.
    fn arrives(&mut self, to: Side, datagrams: &[(u16, Vec<u8>)]) {
        if to == Side::Head {
            // What belongs to an older session does not count, but the Head has to have one.
            if self.around.sessions() > 0 && datagrams.iter().any(|(_, it)| is_protected(it)) {
                self.is_in_doubt = false;
            }
            return self.with_head(|head, now| {
                for (from, datagram) in datagrams {
                    head.receive(now, local(*from), datagram);
                }
            });
        }
        if !self.node_is_on {
            return;
        }
        for (from, datagram) in datagrams {
            let line = format!("receive {} {from} {}", self.now, hex(datagram));
            match self.judge.obey(&line) {
                // These are replies to the datagram before.
                (said, Some(_)) => self.node_says(said),
                (_, None) => return self.loses_node(self.firmware),
            }
        }
        self.node_goes_on();
    }

    /// The program of one of them stands still for so long, because the computer sleeps, for
    /// example. What arrives meanwhile waits.
    pub fn lets_stand_still(&mut self, side: Side, time: u64) {
        self.stands_still = Some((side, self.now + time));
    }

    /// If it stood still, it does not any more, and what has arrived there is lost.
    fn is_gone(&mut self, side: Side) {
        self.ways.retain(|(_, to, ..)| *to != side);
        if self.stands_still.is_some_and(|(still, _)| still == side) {
            self.stands_still = None;
            self.waiting_there.clear();
        }
    }

    /// The next thing that happens, if that is not after this time.
    fn step(&mut self, end: u64) -> bool {
        let way = self.ways.iter().map(|(at, ..)| *at).min();
        let returns = [self.head_returns, self.node_returns];
        let still = |side| self.stands_still.is_some_and(|(other, _)| other == side);
        let head = (!still(Side::Head)).then_some(self.head_until);
        let node = (!still(Side::Node)).then_some(self.node_until);
        let wakes = self.stands_still.map(|(_, until)| until);
        let next = [head, node, way, wakes]
            .into_iter()
            .chain(returns)
            .flatten()
            .min()
            .expect("there is always something");
        if next > end {
            return false;
        }
        self.now = self.now.max(next);
        if way == Some(next) {
            let place = self.ways.iter().position(|(at, ..)| *at == next);
            let (_, to, from, datagram) = self.ways.remove(place.expect("it was there"));
            if self.stands_still.is_some_and(|(side, _)| side == to) {
                self.waiting_there.push((from, datagram));
            } else {
                self.arrives(to, &[(from, datagram)]);
            }
        } else if let Some((side, until)) = self.stands_still
            && until == next
        {
            self.stands_still = None;
            let datagrams = std::mem::take(&mut self.waiting_there);
            self.arrives(side, &datagrams);
        } else if head == Some(next) {
            self.with_head(|_, _| {});
        } else if node == Some(next) {
            self.node_goes_on();
        } else if self.head_returns == Some(next) {
            self.start_head();
        } else {
            self.start_node();
        }
        true
    }

    // The owner

    /// Says something to the Head, and waits for the last answer. If the Head loses its power,
    /// there may be none.
    pub fn ask(&mut self, ask: Ask) -> Vec<Reply> {
        let client = self.begin(ask);
        let end = self.now + MINUTE;
        while !self.heard(client).last().is_some_and(Reply::is_last)
            && self.head.is_some()
            && self.step(end)
        {}
        self.heard(client)
    }

    /// The same without waiting. Returns the number of the connection.
    pub fn begin(&mut self, ask: Ask) -> u64 {
        self.clients += 1;
        let client = self.clients;
        if matches!(ask, Ask::Want { .. }) {
            self.waiting.push(client);
        }
        self.with_head(|head, now| head.asked(now, client, ask));
        client
    }

    /// Whoever was at this connection is gone.
    pub fn leaves(&mut self, client: u64) {
        self.with_head(|head, now| head.left(now, client));
    }

    /// Everything that has come over this connection so far.
    pub fn heard(&self, client: u64) -> Vec<Reply> {
        let outside = self.around.0.borrow();
        outside.replies.get(&client).cloned().unwrap_or_default()
    }

    /// Makes the realm, or brings the credential once more.
    pub fn join(&mut self) -> Vec<Reply> {
        match self.ask(Ask::Who).pop() {
            Some(Reply::Head(head)) => self.join_with(&head.key, &head.record_key),
            _ => Vec::new(),
        }
    }

    /// The root signs a credential for a Head with these two keys, and this Head gets it.
    pub fn join_with(&mut self, key: &[u8], record_key: &[u8]) -> Vec<Reply> {
        let records = Key::read(record_key).unwrap();
        let root = Root::read(&self.root.1).unwrap();
        let draft = Draft {
            realm: root.realm(),
            key: &Key::read(key).unwrap(),
            tags: &[],
            holder: DraftHolder::Head {
                epoch: 1,
                keys: &[records],
            },
        };
        let mut space = [0; MAX_SIZE];
        let signer = Signer {
            key: &self.root.0,
            random: &[1; 32],
        };
        let credential = draft.sign(&[signer], &mut space).unwrap().to_vec();
        let root = self.root.1.clone();
        self.ask(Ask::Join { root, credential })
    }

    /// Somebody else makes a realm with the same Head.
    pub fn join_other_realm(&mut self) -> Vec<Reply> {
        let own = std::mem::replace(&mut self.root, root(ROOT + 1));
        let answer = self.join();
        self.root = own;
        answer
    }

    /// The owner is about to use the name of a withdrawn node for another one.
    pub fn forget_what_was_shown(&mut self) {
        self.around.0.borrow_mut().is_withdrawn = false;
    }

    /// The node is at the pipe: it says who it is, the owner agrees, and it gets what the Head has
    /// for it. Returns whether the node says that it is admitted. If something interrupts that, the
    /// owner does it once more.
    pub fn admit(&mut self, name: &str) -> bool {
        let (said, status) = self.judge.obey("identity");
        let Some(0) = status else {
            return status == Some(ADMITTED);
        };
        let key = unhex(said[0].strip_prefix("key ").expect("a key"));
        self.node_key = key.clone();
        let descriptor = self.offer(1);
        let answer = self.ask(Ask::Admit {
            name: name.into(),
            tags: vec!["kitchen".into()],
            key,
            descriptor,
        });
        let [Reply::Admitted(admission)] = &answer[..] else {
            return false;
        };
        self.hands_over(admission) == 0
    }

    /// Somebody who has the keys of the root and of a Head admits the node, as what this says.
    /// Returns what the node makes of it.
    pub fn admits_by_hand(&mut self, holder: impl Fn(Id) -> DraftHolder<'static>) -> i64 {
        let (said, _) = self.judge.obey("identity");
        let key = unhex(said[0].strip_prefix("key ").expect("a key"));
        let ((_, head), (signs, records)) = (public_key(5), public_key(6));
        let (head, records) = (Key::read(&head).unwrap(), Key::read(&records).unwrap());
        let root = Root::read(&self.root.1).unwrap();
        let sign = |key: &Key<'_>, holder, signer: &SigningKey| {
            let draft = Draft {
                realm: root.realm(),
                key,
                tags: &[],
                holder,
            };
            let mut space = [0; MAX_SIZE];
            let random = &[1; 32];
            let signer = Signer {
                key: signer,
                random,
            };
            draft.sign(&[signer], &mut space).unwrap().to_vec()
        };
        let (epoch, keys) = (1, &[records][..]);
        let of_head = sign(&head, DraftHolder::Head { epoch, keys }, &self.root.0);
        let of_node = sign(&Key::read(&key).unwrap(), holder(head.id()), &signs);
        self.hands_over(&Admission {
            root: self.root.1.clone(),
            head: of_head,
            credential: of_node,
            key_name: [1, 2],
            key: Secret::from(&[42; 32][..]),
            address: HEAD,
        })
    }

    /// The node gets this from the pipe, and says what it makes of it. If its power fails, that is
    /// -1.
    pub fn hands_over(&mut self, admission: &Admission) -> i64 {
        let Admission {
            root,
            head,
            credential,
            key_name,
            key,
            address,
        } = admission;
        assert_eq!(*address, HEAD, "a new node gets the address of its Head");
        let parts = [root, head, credential].map(|part| hex(part)).join(" ");
        let (name, key, port) = (hex(key_name), hex(key), address.port());
        let line = format!("admit {parts} {name} {key} {port}");
        self.judge.obey(&line).1.unwrap_or(-1)
    }

    /// Whether the node itself says that it belongs to a realm already. It must not run.
    pub fn is_admitted(&mut self) -> bool {
        self.judge.obey("identity").1 == Some(ADMITTED)
    }

    /// What the node offers with this firmware.
    pub fn offer(&mut self, firmware: u8) -> Vec<u8> {
        let (said, _) = self.judge.obey(&format!("offer {firmware}"));
        unhex(said[0].strip_prefix("descriptor ").expect("a descriptor"))
    }

    pub fn hash(&mut self, firmware: u8) -> [u8; 32] {
        let offer = self.offer(firmware);
        *Descriptor::read(&offer).expect("it is a good one").hash()
    }

    /// Somebody wants something from the node now, for the descriptor with this hash.
    pub fn wish(&self, hash: [u8; 32], want: Want) -> Ask {
        let (node, since) = ("lamp".into(), self.now);
        Ask::Want {
            node,
            hash,
            since,
            want,
        }
    }

    /// The owner wants something from the node, for the descriptor of this firmware.
    pub fn want(&mut self, firmware: u8, want: Want) -> Vec<Reply> {
        let hash = self.hash(firmware);
        self.ask(self.wish(hash, want))
    }

    /// Whether the node answers a question about its temperature.
    pub fn works(&mut self, firmware: u8) -> bool {
        let answer = self.want(firmware, Want::Read(TEMPERATURE));
        matches!(answer.first(), Some(Reply::State(_, State::Values(..))))
    }

    /// Lets time pass until this is so. If that takes longer, something is wrong.
    pub fn until(&mut self, limit: u64, what: &str, mut is_so: impl FnMut(&mut Self) -> bool) {
        let end = self.now + limit;
        while !is_so(self) {
            if self.now >= end {
                let log = self.log().join("\n");
                panic!("not after {limit} ms: {what}\n{log}");
            }
            self.run(SECOND);
        }
    }

    /// How often the relay was switched since the world began.
    pub fn deeds(&mut self) -> i64 {
        self.deeds + self.judge.obey("board").1.expect("a number")
    }

    /// How the relay is.
    pub fn is_on(&mut self) -> bool {
        self.judge.obey("board").0 == ["on"]
    }

    /// Somebody presses the button.
    pub fn press(&mut self) {
        self.judge.obey(&format!("press {}", self.now));
        self.node_goes_on();
    }
}
