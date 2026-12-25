// SPDX-License-Identifier: MIT OR Apache-2.0

//! Two Heads with several nodes, all with real keys and with the conversations that come after
//! their handshakes. Some nodes belong to one of the Heads and some to both. Around them there are
//! a network that loses, repeats and delays, needs seconds for every message to some addresses, and
//! is down for hours now and then; an attacker in it, who can answer the first message of every
//! handshake before the Head does, and may refuse what comes after that, or who passes on everything
//! between two of them for a while; power that fails, sometimes everywhere at once; nodes and Heads
//! that sleep, hear nothing meanwhile, and learn late that something is stored; nodes that do their
//! work late, so that several datagrams wait for them; addresses that change, and that another
//! device gets, which answers in its own way; Heads that answer from another address than the one at
//! which they were asked, and Heads that ask one thing after the other without a pause; keys that
//! are nearly used up; storages that take their time or fail, for a key as for a number, with the
//! old content or the new one in them afterwards; and an owner who changes what is known of a node,
//! and who can be wrong.
//!
//! What happens next is drawn at random. All the time no key may protect two different messages
//! under the same number, and no request may be accepted twice. In the end everything comes to
//! rest. Then each Head has to reach every node of its own again, although none of them has
//! anything to say, and every node its Heads. An owner helps where neither of the two knows an
//! address of the other one any more.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use nona_coap::{Code, Datagram, Message, option};
use nona_handshake::head::{self, Head, Store, Ticket};
use nona_handshake::node::{self, Node, Settings};
use nona_handshake::{Addresses, Key, Pair, Session, WISH, asks_for_handshake};
use nona_oscore::{Aead, Context, Hash, Parameters};
use nona_peer::{self as peer, Follow, Health, Moment, Peer, Received, Tokens, Told};
use nona_testkit::Random;

/// The addresses that a Head can get, those for nodes, and that of a stranger.
const FOR_HEADS: [u8; 4] = [0x0a, 0x0b, 0x0d, 0x0e];
const FOR_NODES: std::ops::Range<u8> = 0x10..0x18;
const STRANGER: u8 = 0x0c;
const HEADS: usize = 2;
const MINUTE: u64 = 60_000;
/// How long it can take in peace until a node is back. Usually that is a matter of seconds. But if
/// its Head does not know where it is, nobody calls it, and its own pauses get as long as 96
/// minutes. After that every address may need its turn.
const LONG: u64 = 110 * MINUTE;

const READ: &[u8] = b"\x01\xb1r";
const VALUE: &[u8] = b"\x45\xff\x07";
const CHANGED: &[u8] = b"\x44";
/// The same with an Observe option: a request to follow, and the news.
const FOLLOW: &[u8] = b"\x01\x60\x51r";
const NEWS: &[u8] = b"\x45\x60\xff\x07";
const CALL: &[u8] = b"\x50\x02\x00\x01\xbb.well-known\x05edhoc";

/// One direction of a session: its secret and its salt, and the ID of whoever sends. Every one
/// has a key of its own.
type Direction = (Vec<u8>, Vec<u8>, Vec<u8>);

/// What the storage holds of a session.
#[derive(Clone, PartialEq)]
struct Saved {
    secret: Vec<u8>,
    salt: Vec<u8>,
    sender: Vec<u8>,
    recipient: Vec<u8>,
}

impl Saved {
    fn new(session: &Session<u8>) -> Self {
        let parameters = session.parameters();
        Saved {
            secret: parameters.master_secret.into(),
            salt: parameters.master_salt.into(),
            sender: parameters.sender_id.into(),
            recipient: parameters.recipient_id.into(),
        }
    }

    fn context(&self, number: u64) -> Context {
        let parameters = Parameters {
            aead: Aead::AesCcm16_64_128,
            hash: Hash::Sha256,
            master_secret: &self.secret,
            master_salt: &self.salt,
            id_context: None,
            sender_id: &self.sender,
            recipient_id: &self.recipient,
        };
        Context::start(&parameters, number).expect("good parameters")
    }

    /// What this end sends, and what it receives.
    fn out(&self) -> Direction {
        (self.secret.clone(), self.salt.clone(), self.sender.clone())
    }

    fn back(&self) -> Direction {
        let (secret, salt) = (self.secret.clone(), self.salt.clone());
        (secret, salt, self.recipient.clone())
    }

    /// Whether these are the two ends of one session.
    fn belongs_to(&self, other: &Saved) -> bool {
        (&self.secret, &self.salt) == (&other.secret, &other.salt)
            && (&self.sender, &self.recipient) == (&other.recipient, &other.sender)
    }

    /// A request under this session with nothing right inside.
    fn forged(&self) -> Vec<u8> {
        let kid = &self.recipient;
        let option = [&[0x90 | (3 + kid.len()) as u8, 0x0a, 0x0f, 0xff][..], kid].concat();
        [&b"\x40\x02\x77\x77"[..], &option, b"\xff", &[7; 12]].concat()
    }
}

/// A key as it lies in a storage.
type Stored = (Vec<u8>, Vec<u8>);

fn stored(key: &Key) -> Stored {
    (key.name().into(), key.secret().into())
}

fn loaded((name, secret): &Stored) -> Key {
    Key::new(name, secret).expect("a key")
}

/// Which number a datagram has under its key, and what it protects. An answer without a number
/// of its own has that of its request, which its token names.
fn protection(datagram: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let read = Datagram::read(datagram).ok()?;
    let value = read.options().find(|o| o.number == option::OSCORE)?.value;
    let size = usize::from(value.first().copied().unwrap_or(0) & 7);
    let number = match value.get(1..1 + size)? {
        [] => [b"the answer to ", read.token.as_slice()].concat(),
        number => number.into(),
    };
    Some((number, read.payload().into()))
}

/// What a node had in its storage before a write: its key, its session with the number of that,
/// and where the Head may be.
type Before = (Stored, Option<(Saved, u64)>, Addresses<u8>);

/// What a node has of one of its Heads.
struct Link {
    handshake: Node<u8>,
    /// The conversation, and the session under which it goes. If the storage has done its work
    /// and says that it has failed, the storage holds another one.
    peer: Option<Peer<u8>>,
    present: Option<Saved>,
    /// What it reads in its storage: its key, its session with the number of that, and where the
    /// Head may be.
    key: Stored,
    session: Option<(Saved, u64)>,
    known: Addresses<u8>,
    /// The last write has only reached a cache. After a loss of power this is there again.
    before: Option<Before>,
    /// What has come out of a handshake, on its way into the storage until this time. Or it has
    /// failed there, and waits for another try.
    writing: Option<(u64, Stored, Session<u8>)>,
    unwritten: Option<(Stored, Session<u8>)>,
    /// A number for the present session, on its way until this time. If it fails, the same one goes
    /// there again until it has worked, or until there is another session.
    number: Option<(u64, peer::Key, u64)>,
    /// When it has begun its last handshake since it started, and with which ID, and how many
    /// there have been.
    began_at: Option<u64>,
    own_id: Option<[u8; 1]>,
    begun: u32,
    /// How many of its questions have been answered.
    answers: u32,
}

impl Link {
    /// This number is in the storage now, or only in a cache. It belongs to the session in memory,
    /// and says nothing about another one.
    fn keep(&mut self, number: u64, is_cached: bool) {
        if is_cached {
            let before = (self.key.clone(), self.session.clone(), self.known);
            self.before.get_or_insert(before);
        }
        let before = self.before.as_mut().filter(|_| !is_cached);
        let before = before.and_then(|before| before.1.as_mut());
        for (session, stored) in self.session.iter_mut().chain(before) {
            if Some(&*session) == self.present.as_ref() {
                *stored = number;
            }
        }
    }

    /// This is in the storage now, or only in a cache.
    fn write(&mut self, key: Stored, session: &Session<u8>, is_cached: bool) {
        let before = (
            std::mem::replace(&mut self.key, key),
            self.session.replace((Saved::new(session), 0)),
            self.known,
        );
        move_to(&mut self.known, session.address());
        self.before = self.before.take().or(Some(before)).filter(|_| is_cached);
    }
}

struct NodeSide {
    address: u8,
    /// Until then it does nothing, and hears nothing.
    sleeps_until: u64,
    /// Until then it does nothing, but what arrives waits for it.
    works_at: u64,
    settings: Settings,
    /// One for each Head, if it belongs to that.
    links: Vec<Option<Link>>,
}

struct HeadSide {
    address: u8,
    sleeps_until: u64,
    /// It has a second network, and what it sends leaves through that.
    is_elsewhere: bool,
    handshakes: Head<u8>,
    /// Its sessions are in memory only.
    peers: BTreeMap<u32, (Saved, Peer<u8>)>,
    follows: BTreeMap<u32, Follow>,
    /// What is in its storage about each of its nodes.
    known: BTreeMap<u32, Known>,
    /// What is on its way there, for each node in the order in which it came.
    writes: Vec<Write>,
    /// These nodes were removed, and wait until nothing of theirs is on its way any more.
    removed: Vec<u32>,
    /// How many of its questions each node has answered.
    answers: BTreeMap<u32, u32>,
    /// Its application asks the next thing as soon as it has an answer.
    is_eager: bool,
    /// These nodes have to get a wish, before anything else.
    wishes: BTreeSet<u32>,
}

impl HeadSide {
    /// Its address in the second network, of which nobody has told the nodes.
    fn second_address(&self) -> u8 {
        self.address | 0x40
    }
}

struct Known {
    keys: Vec<Stored>,
    /// The last write has only reached a cache. After a loss of power these are there again.
    before: Option<Vec<Stored>>,
    /// Where the node may be.
    at: Addresses<u8>,
}

impl Known {
    fn write(&mut self, keys: Vec<Stored>, is_cached: bool) {
        let before = std::mem::replace(&mut self.keys, keys);
        self.before = self.before.take().or(Some(before)).filter(|_| is_cached);
    }
}

/// Keys of a node that are in the storage of the Head at this time.
struct Write {
    at: u64,
    node: u32,
    ticket: Ticket,
    keys: Vec<Stored>,
}

/// What a device does that has an address which a Head or a node had before.
#[derive(Clone, Copy, Debug)]
pub enum Other {
    /// There is none.
    Nobody,
    /// It refuses every request in the acknowledgement: 4.04 (Not Found).
    Refuses,
    /// It acknowledges everything, and nothing follows.
    Acknowledges,
    /// It sends a reset for everything.
    Resets,
    /// It is the Head of somebody else, or somebody who wants to pass for one. It answers
    /// handshakes and calls whoever believes in a session with it, but knows none of these nodes.
    IsAHead,
}

impl Other {
    pub const ALL: [Self; 5] = [
        Other::Nobody,
        Other::Refuses,
        Other::Acknowledges,
        Other::Resets,
        Other::IsAHead,
    ];

    fn answer(self, datagram: &[u8]) -> Option<Vec<u8>> {
        let (&first, rest) = (datagram.first()?, datagram.get(2..)?);
        let (id, token) = (rest.get(..2)?, rest.get(2..2 + usize::from(first & 15))?);
        let is_confirmable = first >> 4 == 4;
        match self {
            _ if !is_confirmable => None,
            Other::Nobody | Other::IsAHead => None,
            Other::Refuses => Some([&[0x60 | first & 15, 0x84], id, token].concat()),
            Other::Acknowledges => Some([&[0x60, 0], id].concat()),
            Other::Resets => Some([&[0x70, 0], id].concat()),
        }
    }
}

struct Flight {
    at: u64,
    from: u8,
    to: u8,
    datagram: Vec<u8>,
}

pub struct World {
    random: Random,
    pub time: u64,
    heads: Vec<HeadSide>,
    nodes: Vec<NodeSide>,
    network: Vec<Flight>,
    /// Everything that was ever sent. The attacker has all of it.
    heard: Vec<(u8, u8, Vec<u8>)>,
    is_peaceful: bool,
    /// Nothing at all gets through to this address.
    unreachable: Option<u8>,
    /// A message from one of these addresses or to it takes so much longer.
    ways: BTreeMap<u8, u64>,
    /// Somebody sees the first message of every handshake and answers it before anybody else.
    pub is_watched: bool,
    /// Somebody passes on whatever this Head and this node send to each other, from an address of
    /// their own and before the original arrives.
    pub passed_on: Option<(usize, usize)>,
    /// A Head that starts has two places for handshakes, however many nodes it has.
    pub is_crowded: bool,
    /// The nodes cannot store any number.
    pub no_numbers: bool,
    /// Who has an address if none of the Heads and nodes does.
    others: BTreeMap<u8, Other>,
    /// Those of them that are Heads.
    foreign_heads: BTreeMap<u8, Head<u8>>,
    /// What every key has protected under every number, and the requests that were accepted.
    protected: HashMap<(Direction, Vec<u8>), Vec<u8>>,
    accepted: HashSet<(Direction, Vec<u8>)>,
    pub counts: BTreeMap<&'static str, u32>,
}

/// What comes of a write.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Works,
    /// It is reported as failed, and nothing has changed.
    Fails,
    /// It is reported as failed, and has worked, or only until the power fails.
    FailsButWorks,
    FailsButIsRead,
}

fn outcome(random: &mut Random, is_peaceful: bool) -> Outcome {
    match random.below(12) {
        0 if !is_peaceful => Outcome::Fails,
        1 if !is_peaceful => Outcome::FailsButWorks,
        2 if !is_peaceful => Outcome::FailsButIsRead,
        _ => Outcome::Works,
    }
}

fn earlier(one: Option<u64>, other: Option<u64>) -> Option<u64> {
    one.into_iter().chain(other).min()
}

fn pair(head: usize, node: usize) -> Pair {
    let [node, head] = [100 + node as u8, 200 + head as u8];
    Pair::new(&[0x18, node], &[0x18, head]).expect("two credentials")
}

impl World {
    /// `count` nodes. Each of them belongs to the first Head, and maybe to the other one, too.
    pub fn new(seed: u64, count: usize) -> Self {
        Self::with(seed, count, |random| Settings {
            longest_session: random.one_in(2).then_some(20 * MINUTE),
            longest_silence: random.one_in(2).then_some(10 * MINUTE),
        })
    }

    fn with(seed: u64, count: usize, settings: impl Fn(&mut Random) -> Settings) -> Self {
        let mut random = Random::new(seed);
        let mut heads: Vec<HeadSide> = FOR_HEADS[..HEADS]
            .iter()
            .map(|&address| HeadSide {
                address,
                sleeps_until: 0,
                is_elsewhere: false,
                is_eager: false,
                wishes: BTreeSet::new(),
                handshakes: Head::new(2),
                peers: BTreeMap::new(),
                follows: BTreeMap::new(),
                known: BTreeMap::new(),
                writes: Vec::new(),
                removed: Vec::new(),
                answers: BTreeMap::new(),
            })
            .collect();
        let mut nodes = Vec::new();
        for (node, address) in FOR_NODES.take(count).enumerate() {
            let settings = settings(&mut random);
            let links = heads.iter_mut().enumerate().map(|(number, head)| {
                if number > 0 && random.one_in(2) {
                    return None;
                }
                let key = (vec![7, node as u8], random.bytes(32));
                let known = Known {
                    keys: vec![key.clone()],
                    before: None,
                    at: Addresses::given(address),
                };
                head.known.insert(node as u32, known);
                let known = Addresses::given(head.address);
                Some(Link {
                    handshake: Node::new(pair(number, node), known, settings),
                    peer: None,
                    present: None,
                    key,
                    session: None,
                    known,
                    before: None,
                    writing: None,
                    unwritten: None,
                    number: None,
                    began_at: None,
                    own_id: None,
                    begun: 0,
                    answers: 0,
                })
            });
            nodes.push(NodeSide {
                address,
                sleeps_until: 0,
                works_at: 0,
                settings,
                links: links.collect(),
            });
        }
        let others = FOR_HEADS.into_iter().chain(FOR_NODES).chain([STRANGER]);
        let others = others.map(|address| (address, *random.choose(&Other::ALL)));
        let mut world = World {
            others: others.collect(),
            foreign_heads: BTreeMap::new(),
            protected: HashMap::new(),
            accepted: HashSet::new(),
            time: *random.choose(&[0, 1, 1 << 40, u64::MAX / 2]),
            random,
            heads,
            nodes,
            network: Vec::new(),
            heard: Vec::new(),
            is_peaceful: false,
            unreachable: None,
            ways: BTreeMap::new(),
            is_watched: false,
            passed_on: None,
            is_crowded: false,
            no_numbers: false,
            counts: BTreeMap::new(),
        };
        (0..HEADS).for_each(|head| world.start_head(head));
        world
    }

    /// A world without losses, failures and attacks, whose nodes say nothing by themselves.
    pub fn at_peace(seed: u64, count: usize) -> Self {
        let mut world = Self::with(seed, count, |_| Settings {
            longest_session: None,
            longest_silence: None,
        });
        world.is_peaceful = true;
        world.others.insert(STRANGER, Other::Nobody);
        (0..HEADS).for_each(|head| world.start_head(head));
        world
    }

    fn count(&mut self, what: &'static str) {
        *self.counts.entry(what).or_default() += 1;
    }

    fn moment(&mut self) -> Moment {
        let random = match self.random.below(16) {
            0 => 0,
            1 => u32::MAX,
            _ => self.random.number() as u32,
        };
        Moment {
            now: self.time,
            random,
        }
    }

    /// All pairs of a Head and one of its nodes.
    fn pairs(&self) -> Vec<(usize, usize)> {
        let all = (0..HEADS).flat_map(|head| (0..self.nodes.len()).map(move |node| (head, node)));
        all.filter(|&(head, node)| self.nodes[node].links[head].is_some())
            .collect()
    }

    fn link(&mut self, head: usize, node: usize) -> &mut Link {
        self.nodes[node].links[head]
            .as_mut()
            .expect("it belongs to that Head")
    }

    /// Whether a node or a Head starts because it had no power. Otherwise its program has ended,
    /// and it reads whatever is in a cache.
    fn is_after_loss(&mut self) -> bool {
        !self.random.one_in(4)
    }

    /// A Head starts with nothing but what is in its storage.
    pub fn start_head(&mut self, at: usize) {
        let is_after_loss = self.is_after_loss();
        // It should have two places for each node. With fewer they get in each other's way.
        let places = match self.is_peaceful {
            _ if self.is_crowded => 2,
            true => 2 * self.nodes.len(),
            false => 2 + self.random.below(self.nodes.len()),
        };
        let head = &mut self.heads[at];
        head.sleeps_until = 0;
        head.wishes.clear();
        head.handshakes = Head::new(places);
        head.removed.clear();
        head.peers.clear();
        head.follows.clear();
        for known in head.known.values_mut().filter(|_| is_after_loss) {
            known.keys = known.before.take().unwrap_or(known.keys.clone());
        }
        let mut writes = std::mem::take(&mut head.writes);
        while !writes.is_empty() && self.random.one_in(2) {
            // What is on its way may have arrived.
            let write = writes.remove(0);
            let known = head.known.get_mut(&write.node).expect("one of its nodes");
            known.write(write.keys, false);
        }
        let nodes: Vec<u32> = head.known.keys().copied().collect();
        nodes.into_iter().for_each(|node| self.add_node(at, node));
    }

    fn add_node(&mut self, at: usize, node: u32) {
        let head = &mut self.heads[at];
        let known = &head.known[&node];
        let mut keys = known.keys.iter().rev().map(loaded);
        let (newer, older) = (keys.next().expect("a key"), keys.next());
        let pair = pair(at, node as usize);
        let added = head.handshakes.add(node, pair, older, newer, known.at);
        added.expect("another node");
    }

    fn start_node(&mut self, node: usize) {
        let is_after_loss = self.is_after_loss();
        self.nodes[node].sleeps_until = 0;
        self.nodes[node].works_at = 0;
        let settings = self.nodes[node].settings;
        for head in 0..HEADS {
            let Some(link) = &mut self.nodes[node].links[head] else {
                continue;
            };
            if let Some((_, _, number)) = link.number.take()
                && self.random.one_in(2)
            {
                link.keep(number, false);
            }
            if let Some(before) = link.before.take()
                && is_after_loss
            {
                (link.key, link.session, link.known) = before;
            }
            link.unwritten = None;
            if let Some((_, key, session)) = link.writing.take()
                && self.random.one_in(2)
            {
                link.write(key, &session, false);
            }
            // Before it uses any of this, it writes it once more. So nothing is only in a cache.
            link.handshake = Node::new(pair(head, node), link.known, settings);
            link.began_at = None;
            link.present = link.session.as_ref().map(|(session, _)| session.clone());
            link.peer = link.session.as_ref().map(|(session, number)| {
                let id = self.random.number() as u16;
                let context = session.context(*number);
                begin(context, link.known, id)
            });
        }
    }

    /// Whoever sees this is quicker than the Head. That answer proves nothing, but the
    /// node cannot know that yet.
    fn answer_first(&mut self, node: u8, datagram: &[u8]) {
        let mut random = core::array::from_fn(|_| self.random.number() as u8);
        let head = self.foreign_heads.entry(STRANGER);
        let head = head.or_insert_with(|| Head::new(2));
        let _ = head.receive(self.time, node, datagram, &mut random);
        if let head::Due::Send(to, answer) = head.poll(self.time) {
            self.network.push(Flight {
                at: self.time,
                from: STRANGER,
                to,
                datagram: answer.to_vec(),
            });
            self.count("somebody else is quicker");
        }
    }

    fn send(&mut self, from: u8, to: u8, datagram: Vec<u8>) {
        self.heard.push((from, to, datagram.clone()));
        if self.is_watched && FOR_NODES.contains(&from) && is_message_1(&datagram) {
            self.answer_first(from, &datagram);
        }
        self.pass_on(from, to, &datagram);
        if [from, to].contains(&self.unreachable.unwrap_or(0)) {
            return;
        }
        if self.is_peaceful {
            self.carry(from, to, datagram);
            return;
        }
        if !self.random.one_in(4) {
            self.carry(from, to, datagram.clone());
        }
        if self.random.one_in(10) {
            self.carry(from, to, datagram);
        }
    }

    /// Somebody passes on what one of the two has sent, to the other one or to them.
    fn pass_on(&mut self, from: u8, to: u8, datagram: &[u8]) {
        let Some((head, node)) = self.passed_on else {
            return;
        };
        let (of_head, of_node) = (self.heads[head].address, self.nodes[node].address);
        for (one, other) in [(of_head, of_node), (of_node, of_head)] {
            if from == one && [other, STRANGER].contains(&to) {
                self.network.push(Flight {
                    at: self.time,
                    from: STRANGER,
                    to: other,
                    datagram: datagram.to_vec(),
                });
                self.count("a message is passed on");
            }
        }
    }

    fn carry(&mut self, from: u8, to: u8, datagram: Vec<u8>) {
        let more = [from, to].map(|place| self.ways.get(&place).copied().unwrap_or(0));
        let at = self.time + 1 + self.random.number() % 200 + more[0].max(more[1]);
        self.network.push(Flight {
            at,
            from,
            to,
            datagram,
        });
    }

    /// When something is in a storage that goes there now.
    fn written_at(&mut self) -> u64 {
        let time = match self.random.below(10) {
            0 if !self.is_peaceful => 3 * MINUTE,
            1 | 2 if !self.is_peaceful => 5_000,
            _ => 60,
        };
        self.time + self.random.number() % time
    }

    /// Does everything that is due at a node for one of its Heads, and returns when there is
    /// more.
    fn poll_link(&mut self, head: usize, node: usize) -> Option<u64> {
        let own = self.nodes[node].address;
        self.node_has_stored(head, node);
        let link = self.link(head, node);
        let mut until = link.writing.as_ref().map(|(at, ..)| *at);
        until = earlier(until, link.number.map(|(at, ..)| at));
        // First the conversation, because it can give up something.
        while self.link(head, node).peer.is_some() {
            let moment = self.moment();
            let peer = self.link(head, node).peer.as_mut().expect("it is there");
            match peer.poll(moment) {
                peer::Due::Send(to, datagram) => {
                    let datagram = datagram.to_vec();
                    let session = self.link(head, node).present.as_ref();
                    let direction = session.expect("a session").out();
                    self.check_number(direction, &datagram);
                    self.send(own, to, datagram);
                }
                peer::Due::Store(key, number) => {
                    let at = self.written_at();
                    self.link(head, node).number = Some((at, key, number));
                    until = earlier(until, Some(at));
                }
                peer::Due::NoAnswer => self.count("a node gets no answer"),
                peer::Due::Behind(_) => {}
                peer::Due::Silent(_) => {}
                peer::Due::Wait(time) => {
                    until = earlier(until, Some(time));
                    break;
                }
                peer::Due::Idle => break,
            }
        }
        loop {
            let moment = self.moment();
            let link = self.link(head, node);
            let health = link.peer.as_ref().map(Peer::health);
            // The node stores where its Head is, but not every time.
            let to_store = health.as_ref().filter(|_| moment.random.is_multiple_of(4));
            to_store.into_iter().for_each(|h| learn(&mut link.known, h));
            match link.handshake.poll(moment, health.as_ref()) {
                node::Due::Send(to, datagram) => {
                    let datagram = datagram.to_vec();
                    self.send(own, to, datagram);
                }
                node::Due::Begin => {
                    let before = link.began_at.replace(moment.now);
                    let pause = before.map(|before| moment.now - before);
                    assert!(pause.is_none_or(|pause| pause >= MINUTE), "it is too fast");
                    let id = self.free_id(node);
                    let mut random = core::array::from_fn(|_| self.random.number() as u8);
                    let link = self.link(head, node);
                    link.own_id = Some(id);
                    link.begun += 1;
                    let begun = link.handshake.begin(loaded(&link.key), &id, &mut random);
                    assert_eq!(begun, Ok(()));
                    assert_eq!(random, [0; node::RANDOM_SIZE], "a private key stays");
                    self.count("a handshake begins");
                }
                node::Due::Store => {
                    let at = self.written_at();
                    let link = self.link(head, node);
                    let (key, session) = link.unwritten.take().expect("a result");
                    link.writing = Some((at, key, session));
                    until = earlier(until, Some(at));
                    self.count("a node stores the same once more");
                }
                node::Due::Ask => {
                    self.count("a node has a question");
                    self.node_asks(head, node);
                    return Some(self.time);
                }
                node::Due::Wait(time) => return earlier(until, Some(time)),
                node::Due::Idle => return until,
            }
        }
    }

    /// An ID that this node does not use for one of its Heads, in a session or in a handshake.
    fn free_id(&mut self, node: usize) -> [u8; 1] {
        loop {
            let id = [self.random.number() as u8];
            let is_free = |link: &Link| {
                let peer = link.peer.as_ref();
                link.own_id != Some(id) && peer.is_none_or(|p| p.health().recipient_id != id)
            };
            if self.nodes[node].links.iter().flatten().all(is_free) {
                return id;
            }
        }
    }

    /// The number that was on its way into the storage of the node is there now, or not.
    fn number_is_stored(&mut self, head: usize, node: usize) {
        let now = self.time;
        let is_over = |(at, ..): &mut (u64, peer::Key, u64)| *at <= now;
        let Some((_, key, number)) = self.link(head, node).number.take_if(is_over) else {
            return;
        };
        let outcome = match self.no_numbers {
            true => Outcome::Fails,
            false => outcome(&mut self.random, self.is_peaceful),
        };
        let again_at = self.written_at() + 1_000;
        let link = self.link(head, node);
        if outcome != Outcome::Fails {
            link.keep(number, outcome == Outcome::FailsButIsRead);
        }
        if outcome != Outcome::Works {
            // The conversation names each number only once.
            link.number = Some((again_at, key, number));
            self.count("the write of a number fails");
        } else if let Some(peer) = &mut link.peer {
            peer.stored(key, number);
        }
    }

    /// What was on its way into the storage of the node is there now, or not.
    fn node_has_stored(&mut self, head: usize, node: usize) {
        self.number_is_stored(head, node);
        let now = self.time;
        let outcome = outcome(&mut self.random, self.is_peaceful);
        let link = self.link(head, node);
        let is_over = |(at, ..): &mut (u64, Stored, Session<u8>)| *at <= now;
        let Some((_, key, session)) = link.writing.take_if(is_over) else {
            return;
        };
        let known = link.known;
        if outcome != Outcome::Fails {
            link.write(key.clone(), &session, outcome == Outcome::FailsButIsRead);
        }
        link.handshake.stored(now, outcome == Outcome::Works);
        if outcome != Outcome::Works {
            // The conversation goes on under the session before, whatever the storage holds. But
            // the Head has ended that one.
            link.unwritten = Some((key, session));
            return;
        }
        let saved = Saved::new(&session);
        let context = saved.context(0);
        match &mut link.peer {
            Some(peer) => peer.replace_key(context),
            empty => *empty = Some(begin(context, known, 9)),
        }
        let peer = link.peer.as_mut().expect("it is there");
        peer.came_from(session.address());
        (link.present, link.number) = (Some(saved), None);
        self.count("a node has a session");
    }

    fn node_asks(&mut self, head: usize, node: usize) {
        let link = self.link(head, node);
        if let Some(peer) = &mut link.peer
            && link.handshake.may_ask()
            && peer
                .ask(&Message::read(READ).expect("a request"))
                .is_err_and(|refusal| refusal != peer::Refusal::Busy)
        {
            self.count("a question cannot be asked");
        }
    }

    fn head_asks(&mut self, head: usize, node: usize, request: &[u8]) {
        if let Some((_, peer)) = self.heads[head].peers.get_mut(&(node as u32)) {
            let _ = peer.ask(&Message::read(request).expect("a request"));
        }
    }

    /// A node has to get a wish, and that is the next request to it.
    fn head_wishes(&mut self, at: usize, number: u32) {
        let head = &mut self.heads[at];
        if head.wishes.contains(&number)
            && let Some((_, peer)) = head.peers.get_mut(&number)
            && peer.ask(&Message::read(WISH).expect("a request")).is_ok()
        {
            head.wishes.remove(&number);
        }
    }

    /// Something has changed that a Head may follow.
    fn node_tells(&mut self, head: usize, node: usize) {
        if let Some(peer) = &mut self.link(head, node).peer
            && peer.tell(0, &Message::read(NEWS).expect("news")) == Ok(Told::Sent)
        {
            self.count("a node has news");
        }
    }

    /// These keys go into the storage of a Head, after everything else about this node.
    fn head_writes(&mut self, at: usize, node: u32, ticket: Ticket, keys: Vec<Stored>) {
        let written_at = self.written_at();
        let writes = &mut self.heads[at].writes;
        let before = writes.iter().filter(|write| write.node == node);
        let after = before.map(|write| write.at).max().unwrap_or(0);
        writes.push(Write {
            at: written_at.max(after),
            node,
            ticket,
            keys,
        });
    }

    /// One write of a Head is over, or none. If there is another one, its turn comes after
    /// everything that is due because of this one.
    fn head_has_stored(&mut self, at: usize) {
        let now = self.time;
        let is_over = |write: &Write| write.at <= now;
        let place = self.heads[at].writes.iter().position(is_over);
        let session = place.and_then(|place| {
            let outcome = outcome(&mut self.random, self.is_peaceful);
            // Some sessions of a Head begin as if they had been there for years.
            let number = match self.random.below(40) {
                0..=3 if !self.is_peaceful => (1 << 19) - 5,
                4 if !self.is_peaceful => (1 << 20) - 120,
                _ => 0,
            };
            let head = &mut self.heads[at];
            let write = head.writes.remove(place);
            let known = head.known.get_mut(&write.node).expect("one of its nodes");
            if outcome != Outcome::Fails {
                known.write(write.keys, outcome == Outcome::FailsButIsRead);
            }
            let is_reported = outcome == Outcome::Works;
            let (node, ticket) = (write.node, write.ticket);
            let session = head.handshakes.stored(now, node, ticket, is_reported)?;
            let saved = Saved::new(&session);
            let context = saved.context(number);
            let mut peer = match head.peers.remove(&node) {
                Some((_, mut peer)) => {
                    peer.replace_key(context);
                    peer
                }
                None => begin(context, known.at, 77),
            };
            peer.came_from(session.address());
            head.peers.insert(node, (saved, peer));
            Some(session)
        });
        if session.is_some() {
            self.count("the Head has a session");
        }
        let removed = std::mem::take(&mut self.heads[at].removed);
        removed
            .into_iter()
            .for_each(|node| self.add_later(at, node));
    }

    /// Adds a node that was removed, with what is in the storage when nothing of it is on its way
    /// to there any more.
    fn add_later(&mut self, at: usize, node: u32) {
        let head = &mut self.heads[at];
        match head.writes.iter().any(|write| write.node == node) {
            true => head.removed.push(node),
            false => self.add_node(at, node),
        }
    }

    /// The Head learns how the session with this node goes, and stores where it is.
    fn head_looks_at(&mut self, at: usize, node: u32) {
        let head = &mut self.heads[at];
        if let Some((_, peer)) = head.peers.get(&node) {
            let health = peer.health();
            head.handshakes.look_at(self.time, node, &health);
            let known = head.known.get_mut(&node).expect("one of its nodes");
            learn(&mut known.at, &health);
        }
    }

    /// The address from which a Head sends now.
    fn address_of_head(&self, at: usize) -> u8 {
        match self.heads[at].is_elsewhere {
            true => self.heads[at].second_address(),
            false => self.heads[at].address,
        }
    }

    fn poll_head(&mut self, at: usize) -> Option<u64> {
        // The answer to what has just arrived goes out first. If a write were reported before that,
        // it would be lost.
        while self.poll_handshakes(at) == Some(self.time) {}
        self.head_has_stored(at);
        let own = self.address_of_head(at);
        let mut until = self.heads[at].writes.iter().map(|write| write.at).min();
        for number in 0..self.nodes.len() as u32 {
            self.head_wishes(at, number);
            while self.heads[at].peers.contains_key(&number) {
                let moment = self.moment();
                let head = &mut self.heads[at];
                let (saved, peer) = head.peers.get_mut(&number).expect("it is there");
                match peer.poll(moment) {
                    peer::Due::Send(to, datagram) => {
                        let (direction, datagram) = (saved.out(), datagram.to_vec());
                        self.check_number(direction, &datagram);
                        self.send(own, to, datagram);
                    }
                    peer::Due::Store(key, number) => peer.stored(key, number),
                    peer::Due::NoAnswer => self.count("the Head gets no answer"),
                    peer::Due::Behind(_) => {}
                    peer::Due::Silent(_) => {
                        head.follows.remove(&number);
                    }
                    peer::Due::Wait(time) => {
                        until = earlier(until, Some(time));
                        break;
                    }
                    peer::Due::Idle => break,
                }
            }
            self.head_looks_at(at, number);
        }
        earlier(until, self.poll_handshakes(at))
    }

    /// Does what is due at a Head for its handshakes, and returns when there is more.
    fn poll_handshakes(&mut self, at: usize) -> Option<u64> {
        let own = self.address_of_head(at);
        loop {
            match self.heads[at].handshakes.poll(self.time) {
                head::Due::Send(to, datagram) => {
                    let datagram = datagram.to_vec();
                    self.send(own, to, datagram);
                }
                head::Due::Store(store) => {
                    let (number, ticket, keys) = (store.node, store.ticket, to_store(&store));
                    self.head_writes(at, number, ticket, keys);
                    self.count("an old key is erased");
                    return Some(self.time);
                }
                head::Due::Renew(number) => {
                    self.count("the Head asks for a handshake");
                    self.heads[at].wishes.insert(number);
                    return Some(self.time);
                }
                head::Due::Wait(time) => return Some(time),
                head::Due::Idle => return None,
            }
        }
    }

    /// A datagram arrives at whoever has this address now.
    fn arrives(&mut self, from: u8, to: u8, datagram: &[u8]) {
        let has_it = |head: &HeadSide| [head.address, head.second_address()].contains(&to);
        if let Some(at) = self.heads.iter().position(has_it) {
            self.head_receives(at, from, datagram);
        } else if let Some(at) = self.nodes.iter().position(|node| node.address == to) {
            self.node_receives(at, from, datagram);
        } else {
            self.another_device_receives(from, to, datagram);
        }
        self.check();
    }

    fn another_device_receives(&mut self, from: u8, to: u8, datagram: &[u8]) {
        let other = self.others.get(&to).copied().unwrap_or(Other::Nobody);
        if let Some(answer) = other.answer(datagram) {
            self.count("another device answers");
            self.send(to, from, answer);
        }
        if let Other::IsAHead = other {
            let mut random = core::array::from_fn(|_| self.random.number() as u8);
            let head = self.foreign_heads.entry(to);
            let head = head.or_insert_with(|| Head::new(2));
            let is_refused = head
                .receive(self.time, from, datagram, &mut random)
                .is_err_and(|refusal| refusal.name() == "unknown-key");
            if let head::Due::Send(back, answer) = head.poll(self.time) {
                let answer = answer.to_vec();
                self.count("another Head answers");
                if is_refused && to == STRANGER {
                    self.count("whoever was quicker refuses the rest");
                }
                self.send(to, back, answer);
            }
        }
    }

    fn node_receives(&mut self, node: usize, from: u8, datagram: &[u8]) {
        let moment = self.moment();
        if self.time < self.nodes[node].sleeps_until {
            return;
        }
        let mut out = [0; 1152];
        let mut request = None;
        for link in self.nodes[node].links.iter_mut().flatten() {
            let Some(peer) = link.peer.as_mut().filter(|p| p.is_for(from, datagram)) else {
                continue;
            };
            match peer.receive(moment, from, datagram, &mut out) {
                Ok(Received::Request(ticket, asked)) => {
                    let answer = match asks_for_handshake(&asked) {
                        true => {
                            link.handshake.asked();
                            CHANGED
                        }
                        false if asked.option(option::OBSERVE).is_some() => NEWS,
                        false => VALUE,
                    };
                    let answer = Message::read(answer).expect("an answer");
                    peer.answer(ticket, 0, &answer).expect("it is the last one");
                    request = link.present.as_ref().map(Saved::back);
                }
                Ok(Received::Answer(answer)) => {
                    assert_eq!(answer.code(), Code::CONTENT);
                    link.answers += 1;
                }
                _ => {}
            }
            self.check_request(request, datagram);
            return;
        }
        // It belongs to no session. A call can be from any of the Heads.
        for head in 0..HEADS {
            let Some(link) = &mut self.nodes[node].links[head] else {
                continue;
            };
            match link.handshake.receive(moment.now, from, datagram) {
                Ok(node::Received::Finished(key, session)) => {
                    let key = stored(&key);
                    let written_at = self.written_at();
                    self.link(head, node).writing = Some((written_at, key, session));
                }
                Ok(node::Received::Nothing) => {}
                Err(refusal) => self.count(refusal.name()),
            }
        }
    }

    fn head_receives(&mut self, at: usize, from: u8, datagram: &[u8]) {
        let moment = self.moment();
        let mut out = [0; 1152];
        let head = &mut self.heads[at];
        if moment.now < head.sleeps_until {
            return;
        }
        let mut peers = head.peers.iter_mut();
        let one = peers.find(|(_, (_, peer))| peer.is_for(from, datagram));
        if let Some((&number, (saved, peer))) = one {
            let mut request = None;
            match peer.receive(moment, from, datagram, &mut out) {
                Ok(Received::Request(ticket, _)) => {
                    let answer = Message::read(VALUE).expect("an answer");
                    peer.answer(ticket, 0, &answer).expect("it is the last one");
                    request = Some(saved.back());
                }
                Ok(Received::Answer(_)) => {
                    *head.answers.entry(number).or_default() += 1;
                    if head.is_eager && !head.wishes.contains(&number) {
                        let _ = peer.ask(&Message::read(READ).expect("a request"));
                    }
                }
                Ok(Received::Follow(follow, _)) => {
                    *head.answers.entry(number).or_default() += 1;
                    head.follows.insert(number, follow);
                    self.count("a Head follows");
                }
                Ok(Received::End(follow, _)) => head.follows.retain(|_, f| *f != follow),
                _ => {}
            }
            self.check_request(request, datagram);
            self.head_looks_at(at, number);
            return;
        }
        let mut random = core::array::from_fn(|_| self.random.number() as u8);
        let received = head
            .handshakes
            .receive(moment.now, from, datagram, &mut random);
        assert_eq!(random, [0; head::RANDOM_SIZE], "a private key stays");
        match received {
            Ok(head::Received::Store(store)) => {
                let (number, ticket, keys) = (store.node, store.ticket, to_store(&store));
                self.head_writes(at, number, ticket, keys);
            }
            Ok(head::Received::Nothing) => {}
            Err(refusal) => self.count(refusal.name()),
        }
    }

    /// What has to be true at any time: whatever fails now, the two can still talk.
    fn check(&self) {
        for (head, node) in self.pairs() {
            let link = self.nodes[node].links[head].as_ref().expect("a pair");
            let known = &self.heads[head].known[&(node as u32)];
            for keys in [&known.keys].into_iter().chain(&known.before) {
                let before = link.before.as_ref().map(|(key, ..)| key);
                let is_there = |key| keys.contains(key);
                assert!(
                    [&link.key].into_iter().chain(before).all(is_there),
                    "a node is locked out"
                );
                assert!(keys.len() <= 2);
            }
        }
    }

    /// A key protects one message under a number. The same one can go out more than once.
    fn check_number(&mut self, direction: Direction, datagram: &[u8]) {
        if let Some((number, content)) = protection(datagram) {
            let place = self.protected.entry((direction, number));
            let before = place.or_insert_with(|| content.clone());
            assert_eq!(*before, content, "a number is used twice");
        }
    }

    /// A request that was accepted under this key, if this is one, is never accepted again.
    fn check_request(&mut self, direction: Option<Direction>, datagram: &[u8]) {
        if let (Some(direction), Some((number, _))) = (direction, protection(datagram)) {
            let is_new = self.accepted.insert((direction, number));
            assert!(is_new, "a request is accepted twice");
        }
    }

    fn poll_all(&mut self) -> Option<u64> {
        let (now, mut until) = (self.time, None);
        for at in 0..HEADS {
            let next = match self.heads[at].sleeps_until {
                time if now < time => Some(time),
                _ => self.poll_head(at),
            };
            until = earlier(until, next);
        }
        for (head, node) in self.pairs() {
            let side = &self.nodes[node];
            let next = match side.sleeps_until.max(side.works_at) {
                time if now < time => Some(time),
                _ => self.poll_link(head, node),
            };
            until = earlier(until, next);
        }
        until
    }

    /// Time goes on until this moment.
    pub fn pass(&mut self, end: u64) {
        loop {
            let next = self.poll_all();
            let flight = self.network.iter().map(|flight| flight.at).min();
            let at = earlier(next, flight);
            let Some(at) = at.filter(|&at| at <= end) else {
                self.time = end;
                return;
            };
            self.time = self.time.max(at);
            let first = |flight: &Flight| (flight.at, flight.to);
            let place = (0..self.network.len()).min_by_key(|&at| first(&self.network[at]));
            if let Some(place) = place
                && self.network[place].at <= self.time
            {
                let flight = self.network.swap_remove(place);
                self.arrives(flight.from, flight.to, &flight.datagram);
            }
        }
    }

    /// The attacker has everything that was ever sent, and can send from any address.
    fn attack(&mut self) {
        let (head, node) = *self.random.choose(&self.pairs());
        let two = [self.heads[head].address, self.nodes[node].address];
        let to = *self.random.choose(&two);
        let from = *self.random.choose(&[two[0], two[1], STRANGER]);
        let mut datagram = match self.random.below(6) {
            0 | 1 => CALL.to_vec(),
            _ if self.heard.is_empty() => return,
            choice => {
                let newest = self.heard.len().saturating_sub(6);
                let first = if choice == 2 { 0 } else { newest };
                let at = first + self.random.below(self.heard.len() - first);
                let (_, _, datagram) = &self.heard[at];
                datagram.clone()
            }
        };
        match self.random.below(6) {
            0 => self.random.damage(&mut datagram),
            1 => datagram = vec![0x60, 0, datagram[2], datagram[3]],
            // An error with the right header.
            2 if datagram.len() > 8 => {
                datagram.truncate(8);
                (datagram[0], datagram[1]) = (0x64, 0x80);
            }
            _ => {}
        }
        self.carry(from, to, datagram);
    }

    /// A Head gets another address. It can be the one of the other Head, which then has that
    /// of this one. Nobody tells the nodes.
    pub fn move_head(&mut self, at: usize) {
        let address = *self.random.choose(&FOR_HEADS);
        let before = std::mem::replace(&mut self.heads[at].address, address);
        let mut others = self.heads.iter_mut().enumerate();
        if let Some((_, other)) = others.find(|(n, h)| *n != at && h.address == address) {
            other.address = before;
            self.count("two Heads exchange their addresses");
        }
        self.count("a Head has another address");
    }

    /// The Heads get addresses that nobody has had, and another device gets those that they had.
    pub fn move_heads_away(&mut self, other: Other) {
        for (head, address) in self.heads.iter_mut().zip([0x0d, 0x0e]) {
            let before = std::mem::replace(&mut head.address, address);
            self.others.insert(before, other);
        }
    }

    /// Whoever answers message 1 before the Heads do this with the rest.
    pub fn whoever_is_quicker(&mut self, other: Other) {
        self.others.insert(STRANGER, other);
    }

    /// The first Head is away, and its first node starts again. It knows so many addresses, up to
    /// six: the stated one, the last two, and three from which calls have come once. At one of them
    /// there is the Head of somebody else, and at the others nobody answers. Returns how many
    /// handshakes the node begins in the first hour, and in a day when its pauses have grown. Or
    /// nothing, if it has another Head as well.
    pub fn handshakes_without_the_head(&mut self, addresses: usize) -> Option<[u32; 2]> {
        if self.nodes[0].links[1].is_some() {
            return None;
        }
        self.heads[0].address = 0x0d;
        self.heads[0].sleeps_until = u64::MAX;
        let known: Vec<u8> = (0x1a..0x20).take(addresses).collect();
        self.others.insert(known[0], Other::IsAHead);
        let to = self.nodes[0].address;
        let link = self.link(0, 0);
        link.known = Addresses {
            given: known.get(1).or(known.first()).copied(),
            seen: known.first().copied(),
            other: known.get(2).copied(),
        };
        link.before = None;
        self.start_node(0);
        for &from in known.iter().skip(3) {
            self.carry(from, to, CALL.to_vec());
        }
        let mut begun = |hours: u64| {
            let before = self.link(0, 0).begun;
            self.pass(self.time + hours * 60 * MINUTE);
            self.link(0, 0).begun - before
        };
        let (first, _, later) = (begun(1), begun(1), begun(24));
        Some([first, later])
    }

    /// Every message between a Head and its nodes takes so much longer.
    pub fn slow_down(&mut self, more: u64) {
        for head in &self.heads {
            self.ways.insert(head.address, more);
        }
    }

    /// The first Head asks each of its nodes the next thing as soon as it has an answer.
    pub fn is_eager(&mut self, is_eager: bool) {
        self.heads[0].is_eager = is_eager;
        (0..self.nodes.len()).for_each(|node| self.head_asks(0, node, READ));
    }

    /// Nobody has stated any address. Each of them has only learned where the other one is.
    pub fn forget_what_was_stated(&mut self) {
        for (head, node) in self.pairs() {
            self.owner_says(head, node, None);
            self.owner_says_to_head(head, node, None);
        }
    }

    /// The Heads exchange their addresses.
    pub fn exchange_heads(&mut self) {
        let [one, other] = [0, 1].map(|at| self.heads[at].address);
        self.heads[0].address = other;
        self.heads[1].address = one;
    }

    /// From now on everything that the Heads send leaves through their second network.
    pub fn send_from_elsewhere(&mut self) {
        for head in &mut self.heads {
            head.is_elsewhere = true;
        }
    }

    fn move_node(&mut self, node: usize) {
        let address = *self.random.choose(&FOR_NODES.collect::<Vec<_>>());
        if self.nodes.iter().all(|node| node.address != address) {
            self.nodes[node].address = address;
            self.count("a node has another address");
        }
    }

    /// The owner tells one of the two where the other one is.
    fn owner_helps(&mut self, head: usize, node: usize, tells_the_head: bool) {
        let (of_head, of_node) = (self.heads[head].address, self.nodes[node].address);
        match tells_the_head {
            true => self.owner_says_to_head(head, node, Some(of_node)),
            false => self.owner_says(head, node, Some(of_head)),
        }
    }

    /// The owner tells a Head that this node is there, or that nobody knows where it is.
    fn owner_says_to_head(&mut self, head: usize, node: usize, address: Option<u8>) {
        let (side, node) = (&mut self.heads[head], node as u32);
        side.known.get_mut(&node).expect("a pair").at.given = address;
        side.handshakes.set_address(node, address);
        if let Some((_, peer)) = side.peers.get_mut(&node) {
            peer.set_address(address);
        }
    }

    /// The owner tells a node that its Head is there, or that nobody knows where it is.
    fn owner_says(&mut self, head: usize, node: usize, address: Option<u8>) {
        let link = self.link(head, node);
        link.known.given = address;
        link.handshake.set_address(address);
        if let Some(peer) = &mut link.peer {
            peer.set_address(address);
        }
    }

    /// The program of a Head removes a node and adds it once more, with what is in the storage as
    /// soon as nothing is on its way to there any more.
    fn add_again(&mut self, head: usize, node: usize) {
        let side = &mut self.heads[head];
        if side.removed.contains(&(node as u32)) {
            return;
        }
        side.handshakes.remove(node as u32);
        side.peers.remove(&(node as u32));
        side.follows.remove(&(node as u32));
        self.add_later(head, node as u32);
        self.count("a node is added again");
    }

    /// The session of a node has used up half of its numbers, or nearly all of them.
    fn wear(&mut self, head: usize, node: usize) {
        let left = *self.random.choose(&[1 << 19, 1 << 8, 150]);
        let link = self.link(head, node);
        if let Some((_, number)) = &mut link.session {
            *number = (*number).max((1 << 20) - left);
            link.before = None;
            self.count("a key is nearly used up");
            self.start_node(node);
        }
    }

    pub fn run(&mut self, steps: usize) {
        for _ in 0..steps {
            let (head, node) = *self.random.choose(&self.pairs());
            match self.random.below(36) {
                0..=6 => self.node_asks(head, node),
                7 | 8 => self.head_asks(head, node, READ),
                9 => self.head_asks(head, node, FOLLOW),
                10..=12 => self.node_tells(head, node),
                13 => {
                    let side = &mut self.heads[head];
                    if let Some(follow) = side.follows.remove(&(node as u32))
                        && let Some((_, peer)) = side.peers.get_mut(&(node as u32))
                    {
                        peer.forget(follow);
                    }
                }
                14..=17 => self.attack(),
                18 => {
                    self.count("a node loses its power");
                    self.start_node(node);
                }
                19 if self.random.one_in(2) => {
                    self.count("a Head loses its power");
                    self.start_head(head);
                }
                20 => {
                    // The storage of the node does not hold its session any more.
                    let link = self.link(head, node);
                    (link.session, link.number, link.before) = (None, None, None);
                    self.start_node(node);
                }
                21 if self.random.one_in(2) => self.wear(head, node),
                22 if self.random.one_in(2) => self.move_head(head),
                23 if self.random.one_in(2) => self.move_node(node),
                24 if self.random.one_in(2) => {
                    let tells_the_head = self.random.one_in(2);
                    self.owner_helps(head, node, tells_the_head);
                }
                25 if self.random.one_in(2) => self.add_again(head, node),
                28 if self.random.one_in(2) => {
                    self.count("a Head sends from another address");
                    self.heads[head].is_elsewhere ^= true;
                }
                29 => {
                    self.count("a node sleeps");
                    let time = self.random.number() % (6 * MINUTE);
                    self.nodes[node].sleeps_until = self.time + time;
                }
                30 if self.random.one_in(3) => {
                    self.count("a Head sleeps");
                    let time = self.random.number() % (3 * MINUTE);
                    self.heads[head].sleeps_until = self.time + time;
                }
                31 if self.random.one_in(4) => {
                    self.count("nobody has power");
                    self.start_all();
                }
                32 => {
                    self.count("a node works late");
                    self.nodes[node].works_at = self.time + self.random.number() % 20_000;
                }
                33 if self.random.one_in(2) => self.is_watched ^= true,
                34 if self.random.one_in(3) => {
                    self.count("a way takes long");
                    let more = *self.random.choose(&[0, 700, 2_000, 5_000]);
                    let address = self.heads[head].address;
                    self.ways.insert(address, more);
                    self.ways.insert(self.heads[head].second_address(), more);
                }
                35 => match self.random.below(6) {
                    0 => {
                        self.count("no way for hours");
                        self.unreachable = Some(self.nodes[node].address);
                        let time = self.time + self.random.number() % (5 * 60 * MINUTE);
                        self.pass(time);
                        self.unreachable = None;
                    }
                    1 | 2 => {
                        self.count("a Head asks one thing after the other");
                        self.heads[head].is_eager = true;
                        self.head_asks(head, node, READ);
                        let time = self.time + self.random.number() % MINUTE;
                        self.pass(time);
                        self.heads[head].is_eager = false;
                    }
                    3 => {
                        self.count("an owner is wrong");
                        let address = *self.random.choose(&[None, Some(0x0a), Some(STRANGER)]);
                        self.owner_says(head, node, address);
                    }
                    4 => {
                        self.count("somebody passes on everything");
                        self.passed_on = Some((head, node));
                        self.node_asks(head, node);
                        let time = self.time + self.random.number() % MINUTE;
                        self.pass(time);
                        self.passed_on = None;
                    }
                    _ => {}
                },
                26 | 27 => {
                    let time = self.time + self.random.number() % (4 * MINUTE);
                    self.pass(time);
                }
                _ => {
                    let time = self.time + self.random.number() % 5_000;
                    self.pass(time);
                }
            }
            self.check();
        }
    }

    /// Everything goes well for so long, and the nodes ask something every two seconds. Returns
    /// the fewest answers that one of them has got from one of its Heads.
    pub fn go_on(&mut self, time: u64) -> u32 {
        let (end, pairs) = (self.time + time, self.pairs());
        let answers = |world: &mut World| -> Vec<u32> {
            let all = pairs.iter().map(|&(h, n)| world.link(h, n).answers);
            all.collect()
        };
        let before = answers(self);
        while self.time < end {
            for (head, node) in self.pairs() {
                self.node_asks(head, node);
            }
            let time = self.time + 2_000;
            self.pass(time);
        }
        let after = answers(self);
        let differences = after.iter().zip(before).map(|(a, b)| a - b);
        differences.min().expect("a node")
    }

    /// Somebody who poses as each Head calls every node.
    pub fn forge_calls(&mut self) {
        for (head, node) in self.pairs() {
            let (from, to) = (self.heads[head].address, self.nodes[node].address);
            self.carry(from, to, CALL.to_vec());
        }
    }

    /// A stranger calls every node from two addresses.
    pub fn call_from_elsewhere(&mut self) {
        for to in 0..self.nodes.len() {
            for from in [STRANGER, STRANGER | 0x40] {
                self.carry(from, self.nodes[to].address, CALL.to_vec());
            }
        }
    }

    /// For so long the nodes ask something every two seconds if they may, and somebody calls them
    /// once a minute. Returns in how many of a hundred cases a node may ask one of its Heads, and
    /// takes the pair for which that is least often so.
    pub fn share_of_time_to_ask(&mut self, time: u64) -> usize {
        let (end, pairs, mut all) = (self.time + time, self.pairs(), 0);
        let mut may = vec![0; pairs.len()];
        while self.time < end {
            if (end - self.time) % MINUTE < 2_000 {
                self.forge_calls();
            }
            for (&(head, node), may) in pairs.iter().zip(&mut may) {
                self.node_asks(head, node);
                *may += usize::from(self.link(head, node).handshake.may_ask());
            }
            all += 1;
            self.pass(self.time + 2_000);
        }
        may.iter().min().expect("a node") * 100 / all
    }

    /// Somebody sends the first node many messages that look as if they came from the first
    /// Head, or the other way round.
    pub fn forge_messages(&mut self, count: usize, to_the_head: bool) {
        let (of_head, of_node) = (self.heads[0].address, self.nodes[0].address);
        if to_the_head {
            let datagram = self.heads[0].peers[&0].0.forged();
            (0..count).for_each(|_| self.head_receives(0, of_node, &datagram));
        } else {
            let datagram = self
                .link(0, 0)
                .session
                .as_ref()
                .expect("a session")
                .0
                .forged();
            (0..count).for_each(|_| self.node_receives(0, of_head, &datagram));
        }
    }

    /// Nothing gets through to the first node any more, or everything does again.
    pub fn cut_off(&mut self, is_cut_off: bool) {
        self.unreachable = is_cut_off.then_some(self.nodes[0].address);
    }

    /// The first Head asks the first node something once, whatever comes of it.
    pub fn ask_once(&mut self) {
        self.head_asks(0, 0, READ);
    }

    /// The first Head follows the first node, and hears of it with its next news.
    pub fn follow(&mut self) {
        self.head_asks(0, 0, FOLLOW);
        self.pass(self.time + 1_000);
        assert!(self.heads[0].follows.contains_key(&0), "it follows");
    }

    pub fn tell(&mut self) {
        self.node_tells(0, 0);
    }

    /// The first Head has forgotten where its nodes are, or whom it follows.
    pub fn forget_addresses(&mut self) {
        for known in self.heads[0].known.values_mut() {
            known.at = Addresses::default();
        }
    }

    /// Nobody has a session any more, and the nodes know only what their owner has told them.
    pub fn begin_again(&mut self) {
        for (head, node) in self.pairs() {
            let known = &mut self.link(head, node).known;
            (known.seen, known.other) = (None, None);
        }
        self.lose_sessions();
    }

    /// Nobody has a session any more. What each has stored about the other one is still there.
    pub fn lose_sessions(&mut self) {
        for (head, node) in self.pairs() {
            self.link(head, node).session = None;
        }
        self.start_all();
    }

    /// The power comes back everywhere at the same time.
    pub fn start_all(&mut self) {
        (0..HEADS).for_each(|head| self.start_head(head));
        (0..self.nodes.len()).for_each(|node| self.start_node(node));
    }

    pub fn forget_follow(&mut self) {
        let head = &mut self.heads[0];
        let follow = head.follows.remove(&0).expect("it follows");
        head.peers.get_mut(&0).expect("a session").1.forget(follow);
    }

    /// Whether every node has the same session as its Head, and no other key is around.
    pub fn is_in_step(&self) -> bool {
        self.pairs().into_iter().all(|(head, node)| {
            let link = self.nodes[node].links[head].as_ref().expect("a pair");
            let side = &self.heads[head];
            let at_head = side.peers.get(&(node as u32)).map(|(saved, _)| saved);
            let at_node = link.session.as_ref().map(|(saved, _)| saved);
            let both = at_node.zip(at_head);
            let is_same = both.is_some_and(|(node, head)| node.belongs_to(head));
            is_same && side.known[&(node as u32)].keys.first() == Some(&link.key)
        })
    }

    /// Each Head asks its nodes something every ten seconds, and the nodes say nothing by
    /// themselves. Returns how long it takes until all have answered.
    pub fn time_to_reach_all(&mut self) -> u64 {
        let answers = |world: &World, (head, node): (usize, usize)| {
            let answers = &world.heads[head].answers;
            answers.get(&(node as u32)).copied().unwrap_or(0)
        };
        let pairs = self.pairs();
        let before: Vec<u32> = pairs.iter().map(|&pair| answers(self, pair)).collect();
        let began_at = self.time;
        let is_silent = |world: &World| {
            let mut all = pairs.iter().zip(&before);
            all.any(|(&pair, &before)| answers(world, pair) <= before)
        };
        while is_silent(self) {
            assert!(self.time < began_at + LONG, "a node is out of reach");
            for &(head, node) in &pairs {
                self.head_asks(head, node, READ);
            }
            let time = self.time + 10_000;
            self.pass(time);
        }
        self.time - began_at
    }

    /// Nobody says anything. Returns how long it takes until all are in step again.
    pub fn time_to_find_each_other(&mut self, longest: u64) -> u64 {
        let began_at = self.time;
        while !self.is_in_step() {
            assert!(self.time < began_at + longest, "a node is out of step");
            let time = self.time + 1_000;
            self.pass(time);
        }
        self.time - began_at
    }

    /// From now on this one is at peace, too. If neither of two knows where the other one is,
    /// or only a node that says nothing by itself, their owner has to help. Everything else has
    /// to come right by itself.
    pub fn come_to_rest(&mut self) {
        self.is_peaceful = true;
        self.is_watched = false;
        self.passed_on = None;
        self.no_numbers = false;
        self.network.clear();
        for node in &mut self.nodes {
            (node.sleeps_until, node.works_at) = (0, 0);
        }
        self.heads.iter_mut().for_each(|head| head.sleeps_until = 0);
        for write in self.heads.iter_mut().flat_map(|head| &mut head.writes) {
            write.at = write.at.min(self.time);
        }
        for (head, node) in self.pairs() {
            let side = &self.heads[head];
            let known = &side.known[&(node as u32)];
            let of_node = Some(self.nodes[node].address);
            let of_head = Some(side.address);
            let says_something = self.nodes[node].settings.longest_silence.is_some();
            // A handshake that is still being stored can bring an older address. Then the one
            // before is the other one, and the one before that is forgotten.
            let mut writes = side.writes.iter();
            let is_writing = writes.any(|write| write.node == node as u32);
            let has_other = known.at.other == of_node && !is_writing;
            let knows_node = [known.at.given, known.at.seen].contains(&of_node) || has_other;
            // The same goes for the node. What it knows is in its conversation, if it has one.
            let link = self.link(head, node);
            let mut now = link.known;
            let health = link.peer.as_ref().map(Peer::health);
            health.iter().for_each(|health| learn(&mut now, health));
            let has_other = now.other == of_head && link.writing.is_none();
            let knows_head = [now.given, now.seen].contains(&of_head) || has_other;
            if !knows_node && !(knows_head && says_something) {
                self.owner_helps(head, node, true);
            }
        }
    }

    /// Now each Head has to reach every node, every node its Heads, and no key that a node had
    /// before may be left in the end. Returns how long the first of these takes.
    pub fn has_to_end_well(&mut self) -> u64 {
        let time = self.time_to_reach_all();
        // A node can still be waiting for an answer that was lost before, or be in a handshake that
        // somebody else has answered. And its Head can have used up the key just now, so that it
        // cannot answer any more. But then there has to come a minute in which each gets one.
        let is_answered = (0..15).any(|_| self.go_on(MINUTE) > 0);
        assert!(is_answered, "a node gets no answer");
        // If the storage has failed at that before, it takes a minute until an old key goes. If
        // there is another key behind that of the node, it was stored although the storage said
        // no. Nobody has that one, and it goes with the next handshake. And there may have been
        // one just now.
        let end = self.time + 4 * MINUTE;
        while !self.is_in_step() {
            assert!(self.time < end, "an old key is still there");
            self.pass(self.time + 1_000);
        }
        time
    }
}

/// The last message came from there, and the address before that is the other one now.
fn move_to(known: &mut Addresses<u8>, address: u8) {
    if known.seen != Some(address) {
        known.other = known.seen.or(known.other);
        known.seen = Some(address);
    }
}

/// What the conversation has learned goes into the storage.
fn learn(known: &mut Addresses<u8>, health: &Health<u8>) {
    if health.seen.is_some() {
        (known.seen, known.other) = (health.seen, health.other);
    }
}

/// A conversation begins with what is in the storage.
fn begin(context: Context, known: Addresses<u8>, first_id: u16) -> Peer<u8> {
    let mut peer = Peer::new(context, known.given, first_id, 2, Tokens::Known);
    let learned = [known.other, known.seen].into_iter().flatten();
    learned.for_each(|address| peer.came_from(address));
    peer
}

/// Whether a handshake begins with this datagram.
fn is_message_1(datagram: &[u8]) -> bool {
    Datagram::read(datagram).is_ok_and(|read| {
        let is_protected = read.options().any(|o| o.number == option::OSCORE);
        read.code == Code::POST && read.payload().first() == Some(&0xf5) && !is_protected
    })
}

fn to_store(store: &Store<'_>) -> Vec<Stored> {
    let keys = store.older.into_iter().chain([store.newer]);
    keys.map(stored).collect()
}
