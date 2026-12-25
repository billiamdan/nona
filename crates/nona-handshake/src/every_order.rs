// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tries every order of events between a node and its Head, within small bounds: any datagram
//! arrives at any time and as often as wanted, somebody else answers message 1 first, either of
//! them loses its power at any moment or starts again without that, either storage takes its time
//! or fails, with the old content or with the new one in it afterwards, or with the new one only
//! until the power fails, somebody calls the node, something that the Head has sent under a
//! session arrives late, and the Head is told about the node once more. A datagram that is never
//! delivered is one that got lost.
//!
//! After every event the Head must have the key that the node has, in what is stored, and it
//! must still have it if both lose their power. And from every state that can be reached, peace
//! is tried as well: once every datagram arrives and nothing fails, the two have to come to a
//! session, although the node has nothing to say. And no key that the node has had before may be
//! left.
//!
//! This is the code as it is, with real keys. Neither side can be copied, on purpose, so each
//! order of events is lived through from the beginning. Two that lead to the same state are
//! followed further only once.

extern crate std;

use std::collections::{HashSet, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::mem::replace;
use std::vec;
use std::vec::Vec;

use nona_peer::{Health, Moment};
use nona_testkit::setting;

use crate::head::{self, Head, Store, Ticket};
use crate::node::{self, Node, Settings};
use crate::{Addresses, Key, Pair, Session};

const NODE: u8 = 0;
const HEAD: u8 = 1;
/// Where somebody is who is not the Head of this node.
const ELSEWHERE: u8 = 2;
/// The number under which the Head knows the node.
const NUMBER: u32 = 7;

/// What can happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Event {
    /// This datagram arrives.
    Deliver(usize),
    /// The Head of somebody else answers this message 1.
    OtherAnswers(usize),
    /// The storage of the node, or that of the Head, has done its work.
    NodeStores(Write),
    HeadStores(Write),
    /// Time goes on until the node tries once more to store what a handshake has brought.
    NodeTriesAgain,
    /// One of them loses its power. Of what the node was about to store, this much is stored. Of
    /// what the Head was about to store, so many things are.
    NodeFails(Part),
    HeadFails(usize),
    /// One of them starts again without that, and reads what it would have read before.
    NodeRestarts,
    HeadRestarts,
    /// The Head accepts a message of the node under their session.
    Hear,
    /// The node accepts one that the Head has sent under the session that the node has, maybe
    /// a long time ago.
    HearLate,
    /// Somebody calls the node.
    Call,
    /// The program of the Head removes the node and adds it again, with what is stored.
    AddAgain,
    /// Time goes on until the node begins again. If it has a session, it has got no answer.
    Begin,
}

/// What comes of a write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Write {
    Works,
    /// It is reported as failed, and nothing has changed.
    Fails,
    /// It is reported as failed, and has worked.
    FailsButWorks,
    /// It is reported as failed, and whoever reads finds the new content, but only until the
    /// power fails.
    FailsButIsRead,
}

/// How much of the record of a node is stored. The key comes first, or all of it at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    Nothing,
    OnlyKey,
    Everything,
}

/// How much can happen.
#[derive(Debug, Clone, Copy)]
struct Bounds {
    /// How many the node begins. Somebody can repeat message 1 later, so the Head can see more
    /// of them, but only so many.
    handshakes: u8,
    seen_by_head: u8,
    /// How often one of the two loses its power.
    losses: u8,
    /// How often a storage fails.
    failures: u8,
    /// How many calls and late messages there are, and how often the node is added again.
    distractions: u8,
    /// How often somebody else is quicker than the Head.
    others: u8,
    /// How many places for handshakes the Head has.
    places: usize,
}

/// A key as it lies in the storage: its name and its secret.
type Stored = (Vec<u8>, Vec<u8>);
/// What identifies a session: its secret, and the IDs of the node and of the Head.
type Known = (Vec<u8>, Vec<u8>, Vec<u8>);

/// What a node stores.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Record {
    key: Stored,
    session: Option<Known>,
}

struct World {
    bounds: Bounds,
    time: u64,
    node: Node<u8>,
    head: Head<u8>,
    /// Every datagram so far, with its receiver.
    sent: Vec<(u8, Vec<u8>)>,
    /// What the node finds in its storage, and what is there after a loss of power.
    node_reads: Record,
    node_disk: Record,
    /// The keys that it had before.
    old_keys: Vec<Stored>,
    /// The session that it uses.
    node_session: Option<Known>,
    /// What it has accepted under this session, and what it has got no answer to.
    accepted: u64,
    given_up: u64,
    /// It has to ask something.
    has_question: bool,
    /// What has come out of a handshake, and has to be stored.
    finished: Option<Record>,
    /// The storage has failed with this. The node has to try again.
    unwritten: Option<Record>,
    /// What the Head finds in its storage, and what is there after a loss of power. Its session
    /// is in memory only.
    head_keys: Vec<Stored>,
    head_keys_on_disk: Vec<Stored>,
    head_session: Option<Known>,
    /// What is on its way to there, one thing after the other.
    storing: VecDeque<(Ticket, Vec<Stored>)>,
    /// How many handshakes the Head has seen, up to its last start. And the node all in all.
    head_handshakes: u8,
    handshakes: u8,
    losses: u8,
    failures: u8,
    distractions: u8,
    others: u8,
    /// Nothing goes wrong any more, and there is no limit.
    is_peaceful: bool,
    /// Everything so far, for whoever has to find out what went wrong.
    history: Vec<Event>,
}

fn stored(key: &Key) -> Stored {
    (key.name().to_vec(), key.secret().to_vec())
}

fn known(session: &Session<u8>, is_node: bool) -> Known {
    let parameters = session.parameters();
    let (own, other) = (parameters.recipient_id, parameters.sender_id);
    let (node, head) = if is_node { (own, other) } else { (other, own) };
    let secret = [parameters.master_secret, parameters.master_salt].concat();
    (secret, node.to_vec(), head.to_vec())
}

fn to_store(store: &Store<'_>) -> (Ticket, Vec<Stored>) {
    let keys = store.older.into_iter().chain([store.newer]);
    (store.ticket, keys.map(stored).collect())
}

fn pair() -> Pair {
    Pair::new(b"\x61n", b"\x61h").unwrap()
}

/// The node says nothing by itself.
const SILENT: Settings = Settings {
    longest_session: None,
    longest_silence: None,
};

/// Whether a datagram begins a handshake. What stands in front of its payload has the same size
/// every time.
fn is_message_1(datagram: &[u8]) -> bool {
    datagram.get(28..30) == Some(b"\xff\xf5")
}

/// Different bytes every time, and the same ones in every world.
fn random<const N: usize>(who: u8, count: u8) -> [u8; N] {
    core::array::from_fn(|at| (at as u8).wrapping_mul(7) ^ count.wrapping_mul(29) ^ (who << 6) | 1)
}

impl World {
    fn new(bounds: Bounds) -> Self {
        let key = (b"\x07\x31".to_vec(), vec![42; 32]);
        let record = Record {
            key: key.clone(),
            session: None,
        };
        let mut world = World {
            bounds,
            time: 0,
            node: Node::new(pair(), Addresses::given(HEAD), SILENT),
            head: Head::new(2),
            sent: Vec::new(),
            node_reads: record.clone(),
            node_disk: record,
            old_keys: Vec::new(),
            node_session: None,
            accepted: 0,
            given_up: 0,
            has_question: false,
            finished: None,
            unwritten: None,
            head_keys: vec![key.clone()],
            head_keys_on_disk: vec![key],
            head_session: None,
            storing: VecDeque::new(),
            head_handshakes: 0,
            handshakes: 0,
            losses: 0,
            failures: 0,
            distractions: 0,
            others: 0,
            is_peaceful: false,
            history: Vec::new(),
        };
        world.start_head();
        world.poll_both();
        world
    }

    fn start_head(&mut self) {
        self.head_handshakes += self.head.count() as u8;
        self.head = Head::new(self.bounds.places);
        self.storing.clear();
        self.add_node();
    }

    /// This is what the node reads when it starts.
    fn start_node(&mut self, record: Record) {
        // It writes that once more before it uses any of it.
        self.node_disk = record.clone();
        self.unwritten = None;
        self.node_session = record.session.clone();
        let before = replace(&mut self.node_reads, record).key;
        let now = &self.node_reads.key;
        if before != *now {
            // It can also be an older one that comes back.
            self.old_keys.retain(|old| old != now);
            self.old_keys.push(before);
        }
        (self.accepted, self.given_up, self.has_question) = (0, 0, false);
        self.node = Node::new(pair(), Addresses::given(HEAD), SILENT);
    }

    fn add_node(&mut self) {
        let mut keys = self.head_keys.iter().rev();
        let key = |(name, secret): &Stored| Key::new(name, secret).unwrap();
        let (newer, older) = (keys.next().map(key).unwrap(), keys.next().map(key));
        let added = self
            .head
            .add(NUMBER, pair(), older, newer, Addresses::given(NODE));
        added.unwrap();
        self.head_session = None;
    }

    fn poll_node(&mut self) -> Option<u64> {
        loop {
            let session = self.node_session.as_ref();
            let id = session.map(|session| session.1.clone());
            let health = id.as_ref().map(|id| Health {
                recipient_id: id,
                accepted: self.accepted,
                given_up: self.given_up,
                is_half_worn: false,
                is_worn_out: false,
                is_open: false,
                is_asking: false,
                is_promised: false,
                seen: None,
                other: None,
            });
            let moment = Moment {
                now: self.time,
                random: 0,
            };
            match self.node.poll(moment, health.as_ref()) {
                node::Due::Send(to, datagram) => {
                    let sent = (to, datagram.to_vec());
                    if !self.sent.contains(&sent) {
                        self.sent.push(sent);
                    }
                }
                node::Due::Begin => {
                    if !self.is_peaceful && self.handshakes == self.bounds.handshakes {
                        return None;
                    }
                    self.handshakes += 1;
                    let (name, secret) = &self.node_reads.key;
                    let key = Key::new(name, secret).unwrap();
                    let mut random = random::<{ node::RANDOM_SIZE }>(NODE, self.handshakes);
                    let id = [self.handshakes];
                    self.node.begin(key, &id, &mut random).unwrap();
                }
                node::Due::Ask => self.has_question = true,
                node::Due::Store => {
                    self.finished = self.unwritten.take();
                    assert!(self.finished.is_some(), "there is something to store");
                }
                node::Due::Wait(time) => return Some(time),
                node::Due::Idle => return None,
            }
        }
    }

    fn poll_head(&mut self) -> Option<u64> {
        loop {
            match self.head.poll(self.time) {
                head::Due::Send(to, datagram) => {
                    let sent = (to, datagram.to_vec());
                    // An error tells the node nothing, so it may as well be lost. A call is
                    // an event of its own. Only in peace does it arrive for certain.
                    if datagram == call(datagram) {
                        if self.is_peaceful {
                            let taken = self.node.receive(self.time, HEAD, &sent.1);
                            assert!(matches!(taken, Ok(node::Received::Nothing)));
                        }
                    } else if datagram[1] == 0x44 && !self.sent.contains(&sent) {
                        self.sent.push(sent);
                    }
                }
                head::Due::Store(store) => self.storing.push_back(to_store(&store)),
                head::Due::Renew(_) => panic!("no key is worn"),
                head::Due::Wait(time) => return Some(time),
                head::Due::Idle => return None,
            }
        }
    }

    fn poll_both(&mut self) -> Option<u64> {
        let times = [self.poll_node(), self.poll_head()];
        times.into_iter().flatten().min()
    }

    /// Everything that can happen next.
    fn events(&self) -> Vec<Event> {
        let has_seen_enough = self.head_count() >= self.bounds.seen_by_head;
        let can_arrive = |place: &usize| !(has_seen_enough && is_message_1(&self.sent[*place].1));
        let places = (0..self.sent.len()).filter(can_arrive);
        let mut events: Vec<Event> = places.map(Event::Deliver).collect();
        if self.others < self.bounds.others {
            let places = (0..self.sent.len()).filter(|&place| is_message_1(&self.sent[place].1));
            events.extend(places.map(Event::OtherAnswers));
        }
        let writes = match self.failures < self.bounds.failures {
            true => &[
                Write::Works,
                Write::Fails,
                Write::FailsButWorks,
                Write::FailsButIsRead,
            ][..],
            false => &[Write::Works],
        };
        let (node, head) = (self.finished.is_some(), self.storing.len());
        if node {
            events.extend(writes.iter().map(|&write| Event::NodeStores(write)));
        }
        if head > 0 {
            events.extend(writes.iter().map(|&write| Event::HeadStores(write)));
        }
        if self.losses < self.bounds.losses {
            events.push(Event::NodeFails(Part::Nothing));
            if node {
                events.extend([Part::OnlyKey, Part::Everything].map(Event::NodeFails));
            }
            events.extend((0..=head).map(Event::HeadFails));
            // Otherwise it is the same as a loss of power.
            let is_different = self.node_reads != self.node_disk;
            events.extend(is_different.then_some(Event::NodeRestarts));
            let is_different = self.head_keys != self.head_keys_on_disk;
            events.extend(is_different.then_some(Event::HeadRestarts));
        }
        if self.is_in_session() {
            events.push(Event::Hear);
        }
        match self.unwritten.is_some() {
            true => events.push(Event::NodeTriesAgain),
            false if self.handshakes < self.bounds.handshakes && !node => {
                events.push(Event::Begin);
            }
            false => {}
        }
        if self.distractions < self.bounds.distractions {
            events.push(Event::Call);
            events.extend(self.node_session.is_some().then_some(Event::HearLate));
            events.extend((head == 0).then_some(Event::AddAgain));
        }
        events
    }

    fn is_in_session(&self) -> bool {
        self.node_session.is_some() && self.node_session == self.head_session
    }

    fn happens(&mut self, event: Event) {
        self.history.push(event);
        match event {
            Event::Deliver(place) => {
                let (to, datagram) = self.sent[place].clone();
                self.arrives(to, &datagram);
            }
            Event::OtherAnswers(place) => self.other_answers(place),
            Event::NodeStores(write) => {
                let record = self.finished.take().unwrap();
                self.failures += u8::from(write != Write::Works);
                // The node uses the session only if it knows that this has worked, or after a
                // start.
                if write == Write::Works {
                    self.node_session = record.session.clone();
                    (self.accepted, self.given_up) = (0, 0);
                }
                if [Write::Works, Write::FailsButWorks].contains(&write) {
                    self.node_disk = record.clone();
                }
                if write != Write::Works {
                    self.unwritten = Some(record.clone());
                }
                if write != Write::Fails {
                    let before = replace(&mut self.node_reads, record).key;
                    if before != self.node_reads.key {
                        self.old_keys.push(before);
                    }
                }
                self.node.stored(self.time, write == Write::Works);
            }
            Event::NodeTriesAgain => {
                while self.finished.is_none() {
                    let time = self.poll_node();
                    if self.finished.is_none() {
                        self.time = time.unwrap();
                    }
                }
            }
            Event::HeadStores(write) => {
                let (ticket, keys) = self.storing.pop_front().unwrap();
                self.failures += u8::from(write != Write::Works);
                if write != Write::Fails {
                    if write != Write::FailsButIsRead {
                        self.head_keys_on_disk = keys.clone();
                    }
                    self.head_keys = keys;
                }
                let has_worked = write == Write::Works;
                let session = self.head.stored(self.time, NUMBER, ticket, has_worked);
                if let Some(session) = session {
                    self.head_session = Some(known(&session, false));
                }
            }
            Event::NodeFails(part) => {
                self.losses += 1;
                match (part, self.finished.take()) {
                    (Part::Everything, Some(new)) => self.node_disk = new,
                    (Part::OnlyKey, Some(new)) => self.node_disk.key = new.key,
                    _ => {}
                }
                self.start_node(self.node_disk.clone());
            }
            Event::NodeRestarts => {
                self.losses += 1;
                self.finished = None;
                self.start_node(self.node_reads.clone());
            }
            Event::HeadFails(written) => {
                self.losses += 1;
                self.head_keys = self.head_keys_on_disk.clone();
                if let Some((_, keys)) = self.storing.drain(..written).next_back() {
                    self.head_keys = keys;
                }
                self.start_head();
            }
            Event::HeadRestarts => {
                self.losses += 1;
                self.start_head();
            }
            Event::Hear => self.hear(),
            Event::HearLate => {
                self.distractions += 1;
                self.accepted += 1;
            }
            Event::Call => {
                self.distractions += 1;
                let _ = self.node.receive(self.time, HEAD, &call(&[0; 4]));
            }
            Event::AddAgain => {
                self.distractions += 1;
                self.head.remove(NUMBER);
                self.add_node();
            }
            Event::Begin => {
                self.given_up += u64::from(self.node_session.is_some());
                let before = self.handshakes;
                while self.handshakes == before {
                    let time = self.poll_node();
                    if self.handshakes == before {
                        self.time = time.unwrap();
                    }
                }
            }
        }
        self.poll_both();
        for stored in [&self.head_keys, &self.head_keys_on_disk] {
            let has = |record: &Record| stored.contains(&record.key);
            assert!(
                has(&self.node_reads) && has(&self.node_disk),
                "the Head does not have the key of the node any more after {:?}",
                self.history
            );
            assert!(stored.len() <= 2);
        }
    }

    /// The Head of somebody else does not need any key to answer message 1.
    fn other_answers(&mut self, place: usize) {
        let mut other: Head<u8> = Head::new(1);
        let mut random = random::<{ head::RANDOM_SIZE }>(2, self.others);
        let received = other.receive(self.time, NODE, &self.sent[place].1, &mut random);
        assert!(received.is_ok());
        let head::Due::Send(NODE, message_2) = other.poll(self.time) else {
            panic!("message 1 has no answer");
        };
        // It counts only if the node still waits for one.
        if self.node.receive(self.time, ELSEWHERE, message_2).is_ok() {
            self.others += 1;
        }
    }

    fn head_count(&self) -> u8 {
        self.head_handshakes + self.head.count() as u8
    }

    fn hear(&mut self) {
        let id = self.head_session.as_ref().unwrap().2.clone();
        let health = Health {
            recipient_id: &id,
            accepted: 1,
            given_up: 0,
            is_half_worn: false,
            is_worn_out: false,
            is_open: false,
            is_asking: false,
            is_promised: false,
            seen: Some(NODE),
            other: None,
        };
        self.head.look_at(self.time, NUMBER, &health);
    }

    fn arrives(&mut self, to: u8, datagram: &[u8]) {
        if to == NODE {
            if let Ok(node::Received::Finished(key, session)) =
                self.node.receive(self.time, HEAD, datagram)
            {
                self.finished = Some(Record {
                    key: stored(&key),
                    session: Some(known(&session, true)),
                });
            }
            return;
        }
        // What was for somebody else can be passed on to the Head, too.
        // Other bytes for every handshake, as they have to be.
        let mut random = random::<{ head::RANDOM_SIZE }>(HEAD, self.head_count());
        let received = self.head.receive(self.time, NODE, datagram, &mut random);
        if let Ok(head::Received::Store(store)) = received {
            assert_eq!(store.node, NUMBER);
            self.storing.push_back(to_store(&store));
        }
    }

    /// Everything that matters for what can happen from here on.
    fn fingerprint(&self) -> (u64, u64) {
        let mut hasher = DefaultHasher::new();
        self.node.show_all(self.time).hash(&mut hasher);
        self.head.show_all(self.time).hash(&mut hasher);
        // In which order they have gone out does not matter.
        let mut sent = self.sent.clone();
        sent.sort();
        sent.hash(&mut hasher);
        (&self.node_reads, &self.node_disk).hash(&mut hasher);
        (&self.node_session, &self.finished, &self.unwritten).hash(&mut hasher);
        self.old_keys.hash(&mut hasher);
        (&self.head_keys, &self.head_session).hash(&mut hasher);
        self.head_keys_on_disk.hash(&mut hasher);
        let storing: Vec<_> = self.storing.iter().map(|(_, keys)| keys).collect();
        storing.hash(&mut hasher);
        (self.handshakes, self.head_count()).hash(&mut hasher);
        (self.losses, self.failures).hash(&mut hasher);
        (self.distractions, self.others).hash(&mut hasher);
        let first = hasher.finish();
        hasher.write_u8(1);
        (first, hasher.finish())
    }

    /// The node asks the Head something, as it was told, and gets an answer if the Head has the
    /// session, too.
    fn asks(&mut self) {
        self.has_question = false;
        if self.is_in_session() {
            self.hear();
            self.accepted += 1;
        } else {
            let protected = b"\x40\x02\x00\x01\x92\x09\x05\xff12345678";
            let mut random = [1; head::RANDOM_SIZE];
            let refused = self.head.receive(self.time, NODE, protected, &mut random);
            assert!(refused.is_err());
        }
        self.poll_both();
    }

    /// From now on every datagram arrives at once, and nothing fails. The node says nothing by
    /// itself.
    fn has_to_end_well(mut self) {
        self.is_peaceful = true;
        let limit = self.time + 3_000_000;
        while !(self.is_in_session() && self.finished.is_none() && self.storing.is_empty()) {
            let history = &self.history;
            assert!(
                self.time < limit,
                "they do not come together after {history:?}"
            );
            if self.finished.is_some() {
                self.happens(Event::NodeStores(Write::Works));
                continue;
            }
            if !self.storing.is_empty() {
                self.happens(Event::HeadStores(Write::Works));
                continue;
            }
            // Whatever the two have to say now arrives, once in each direction.
            let count = self.sent.len();
            let newest = [HEAD, NODE].map(|to| self.sent.iter().rposition(|sent| sent.0 == to));
            for place in newest.into_iter().flatten() {
                self.happens(Event::Deliver(place));
            }
            let has_news =
                self.sent.len() > count || !self.storing.is_empty() || self.finished.is_some();
            if self.has_question {
                self.asks();
            } else if !has_news && !self.is_in_session() {
                if let Some(time) = self.poll_both() {
                    self.time = self.time.max(time);
                }
                self.poll_both();
            }
        }
        self.happens(Event::Hear);
        // If the storage has failed at that before, the Head waits for a minute. There can be
        // another key that was stored although the storage said no. Nobody has that one.
        while self
            .head_keys_on_disk
            .iter()
            .any(|key| self.old_keys.contains(key))
        {
            match self.storing.is_empty() {
                false => self.happens(Event::HeadStores(Write::Works)),
                true => self.time = self.poll_head().expect("the old key stays"),
            }
        }
    }
}

/// A call with the message ID of this datagram.
fn call(like: &[u8]) -> Vec<u8> {
    let id = like.get(2..4).unwrap_or(&[0, 0]);
    [&b"\x50\x02"[..], id, b"\xbb.well-known\x05edhoc"].concat()
}

fn replay(bounds: Bounds, events: &[Event]) -> World {
    let mut world = World::new(bounds);
    events.iter().for_each(|&event| world.happens(event));
    world
}

/// Goes through all states. Returns how many there are.
fn explore(bounds: Bounds) -> usize {
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let mut known = HashSet::from([World::new(bounds).fingerprint()]);
    let mut layer: Vec<Vec<Event>> = vec![Vec::new()];
    while !layer.is_empty() {
        let size = layer.len().div_ceil(threads);
        let found: Vec<((u64, u64), Vec<Event>)> = std::thread::scope(|scope| {
            let known = &known;
            let go_on = |paths: &[Vec<Event>]| {
                let found = paths.iter().flat_map(|path| go_on(bounds, path, known));
                found.collect::<Vec<_>>()
            };
            let workers: Vec<_> = layer
                .chunks(size)
                .map(|paths| scope.spawn(move || go_on(paths)))
                .collect();
            let found = workers.into_iter().map(|worker| worker.join().unwrap());
            found.flatten().collect()
        });
        layer.clear();
        for (fingerprint, path) in found {
            if known.insert(fingerprint) {
                layer.push(path);
            }
        }
    }
    known.len()
}

/// Every state that comes after this one and is not known yet.
fn go_on(
    bounds: Bounds,
    path: &[Event],
    known: &HashSet<(u64, u64)>,
) -> Vec<((u64, u64), Vec<Event>)> {
    let mut found = Vec::new();
    let world = replay(bounds, path);
    let (events, before) = (world.events(), world.fingerprint());
    // Most datagrams have no effect, because they have been here before. Then the same world
    // is good for the next event.
    let mut unchanged = Some(world);
    for event in events {
        let mut world = unchanged.take().unwrap_or_else(|| replay(bounds, path));
        world.happens(event);
        let fingerprint = world.fingerprint();
        if fingerprint == before {
            unchanged = Some(world);
        } else if !known.contains(&fingerprint) {
            let mut path = path.to_vec();
            path.push(event);
            world.has_to_end_well();
            found.push((fingerprint, path));
        }
    }
    found
}

/// `NONA_MORE_HANDSHAKES` makes all of this larger, and much slower.
fn count(bounds: Bounds) -> usize {
    let more = u8::try_from(setting("NONA_MORE_HANDSHAKES", 0)).unwrap();
    let began = std::time::Instant::now();
    let states = explore(Bounds {
        handshakes: bounds.handshakes + more,
        seen_by_head: bounds.seen_by_head + more,
        ..bounds
    });
    std::println!("{states} states, {bounds:?}, {:?}", began.elapsed());
    states
}

#[test]
fn one_handshake_and_everything_fails() {
    let states = count(Bounds {
        handshakes: 1,
        seen_by_head: 3,
        losses: 2,
        failures: 2,
        distractions: 2,
        others: 1,
        places: 2,
    });
    assert!(states > 400);
}

#[test]
fn two_handshakes_and_almost_everything_fails() {
    let states = count(Bounds {
        handshakes: 2,
        seen_by_head: 3,
        losses: 2,
        failures: 1,
        distractions: 0,
        others: 0,
        places: 2,
    });
    assert!(states > 5_000);
}

#[test]
fn three_handshakes_and_a_loss_of_power() {
    let states = count(Bounds {
        handshakes: 3,
        seen_by_head: 3,
        losses: 1,
        failures: 0,
        distractions: 0,
        others: 1,
        places: 3,
    });
    assert!(states > 5_000);
}

/// The node has a session, and another handshake comes to nothing at any point, while somebody
/// calls and something old arrives.
#[test]
fn another_handshake_with_distractions() {
    let states = count(Bounds {
        handshakes: 2,
        seen_by_head: 2,
        losses: 1,
        failures: 0,
        distractions: 2,
        others: 1,
        places: 2,
    });
    assert!(states > 4_000);
}

/// A later handshake pushes the first one out.
#[test]
fn two_places_for_three_handshakes() {
    let states = count(Bounds {
        handshakes: 2,
        seen_by_head: 4,
        losses: 1,
        failures: 1,
        distractions: 0,
        others: 0,
        places: 2,
    });
    assert!(states > 4_000);
}
