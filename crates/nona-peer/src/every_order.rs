// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tries every order of events between two nodes, within small bounds: asking,
//! answering soon or late, telling a new state, waiting, restarting, and delivering
//! any datagram at any time and as often as wanted. A datagram that is never
//! delivered is one that got lost. Somebody can also change what stands outside the
//! protection of a request.
//!
//! This is the code as it is, with real keys. A [`Peer`] cannot be copied, on
//! purpose, so each order of events is lived through from the beginning. Two that
//! lead to the same state are followed further only once.
//!
//! From every state that can be reached, peace is tried as well: once every datagram
//! arrives, all that is open has to come to an end, a request that still goes out has to
//! get its answer, so has a new one, and whoever follows something learns how it is.

extern crate std;

use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::vec;
use std::vec::Vec;

use nona_coap::{Code, Message, option};
use nona_oscore::{Aead, Context, Hash as HashFunction, Parameters};
use nona_testkit::setting;

use crate::{Due, Moment, Peer, Received, Refusal, Ticket, Tokens};

/// Both can ask. Only the first one follows something, and only the second one loses its
/// power. Whoever is at the third address can only pass on what others have sent.
const HEAD: usize = 0;
const NODE: usize = 1;
const STRANGER: usize = 2;
const TOPIC: u32 = 7;

/// What can happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Event {
    /// One of them asks the next thing on its list.
    Ask(usize),
    /// Before it has an answer, its application wants to ask the next thing.
    GiveUp(usize),
    /// The application of one of them answers.
    Answer(usize),
    /// Something changes at the node.
    Change,
    /// This datagram arrives.
    Deliver(usize),
    /// This request arrives, and something outside its protection is different.
    Forge(usize, Part),
    /// Time goes on until one of the two has something to do.
    Wait,
    /// The node loses power.
    Restart,
}

/// What can be changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    Type,
    MessageId,
    Token,
    Address,
}

type Questions = &'static [&'static [u8]];

/// How much can happen.
#[derive(Debug, Clone, Copy)]
struct Bounds {
    /// What each of the two asks, one after the other.
    questions: [Questions; 2],
    gives_up: bool,
    changes: u32,
    restarts: u32,
    forgeries: u32,
    /// How often time may go on.
    waits: u32,
    /// Whether the node was given the address of the head.
    is_given: bool,
}

const RUN: &[u8] = b"\x02\xb1r";
const READ: &[u8] = b"\x01\xb1r";
const FOLLOW: &[u8] = b"\x01\x60\x51r";

/// What one node has asked, and what it works on.
#[derive(Debug, Default, Hash)]
struct Side {
    asked: usize,
    /// The question that is open.
    open: Option<usize>,
    /// Whether this node knows that it has arrived.
    is_acknowledged: bool,
    /// How often the other node has carried out each question.
    done: Vec<u32>,
    /// How many requests have ended without an answer.
    unanswered: u32,
    /// What the application of this node has to answer.
    works_on: Option<(Ticket, usize)>,
}

struct World {
    bounds: Bounds,
    peers: [Peer<usize>; 2],
    sides: [Side; 2],
    /// Which datagram the last request of each of them is now.
    requests: [Option<usize>; 2],
    time: u64,
    /// The stored number of the node.
    storage: u64,
    /// Every datagram so far, with its receiver.
    sent: Vec<(usize, Vec<u8>)>,
    /// How often each of them went out.
    times: Vec<u32>,
    state: u8,
    /// The newest state that the head has seen.
    seen: u8,
    follows: u32,
    restarts: u32,
    forgeries: u32,
    waits: u32,
}

fn context(node: usize, stored: u64) -> Context {
    let ids: [&[u8]; 2] = [b"\x02", b"\x01"];
    let parameters = Parameters {
        aead: Aead::AesCcm16_64_128,
        hash: HashFunction::Sha256,
        master_secret: b"sixteen bytes!!!",
        master_salt: b"",
        id_context: None,
        sender_id: ids[node],
        recipient_id: ids[1 - node],
    };
    Context::start(&parameters, stored).unwrap()
}

/// Whether it is repeated until it is acknowledged.
fn is_confirmable(datagram: &[u8]) -> bool {
    datagram[0] >> 4 == 4
}

fn is_request(datagram: &[u8]) -> bool {
    matches!(datagram[1], 1..0x20)
}

impl World {
    fn new(bounds: Bounds) -> Self {
        let peer = |node: usize| {
            let id = [0x1000, 0x2000][node];
            let given = (node == HEAD || bounds.is_given).then_some(1 - node);
            Peer::new(context(node, 0), given, id, 1, Tokens::Known)
        };
        let side = |node: usize| Side {
            done: vec![0; bounds.questions[node].len()],
            ..Side::default()
        };
        let mut world = World {
            bounds,
            peers: [peer(HEAD), peer(NODE)],
            sides: [side(HEAD), side(NODE)],
            requests: [None; 2],
            time: 0,
            storage: 0,
            sent: Vec::new(),
            times: Vec::new(),
            state: 1,
            seen: 0,
            follows: 0,
            restarts: 0,
            forgeries: 0,
            waits: 0,
        };
        world.poll_both();
        world
    }

    fn moment(&self) -> Moment {
        Moment {
            now: self.time,
            random: 0,
        }
    }

    /// Does everything that is due, and returns when there is more.
    fn poll(&mut self, node: usize) -> Option<u64> {
        loop {
            match self.peers[node].poll(self.moment()) {
                Due::Send(to, datagram) => {
                    let sent = (to, datagram.to_vec());
                    match self.sent.iter().position(|other| *other == sent) {
                        Some(place) => {
                            self.times[place] += 1;
                            // The others go out again for every copy of what they are about.
                            let is_too_often = is_confirmable(datagram) && self.times[place] > 5;
                            assert!(!is_too_often, "it goes out too often");
                        }
                        None => {
                            if is_request(datagram) {
                                self.requests[node] = Some(self.sent.len());
                                self.sides[node].is_acknowledged = false;
                            }
                            self.sent.push(sent);
                            self.times.push(1);
                        }
                    }
                }
                Due::Store(key, number) => {
                    if node == NODE {
                        self.storage = number;
                    }
                    self.peers[node].stored(key, number);
                }
                Due::NoAnswer => {
                    self.sides[node].open.take().unwrap();
                    self.sides[node].unanswered += 1;
                }
                Due::Behind(topic) => {
                    assert_eq!((node, topic), (NODE, TOPIC));
                    self.tell();
                }
                Due::Silent(_) => self.follows -= 1,
                Due::Wait(time) => return Some(time),
                Due::Idle => return None,
            }
        }
    }

    /// Returns when one of the two has something to do.
    fn poll_both(&mut self) -> Option<u64> {
        let times = [self.poll(HEAD), self.poll(NODE)];
        times.into_iter().flatten().min()
    }

    fn state(&self) -> Vec<u8> {
        vec![0x45, 0x60, 0xff, self.state]
    }

    fn tell(&mut self) {
        let state = self.state();
        let told = self.peers[NODE].tell(TOPIC, &Message::read(&state).unwrap());
        assert!(told.is_ok());
    }

    /// Everything that can happen next.
    fn events(&mut self) -> Vec<Event> {
        let mut events = Vec::new();
        for node in [HEAD, NODE] {
            let side = &self.sides[node];
            if side.asked < self.bounds.questions[node].len() && side.open.is_none() {
                events.push(Event::Ask(node));
            }
            if self.bounds.gives_up && side.open.is_some() {
                events.push(Event::GiveUp(node));
            }
            if side.works_on.is_some() {
                events.push(Event::Answer(node));
            }
        }
        if u32::from(self.state) <= self.bounds.changes {
            events.push(Event::Change);
        }
        for (place, (to, datagram)) in self.sent.iter().enumerate() {
            if *to != STRANGER {
                events.push(Event::Deliver(place));
            }
            if is_request(datagram) && self.forgeries < self.bounds.forgeries {
                let parts = [Part::Type, Part::MessageId, Part::Token, Part::Address];
                events.extend(parts.map(|part| Event::Forge(place, part)));
            }
        }
        if self.waits < self.bounds.waits && self.poll_both().is_some() {
            events.push(Event::Wait);
        }
        if self.restarts < self.bounds.restarts {
            events.push(Event::Restart);
        }
        events
    }

    fn happens(&mut self, event: Event) {
        match event {
            Event::Ask(node) => {
                let side = &mut self.sides[node];
                let question = self.bounds.questions[node][side.asked];
                let asked = [question, &[0xff, side.asked as u8]].concat();
                match self.peers[node].ask(&Message::read(&asked).unwrap()) {
                    Ok(()) => side.open = Some(side.asked),
                    Err(Refusal::NoAddress) => assert!(!self.bounds.is_given && node == NODE),
                    Err(refusal) => assert_eq!((refusal, self.follows), (Refusal::NoRoom, 1)),
                }
                side.asked += 1;
            }
            Event::GiveUp(node) => {
                self.peers[node].give_up();
                self.sides[node].open = None;
            }
            Event::Answer(node) => {
                let (ticket, question) = self.sides[node].works_on.take().unwrap();
                let answer = match self.bounds.questions[1 - node][question] {
                    FOLLOW => self.state(),
                    _ => vec![0x44, 0xff, question as u8],
                };
                let answer = Message::read(&answer).unwrap();
                assert_eq!(self.peers[node].answer(ticket, TOPIC, &answer), Ok(()));
            }
            Event::Change => {
                self.state += 1;
                self.tell();
            }
            Event::Deliver(place) => {
                let (to, datagram) = self.sent[place].clone();
                self.deliver(1 - to, to, &datagram);
            }
            Event::Forge(place, part) => {
                let (to, mut datagram) = self.sent[place].clone();
                match part {
                    Part::Type => datagram[0] |= 0x10,
                    Part::MessageId => datagram[2] ^= 0x40,
                    Part::Token => datagram[4] ^= 0x40,
                    Part::Address => {}
                }
                let from = match part {
                    Part::Address => STRANGER,
                    _ => 1 - to,
                };
                self.forgeries += 1;
                self.deliver(from, to, &datagram);
            }
            Event::Wait => {
                self.time = self.poll_both().unwrap();
                self.waits += 1;
            }
            Event::Restart => {
                self.restarts += 1;
                (self.sides[NODE].works_on, self.sides[NODE].open) = (None, None);
                let id = 0x3000 + self.restarts as u16 * 0x1000;
                let context = context(NODE, self.storage);
                let given = self.bounds.is_given.then_some(HEAD);
                self.peers[NODE] = Peer::new(context, given, id, 1, Tokens::Known);
            }
        }
        self.poll_both();
    }

    fn deliver(&mut self, from: usize, to: usize, datagram: &[u8]) {
        let mut out = [0; 64];
        let moment = self.moment();
        let received = self.peers[to].receive(moment, from, datagram, &mut out);
        let request = self.requests[to].map(|request| &self.sent[request].1[..]);
        if let ([0x60, 0, id @ ..], Some(request)) = (datagram, request) {
            self.sides[to].is_acknowledged |= request[2..4] == *id;
        }
        let other = 1 - to;
        let is_mine = |answer: &Message<'_>, open: usize, seen: u8| match *answer.payload() {
            [state] if answer.option(option::OBSERVE).is_some() => state > seen,
            [question] => usize::from(question) == open,
            _ => false,
        };
        match received {
            Ok(Received::Request(ticket, request)) => {
                let question = usize::from(request.payload()[0]);
                let times = &mut self.sides[other].done[question];
                *times += 1;
                let most = if request.code() == Code::POST { 1 } else { 2 };
                assert!(*times <= most, "it was carried out again");
                self.sides[to].works_on = Some((ticket, question));
            }
            Ok(Received::Answer(answer)) => {
                let open = self.sides[to].open.take().unwrap();
                assert!(is_mine(&answer, open, 0), "it belongs to another request");
                assert!(self.sides[to].done[open] > 0, "nobody has carried it out");
            }
            Ok(Received::Follow(_, answer)) => {
                let open = self.sides[to].open.take().unwrap();
                assert_eq!(self.bounds.questions[to][open], FOLLOW);
                assert!(is_mine(&answer, open, 0));
                self.seen = answer.payload()[0];
                self.follows += 1;
            }
            Ok(Received::News(_, state)) => {
                assert!(is_mine(&state, 0, self.seen), "an old state comes back");
                self.seen = state.payload()[0];
            }
            Ok(Received::End(_, answer)) => {
                assert_eq!(
                    answer.code(),
                    Code::UNAUTHORIZED,
                    "only a challenge ends it"
                );
                self.follows -= 1;
            }
            Ok(Received::Restarted) => {
                assert!(self.restarts > 0 && to == HEAD);
                self.sides[to].open.take().unwrap();
            }
            Ok(Received::Nothing) | Err(_) => {}
        }
    }

    /// Everything that matters for what can happen from here on.
    fn fingerprint(&self) -> (u64, u64) {
        let mut hasher = DefaultHasher::new();
        for peer in &self.peers {
            peer.show_all(self.time).hash(&mut hasher);
        }
        // In which order they have gone out does not matter.
        let sent = self.sent.iter().zip(&self.times);
        let sent = sent.map(|(sent, times)| (sent, is_confirmable(&sent.1).then_some(times)));
        let mut sent = Vec::from_iter(sent);
        sent.sort();
        (sent, &self.sides).hash(&mut hasher);
        let requests = self.requests.map(|request| Some(&self.sent[request?]));
        requests.hash(&mut hasher);
        (self.storage, self.state, self.seen).hash(&mut hasher);
        (self.restarts, self.waits, self.forgeries).hash(&mut hasher);
        let first = hasher.finish();
        hasher.write_u8(1);
        (first, hasher.finish())
    }

    /// Whether the request of this node still goes out, so that it gets through in peace.
    fn is_under_way(&self, node: usize) -> bool {
        let side = &self.sides[node];
        let is_repeated = |request: usize| self.times[request] < 5 && !side.is_acknowledged;
        side.open.is_some() && self.requests[node].is_some_and(is_repeated)
    }

    /// A datagram arrives, and the applications answer at once.
    fn pass_on(&mut self, place: usize) {
        let (to, datagram) = self.sent[place].clone();
        if to != STRANGER {
            self.deliver(1 - to, to, &datagram);
            self.answer_all();
        }
    }

    fn answer_all(&mut self) {
        for node in [HEAD, NODE] {
            if self.sides[node].works_on.is_some() {
                self.happens(Event::Answer(node));
            }
        }
        self.poll_both();
    }

    /// Everything that is sent arrives, until this is true.
    fn go_on_until(&mut self, is_enough: impl Fn(&World) -> bool, complaint: &str) {
        let limit = self.time + 400_000;
        // How often each datagram has gone out and arrived.
        let mut arrived = self.times.clone();
        self.answer_all();
        while !is_enough(self) {
            // What goes out once more arrives as well.
            arrived.resize(self.sent.len(), 0);
            let is_new = |&place: &usize| self.times[place] > arrived[place];
            if let Some(place) = (0..self.sent.len()).find(is_new) {
                arrived[place] = self.times[place];
                self.pass_on(place);
            } else {
                let next = self.poll_both().filter(|&time| time < limit);
                assert!(next.is_some(), "{complaint}");
                self.time = next.unwrap();
                self.poll_both();
            }
        }
    }

    /// From now on every datagram arrives at once.
    fn has_to_end_well(mut self) {
        let before =
            [HEAD, NODE].map(|node| (self.is_under_way(node), self.sides[node].unanswered));
        let is_quiet = |world: &World| world.sides.iter().all(|side| side.open.is_none());
        self.go_on_until(is_quiet, "a request does not end");
        for (side, (is_under_way, unanswered)) in self.sides.iter().zip(before) {
            let is_answered = side.unanswered == unanswered;
            assert!(!is_under_way || is_answered, "nobody answers in peace");
        }

        // Whatever has happened, a new question gets its answer.
        for node in [HEAD, NODE] {
            self.bounds.questions[node] = &[READ];
            self.sides[node].asked = 0;
            self.sides[node].done = vec![0];
            self.happens(Event::Ask(node));
            if !self.bounds.is_given {
                // The node may have to hear from the head first.
                self.go_on_until(is_quiet, "a new question does not end");
            }
        }
        self.go_on_until(is_quiet, "a new question does not end");
        assert!(self.sides.iter().all(|side| side.done[0] > 0));

        // Whoever follows learns what changes, unless the other one has forgotten it.
        if self.follows > 0 && self.restarts == 0 {
            self.happens(Event::Change);
            let knows = |world: &World| world.seen == world.state;
            self.go_on_until(knows, "a follow is dead");
        }
    }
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
            let workers: Vec<_> = layer
                .chunks(size)
                .map(|paths| {
                    scope.spawn(move || {
                        paths
                            .iter()
                            .flat_map(|p| go_on(bounds, p, known))
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            workers
                .into_iter()
                .flat_map(|worker| worker.join().unwrap())
                .collect()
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
    for event in replay(bounds, path).events() {
        let mut world = replay(bounds, path);
        world.happens(event);
        let fingerprint = world.fingerprint();
        if !known.contains(&fingerprint) {
            let mut path = path.to_vec();
            path.push(event);
            world.has_to_end_well();
            found.push((fingerprint, path));
        }
    }
    found
}

/// `NONA_MORE_WAITS` makes all of this larger, and much slower.
fn count(bounds: Bounds) -> usize {
    let more = u32::try_from(setting("NONA_MORE_WAITS", 0)).unwrap();
    let waits = bounds.waits + more;
    let states = explore(Bounds { waits, ..bounds });
    std::println!("{states} states, {bounds:?}");
    states
}

const QUIET: Bounds = Bounds {
    questions: [&[], &[]],
    gives_up: false,
    changes: 0,
    restarts: 0,
    forgeries: 0,
    waits: 0,
    is_given: true,
};

#[test]
fn a_request_that_must_not_be_repeated() {
    let states = count(Bounds {
        questions: [&[RUN], &[]],
        restarts: 2,
        waits: 3,
        ..QUIET
    });
    assert!(states > 10_000);
}

#[test]
fn a_request_that_may_be_repeated() {
    let states = count(Bounds {
        questions: [&[READ], &[]],
        restarts: 2,
        waits: 1,
        ..QUIET
    });
    assert!(states > 10_000);
}

#[test]
fn one_request_after_the_other() {
    let states = count(Bounds {
        questions: [&[RUN, READ], &[]],
        restarts: 1,
        ..QUIET
    });
    assert!(states > 10_000);
}

#[test]
fn a_request_that_somebody_changes() {
    let states = count(Bounds {
        questions: [&[RUN], &[]],
        forgeries: 3,
        waits: 2,
        ..QUIET
    });
    assert!(states > 10_000);
}

#[test]
fn a_challenge_for_a_request_that_somebody_changes() {
    let states = count(Bounds {
        questions: [&[READ], &[]],
        restarts: 1,
        forgeries: 1,
        waits: 1,
        ..QUIET
    });
    assert!(states > 10_000);
}

#[test]
fn a_request_that_is_given_up() {
    let states = count(Bounds {
        questions: [&[READ, RUN], &[]],
        gives_up: true,
        waits: 1,
        ..QUIET
    });
    assert!(states > 10_000);
}

#[test]
fn a_follow() {
    let states = count(Bounds {
        questions: [&[FOLLOW], &[]],
        changes: 2,
        restarts: 1,
        waits: 1,
        ..QUIET
    });
    assert!(states > 10_000);
}

#[test]
fn a_follow_that_somebody_changes() {
    let states = count(Bounds {
        questions: [&[FOLLOW], &[]],
        changes: 2,
        forgeries: 2,
        waits: 1,
        ..QUIET
    });
    assert!(states > 10_000);
}

/// The node was given no address, and somebody can pass on what the head sends.
#[test]
fn a_node_that_was_given_no_address() {
    let states = count(Bounds {
        questions: [&[FOLLOW], &[READ]],
        forgeries: 1,
        is_given: false,
        ..QUIET
    });
    assert!(states > 10_000);
}

#[test]
fn both_ask() {
    let states = count(Bounds {
        questions: [&[RUN], &[READ]],
        restarts: 1,
        ..QUIET
    });
    assert!(states > 10_000);
}
