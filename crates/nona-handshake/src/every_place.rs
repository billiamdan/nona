// SPDX-License-Identifier: MIT OR Apache-2.0

//! Starts from everything that a node can remember about where its Head is, right or wrong: the
//! address that it was given, those that it has learned, those of calls and whether they had their
//! chance, and which address has its turn. The Head has lost its session, and the node has none
//! either, or believes that it still has one.
//!
//! What is around them is drawn at random for each of these states, and so is the rest of what the
//! node remembers: which addresses have led nowhere, and how long an answer can take. At the wrong
//! addresses there is nobody, or a device that answers in its own way, or the Head of somebody
//! else, which may call the node as well. The right Head may answer from another address than the
//! one at which it is asked, because it has two networks, or need several seconds for every way. It
//! may have been calling for long, and the node may have been failing for long, so that both wait
//! as long as they ever do. Two strangers may call all the time, and answer message 1 when they get
//! it. And the node may do its work late, so that several calls arrive at once.
//!
//! The node notes where a call came from only if it does not know that address. But later it can
//! learn the same one in another way, for example because the Head has moved there. There are
//! twenty times as many states with such an address, so only some of them are tried.
//!
//! From each of these states the two have to find each other, although the node has nothing to
//! say, as long as one of them knows where the other one is. Whether such a state can come about
//! at all does not matter here.
//!
//! `NONA_SURROUNDINGS` says how many are drawn for each state, and `NONA_SEED` which.

extern crate std;

use std::vec;
use std::vec::Vec;

use nona_peer::{Health, Moment};
use nona_testkit::{Random, setting};

use crate::head::{self, Head};
use crate::node::{self, Node, Settings, TOO_OFTEN};
use crate::{Addresses, Key, Pair};

const NODE: u8 = 9;
/// The Head is at the first place, and others are at two more.
const HEAD: u8 = 1;
const PLACES: u8 = 3;
/// Another address of the same Head, which nobody has told the node.
const ALSO_HEAD: u8 = 20;
const STRANGERS: [u8; 2] = [30, 31];
const MINUTE: u64 = 60_000;
/// When a world begins. So something can have happened before.
const START: u64 = 200 * MINUTE;

/// What a device at one of the other places does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Other {
    Nobody,
    /// It refuses every request in the acknowledgement: 4.04 (Not Found).
    Refuses,
    /// It acknowledges everything, and nothing follows.
    Acknowledges,
    /// It is a Head, but not the one of this node.
    IsAHead,
}

const OTHERS: [Other; 4] = [
    Other::Nobody,
    Other::Refuses,
    Other::Acknowledges,
    Other::IsAHead,
];

/// What the node remembers.
#[derive(Debug, Clone, Copy)]
struct Memory {
    given: Option<u8>,
    seen: Option<u8>,
    other: Option<u8>,
    callers: [Option<(u8, bool)>; 3],
    turn: Option<(usize, usize)>,
}

impl Memory {
    /// Calls this with everything that is possible.
    fn all(mut each: impl FnMut(Memory)) {
        let places = || (0..=PLACES).map(|place| Some(place).filter(|&place| place > 0));
        let callers = || {
            let known = (1..=PLACES).flat_map(|place| [Some((place, false)), Some((place, true))]);
            known.chain([None])
        };
        for (given, seen, other) in places()
            .flat_map(|given| places().map(move |seen| (given, seen)))
            .flat_map(|(given, seen)| places().map(move |other| (given, seen, other)))
        {
            // A second address is learned only after a first one.
            if other.is_some() && (seen.is_none() || other == seen) {
                continue;
            }
            for (one, two, three) in callers()
                .flat_map(|one| callers().map(move |two| (one, two)))
                .flat_map(|(one, two)| callers().map(move |three| (one, two, three)))
            {
                let callers = [one, two, three];
                let addresses = callers.map(|caller| caller.map(|(place, _)| place));
                // Each of these is noted once.
                let is_new = |(at, address): (usize, &Option<u8>)| {
                    address.is_none() || !addresses[..at].contains(address)
                };
                if !addresses.iter().enumerate().all(is_new) {
                    continue;
                }
                let places = [[seen, other, given], addresses].concat();
                let there = |at: &usize| places[*at].is_some();
                let turns = (0..6).filter(there);
                let turns = turns.flat_map(|at| (0..6).filter(there).map(move |last| (at, last)));
                for turn in core::iter::once(None).chain(turns.map(Some)) {
                    each(Memory {
                        given,
                        seen,
                        other,
                        callers,
                        turn,
                    });
                }
            }
        }
    }

    /// Whether the address of a call is known in another way, too.
    fn has_learned_a_caller(&self) -> bool {
        let known = [self.given, self.seen, self.other];
        let mut addresses = self.callers.iter().flatten();
        addresses.any(|(address, _)| known.contains(&Some(*address)))
    }

    /// Whether the right address is among these. One from which only a call has come does not
    /// count, because whoever calls knows the node.
    fn knows_head(&self) -> bool {
        [self.given, self.seen, self.other].contains(&Some(HEAD))
    }
}

/// How the Head calls the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Calls {
    /// It does not know where the node is.
    Never,
    /// It has just been started.
    FromNow,
    /// It has been calling for long, and does so right now.
    Rarely,
}

#[derive(Debug, Clone, Copy)]
struct Surroundings {
    calls: Calls,
    /// The node has been failing for long, and could wait for more than an hour now.
    is_tired: bool,
    /// How many handshakes with the address in this place have come to nothing after message 3.
    /// That says nothing about whether the Head is there now.
    in_vain: [u8; 6],
    /// The node gives the Head as much time as it ever does.
    is_patient: bool,
    /// It believes that it has a session.
    has_session: bool,
    /// Its first question under that session was answered long ago. So only a call tells it
    /// something.
    is_settled: bool,
    /// How long a message between the two takes.
    way: u64,
    /// Whatever the Head sends leaves from its other address.
    is_elsewhere: bool,
    /// The strangers call every second, and may answer as well.
    strangers: Option<bool>,
    others: [Other; 2],
    /// Those of them that are Heads call the node, too. With the strangers only one of them does:
    /// whoever calls from more than three other addresses all the time can hide the right one.
    is_crowded: bool,
    /// The node does its work only so often, in milliseconds. If that is more than 45 seconds, it
    /// never repeats a message.
    pace: u64,
}

impl Surroundings {
    fn draw(random: &mut Random, memory: &Memory) -> Self {
        let calls = match memory.knows_head() {
            true => *random.choose(&[Calls::Never, Calls::FromNow, Calls::Rarely]),
            false => *random.choose(&[Calls::FromNow, Calls::Rarely]),
        };
        // While the addresses have their turns a node waits for long only if it has a session.
        let has_session = random.one_in(3);
        let can_wait = has_session || memory.turn.is_none();
        Surroundings {
            calls,
            is_tired: can_wait && random.one_in(2),
            in_vain: [(); 6].map(|()| *random.choose(&[0, 0, TOO_OFTEN - 1, TOO_OFTEN])),
            is_patient: random.one_in(4),
            has_session,
            is_settled: has_session && calls != Calls::Never && random.one_in(2),
            way: *random.choose(&[2, 2, 200, 1_700, 6_000]),
            is_elsewhere: random.one_in(3),
            strangers: *random.choose(&[None, None, Some(false), Some(true)]),
            others: [(); 2].map(|()| *random.choose(&OTHERS)),
            is_crowded: random.one_in(2),
            pace: *random.choose(&[0, 0, 0, 900, 50_000]),
        }
    }
}

struct World {
    now: u64,
    random: Random,
    around: Surroundings,
    node: Node<u8>,
    head: Head<u8>,
    /// Other Heads, those at the places first and then those of the strangers.
    foreign: Vec<Head<u8>>,
    /// Every datagram on its way: when it arrives, from where and to where.
    network: Vec<(u64, u8, u8, Vec<u8>)>,
}

fn key() -> Key {
    Key::new(b"\x07\x31", &[42; 32]).unwrap()
}

/// How the session goes that the node believes in.
fn health_of(memory: &Memory, accepted: u64, given_up: u64, is_asking: bool) -> Health<'_, u8> {
    Health {
        recipient_id: &[0x0b],
        accepted,
        given_up,
        is_half_worn: false,
        is_worn_out: false,
        is_open: is_asking,
        is_asking,
        is_promised: false,
        seen: memory.seen,
        other: memory.other,
    }
}

const CALL: &[u8] = b"\x50\x02\0\0\xbb.well-known\x05edhoc";
/// Something protected, under a session that the Head has lost.
const PROTECTED: &[u8] = b"\x42\x02\x00\x07\x0b\x05\x93\x09\x05\x0b\xff\0\0\0\0\0\0\0\0\0\0\0\0";

impl World {
    fn new(memory: &Memory, around: Surroundings, random: Random) -> Self {
        let pair = Pair::new(b"\x61n", b"\x61h").unwrap();
        let settings = Settings {
            longest_session: None,
            longest_silence: None,
        };
        let known = Addresses {
            given: memory.given,
            seen: memory.seen,
            other: memory.other,
        };
        let mut node = Node::new(pair.clone(), known, settings);
        if around.is_settled {
            let now = START - 5 * MINUTE;
            let mut asks = |accepted| {
                let health = health_of(memory, accepted, 0, false);
                node.poll(Moment { now, random: 0 }, Some(&health)) == node::Due::Ask
            };
            assert!(asks(2) && !asks(3));
        }
        node.remember(memory.callers, memory.turn, around.in_vain);
        if around.is_patient {
            node.has_waited_for_long();
        }
        if around.is_tired {
            node.has_failed_for_long(START - MINUTE, 64 * MINUTE);
        }
        let mut head = Head::new(2);
        let of_node = match around.calls {
            Calls::Never => Addresses::default(),
            _ => Addresses::given(NODE),
        };
        head.add(1, pair, None, key(), of_node).unwrap();
        if around.calls == Calls::Rarely {
            head.has_called_for_long(START);
        }
        World {
            now: START,
            random,
            around,
            node,
            head,
            foreign: (0..4).map(|_| Head::new(2)).collect(),
            network: Vec::new(),
        }
    }

    fn send(&mut self, from: u8, to: u8, datagram: Vec<u8>) {
        let is_ours = |place| [HEAD, ALSO_HEAD].contains(&place);
        let way = match is_ours(from) || is_ours(to) {
            true => self.around.way,
            false => 2,
        };
        let at = self.now + way + self.random.number() % (way / 4 + 2);
        self.network.push((at, from, to, datagram));
    }

    fn moment(&mut self) -> Moment {
        Moment {
            now: self.now,
            random: self.random.number() as u32,
        }
    }

    /// Which of the other Heads this address belongs to, if it is one.
    fn foreign_at(&self, place: u8) -> Option<usize> {
        match place {
            2 | 3 => {
                let at = usize::from(place) - 2;
                (self.around.others[at] == Other::IsAHead).then_some(at)
            }
            _ => {
                let at = STRANGERS.iter().position(|&stranger| stranger == place)?;
                (self.around.strangers == Some(true)).then_some(2 + at)
            }
        }
    }

    /// Lets the Head do what is due, and returns when there is more.
    fn poll_head(&mut self) -> Option<u64> {
        loop {
            match self.head.poll(self.now) {
                head::Due::Send(to, datagram) => {
                    let datagram = datagram.to_vec();
                    let from = match self.around.is_elsewhere {
                        true => ALSO_HEAD,
                        false => HEAD,
                    };
                    self.send(from, to, datagram);
                }
                head::Due::Wait(time) => return Some(time),
                head::Due::Idle => return None,
                due => panic!("{due:?} is not due"),
            }
        }
    }

    fn arrives(&mut self, from: u8, to: u8, datagram: &[u8]) {
        let mut random = core::array::from_fn(|_| self.random.number() as u8);
        if [HEAD, ALSO_HEAD].contains(&to) {
            let received = self.head.receive(self.now, from, datagram, &mut random);
            if let Ok(head::Received::Store(store)) = received {
                let ticket = store.ticket;
                assert!(self.head.stored(self.now, 1, ticket, true).is_some());
            }
        } else if let Some(at) = self.foreign_at(to) {
            let _ = self.foreign[at].receive(self.now, from, datagram, &mut random);
            if let head::Due::Send(back, answer) = self.foreign[at].poll(self.now) {
                let answer = answer.to_vec();
                self.send(to, back, answer);
            }
        } else if let 2 | 3 = to {
            let is_confirmable = datagram[0] >> 4 == 4;
            let token = usize::from(datagram[0] & 15);
            match self.around.others[usize::from(to) - 2] {
                Other::Refuses if is_confirmable => {
                    let mut answer = datagram[..4 + token].to_vec();
                    (answer[0], answer[1]) = (0x60 | datagram[0] & 15, 0x84);
                    self.send(to, from, answer);
                }
                Other::Acknowledges if is_confirmable => {
                    self.send(to, from, vec![0x60, 0, datagram[2], datagram[3]]);
                }
                _ => {}
            }
        }
    }

    /// Returns how long it takes until the node has a session with its Head.
    fn time_to_find_each_other(mut self, memory: &Memory) -> Option<u64> {
        // What the node believes to have: how often it has got no answer, and when it has asked
        // something that is still open.
        let (mut given_up, mut asked_at) = (0, None::<u64>);
        let mut disturbed_at = self.around.strangers.map(|_| self.now);
        // Other Heads that have moved at the same time call at the same time, too.
        let mut crowded = (self.around.is_crowded).then_some((self.now, 10_000));
        let mut inbox: Vec<(u8, Vec<u8>)> = Vec::new();
        let mut works_at = self.now;
        while self.now < START + 24 * 60 * MINUTE {
            let mut until: Option<u64> = None;
            let mut wait = |time: Option<u64>| until = until.into_iter().chain(time).min();
            if let Some(time) = disturbed_at.as_mut().filter(|time| self.now >= **time) {
                *time = self.now + 1_000;
                for stranger in STRANGERS {
                    self.send(stranger, NODE, CALL.to_vec());
                }
            }
            wait(disturbed_at);
            if let Some((time, gap)) = crowded.as_mut().filter(|(time, _)| self.now >= *time) {
                *time = self.now + *gap;
                *gap = (*gap * 2).min(16 * MINUTE);
                for place in [2, 3] {
                    let is_enough = place == 3 && self.around.strangers.is_some();
                    if self.foreign_at(place).is_some() && !is_enough {
                        self.send(place, NODE, CALL.to_vec());
                    }
                }
            }
            wait(crowded.map(|(time, _)| time));
            if self.now >= works_at {
                for (from, datagram) in core::mem::take(&mut inbox) {
                    if let Ok(node::Received::Finished(..)) =
                        self.node.receive(self.now, from, &datagram)
                    {
                        return Some(self.now - START);
                    }
                }
                if asked_at.is_some_and(|at| self.now >= at + 62_000) {
                    (given_up, asked_at) = (given_up + 1, None);
                }
                wait(self.poll_node(memory, given_up, &mut asked_at));
                wait(asked_at.map(|at| at + 62_000));
                works_at = self.now + self.around.pace;
            }
            wait((self.around.pace > 0).then_some(works_at));
            wait(self.poll_head());
            wait(self.network.iter().map(|flight| flight.0).min());
            self.now = until?.max(self.now);
            while let Some(at) = self.network.iter().position(|f| f.0 <= self.now) {
                let (_, from, to, datagram) = self.network.swap_remove(at);
                if to == NODE {
                    inbox.push((from, datagram));
                    works_at = works_at.min(self.now + self.around.pace);
                } else {
                    self.arrives(from, to, &datagram);
                    self.poll_head();
                }
            }
        }
        None
    }

    /// Lets the node do what is due, and returns when there is more.
    fn poll_node(
        &mut self,
        memory: &Memory,
        given_up: u64,
        asked_at: &mut Option<u64>,
    ) -> Option<u64> {
        loop {
            let moment = self.moment();
            let health = health_of(memory, 3, given_up, asked_at.is_some());
            let health = self.around.has_session.then_some(&health);
            match self.node.poll(moment, health) {
                node::Due::Send(to, datagram) => {
                    let datagram = datagram.to_vec();
                    self.send(NODE, to, datagram);
                }
                node::Due::Begin => {
                    let mut random = core::array::from_fn(|_| self.random.number() as u8);
                    self.node.begin(key(), b"\x0c", &mut random).unwrap();
                }
                node::Due::Ask => {
                    *asked_at = Some(self.now);
                    let known = [memory.seen, memory.other, memory.given];
                    for to in known.into_iter().flatten() {
                        self.send(NODE, to, PROTECTED.to_vec());
                    }
                }
                node::Due::Store => panic!("there is nothing to store"),
                node::Due::Wait(time) => return Some(time),
                node::Due::Idle => return None,
            }
        }
    }
}

/// How long it may take: some handshakes for every address, and one more call of the Head if there
/// was no place for the address of the first one. A node that sleeps for long needs more of them.
/// And if nobody calls one that has been failing for long, it waits for the end of its pause first.
const LONGEST: [(&str, u64); 3] = [
    ("usually", 60 * MINUTE),
    ("if the node sleeps", 80 * MINUTE),
    ("after a long pause that nobody shortens", 100 * MINUTE),
];

/// Which of these holds here.
fn kind_of(around: &Surroundings) -> usize {
    match (around.is_tired, around.calls) {
        (true, Calls::Never) => 2,
        _ if around.pace > 45_000 => 1,
        _ => 0,
    }
}

/// How long the runs of one kind have taken.
#[derive(Clone, Copy, Default)]
struct Times {
    runs: usize,
    /// Those that have taken more than seven minutes.
    slow: usize,
    longest: u64,
    start: Option<(Memory, Surroundings)>,
}

impl Times {
    fn add(&mut self, other: Times) {
        self.runs += other.runs;
        self.slow += other.slow;
        if other.longest > self.longest {
            (self.longest, self.start) = (other.longest, other.start);
        }
    }
}

#[test]
fn wherever_the_node_looks_first_it_finds_its_head() {
    let mut all = Vec::new();
    Memory::all(|memory| {
        if [memory.given, memory.seen, memory.other] != [None; 3] || memory.turn.is_none() {
            all.push(memory);
        }
    });
    let (seed, draws) = (setting("NONA_SEED", 1), setting("NONA_SURROUNDINGS", 4));
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let work = |first: usize| {
        let mut all_times = [Times::default(); 3];
        for (number, memory) in all.iter().enumerate().skip(first).step_by(threads) {
            for draw in 0..draws {
                let seed = (seed << 40) + (draw << 28) + number as u64;
                let mut random = Random::new(seed);
                if memory.has_learned_a_caller() && !random.one_in(60) {
                    continue;
                }
                let around = Surroundings::draw(&mut random, memory);
                let world = World::new(memory, around, random);
                let time = world.time_to_find_each_other(memory);
                let time = time.filter(|&time| time <= LONGEST[kind_of(&around)].1);
                let time = time.unwrap_or_else(|| {
                    panic!("they do not find each other in time: {memory:?} {around:?}")
                });
                all_times[kind_of(&around)].add(Times {
                    runs: 1,
                    slow: usize::from(time > 7 * MINUTE),
                    longest: time,
                    start: Some((*memory, around)),
                });
            }
        }
        all_times
    };
    let all_times: Vec<_> = std::thread::scope(|scope| {
        let threads = (0..threads).map(|first| scope.spawn(move || work(first)));
        let threads: Vec<_> = threads.collect();
        threads.into_iter().map(|t| t.join().unwrap()).collect()
    });
    let seldom = all.iter().filter(|memory| memory.has_learned_a_caller());
    let seldom = seldom.count();
    std::println!(
        "{} states, each with {draws} surroundings, and one in 60 of these for {seldom} more",
        all.len() - seldom
    );
    for (kind, (when, _)) in LONGEST.iter().enumerate() {
        let mut times = Times::default();
        all_times.iter().for_each(|part| times.add(part[kind]));
        let (runs, slow) = (times.runs, times.slow);
        let (longest, start) = (times.longest, times.start.unwrap());
        std::println!("{when}: {slow} of {runs} take more than seven minutes");
        std::println!("    and none more than {longest} ms, as from {start:?}");
    }
    assert!(all.len() > 100_000);
}
