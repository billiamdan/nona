// SPDX-License-Identifier: MIT OR Apache-2.0

//! Up to three nodes and their Head, the Head of somebody else that answers them as well, a
//! network that loses, repeats, delays and changes what it carries, storages that fail, and callers
//! that call everything at the wrong time.

use nona_testkit::{Random, hex, unhex};

use crate::common::Story;

/// The nodes: how a story calls them, their credentials, and their addresses.
const NODES: [(&str, &str, &str); 3] = [
    ("n", "a1026173", "0b"),
    ("m", "a1026174", "0e"),
    ("o", "a1026175", "0f"),
];
const HEAD: &str = "a1026168";
/// What stands in a datagram in front of message 3: the end of the options, and an ID of two
/// bytes.
const MESSAGE_3: &str = "1141ff42";
/// The options for the path of the handshake.
const PATH: &str = "bb2e77656c6c2d6b6e6f776e056564686f63";
/// Something protected that belongs to no session: a request, and a notification.
const PROTECTED: [&str; 2] = [
    "400200019309050bff112233445566778899aabb",
    "42450002050793090500ff112233445566778899aabb",
];

/// What a caller knows of a session, and tells the library.
#[derive(Clone)]
struct Session {
    id: String,
    accepted: u64,
    given_up: u64,
    worn: &'static str,
    open: &'static str,
    seen: &'static str,
    other: &'static str,
}

impl Session {
    fn new(id: &str) -> Self {
        Session {
            id: id.into(),
            accepted: 0,
            given_up: 0,
            worn: "fresh",
            open: "quiet",
            seen: "none",
            other: "none",
        }
    }

    fn show(&self) -> String {
        format!(
            "{} {} {} {} {} {} {}",
            self.id, self.accepted, self.given_up, self.worn, self.open, self.seen, self.other
        )
    }

    fn change(&mut self, random: &mut Random) {
        match random.below(11) {
            0..=2 => self.accepted += 1,
            3 => self.given_up += 1,
            4 => self.worn = random.choose(&["fresh", "half-worn", "worn-out"]),
            5..=7 => self.open = random.choose(&["quiet", "open", "asking", "promised"]),
            8 => self.seen = random.choose(&["none", "0a", "0b", "0c"]),
            9 => self.other = random.choose(&["none", "0a", "0b", "0d"]),
            _ => {}
        }
    }
}

/// A node, and what the storages and the callers of both sides know of it.
struct One {
    name: &'static str,
    credential: &'static str,
    address: &'static str,
    /// What is in its storage: a name and a key. And what was there before.
    key: String,
    old_key: String,
    session: Option<Session>,
    /// What came out of the last handshake, if it is not stored yet.
    finished: Option<(String, String)>,
    /// What is in the storage of the Head.
    head_keys: String,
    head_session: Option<Session>,
    /// Everything that the Head wanted to have stored: a ticket, and the keys.
    stores: Vec<(String, String)>,
}

pub struct Oddities {
    random: Random,
    story: Story,
    time: u64,
    /// At the Head the first one has the number 1, and so on.
    nodes: Vec<One>,
    /// Every datagram so far, with the node that has sent it, or that it is for. And whether it
    /// is for the Head.
    sent: Vec<(usize, bool, String)>,
    /// One for the Head that somebody holds back.
    held: Option<(usize, String)>,
    /// How often another Head gets what the nodes send: every so many times, or never.
    foreign_every: Option<usize>,
    /// Every step so far, and its result.
    pub log: Vec<(String, String)>,
}

impl Oddities {
    /// Lets this many odd things happen.
    pub fn new(seed: u64, steps: usize) -> Self {
        Self::with(Random::new(seed), steps)
    }

    /// The same with choices that somebody else may have made.
    pub fn with(mut random: Random, steps: usize) -> Self {
        let count = *random.choose(&[1, 1, 2, 3]);
        let nodes = NODES[..count].iter().map(|&(name, credential, address)| {
            // All of their keys have the same name at first.
            let key = format!("0731 {}", hex(&random.bytes(32)));
            One {
                name,
                credential,
                address,
                key: key.clone(),
                old_key: key.clone(),
                session: None,
                finished: None,
                head_keys: key,
                head_session: None,
                stores: Vec::new(),
            }
        });
        let nodes = nodes.collect();
        let mut oddities = Oddities {
            random,
            story: Story::default(),
            time: 0,
            nodes,
            sent: Vec::new(),
            held: None,
            foreign_every: None,
            log: Vec::new(),
        };
        oddities.foreign_every = *oddities.random.choose(&[None, Some(2), Some(6)]);
        if oddities.foreign_every.is_some() {
            oddities.step("head k 2".into());
        }
        (0..count).for_each(|node| oddities.start_node(node));
        oddities.start_head();
        for _ in 0..steps {
            oddities.next();
        }
        oddities
    }

    fn step(&mut self, line: String) -> String {
        let result = self.story.run(&line);
        self.log.push((line, result.clone()));
        result
    }

    fn any_node(&mut self) -> usize {
        self.random.below(self.nodes.len())
    }

    /// The random bytes of a Head: those for a key, and four IDs that may be taken.
    fn head_random(&mut self) -> String {
        if self.random.one_in(60) {
            return "00".repeat(40); // no private key comes out of that
        }
        let key = hex(&self.random.bytes(32));
        match self.random.one_in(3) {
            true => {
                let ids: Vec<&str> = (0..4)
                    .map(|_| *self.random.choose(&["0101", "0202", "0303", "2a2a"]))
                    .collect();
                key + &ids.concat()
            }
            false => key + &hex(&self.random.bytes(8)),
        }
    }

    fn start_node(&mut self, node: usize) {
        let given = *self.random.choose(&["0a", "0a", "0a", "none"]);
        let seen = *self.random.choose(&["none", "none", "0a", "0d"]);
        let before = *self.random.choose(&["none", "none", "0a", "0c"]);
        let session = *self.random.choose(&[0, 0, 300_000]);
        let silence = *self.random.choose(&[0, 0, 40_000]);
        let one = &mut self.nodes[node];
        one.finished = None;
        let (name, own) = (one.name, one.credential);
        self.step(format!(
            "node {name} {given} {seen} {before} {own} {HEAD} {session} {silence}"
        ));
    }

    fn start_head(&mut self) {
        let places = 2 + self.random.below(5);
        self.step(format!("head h {places}"));
        for node in 0..self.nodes.len() {
            self.nodes[node].stores.clear();
            self.add_node(node);
        }
        // Another node whose key has the same name, now and then.
        if self.random.one_in(4) {
            let one = &self.nodes[0];
            let name = one.head_keys.split(' ').next().expect("a name").to_owned();
            let (own, key) = (one.credential, hex(&self.random.bytes(32)));
            self.step(format!(
                "head-add h 9 0d none none {HEAD} {own} {name} {key}"
            ));
        }
    }

    fn add_node(&mut self, node: usize) {
        let address = self.nodes[node].address;
        let given = *self.random.choose(&[address, address, "none"]);
        let seen = *self.random.choose(&[address, "0c", "0b", "none"]);
        let before = *self.random.choose(&[address, "0d", "none", "none"]);
        let one = &mut self.nodes[node];
        one.head_session = None;
        let (number, own, keys) = (node + 1, one.credential, one.head_keys.clone());
        self.step(format!(
            "head-add h {number} {given} {seen} {before} {own} {HEAD} {keys}"
        ));
    }

    fn next(&mut self) {
        if self.random.one_in(20)
            && let Some((node, datagram)) = self.held.take()
        {
            self.arrives(node, true, &unhex(&datagram));
        }
        let node = self.any_node();
        let (name, number) = (self.nodes[node].name, node + 1);
        match self.random.below(103) {
            0..=22 => self.poll_node(node),
            23..=34 => self.poll_head(),
            35..=74 => self.deliver(),
            75..=79 => self.node_stores(node),
            80..=85 => self.head_stores(node),
            86..=89 => {
                let one = &mut self.nodes[node];
                let session = match self.random.one_in(2) {
                    true => one.session.as_mut(),
                    false => one.head_session.as_mut(),
                };
                session
                    .into_iter()
                    .for_each(|session| session.change(&mut self.random));
                self.head_looks(node);
            }
            90..=93 => self.time += self.random.number() % 4_000,
            94 => self.time += self.random.number() % 150_000,
            95 => match self.random.below(7) {
                0 => _ = self.step(format!("node-asked {name}")),
                1 => {
                    let address = *self.random.choose(&["0a", "0c", "none"]);
                    self.step(format!("node-address {name} {address}"));
                }
                4 => {
                    let address = *self.random.choose(&["0b", "0e", "none"]);
                    self.step(format!("head-address h {number} {address}"));
                }
                2 => _ = self.step(format!("node-may-ask {name}")),
                3 => self.begin(node),
                _ => {}
            },
            96 => self.make_up(node),
            97 if self.random.one_in(2) => {
                // A loss of power. What was under way in memory is gone.
                self.start_node(node);
                if self.random.one_in(3) {
                    self.nodes[node].session = None;
                }
            }
            98 if self.random.one_in(4) => self.start_head(),
            99 if self.random.one_in(6) => {
                self.step(format!("head-remove h {number}"));
                self.add_node(node);
            }
            100 | 101 => {
                let call = format!("5002{:04x}{PATH}", self.random.below(9));
                let calls = [&call, PROTECTED[0], PROTECTED[1]];
                let datagram = calls[self.random.below(4).min(2)].to_owned();
                let from = *self.random.choose(&["0a", "0c", "0d", "1a", "1b"]);
                self.node_receives(node, from, &datagram);
            }
            102 => self.flood(),
            _ => {}
        }
    }

    /// Somebody sends a Head many messages at once: requests under a session that nobody has,
    /// or the first message of one handshake after the other.
    fn flood(&mut self) {
        let is_protected = self.random.one_in(2);
        for _ in 0..1 + self.random.below(12) {
            let time = self.time;
            let from = *self.random.choose(&["0b", "0c", "0c", "0c", "0d", "0e"]);
            let random = self.head_random();
            let datagram = match is_protected {
                true => self.random.choose(&PROTECTED).to_string(),
                false => {
                    let key = hex(&self.random.bytes(32));
                    format!("40020001{PATH}1141fff504025820{key}2b")
                }
            };
            self.step(format!("head-receive h {time} {from} {datagram} {random}"));
            self.poll_head();
            self.time += self.random.below(4) as u64 * 50;
        }
    }

    fn poll_node(&mut self, node: usize) {
        for _ in 0..1 + self.random.below(3) {
            let random = match self.random.one_in(4) {
                true => self.random.number() as u32,
                false => 0,
            };
            let one = &self.nodes[node];
            let session = one.session.as_ref();
            let session = session.map_or("none".into(), Session::show);
            let (name, time) = (one.name, self.time);
            let result = self.step(format!("node-poll {name} {time} {random} {session}"));
            let words: Vec<&str> = result.split(' ').collect();
            match words[..] {
                ["send", _, datagram] => self.sent.push((node, true, datagram.into())),
                ["begin"] if !self.random.one_in(20) => self.begin(node),
                ["store"] if !self.random.one_in(20) => self.node_stores(node),
                ["wait", time] => {
                    self.may_wait(time);
                    return;
                }
                ["idle"] => return,
                _ => {}
            }
        }
    }

    /// Time goes on until something is due, or almost.
    fn may_wait(&mut self, time: &str) {
        if self.random.one_in(5) {
            let time: u64 = time.parse().expect("a time");
            self.time = self.time.max(time - self.random.below(2) as u64);
        }
    }

    fn begin(&mut self, node: usize) {
        let one = &self.nodes[node];
        // The storage may hold what was there before.
        let key = match self.random.one_in(12) {
            true => one.old_key.clone(),
            false => one.key.clone(),
        };
        let name = one.name;
        let id = *self
            .random
            .choose(&["0b", "0c", "2a", "0b0b", "0b0b0b0b0b"]);
        // This one is too long.
        let id = if self.random.one_in(60) {
            "0b0b0b0b0b0b"
        } else {
            id
        };
        let random = hex(&self.random.bytes(44));
        self.step(format!("node-begin {name} {key} {id} {random}"));
    }

    fn poll_head(&mut self) {
        for _ in 0..1 + self.random.below(3) {
            let result = self.step(format!("head-poll h {}", self.time));
            let words: Vec<&str> = result.split(' ').collect();
            match words[..] {
                ["send", to, datagram] => {
                    // If none of them is there, one gets it all the same.
                    let there = self.nodes.iter().position(|one| one.address == to);
                    let node = there.unwrap_or_else(|| self.any_node());
                    self.sent.push((node, false, datagram.into()));
                }
                ["store", number, ticket, ref keys @ ..] => self.note(number, ticket, keys),
                ["wait", time] => {
                    self.may_wait(time);
                    return;
                }
                ["idle"] => return,
                _ => {}
            }
        }
    }

    /// The Head wants to have these keys stored. Returns for which of the nodes.
    fn note(&mut self, number: &str, ticket: &str, keys: &[&str]) {
        let node = number.parse::<usize>().expect("a number") - 1;
        self.nodes[node]
            .stores
            .push((ticket.into(), keys.join(" ")));
    }

    /// A datagram arrives, mostly one of the last ones, and mostly as it was.
    fn deliver(&mut self) {
        let count = self.sent.len();
        let at = match self.random.below(12) {
            0 => self.random.below(count + 1),
            1 | 2 => count.saturating_sub(1 + self.random.below(4)),
            _ => count.saturating_sub(1),
        };
        let Some((node, mut is_for_head, datagram)) = self.sent.get(at).cloned() else {
            return;
        };
        if datagram.contains(MESSAGE_3) && self.held.is_none() && self.random.one_in(6) {
            // It will arrive some time later. Until then the node has begun again.
            self.held = Some((node, datagram));
            self.start_node(node);
            return;
        }
        let mut bytes = unhex(&datagram);
        match self.random.below(40) {
            0 => self.random.damage(&mut bytes),
            // Another type, message ID, token or code.
            1 => bytes[0] ^= *self.random.choose(&[0x10, 0x20, 0x30, 1]),
            2 => bytes[1] = *self.random.choose(&[0x80, 0x44, 0x45, 0x02, 0]),
            3 => bytes[3] ^= 1,
            4 => {
                let at = self.random.below(bytes.len().min(9));
                bytes[at] ^= 1;
            }
            5 => is_for_head = !is_for_head,
            6 => {
                // Something inside the message, where it hurts.
                let from = bytes.len().saturating_sub(12);
                let at = from + self.random.below(bytes.len() - from);
                bytes[at] ^= 1 << self.random.below(8);
            }
            7 => bytes = vec![0x60, 0, bytes[2], bytes[3]],
            _ => {}
        }
        self.arrives(node, is_for_head, &bytes);
        match is_for_head {
            _ if self.random.one_in(3) => {}
            true => self.poll_head(),
            false => self.poll_node(node),
        }
    }

    /// The Head of somebody else gets this from a node, and answers from any address.
    fn another_head_receives(&mut self, node: usize, datagram: &str) {
        let (time, from, random) = (self.time, self.nodes[node].address, self.head_random());
        self.step(format!("head-receive k {time} {from} {datagram} {random}"));
        let result = self.step(format!("head-poll k {time}"));
        if let ["send", _, answer] = result.split(' ').collect::<Vec<_>>()[..] {
            let from = *self.random.choose(&["0a", "0c", "0d", "1a"]);
            self.node_receives(node, from, answer);
        }
    }

    /// From this node at the Head, or the other way round.
    fn arrives(&mut self, node: usize, is_for_head: bool, datagram: &[u8]) {
        let (time, datagram) = (self.time, hex(datagram));
        if is_for_head && self.foreign_every.is_some_and(|n| self.random.one_in(n)) {
            self.another_head_receives(node, &datagram);
        } else if is_for_head {
            let from = match self.random.one_in(12) {
                true => "0c",
                false => self.nodes[node].address,
            };
            let random = self.head_random();
            let line = format!("head-receive h {time} {from} {datagram} {random}");
            let result = self.step(line);
            let words: Vec<&str> = result.split(' ').collect();
            if let ["store", number, ticket, ref keys @ ..] = words[..] {
                self.note(number, ticket, keys);
                if !self.random.one_in(4) {
                    // Whoever has sent it: this is about the node whose key it was.
                    let node = number.parse::<usize>().expect("a number") - 1;
                    self.head_stores(node);
                }
            }
        } else {
            let from = match self.random.below(16) {
                0 => "0c",
                1 => "0d",
                _ => "0a",
            };
            self.node_receives(node, from, &datagram);
        }
    }

    fn node_receives(&mut self, node: usize, from: &str, datagram: &str) {
        let (name, time) = (self.nodes[node].name, self.time);
        let result = self.step(format!("node-receive {name} {time} {from} {datagram}"));
        let words: Vec<&str> = result.split(' ').collect();
        if let ["finished", name, key, _, _, _, id, _] = words[..] {
            self.nodes[node].finished = Some((format!("{name} {key}"), id.into()));
            if !self.random.one_in(4) {
                self.node_stores(node);
            }
        }
    }

    fn node_stores(&mut self, node: usize) {
        let one = &mut self.nodes[node];
        if one.finished.is_none() && !self.random.one_in(8) {
            return;
        }
        let has_succeeded = !self.random.one_in(4);
        // A write that has failed may have worked. The node stores the same once more later.
        if let Some((key, id)) = one.finished.take_if(|_| has_succeeded) {
            one.old_key = core::mem::replace(&mut one.key, key);
            one.session = Some(Session::new(&id));
        } else if let Some((key, _)) = &one.finished
            && self.random.one_in(2)
        {
            one.old_key = core::mem::replace(&mut one.key, key.clone());
        }
        let answer = if has_succeeded { "yes" } else { "no" };
        let (name, time) = (one.name, self.time);
        self.step(format!("node-stored {name} {time} {answer}"));
    }

    fn head_stores(&mut self, node: usize) {
        let one = &mut self.nodes[node];
        // Mostly the last one, but the caller can be slow, or say something twice.
        let from = match self.random.one_in(8) {
            true => 0,
            false => one.stores.len().saturating_sub(1),
        };
        let at = from + self.random.below(one.stores.len() - from + 1);
        let Some((ticket, keys)) = one.stores.get(at).cloned() else {
            return;
        };
        let has_succeeded = !self.random.one_in(6);
        if has_succeeded || self.random.one_in(2) {
            one.head_keys = keys;
        }
        let answer = if has_succeeded { "yes" } else { "no" };
        // Now and then it confuses one node with another one.
        let number = match self.random.one_in(30) {
            true => 1 + self.any_node(),
            false => node + 1,
        };
        let time = self.time;
        let result = self.step(format!("head-stored h {time} {number} {ticket} {answer}"));
        let words: Vec<&str> = result.split(' ').collect();
        if let ["session", _, _, _, id, _] = words[..] {
            self.nodes[number - 1].head_session = Some(Session::new(id));
        }
    }

    fn head_looks(&mut self, node: usize) {
        if let Some(session) = &self.nodes[node].head_session {
            let (time, number) = (self.time, node + 1);
            let line = format!("head-health h {time} {number} {}", session.show());
            self.step(line);
        }
    }

    /// Something that neither of the two has ever sent.
    fn make_up(&mut self, node: usize) {
        let key = hex(&self.random.bytes(32));
        let datagram = match self.random.below(12) {
            0 => self.random.choose(&PROTECTED).to_string(),
            1 => format!("40020001{PATH}1141ff"),
            2 => format!("40020001{PATH}1141fff504035820{key}0b"), // another suite
            3 => format!("40020001{PATH}1141fff503025820{key}0b"), // another method
            4 => format!("40020001{PATH}1141fff504025820{key}0b"),
            5 => format!("40020001{PATH}1141fff504025820{key}48{}", "01".repeat(8)),
            6 => format!("40020001{PATH}1141ff0b4a{}", "00".repeat(10)),
            7 => format!("40020001{PATH}1141fff5{}", "00".repeat(170)),
            8 => format!("40020001{PATH}4161ff0b41"),
            // An error behind an ID, and something that looks like one behind the first byte.
            9 => format!("40020001{PATH}1141ff0b0167{}", hex(b"refused")),
            10 => format!("40020001{PATH}1141fff50167{}", hex(b"refused")),
            _ => hex(&self.random.bytes(20)),
        };
        let is_for_head = !self.random.one_in(10);
        self.arrives(node, is_for_head, &unhex(&datagram));
    }
}
