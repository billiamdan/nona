// SPDX-License-Identifier: MIT OR Apache-2.0

//! Two nodes with real keys, a network that belongs to an attacker, power that
//! fails at any moment, and applications that mix things up.
//!
//! What happens next is drawn at random. Every result is compared with what
//! the world knows: who protected which message and when, and what has been
//! accepted before.

use nona_coap::{Code, Message, Writer, option};
use nona_testkit::{Random, hex, unhex};

use crate::common::Story;

/// How many requests a node remembers, of its own and of the other's.
const SLOTS: usize = 6;
/// The number of numbers under one key.
const NUMBERS: u64 = 1 << 20;
/// Shorter Echo values may only go back to where they came from.
const MIN_ECHO: usize = 8;

/// Two nodes and everything that was ever sent between them.
pub struct World {
    random: Random,
    story: Story,
    /// Secret, salt and ID Context, as the notation has them.
    shared: String,
    /// Counts the keys.
    key: usize,
    nodes: [Node; 2],
    /// Under all keys.
    sent: Vec<Sent>,
    /// Every Echo value that an application has seen, whatever the key was.
    seen: Vec<Vec<u8>>,
    /// Every step so far, and its result.
    pub log: Vec<(String, String)>,
}

/// A protected message. The attacker has all of them.
struct Sent {
    key: usize,
    from: usize,
    number: u64,
    bytes: Vec<u8>,
    content: Vec<u8>,
    kind: Kind,
    accepted: bool,
}

#[derive(Clone, PartialEq)]
enum Kind {
    Request {
        follows: bool,
        echo: Option<Vec<u8>>,
    },
    /// The answer to the request with this place among all messages.
    Response { to: usize, is_notification: bool },
}

struct Node {
    id: String,
    /// What survives a loss of power.
    storage: u64,
    /// The numbers on their way to the storage, in the order in which they came
    /// out, and whether each has arrived there.
    storing: Vec<(u64, bool)>,
    /// The number with which it started last.
    start: u64,
    /// How many messages there were at that time.
    started_at: usize,
    /// The highest number that it knows to be stored.
    known: u64,
    /// All messages from this number on were protected after it started. The largest
    /// number stands for none.
    fresh: u64,
    /// The number of every message it has protected is below this one.
    unused: u64,
    /// The number of every request that it has accepted is below this one.
    accepted: u64,
    /// The same for all that it has noticed since the start.
    noticed: u64,
    /// The last short Echo value that came in an answer since the start, or
    /// nothing. No other may go back.
    echo: Vec<u8>,
    asked: [Option<Asked>; SLOTS],
    received: [Option<Received>; SLOTS],
}

#[derive(Clone)]
struct Asked {
    message: usize,
    /// The number of every notification that was accepted is below this one.
    noticed: u64,
    is_done: bool,
}

#[derive(Clone, Copy)]
struct Received {
    message: usize,
    is_accepted: bool,
}

const NAMES: [&str; 2] = ["a", "b"];

impl World {
    /// Two nodes that have just started, some of them near the end of a key.
    pub fn new(seed: u64) -> Self {
        let mut random = Random::new(seed);
        // The first byte makes sure that the two differ.
        let ids = [0, 1].map(|first| {
            let mut id = vec![first; usize::from(first)];
            let more = random.below(7 - id.len());
            id.extend(vec![2; more]);
            id
        });
        let nodes = ids.map(|id| {
            let storage = match random.below(8) {
                0 => random.below(70_000) as u64,
                1 => NUMBERS - random.below(60) as u64,
                _ => 0,
            };
            Node {
                id: hex(&id),
                storage,
                storing: Vec::new(),
                start: storage,
                started_at: 0,
                known: storage,
                fresh: u64::MAX,
                unused: 0,
                accepted: 0,
                noticed: 0,
                echo: Vec::new(),
                asked: Default::default(),
                received: Default::default(),
            }
        });
        let mut world = World {
            shared: shared(&mut random),
            random,
            story: Story::default(),
            key: 0,
            nodes,
            sent: Vec::new(),
            seen: Vec::new(),
            log: Vec::new(),
        };
        world.start(0);
        world.start(1);
        world
    }

    /// Lets this many things happen, and then brings peace: once the attacker
    /// is gone and the power stays on, every request gets through again.
    pub fn run(&mut self, steps: usize) {
        for _ in 0..steps {
            let node = self.random.below(2);
            match self.random.below(40) {
                0 if self.random.one_in(3) => self.change_key(),
                0 => self.start(node),
                1..=9 => {
                    let count = *self.random.choose(&[1, 1, 2, 5, 30]);
                    self.store(node, count);
                }
                10..=16 => self.ask(node),
                17..=22 => self.answer(node),
                23..=25 => self.challenge(node),
                _ => self.attack(),
            }
        }
        self.settle(0);
        self.settle(1);
    }

    fn step(&mut self, line: String) -> String {
        let result = self.story.run(&line);
        self.log.push((line, result.clone()));
        result
    }

    /// Power comes back after a loss, and nothing is left but the storage.
    fn start(&mut self, node: usize) {
        let line = format!(
            "context {} {} {} {} {}",
            NAMES[node],
            self.shared,
            self.nodes[node].id,
            self.nodes[1 - node].id,
            self.nodes[node].storage
        );
        assert_eq!(self.step(line), "ok");
        let started_at = self.sent.len();
        let this = &mut self.nodes[node];
        this.storing.clear();
        this.start = this.storage;
        this.started_at = started_at;
        this.known = this.storage;
        this.fresh = if this.start == 0 { 0 } else { u64::MAX };
        this.noticed = 0;
        this.echo.clear();
        this.asked = Default::default();
        this.received = Default::default();
    }

    /// The two agree on a new key, and each stores it with the number 0. The
    /// attacker keeps the messages from before, and the applications whatever
    /// they have seen.
    fn change_key(&mut self) {
        self.shared = shared(&mut self.random);
        self.key += 1;
        for node in [0, 1] {
            let this = &mut self.nodes[node];
            (this.storage, this.unused, this.accepted) = (0, 0, 0);
            self.start(node);
        }
    }

    /// One step of storing a number, so that this many can be used.
    fn store(&mut self, node: usize, count: u32) {
        let storing = &self.nodes[node].storing;
        let next = storing.iter().position(|&(_, is_written)| !is_written);
        if storing.is_empty() || (storing.len() == 1 && self.random.one_in(4)) {
            let result = self.step(format!("reserve {} {count}", NAMES[node]));
            let this = &mut self.nodes[node];
            if result == "refused worn-out" {
                assert!(this.start == NUMBERS || this.unused == NUMBERS);
                return;
            }
            let number: u64 = result.parse().expect("a number");
            assert!(this.storage <= number && number <= NUMBERS);
            this.storing.push((number, false));
        } else if let Some(next) = next.filter(|&next| next == 0 || self.random.one_in(2)) {
            let this = &mut self.nodes[node];
            this.storage = this.storing[next].0;
            this.storing[next].1 = true;
        } else {
            let written = next.unwrap_or(storing.len());
            let (number, _) = self.nodes[node].storing.remove(self.random.below(written));
            self.step(format!("stored {} {number}", NAMES[node]));
            let this = &mut self.nodes[node];
            this.known = this.known.max(number);
        }
    }

    /// Takes note of a message that a node has protected, unless it refused.
    fn protected(&mut self, node: usize, result: &str, content: &[u8], kind: Kind) -> bool {
        let this = &mut self.nodes[node];
        if let Some(refusal) = result.strip_prefix("refused ") {
            let next = this.unused.max(this.start);
            match refusal {
                "worn-out" => assert_eq!(next, NUMBERS),
                "store-first" => assert!(next < NUMBERS && next >= this.known),
                _ => panic!("refused {refusal}"),
            }
            return false;
        }
        let bytes = unhex(result);
        let number = number_of(&bytes);
        assert!(number >= this.unused, "a number was used twice");
        assert!(
            number < this.storage,
            "a number was used that is not stored"
        );
        this.unused = number + 1;
        self.sent.push(Sent {
            key: self.key,
            from: node,
            number,
            bytes,
            content: content.into(),
            kind,
            accepted: false,
        });
        true
    }

    /// An application asks something. Most of the time it gives back the last
    /// Echo value, but it may also take one from an earlier start or key, or
    /// make one up.
    fn ask(&mut self, node: usize) {
        let slot = self.random.below(SLOTS);
        let last = &self.nodes[node].echo;
        let echo = match self.random.below(10) {
            0 => Some(self.random.bytes(MIN_ECHO)),
            1 => Some(integer(self.random.below(100) as u64)),
            2 if !self.seen.is_empty() => Some(self.random.choose(&self.seen).clone()),
            3 => None,
            _ => (!last.is_empty()).then(|| last.clone()),
        };
        self.ask_from(node, slot, echo);
    }

    fn ask_from(&mut self, node: usize, slot: usize, echo: Option<Vec<u8>>) -> bool {
        let observe = *self.random.choose(&[None, Some(&[][..]), None, Some(&[1])]);
        let mut buffer = [0; 100];
        let mut writer = Writer::new(&mut buffer, *self.random.choose(&[Code::GET, Code::PUT]));
        if let Some(value) = observe {
            writer.option(option::OBSERVE, value);
        }
        writer.option(option::URI_PATH, b"x");
        if let Some(value) = &echo {
            writer.option(option::ECHO, value);
        }
        writer.payload(&self.unique());
        let content = writer.finish().expect("it fits").encoded().to_vec();
        let result = self.step(format!(
            "protect-request {} {slot} {} -",
            NAMES[node],
            hex(&content)
        ));
        let may_go = |value: &Vec<u8>| {
            value.len() >= MIN_ECHO || !value.is_empty() && *value == self.nodes[node].echo
        };
        let is_refused = result == "refused bad-content";
        assert_eq!(is_refused, !echo.iter().all(may_go), "{echo:?}");
        if is_refused {
            return false;
        }
        let message = self.sent.len();
        let follows = observe == Some(&[]);
        let sent = self.protected(node, &result, &content, Kind::Request { follows, echo });
        if sent {
            self.nodes[node].asked[slot] = Some(Asked {
                message,
                noticed: 0,
                is_done: false,
            });
        }
        sent
    }

    /// Content that no other message has, of any size up to 40 bytes.
    fn unique(&mut self) -> Vec<u8> {
        let mut content = (self.sent.len() as u32).to_be_bytes().to_vec();
        let more = self.random.below(37);
        content.extend(self.random.bytes(more));
        content
    }

    /// Answers one of the requests that were accepted, maybe not for the first
    /// time.
    fn answer(&mut self, node: usize) {
        let slot = self.random.below(SLOTS);
        if self.nodes[node].received[slot].is_some_and(|request| request.is_accepted) {
            self.answer_from(node, slot);
        }
    }

    fn answer_from(&mut self, node: usize, slot: usize) -> bool {
        let Some(Received { message: to, .. }) = self.nodes[node].received[slot] else {
            return false;
        };
        let is_notification = matches!(self.sent[to].kind, Kind::Request { follows: true, .. })
            && !self.random.one_in(4);
        let mut buffer = [0; 100];
        let mut writer = Writer::new(
            &mut buffer,
            *self.random.choose(&[Code::CONTENT, Code(0x84)]),
        );
        if is_notification {
            writer.option(option::OBSERVE, b"");
        }
        if self.random.one_in(5) {
            writer.option(option::ECHO, &self.random.bytes(MIN_ECHO));
        }
        writer.payload(&self.unique());
        let content = writer.finish().expect("it fits").encoded().to_vec();
        let result = self.step(format!(
            "protect-response {} {slot} {}",
            NAMES[node],
            hex(&content)
        ));
        let kind = Kind::Response {
            to,
            is_notification,
        };
        self.protected(node, &result, &content, kind)
    }

    fn challenge(&mut self, node: usize) {
        let slot = self.random.below(SLOTS);
        if self.nodes[node].received[slot].is_some_and(|request| !request.is_accepted) {
            self.challenge_from(node, slot);
        }
    }

    fn challenge_from(&mut self, node: usize, slot: usize) -> bool {
        let Some(Received { message: to, .. }) = self.nodes[node].received[slot] else {
            return false;
        };
        let result = self.step(format!("challenge {} {slot}", NAMES[node]));
        let mut buffer = [0; 20];
        let mut writer = Writer::new(&mut buffer, Code::UNAUTHORIZED);
        writer.option(option::ECHO, &integer(self.nodes[node].start));
        let content = writer.finish().expect("it fits").encoded().to_vec();
        let kind = Kind::Response {
            to,
            is_notification: false,
        };
        self.protected(node, &result, &content, kind)
    }

    /// The attacker delivers something: a new message or an old one, changed or
    /// not, to one node or the other.
    fn attack(&mut self) {
        if self.sent.is_empty() {
            return;
        }
        let newest = self.sent.len().min(4);
        let message = match self.random.below(3) {
            0 => self.random.below(self.sent.len()),
            _ => self.sent.len() - 1 - self.random.below(newest),
        };
        let from = self.sent[message].from;
        let to = if self.random.one_in(12) {
            from
        } else {
            1 - from
        };
        let mut bytes = self.sent[message].bytes.clone();
        if self.random.one_in(5) {
            self.random.damage(&mut bytes);
        }
        let is_request = matches!(self.sent[message].kind, Kind::Request { .. });
        let slot = self.random.below(SLOTS);
        if is_request != self.random.one_in(12) {
            self.deliver_request(message, to, slot, &bytes);
            return;
        }
        // Mostly to the request that it answers, if there still is one.
        let right = self.nodes[to].asked.iter().position(|asked| {
            asked
                .as_ref()
                .is_some_and(|asked| self.belongs(message, asked))
        });
        let slot = match right {
            Some(right) if !self.random.one_in(8) => right,
            _ => slot,
        };
        if self.nodes[to].asked[slot].is_some() {
            self.deliver_response(message, to, slot, &bytes);
        }
    }

    fn belongs(&self, message: usize, asked: &Asked) -> bool {
        matches!(self.sent[message].kind, Kind::Response { to, .. } if to == asked.message)
    }

    fn deliver_request(&mut self, message: usize, node: usize, slot: usize, bytes: &[u8]) {
        let result = self.step(format!(
            "verify-request {} {slot} {}",
            NAMES[node],
            hex(bytes)
        ));
        let sent = &mut self.sent[message];
        let this = &mut self.nodes[node];
        let number = sent.number;
        let is_for_it =
            sent.key == self.key && sent.from != node && matches!(sent.kind, Kind::Request { .. });
        // For the answer, which counts as much as the request.
        let next = this.unused.max(this.start);
        let has_number = next < this.known;
        let is_accepted = result.starts_with("accepted ");
        if is_accepted || result == "unproven" {
            assert!(is_for_it, "a message was taken for another one's");
            assert!(has_number, "the answer has no number");
            assert!(number >= this.noticed, "an old request got through");
            this.noticed = number + 1;
            this.received[slot] = Some(Received {
                message,
                is_accepted,
            });
        }
        if is_accepted {
            assert_eq!(result, format!("accepted {}", hex(&sent.content)));
            assert!(!sent.accepted, "a request was accepted twice");
            assert!(number >= this.accepted, "requests changed their order");
            assert!(
                message >= this.started_at || this.start == 0,
                "a request from before the start was accepted"
            );
            sent.accepted = true;
            this.accepted = number + 1;
            this.fresh = this.fresh.min(number);
        } else if is_for_it && bytes == sent.bytes {
            // Nothing was wrong with it, so there has to be a reason.
            let Kind::Request { echo, .. } = &sent.kind else {
                panic!("it is a request");
            };
            // One that has been here before is known by its number, whatever else is wrong.
            let is_new = number >= this.noticed;
            match result.as_str() {
                "unproven" => {
                    assert!(number < this.fresh);
                    assert_ne!(echo.as_deref(), Some(&integer(this.start)[..]));
                }
                "refused worn-out" => assert!(is_new && next >= NUMBERS),
                "refused store-first" => assert!(is_new && !has_number && next < NUMBERS),
                "refused not-new" => assert!(!is_new),
                _ => panic!("{result}"),
            }
        }
    }

    fn deliver_response(&mut self, message: usize, node: usize, slot: usize, bytes: &[u8]) {
        let result = self.step(format!(
            "verify-response {} {slot} {}",
            NAMES[node],
            hex(bytes)
        ));
        let asked = self.nodes[node].asked[slot].clone().expect("a request");
        let belongs = self.belongs(message, &asked);
        let sent = &mut self.sent[message];
        let this = &mut self.nodes[node];
        let is_new = !asked.is_done && sent.number >= asked.noticed;
        if result.starts_with("accepted ") {
            assert_eq!(result, format!("accepted {}", hex(&sent.content)));
            assert!(belongs, "the answer to one request was taken for another's");
            assert!(is_new && !sent.accepted, "a response was accepted twice");
            sent.accepted = true;
            this.asked[slot] = Some(Asked {
                message: asked.message,
                noticed: sent.number + 1,
                is_done: !matches!(
                    sent.kind,
                    Kind::Response {
                        is_notification: true,
                        ..
                    }
                ),
            });
            // It proves what comes after it, and refuses nothing.
            this.fresh = this.fresh.min(sent.number);
            let content = Message::read(&sent.content).expect("a message");
            if let Some(value) = content.option(option::ECHO) {
                self.seen.push(value.to_vec());
                if value.len() < MIN_ECHO {
                    this.echo = value.to_vec();
                }
            }
        } else if belongs && bytes == sent.bytes {
            assert_eq!(result, "refused not-new");
            assert!(!is_new, "a good answer was refused");
        }
    }

    /// Without an attacker and with the power on, a request and its answer get
    /// through after two rounds at most.
    fn settle(&mut self, node: usize) {
        let other = 1 - node;
        for node in [node, other] {
            let this = &self.nodes[node];
            if this.unused.max(this.start) + 2 > NUMBERS {
                return;
            }
            // Twice, because the first number may be one from before.
            for _ in 0..2 {
                self.store(node, 2);
                while !self.nodes[node].storing.is_empty() {
                    self.store(node, 2);
                }
            }
        }
        let mut echo = None;
        for _ in 0..2 {
            assert!(self.ask_from(node, 0, echo.take()));
            let request = self.sent.len() - 1;
            self.deliver_request(request, other, 0, &self.sent[request].bytes.clone());
            let is_accepted = self.nodes[other].received[0].is_some_and(|received| {
                assert_eq!(received.message, request, "a new request was refused");
                received.is_accepted
            });
            let answered = if is_accepted {
                self.answer_from(other, 0)
            } else {
                self.challenge_from(other, 0)
            };
            assert!(answered);
            let answer = self.sent.len() - 1;
            self.deliver_response(answer, node, 0, &self.sent[answer].bytes.clone());
            assert!(self.sent[answer].accepted);
            if is_accepted {
                return;
            }
            echo = Some(self.nodes[node].echo.clone());
        }
        panic!("the second request has to get through");
    }
}

/// A new secret, salt and ID Context.
fn shared(random: &mut Random) -> String {
    let secret = 16 + random.below(20);
    let salt = random.below(12);
    let id_context = random.one_in(3).then(|| random.bytes(4));
    format!(
        "{} {} {}",
        hex(&random.bytes(secret)),
        hex(&random.bytes(salt)),
        id_context.map_or("none".into(), |bytes| hex(&bytes))
    )
}

/// The number that a protected message states.
fn number_of(protected: &[u8]) -> u64 {
    let message = Message::read(protected).expect("a message");
    let value = message.option(option::OSCORE).expect("it is protected");
    let size = usize::from(value[0] & 7);
    value[1..=size]
        .iter()
        .fold(0, |number, &byte| number << 8 | u64::from(byte))
}

/// A number without leading zeros.
fn integer(number: u64) -> Vec<u8> {
    let bytes = number.to_be_bytes();
    let zeros = bytes.iter().take_while(|&&byte| byte == 0).count();
    bytes[zeros..].to_vec()
}
