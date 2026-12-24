// SPDX-License-Identifier: MIT OR Apache-2.0

//! Two nodes with real keys, a network that loses, repeats and delays, an attacker
//! in it, power that fails, keys that are replaced, and applications that are slow.
//!
//! What happens next is drawn at random. What comes out is compared with what the
//! world knows: who has asked what, how often it was carried out, and what the
//! answer was. In the end the network and the attacker come to rest, and then
//! everything has to work again.

use std::collections::{HashMap, HashSet};

use nona_coap::{Code, Datagram, Kind, Message, Writer, option};
use nona_testkit::{Random, hex, unhex};

use crate::common::Story;

const NAMES: [&str; 2] = ["a", "b"];
const ADDRESSES: [u8; 2] = [0x0a, 0x0b];
const STRANGER: u8 = 0x0c;
const TOPICS: usize = 3;
/// The names of the two: the one under which the first node sends, and that of the second.
const IDS: [[&str; 2]; 5] = [
    ["02", "01"],
    ["-", "01"],
    ["02", "-"],
    ["0202", "0101"],
    ["c0ffee", "0102030405"],
];
/// All numbers of a key are lower.
const NUMBERS: u64 = 1 << 20;
/// More than this never passes until nobody waits for anything any more.
const LONG: u64 = 260_000;

/// What an application wants from the other one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wish {
    /// Something that must not be done twice.
    Run,
    Set,
    Read,
    Follow(usize),
}

/// A request that an application has made.
struct Question {
    wish: Wish,
    /// How often the other application has carried it out.
    done: u32,
    /// What that has answered.
    answers: Vec<String>,
    /// The datagrams with this request.
    versions: HashSet<String>,
}

struct Node {
    /// What is stored for the present key.
    storage: u64,
    /// The numbers on their way to the storage: when they arrive, and for which key.
    storing: Vec<(u64, u64, u64)>,
    /// Counts the keys since the node has started.
    keys: u64,
    /// The open request, the datagram in which it goes out now, and whether an
    /// acknowledgement for it has arrived.
    open: Option<usize>,
    version: String,
    is_acknowledged: bool,
    /// What it follows: the topic, and the newest state that it has seen.
    follows: HashMap<String, (usize, u32)>,
    /// These follows may have been replaced by one of which this node has not heard.
    doubtful: HashSet<String>,
    /// The state of its own topics.
    state: [u32; TOPICS],
    /// How many answers its application has given that have not gone out yet.
    given: u32,
    /// When it made its last challenge under this key.
    challenged_at: Option<u64>,
}

struct Flight {
    at: u64,
    order: usize,
    from: u8,
    to: u8,
    datagram: String,
}

/// Two nodes and everything between them.
pub struct World {
    random: Random,
    story: Story,
    time: u64,
    /// Counts the keys.
    key: u32,
    nodes: [Node; 2],
    questions: Vec<Question>,
    /// Every state that a node has ever told.
    told: HashSet<String>,
    network: Vec<Flight>,
    /// Every datagram so far, with the addresses. The attacker has all of them.
    seen: Vec<(u8, u8, String)>,
    /// When each of them went out, and to where.
    sent: HashMap<(usize, u8, String), Vec<u64>>,
    /// The tag of every message that a node has accepted, and the token that it had when it
    /// came first.
    first_tokens: HashMap<(usize, String), String>,
    /// The answers and notifications without their headers.
    protected: HashSet<(usize, String)>,
    /// What each node has protected under each number of a key.
    numbers: HashMap<(usize, u32, Vec<u8>), Vec<u8>>,
    /// Answers that take time: when, by whom, the ticket, and the question.
    thinking: Vec<(u64, usize, String, usize)>,
    is_peaceful: bool,
    /// Nothing is lost, nobody restarts, and the attacker can change nothing but what
    /// stands outside the protection of a request.
    is_gentle: bool,
    /// Each node knows the tokens of the other one.
    knows_tokens: bool,
    /// The applications ask seldom, so that everything comes to its end.
    is_quiet: bool,
    ids: [&'static str; 2],
    /// The requests that will arrive, because nothing is lost any more.
    must_be_answered: [Option<usize>; 2],
    /// Whether the second node was given an address.
    is_given: bool,
    places: usize,
    /// Every step so far, and its result.
    pub log: Vec<(String, String)>,
    /// What has happened, and how often.
    pub counts: HashMap<String, u32>,
}

fn message(code: Code, options: &[(u16, &[u8])], payload: &str) -> String {
    let mut buffer = [0; 100];
    let mut writer = Writer::new(&mut buffer, code);
    for (number, value) in options {
        writer.option(*number, value);
    }
    writer.payload(payload.as_bytes());
    hex(writer.finish().expect("it fits").encoded())
}

/// What the payload of a message says, two numbers with a colon between them.
fn numbers(content: &str) -> (usize, u32) {
    let content = unhex(content);
    let message = Message::read(&content).expect("a message");
    let text = std::str::from_utf8(message.payload()).expect("text");
    let (first, second) = text.split_once(':').expect("two numbers");
    (first.parse().unwrap(), second.parse().unwrap())
}

fn is_challenge(content: &str) -> bool {
    content.starts_with("81")
}

impl World {
    /// Two nodes that have just started.
    pub fn new(seed: u64) -> Self {
        let node = || Node {
            storage: 0,
            storing: Vec::new(),
            keys: 0,
            open: None,
            version: String::new(),
            is_acknowledged: false,
            follows: HashMap::new(),
            doubtful: HashSet::new(),
            state: [0; TOPICS],
            given: 0,
            challenged_at: None,
        };
        let mut world = World {
            random: Random::new(seed),
            story: Story::default(),
            time: 0,
            key: 0,
            nodes: [node(), node()],
            questions: Vec::new(),
            told: HashSet::new(),
            network: Vec::new(),
            seen: Vec::new(),
            sent: HashMap::new(),
            first_tokens: HashMap::new(),
            protected: HashSet::new(),
            numbers: HashMap::new(),
            thinking: Vec::new(),
            is_peaceful: false,
            is_gentle: seed % 8 == 5 || seed % 16 == 7,
            knows_tokens: seed % 8 != 2,
            is_quiet: seed / 16 % 3 == 1,
            ids: IDS[(seed / 8 % 5) as usize],
            must_be_answered: [None; 2],
            is_given: seed % 4 < 3,
            places: TOPICS - (seed % 2) as usize,
            log: Vec::new(),
            counts: HashMap::new(),
        };
        if seed % 16 == 3 {
            // This key is at its end soon.
            for node in &mut world.nodes {
                node.storage = NUMBERS - 1 - world.random.below(250) as u64;
            }
        }
        world.start(0);
        world.start(1);
        world
    }

    fn step(&mut self, line: String) -> String {
        let result = self.story.run(&line);
        self.log.push((line, result.clone()));
        result
    }

    fn count(&mut self, what: &str) {
        *self.counts.entry(what.into()).or_default() += 1;
    }

    /// Secret, salt, ID Context, and the two IDs.
    fn context(&self, node: usize) -> String {
        let (own, other) = (self.ids[node], self.ids[1 - node]);
        format!("{:032x} - none {own} {other}", self.key)
    }

    /// Power comes back after a loss, and nothing is left but the storage.
    fn start(&mut self, node: usize) {
        let address = match node {
            1 if !self.is_given => "none".into(),
            _ => format!("{:02x}", ADDRESSES[1 - node]),
        };
        let line = format!(
            "peer {} {} {} {address} {:04x} {} {}",
            NAMES[node],
            self.context(node),
            self.nodes[node].storage,
            self.random.below(1 << 16),
            self.places,
            if self.knows_tokens { "known" } else { "any" },
        );
        assert_eq!(self.step(line), "ok");
        let this = &mut self.nodes[node];
        this.storing.clear();
        this.keys = 1;
        this.open = None;
        this.follows.clear();
        this.doubtful.clear();
        this.given = 0;
        this.challenged_at = None;
        self.thinking.retain(|&(_, who, ..)| who != node);
        self.poll(node);
    }

    /// The two agree on a new key. The attacker keeps the datagrams from before.
    fn change_key(&mut self) {
        self.key += 1;
        for node in [0, 1] {
            let line = format!("rekey {} {} 0", NAMES[node], self.context(node));
            assert_eq!(self.step(line), "ok");
            // There is another place for it. What is under way to the old one arrives there.
            self.nodes[node].storage = 0;
            self.nodes[node].keys += 1;
            self.nodes[node].given = 0;
            self.nodes[node].challenged_at = None;
        }
        self.poll(0);
        self.poll(1);
    }

    /// Does everything that is due, and returns how long there is nothing more.
    fn poll(&mut self, node: usize) -> Option<u64> {
        for _ in 0..100 {
            let random = self.random.number() as u32;
            let line = format!("poll {} {} {random}", NAMES[node], self.time);
            let result = self.step(line);
            let words: Vec<&str> = result.split(' ').collect();
            match words[..] {
                ["send", to, datagram] => {
                    let to = unhex(to)[0];
                    self.send(node, to, datagram);
                }
                ["store", number, key] => {
                    let (number, key) = (number.parse().unwrap(), key.parse().unwrap());
                    let is_slow = !self.is_peaceful && self.random.one_in(4);
                    let delay = if is_slow { self.random.below(4_000) } else { 0 } as u64;
                    let storing = &mut self.nodes[node].storing;
                    storing.push((self.time + delay, number, key));
                    self.store(node);
                }
                ["no-answer"] => {
                    let open = self.nodes[node].open.take();
                    let open = open.expect("a request was open");
                    self.is_in_doubt(node, open);
                    if self.must_be_answered.contains(&Some(open)) {
                        // This can only happen to another implementation: a copy with another
                        // token came first and has been acknowledged (section 2.12).
                        assert!(!self.knows_tokens, "nobody answers in peace");
                        let this = &self.nodes[node];
                        let (token, tag) = token_and_tag(&this.version).expect("a request");
                        let first = self.first_tokens.get(&(1 - node, tag.into()));
                        let is_wrong = first.is_some_and(|first| first != token);
                        assert!(this.is_acknowledged && is_wrong, "nobody answers in peace");
                        self.count("an exception");
                    }
                    self.count("no-answer");
                }
                ["behind", topic] => {
                    self.count("behind");
                    self.tell(node, topic.parse().unwrap());
                }
                ["silent", follow] => {
                    self.nodes[node]
                        .follows
                        .remove(follow)
                        .expect("it was followed");
                    self.count("silent");
                }
                ["wait", time] => {
                    let time = time.parse().unwrap();
                    assert!(time > self.time, "it waits for the past");
                    return Some(time);
                }
                ["idle"] => return None,
                _ => panic!("{result}"),
            }
        }
        panic!("there is always something more to do");
    }

    /// Nobody knows what became of this request, or no follow has begun with it. If it was to
    /// follow something, it may have taken the place of an older follow all the same.
    fn is_in_doubt(&mut self, node: usize, question: usize) {
        if let Wish::Follow(topic) = self.questions[question].wish {
            let this = &mut self.nodes[node];
            let follows = this.follows.iter().filter(|(_, (of, _))| *of == topic);
            this.doubtful
                .extend(follows.map(|(follow, _)| follow.clone()));
        }
    }

    /// The numbers that have arrived in the storage by now.
    fn store(&mut self, node: usize) {
        let time = self.time;
        let this = &mut self.nodes[node];
        let arrived: Vec<_> = this.storing.extract_if(.., |s| s.0 <= time).collect();
        for (_, number, key) in arrived {
            if key == self.nodes[node].keys {
                let storage = &mut self.nodes[node].storage;
                assert!(number > *storage, "the numbers go down");
                *storage = number;
            }
            self.step(format!("stored {} {number} {key}", NAMES[node]));
        }
    }

    /// A datagram goes out.
    fn send(&mut self, node: usize, to: u8, datagram: &str) {
        let bytes = unhex(datagram);
        let read = Datagram::read(&bytes).expect("a datagram");
        let from = ADDRESSES[node];
        if read.code != Code::EMPTY {
            let is_new = !self.has_gone_out(node, datagram);
            let times = self.sent.entry((node, to, datagram.into())).or_default();
            times.push(self.time);
            if read.kind == Kind::Confirmable {
                assert!(times.len() <= 5, "it goes out too often");
                if let [first, .., before, now] = times[..] {
                    let least = 1_000 << (times.len() - 1);
                    assert!(now - before >= least, "it goes out too soon");
                    assert!(now - first <= 45_000, "it goes out too late");
                }
            } else if let [.., first, _, _, _, _, last] = times[..] {
                // Two seconds can meet, so there can be five in a very short time.
                assert!(last - first >= 1_000 || times.len() < 9, "too many replies");
            }
            self.has_its_number(node, &read);
            if read.code.is_request() && is_new {
                self.is_new_version(node, datagram);
            }
            let content = hex(&bytes[4 + read.token.as_slice().len()..]);
            if !read.code.is_request() && self.protected.insert((node, content)) {
                self.is_new_answer(node);
            }
        }
        self.seen.push((from, to, datagram.into()));
        if self.is_gentle && !self.is_peaceful && self.random.one_in(2) {
            self.pass_on(from, to, datagram);
        }
        if !self.is_peaceful && !self.is_gentle && self.random.one_in(3) {
            return;
        }
        for _ in 0..1 + usize::from(!self.is_peaceful && self.random.one_in(10)) {
            let delays = match self.is_peaceful {
                true => &[1, 5, 30][..],
                false => &[1, 5, 50, 500, 3_000, 20_000],
            };
            let delay = self.random.choose(delays) + self.random.below(20) as u64;
            self.network.push(Flight {
                at: self.time + delay,
                order: self.seen.len(),
                from,
                to,
                datagram: datagram.into(),
            });
        }
    }

    fn has_gone_out(&self, node: usize, datagram: &str) -> bool {
        self.times_of(node, datagram) > 0
    }

    /// How often this datagram has gone out to one and the same address.
    fn times_of(&self, node: usize, datagram: &str) -> usize {
        let same = self.sent.iter();
        let same = same.filter(|((who, _, what), _)| *who == node && what == datagram);
        same.map(|(_, times)| times.len()).max().unwrap_or(0)
    }

    /// No two messages under one key have the same number. That would break the cipher.
    fn has_its_number(&mut self, node: usize, read: &Datagram<'_>) {
        let mut options = read.options();
        let option = options.find(|option| option.number == option::OSCORE);
        let value = option.expect("it is protected").value;
        let number = value[1..=usize::from(value[0] & 7)].to_vec();
        assert!(!number.is_empty(), "it has no number");
        let protected = read.payload().to_vec();
        let known = self.numbers.entry((node, self.key, number));
        let known = known.or_insert_with(|| protected.clone());
        assert_eq!(*known, protected, "a number is used twice");
    }

    /// This request has not gone out before.
    fn is_new_version(&mut self, node: usize, datagram: &str) {
        self.nodes[node].version = datagram.into();
        self.nodes[node].is_acknowledged = false;
        let question = self.nodes[node].open.expect("a request is open");
        let question = &mut self.questions[question];
        question.versions.insert(datagram.into());
        let most = if question.wish == Wish::Run { 1 } else { 2 };
        assert!(question.versions.len() <= most, "it repeats too much");
    }

    /// Neither has this answer or notification.
    fn is_new_answer(&mut self, node: usize) {
        let this = &mut self.nodes[node];
        if this.given > 0 {
            this.given -= 1;
            return;
        }
        // No application has said this, so it is a challenge.
        let last = this.challenged_at.replace(self.time);
        assert!(
            last.is_none_or(|last| self.time - last >= 10_000),
            "two challenges in ten seconds"
        );
        self.count("challenge");
    }

    fn state(&self, node: usize, topic: usize, is_last: bool) -> String {
        let payload = format!("{topic}:{}", self.nodes[node].state[topic]);
        let options = [(option::OBSERVE, &[][..]), (option::MAX_AGE, &[30])];
        let options = &options[usize::from(is_last)..];
        message(Code::CONTENT, options, &payload)
    }

    /// The application says how something is now.
    fn tell(&mut self, node: usize, topic: usize) {
        let is_last = !self.is_peaceful && self.random.one_in(20);
        let state = self.state(node, topic, is_last);
        let result = self.step(format!("tell {} {topic} {state}", NAMES[node]));
        self.nodes[node].given += u32::from(result == "sent");
        self.count(&format!("tell: {result}"));
        self.told.insert(state);
    }

    /// The application asks something. Returns whether that was possible.
    fn ask(&mut self, node: usize, wish: Wish) -> bool {
        let payload = format!("{}:0", self.questions.len());
        let (code, options) = match wish {
            Wish::Run => (Code::POST, &[][..]),
            Wish::Set => (Code::PUT, &[][..]),
            Wish::Read => (Code::GET, &[][..]),
            Wish::Follow(_) => (Code::GET, &[(option::OBSERVE, &[][..])][..]),
        };
        let request = message(code, options, &payload);
        let is_busy = self.nodes[node].open.is_some();
        match &self.step(format!("ask {} {request}", NAMES[node]))[..] {
            "ok" => {
                assert!(!is_busy, "two requests at a time");
                self.nodes[node].open = Some(self.questions.len());
                self.questions.push(Question {
                    wish,
                    done: 0,
                    answers: Vec::new(),
                    versions: HashSet::new(),
                });
                self.poll(node);
                true
            }
            "refused busy" => {
                assert!(is_busy);
                false
            }
            "refused no-room" => {
                assert!(self.nodes[node].follows.len() >= self.places);
                false
            }
            "refused no-address" => {
                assert!(!self.is_given && node == 1);
                false
            }
            "refused store-first" => {
                assert!(!self.nodes[node].storing.is_empty());
                false
            }
            "refused worn-out" => {
                assert!(self.nodes[node].storage + 1 >= NUMBERS);
                self.count("a key is worn out");
                self.change_key();
                false
            }
            other => panic!("{other}"),
        }
    }

    /// The application gets a request, and answers it now or later.
    fn carry_out(&mut self, node: usize, ticket: &str, request: &str) {
        let (question, _) = numbers(request);
        let this = &mut self.questions[question];
        this.done += 1;
        let most = if this.wish == Wish::Run { 1 } else { 2 };
        assert!(this.done <= most, "{:?} was carried out again", this.wish);
        if self.is_peaceful || !self.random.one_in(7) {
            self.answer(node, ticket, question);
        } else {
            let time = self.random.choose(&[500, 1_500, 5_000, 40_000]) + self.time;
            self.thinking.push((time, node, ticket.into(), question));
        }
    }

    fn answer(&mut self, node: usize, ticket: &str, question: usize) {
        let wish = self.questions[question].wish;
        let mut answers = vec![(0, message(Code::CHANGED, &[], &format!("{question}:0")))];
        if let Wish::Follow(topic) = wish {
            answers = [false, true]
                .map(|is_last| (topic, self.state(node, topic, is_last)))
                .into();
        }
        for (topic, answer) in answers {
            self.questions[question].answers.push(answer.clone());
            let line = format!("answer {} {ticket} {topic} {answer}", NAMES[node]);
            let result = self.step(line);
            self.count(&format!("answer: {result}"));
            match &result[..] {
                "ok" => self.nodes[node].given += 1,
                "refused gone" => {}
                // Then the answer has to do without the follow.
                "refused no-room" => continue,
                _ => panic!("{result}"),
            }
            break;
        }
    }

    /// A datagram arrives, for the first time or not.
    fn deliver(&mut self, from: u8, to: u8, datagram: &str) {
        let Some(node) = ADDRESSES.iter().position(|&address| address == to) else {
            return;
        };
        let random = self.random.number() as u32;
        let line = format!("belongs {} {from:02x} {datagram}", NAMES[node]);
        let belongs = self.step(line);
        let line = format!(
            "receive {} {} {random} {from:02x} {datagram}",
            NAMES[node], self.time
        );
        let result = self.step(line);
        let is_good = !result.starts_with("refused") && !result.starts_with("unreadable");
        if is_good && let Some((token, tag)) = token_and_tag(datagram) {
            let first = self.first_tokens.entry((node, tag.into()));
            first.or_insert_with(|| token.into());
        }
        let bytes = unhex(datagram);
        let kind = bytes.first().map_or(0, |first| first >> 4);
        let code = bytes.get(1).copied();
        if !(kind == 4 && code == Some(0)) {
            // What nobody expects belongs to nobody, and the other way round.
            let strange = [
                "refused unexpected",
                "refused unknown-context",
                "refused malformed",
                "refused not-protected",
            ];
            let is_strange = strange.contains(&&result[..]) || result.starts_with("unreadable");
            if belongs == "no" {
                assert!(is_strange, "it did belong here: {result}");
            } else {
                // An answer can still state a wrong sender. It need not state any.
                let is_request = code.is_some_and(|code| Code(code).is_request());
                assert!(
                    result != strange[0] && !(is_request && is_strange),
                    "{result}"
                );
            }
        }
        if (kind, code, &result[..]) == (6, Some(0), "nothing") {
            let this = &mut self.nodes[node];
            this.is_acknowledged |= this.version.get(4..8) == datagram.get(4..8);
        }
        let words: Vec<&str> = result.split(' ').collect();
        let kind = match words[..] {
            ["refused" | "unreadable", name] => name,
            _ => words[0],
        };
        self.count(&format!("receive: {kind}"));
        match words[..] {
            ["request", ticket, request] => self.carry_out(node, ticket, request),
            ["answer", answer] => {
                let question = self.is_answered(node, answer);
                self.is_in_doubt(node, question);
                assert!(
                    !matches!(self.questions[question].wish, Wish::Follow(_)) || !is_open(answer)
                );
            }
            ["follow", follow, answer] => {
                let question = self.is_answered(node, answer);
                let Wish::Follow(topic) = self.questions[question].wish else {
                    panic!("nobody wanted to follow");
                };
                // It has asked again, so it does not need the old one any more.
                let old: Vec<String> = self.nodes[node]
                    .follows
                    .iter()
                    .filter(|(_, (other, _))| *other == topic)
                    .map(|(follow, _)| follow.clone())
                    .collect();
                for follow in old {
                    self.forget(node, &follow);
                }
                let before = self.nodes[node].follows.insert(follow.into(), (topic, 0));
                assert!(before.is_none(), "two follows have the same name");
                self.is_news(node, follow, answer);
            }
            ["news", follow, state] => self.is_news(node, follow, state),
            ["end", follow, state] => {
                if is_challenge(state) {
                    self.count("a follow ends with a challenge");
                } else {
                    self.is_news(node, follow, state);
                }
                self.nodes[node].follows.remove(follow);
            }
            ["restarted"] => {
                let open = self.nodes[node].open.take();
                self.is_in_doubt(node, open.expect("a request was open"));
            }
            ["nothing"] | ["refused" | "unreadable", _] => {}
            _ => panic!("{result}"),
        }
        self.poll(node);
    }

    /// The application gets the answer to its request.
    fn is_answered(&mut self, node: usize, answer: &str) -> usize {
        let question = self.nodes[node].open.take().expect("a request was open");
        let this = &self.questions[question];
        // A notification can overtake the answer with which a follow begins.
        let is_right = this.answers.iter().any(|given| given == answer)
            || (matches!(this.wish, Wish::Follow(_)) && self.told.contains(answer));
        assert!(is_right, "nobody has given this answer: {answer}");
        assert!(this.done > 0, "it was not carried out");
        question
    }

    fn is_news(&mut self, node: usize, follow: &str, state: &str) {
        let (topic, version) = numbers(state);
        let known = self.nodes[node].follows.get_mut(follow);
        let (followed, last) = known.expect("it is followed");
        assert_eq!(topic, *followed, "news about something else");
        assert!(version >= *last, "an old state comes after a newer one");
        *last = version;
    }

    fn forget(&mut self, node: usize, follow: &str) {
        let line = format!("forget {} {follow}", NAMES[node]);
        assert_eq!(self.step(line), "ok");
        self.nodes[node].follows.remove(follow);
    }

    fn change_header(&mut self, datagram: &str) -> String {
        let mut bytes = unhex(datagram);
        let size = usize::from(bytes[0] & 15);
        match self.random.below(4) {
            0 => bytes[0] ^= 0x10,
            // Not that of the next message. Its acknowledgement would be a forged one.
            1 => bytes[2] ^= 0x40,
            2 if size > 0 => bytes[4] ^= 1,
            _ => {
                // The token of something else, maybe of a follow.
                let other = unhex(&self.random.choose(&self.seen).2);
                let token = &other[4..4 + usize::from(other[0] & 15)];
                bytes.splice(4..4 + size, token.iter().copied());
                bytes[0] = bytes[0] & 0xf0 | token.len() as u8;
            }
        }
        hex(&bytes)
    }

    /// In a gentle world the attacker is quick, and passes on much of what is sent.
    fn pass_on(&mut self, from: u8, to: u8, datagram: &str) {
        let is_request = matches!(&datagram[2..4], "01" | "02" | "05");
        let datagram = match is_request && self.random.one_in(2) {
            true => self.change_header(datagram),
            false => datagram.into(),
        };
        let delay = *self.random.choose(&[0, 0, 0, 30, 500, 2_500, 9_000]);
        self.network.push(Flight {
            at: self.time + delay,
            order: self.seen.len(),
            from: *self.random.choose(&[from, STRANGER, STRANGER]),
            to,
            datagram,
        });
    }

    /// The attacker repeats something, changes it, makes up an acknowledgement or a
    /// reset, or passes a message on from another address.
    fn attack(&mut self) {
        if self.seen.is_empty() {
            return;
        }
        let newest = self.seen.len().min(20);
        let place = match self.random.one_in(2) {
            true => self.random.below(self.seen.len()),
            false => self.seen.len() - 1 - self.random.below(newest),
        };
        let (from, to, datagram) = self.seen[place].clone();
        let choice = self.random.below(24);
        let is_request = matches!(&datagram[2..4], "02" | "05");
        if self.is_gentle && !is_request && !matches!(choice, 0..=9 | 15 | 16) {
            return;
        }
        match choice {
            // A copy with another header, before the original or after it.
            20..=23 => {
                let datagram = self.change_header(&datagram);
                let from = *self.random.choose(&[from, STRANGER]);
                self.deliver(from, to, &datagram);
            }
            0..=9 => self.deliver(from, to, &datagram),
            15 | 16 => self.deliver(STRANGER, to, &datagram),
            _ if self.is_gentle => {}
            10..=14 => {
                let kind = *self.random.choose(&[Kind::Acknowledgement, Kind::Reset]);
                let id = u16::from_str_radix(&datagram[4..8], 16).unwrap();
                self.deliver(to, from, &hex(&Datagram::empty(kind, id)));
            }
            _ => {
                let mut bytes = unhex(&datagram);
                self.random.damage(&mut bytes);
                self.deliver(from, to, &hex(&bytes));
            }
        }
    }

    /// Time goes on until something happens, but not further than this. Returns
    /// false if nothing does.
    fn wait(&mut self, limit: u64) -> bool {
        let polls = [self.poll(0), self.poll(1)];
        let arrivals = self.network.iter().map(|flight| flight.at);
        let answers = self.thinking.iter().map(|&(at, ..)| at);
        let storing = self.nodes.iter().flat_map(|node| &node.storing);
        let stored = storing.map(|&(at, ..)| at);
        let next = polls.into_iter().flatten().chain(arrivals);
        let next = next.chain(answers).chain(stored);
        match next.min().filter(|&next| next <= limit) {
            Some(next) => self.time = self.time.max(next),
            None => {
                self.time = limit;
                return false;
            }
        }
        self.store(0);
        self.store(1);
        let time = self.time;
        let mut arrived: Vec<Flight> = self.network.extract_if(.., |f| f.at <= time).collect();
        arrived.sort_by_key(|flight| (flight.at, flight.order));
        for flight in arrived {
            self.deliver(flight.from, flight.to, &flight.datagram);
        }
        let ready: Vec<_> = self.thinking.extract_if(.., |t| t.0 <= time).collect();
        for (_, node, ticket, question) in ready {
            self.answer(node, &ticket, question);
            self.poll(node);
        }
        true
    }

    /// Lets this many things happen, and then brings peace.
    pub fn run(&mut self, steps: usize) {
        for _ in 0..steps {
            let node = self.random.below(2);
            let topic = self.random.below(TOPICS);
            let choice = self.random.below(200);
            match choice {
                8..=49 if self.is_quiet => {}
                0..=49 => {
                    let wishes = [Wish::Run, Wish::Set, Wish::Read, Wish::Follow(topic)];
                    let wish = *self.random.choose(&wishes);
                    self.ask(node, wish);
                }
                50..=89 => {
                    self.nodes[node].state[topic] += 1;
                    self.tell(node, topic);
                    self.poll(node);
                }
                90..=119 => self.attack(),
                120..=123 if !self.is_gentle => self.start(node),
                124 if !self.is_gentle => self.change_key(),
                129 | 130 if self.nodes[node].open.is_some() => {
                    // Something else is more urgent.
                    self.step(format!("give-up {}", NAMES[node]));
                    let open = self.nodes[node].open.take();
                    self.is_in_doubt(node, open.expect("a request was open"));
                    self.count("give-up");
                    self.ask(node, Wish::Run);
                }
                125..=128 => {
                    if let Some(follow) = self.nodes[node].follows.keys().min().cloned() {
                        self.forget(node, &follow);
                    }
                }
                _ => {
                    let limit = self.time + self.random.choose(&[10, 1_000, 5_000, 30_000]);
                    for _ in 0..1 + self.random.below(4) {
                        if !self.wait(limit) {
                            break;
                        }
                    }
                }
            }
        }
        self.settle();
    }

    /// Whoever can only change what is not protected in a request, and pass on what others
    /// have sent, cannot end a follow.
    fn all_follows_are_alive(&mut self) {
        // After that, everything from before has arrived or has been given up.
        for _ in 0..5 {
            for (node, topic) in [0, 1]
                .into_iter()
                .flat_map(|n| (0..TOPICS).map(move |t| (n, t)))
            {
                self.nodes[node].state[topic] += 1;
                self.tell(node, topic);
                self.poll(node);
            }
            let limit = self.time + 20_000;
            while self.wait(limit) {}
            for node in [0, 1] {
                let (this, other) = (&self.nodes[node], &self.nodes[1 - node]);
                for (follow, (topic, version)) in &this.follows {
                    let is_alive = *version == other.state[*topic];
                    assert!(
                        is_alive || this.doubtful.contains(follow),
                        "follow {follow} of {} is dead",
                        NAMES[node]
                    );
                }
            }
        }
        self.count("all follows are alive");
    }

    /// Without an attacker and without losses every request gets its answer soon,
    /// and every follower the latest state, whatever has happened before.
    fn settle(&mut self) {
        self.is_peaceful = true;
        if self.is_gentle {
            // What is on its way arrives soon.
            let soon = self.time + 50;
            self.network.iter_mut().for_each(|f| f.at = f.at.min(soon));
        } else {
            self.network.clear();
        }
        for node in [0, 1] {
            // What is on its way to a storage arrives there now.
            let time = self.time;
            self.nodes[node].storing.iter_mut().for_each(|s| s.0 = time);
            self.store(node);
        }
        if self.nodes.iter().any(|node| node.storage + 300 > NUMBERS) {
            self.change_key();
        }
        if self.is_gentle {
            self.all_follows_are_alive();
        }
        // A request that still goes out from now on gets through, and so does its answer,
        // unless the application takes longer for it than anybody waits. But a node that
        // was given no address may know no better one than that of the attacker.
        self.must_be_answered = [0, 1].map(|node| {
            let open = self.nodes[node].open?;
            if node == 1 && !self.is_given {
                return None;
            }
            let mut slow = self.thinking.iter().filter(|t| t.0 > self.time + 25_000);
            if slow.any(|&(.., question)| question == open) {
                return None;
            }
            let times = self.times_of(node, &self.nodes[node].version);
            (times < 4 && !self.nodes[node].is_acknowledged).then_some(open)
        });
        let limit = self.time + LONG;
        while self.wait(limit) {}
        for node in [0, 1] {
            assert!(self.nodes[node].open.is_none(), "a request never ends");
        }
        // If the second node was given no address, it learns it from the first one.
        let order = if self.is_given {
            &[0, 1][..]
        } else {
            &[0, 0, 1]
        };
        for &node in order {
            for follow in Vec::from_iter(self.nodes[node].follows.keys().cloned()) {
                self.forget(node, &follow);
            }
            let began = self.time;
            assert!(self.ask(node, Wish::Follow(0)));
            while self.nodes[node].open.is_some() {
                assert!(self.wait(began + 14_000), "the answer takes too long");
            }
            let Some(follow) = self.nodes[node].follows.keys().next().cloned() else {
                assert!(self.places < TOPICS, "there is a place for every topic");
                continue;
            };
            for _ in 0..5 {
                self.nodes[1 - node].state[0] += 1;
                self.tell(1 - node, 0);
                self.poll(1 - node);
            }
            let latest = self.nodes[1 - node].state[0];
            let limit = self.time + LONG;
            while self.nodes[node].follows[&follow].1 != latest {
                assert!(self.wait(limit), "the latest state never arrives");
            }
        }
    }
}

/// The token of a protected datagram, and the tag at its end, which every copy has.
fn token_and_tag(datagram: &str) -> Option<(&str, &str)> {
    let size = usize::from(unhex(datagram.get(..2)?)[0] & 0x0f);
    let tag = datagram.len().checked_sub(16)?;
    Some((datagram.get(8..8 + 2 * size)?, datagram.get(tag..)?))
}

/// Whether an answer says that it may be followed by others.
fn is_open(answer: &str) -> bool {
    let answer = unhex(answer);
    let answer = Message::read(&answer).expect("a message");
    answer.option(option::OBSERVE).is_some()
}
