// SPDX-License-Identifier: MIT OR Apache-2.0

//! Random descriptors, and random stories about nodes that somebody asks, honest and hostile ones.

#![allow(dead_code)]

use nona_capability::{
    Action, Board, Capability, Choices, Data, Descriptor, Event, Facts, Few, Integer, Kind, Links,
    MOST_VALUES, Property, Refusal, Report, Request, SemanticType, Tier, Unit, Value,
};
use nona_cbor::{Item, Value as Cbor};
use nona_coap::{Code, Message, Writer, option};
use nona_proto::Reason;
use nona_testkit::{Random, hex, unhex};

use crate::common::{answer, array_of, in_a_line, say};
use crate::node::Nodes;

// Descriptors, right or wrong

/// An item of CBOR that can be changed in any place. The entries of a map can stand in any order.
#[derive(Clone, Debug)]
enum Tree {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Tree>),
    Map(Vec<(Tree, Tree)>),
    Bool(bool),
    Null,
}

fn head(first: u8, number: u64, out: &mut Vec<u8>) {
    let size = match number {
        0..=23 => {
            out.push(first | number as u8);
            return;
        }
        24..=0xff => 0,
        0x100..=0xffff => 1,
        0x1_0000..=0xffff_ffff => 2,
        _ => 3,
    };
    out.push(first | (24 + size));
    out.extend_from_slice(&number.to_be_bytes()[8 - (1 << size)..]);
}

impl Tree {
    fn of(item: &Item<'_>) -> Self {
        match item.value() {
            Cbor::Int(value) => Tree::Int(value),
            Cbor::Bytes(content) => Tree::Bytes(content.to_vec()),
            Cbor::Text(content) => Tree::Text(content.into()),
            Cbor::Array(items) => Tree::Array(items.map(|item| Tree::of(&item)).collect()),
            Cbor::Map(entries) => Tree::Map(
                entries
                    .map(|(key, value)| (Tree::of(&key), Tree::of(&value)))
                    .collect(),
            ),
            Cbor::Bool(value) => Tree::Bool(value),
            Cbor::Null => Tree::Null,
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Tree::Int(value) if *value < 0 => head(0x20, !*value as u64, out),
            Tree::Int(value) => head(0x00, *value as u64, out),
            Tree::Bytes(content) => {
                head(0x40, content.len() as u64, out);
                out.extend_from_slice(content);
            }
            Tree::Text(content) => {
                head(0x60, content.len() as u64, out);
                out.extend_from_slice(content.as_bytes());
            }
            Tree::Array(items) => {
                head(0x80, items.len() as u64, out);
                items.iter().for_each(|item| item.write(out));
            }
            Tree::Map(entries) => {
                head(0xa0, entries.len() as u64, out);
                for (key, value) in entries {
                    key.write(out);
                    value.write(out);
                }
            }
            Tree::Bool(value) => out.push(if *value { 0xf5 } else { 0xf4 }),
            Tree::Null => out.push(0xf6),
        }
    }

    fn encoded(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    /// How many items there are in it, itself included.
    fn count(&self) -> usize {
        1 + match self {
            Tree::Array(items) => items.iter().map(Tree::count).sum(),
            Tree::Map(entries) => entries.iter().map(|(k, v)| k.count() + v.count()).sum(),
            _ => 0,
        }
    }

    /// The item with this number.
    fn at(&mut self, number: usize) -> &mut Tree {
        if number == 0 {
            return self;
        }
        let mut left = number - 1;
        let inside: Vec<&mut Tree> = match self {
            Tree::Array(items) => items.iter_mut().collect(),
            Tree::Map(entries) => entries.iter_mut().flat_map(|(k, v)| [k, v]).collect(),
            _ => panic!("there are not so many items"),
        };
        for item in inside {
            let count = item.count();
            if left < count {
                return item.at(left);
            }
            left -= count;
        }
        panic!("there are not so many items");
    }

    /// Changes one item somewhere in it.
    fn change(&mut self, random: &mut Random) {
        let number = random.below(self.count());
        let item = self.at(number);
        if random.one_in(8) {
            *item = any(random);
            return;
        }
        match item {
            Tree::Int(value) => {
                *value = match random.below(5) {
                    0 => value.saturating_add(1),
                    1 => value.saturating_sub(1),
                    2 => value.wrapping_neg(),
                    // The same in its last 32 bits.
                    3 => value.wrapping_add(*random.choose(&[1 << 32, -1 << 32])),
                    _ => telling_number(random),
                }
            }
            Tree::Bytes(content) => random.damage(content),
            Tree::Text(content) => content.push('a'),
            Tree::Array(items) => {
                let at = random.below(items.len() + 1);
                match random.below(4) {
                    0 if at < items.len() => _ = items.remove(at),
                    1 if at < items.len() => items.insert(at, items[at].clone()),
                    2 if at < items.len() => items.swap(0, at),
                    _ => items.insert(at, any(random)),
                }
            }
            Tree::Map(entries) => {
                let at = random.below(entries.len() + 1);
                match random.below(6) {
                    0 | 1 if at < entries.len() => _ = entries.remove(at),
                    2 if at < entries.len() => entries.insert(at, entries[at].clone()),
                    3 if at < entries.len() => entries.swap(0, at),
                    _ => {
                        let key = Tree::Int(random.below(13) as i64 - 1);
                        entries.insert(at, (key, any(random)));
                        // Otherwise the reader of CBOR refuses nearly all of these.
                        if !random.one_in(8) {
                            entries.sort_by_key(|(key, _)| key.encoded());
                        }
                    }
                }
            }
            Tree::Bool(value) => *value = !*value,
            Tree::Null => *item = any(random),
        }
    }
}

/// Something small.
fn any(random: &mut Random) -> Tree {
    match random.below(9) {
        0 => Tree::Null,
        1 => Tree::Bool(random.one_in(2)),
        2 => {
            let size = *random.choose(&[0, 1, 31, 32, 33]);
            Tree::Bytes(random.bytes(size))
        }
        3 => Tree::Text("temperature".into()),
        4 => Tree::Array(Vec::new()),
        5 => Tree::Map(Vec::new()),
        6 => Tree::Array(vec![Tree::Int(1)]),
        _ => Tree::Int(telling_number(random)),
    }
}

/// One at which some rule begins or ends, more or less.
fn telling_number(random: &mut Random) -> i64 {
    let limit = *random.choose(&[
        0,
        1,
        3,
        4,
        5,
        7,
        10,
        32,
        100,
        255,
        1000,
        10_000,
        3_600,
        65_535,
        3_600_000,
        i64::from(u32::MAX),
        i64::MAX,
        i64::MIN,
    ]);
    limit.saturating_add(random.below(3) as i64 - 1)
}

/// A number of any size, small ones as often as large ones.
fn any_number(random: &mut Random) -> i64 {
    let number = random.number() as i64;
    number >> random.below(64)
}

fn number_data(random: &mut Random) -> Data {
    match random.below(4) {
        0 => Data::Truth,
        1 => Data::Choice(Choices::from_set(random.number() as u32 | 1 << 5).expect("some")),
        _ => {
            let (one, other) = (any_number(random), any_number(random));
            Data::Integer(Integer {
                unit: Unit(random.below(7) as u32),
                decimals: random.below(10) as u8,
                lowest: one.min(other),
                highest: one.max(other),
            })
        }
    }
}

fn any_data(random: &mut Random) -> Data {
    let longest = *random.choose(&[1, 2, 23, 24, 254, 255]);
    match random.below(4) {
        0 => Data::Text { longest },
        1 => Data::Bytes { longest },
        _ => number_data(random),
    }
}

fn few(random: &mut Random, least: usize, one: fn(&mut Random) -> Data) -> Few<Data> {
    let count = least + random.below(MOST_VALUES + 1 - least);
    let all: Vec<Data> = (0..count).map(|_| one(random)).collect();
    Few::new(&all).expect("there are not more")
}

fn report(random: &mut Random, values: &Few<Data>, may_have_step: bool) -> Report {
    let has_integer = values.iter().any(|data| matches!(data, Data::Integer(_)));
    Report {
        pause: *random.choose(&[100, 1000, 9999, 10_000]),
        holds: *random.choose(&[10, 11, 60, 255, 256, 3_600]),
        step: (has_integer && may_have_step).then(|| match random.below(3) {
            0 => 1,
            1 => 1 + random.below(100) as i64,
            _ => any_number(random).saturating_abs().max(1),
        }),
    }
}

fn tier(random: &mut Random) -> Tier {
    *random.choose(&[Tier::Routine, Tier::Consequential, Tier::Critical])
}

fn capability(random: &mut Random, others: &[(u8, Capability)]) -> Capability {
    let kind = match random.below(4) {
        0 => {
            let readable: Vec<u8> = others
                .iter()
                .filter(|(_, it)| matches!(it.kind, Kind::Property(p) if p.is_readable))
                .map(|(number, _)| *number)
                .collect();
            Kind::Action(Action {
                arguments: few(random, 0, any_data),
                results: few(random, 0, any_data),
                tier: tier(random),
                is_repeatable: random.one_in(2),
                about: (!readable.is_empty() && random.one_in(2))
                    .then(|| *random.choose(&readable)),
            })
        }
        1 => {
            let values = few(random, 0, number_data);
            Kind::Event(Event {
                values,
                report: report(random, &values, false),
            })
        }
        _ => {
            let can_be_followed = random.one_in(2);
            let one = if can_be_followed {
                number_data
            } else {
                any_data
            };
            let values = few(random, 1, one);
            let is_readable = can_be_followed || random.one_in(2);
            let can_be_written = !is_readable || random.one_in(2);
            Kind::Property(Property {
                values,
                is_readable,
                written: can_be_written.then(|| tier(random)),
                followed: can_be_followed.then(|| report(random, &values, true)),
            })
        }
    };
    Capability {
        what: SemanticType(65_536 + random.below(3) as u32),
        kind,
    }
}

/// A good descriptor.
fn random_descriptor(random: &mut Random) -> Vec<u8> {
    let mut capabilities: Vec<(u8, Capability)> = Vec::new();
    let mut number = 0u8;
    // The last of these come in several blocks. The number 255 is among the gaps of 51.
    let (count, gap) = match random.below(20) {
        0 => (0, 1),
        1 => (6 + random.below(16), 11),
        _ => (1 + random.below(5), 51),
    };
    for _ in 0..count {
        number += 1 + random.below(gap) as u8;
        capabilities.push((number, capability(random, &capabilities)));
    }
    let facts = Facts {
        board: Board(1 + random.below(3) as u32),
        firmware: random.bytes(32).try_into().expect("32 bytes"),
        links: Links(1 + random.below(127) as u32),
        sleep: random.below(3) as u32,
    };
    let mut buffer = [0; Descriptor::MAX_SIZE];
    let written = Descriptor::write(&facts, &capabilities, &mut buffer);
    written.expect("it is good").encoded().to_vec()
}

/// One of those that the vectors begin with. They have semantic types that the registry knows.
fn known_descriptor(random: &mut Random) -> Vec<u8> {
    const VECTORS: &str = include_str!("../../../../spec/vectors/04-descriptors.txt");
    let known: Vec<&str> = VECTORS
        .lines()
        .filter(|line| line.starts_with("descriptor ") && line.contains(" = is "))
        .filter_map(|line| line.split(' ').nth(1))
        .filter(|word| word.len() < 1000)
        .collect();
    unhex(random.choose(&known))
}

/// A question about a descriptor that may be wrong, with the answer.
pub fn about_a_descriptor(random: &mut Random) -> Vec<(String, String)> {
    let good = if random.one_in(2) {
        known_descriptor(random)
    } else {
        random_descriptor(random)
    };
    let mut tree = Tree::of(&Item::read(&good).expect("it is good"));
    for _ in 0..random.below(3) {
        tree.change(random);
    }
    let mut data = tree.encoded();
    if random.one_in(20) {
        random.damage(&mut data);
    }
    if random.one_in(40) {
        data.resize(Descriptor::MAX_SIZE - 2 + random.below(5), 0);
    }
    let question = format!("descriptor {}", hex(&data));
    let result = answer(&question);
    let mut story = vec![(question, result.clone())];
    let numbers = result
        .strip_prefix("is ")
        .and_then(|rest| rest.split(' ').next_back())
        .filter(|numbers| *numbers != "-");
    for number in numbers.into_iter().flat_map(|numbers| numbers.split(',')) {
        let question = format!("capability {} {number}", hex(&data));
        let result = answer(&question);
        story.push((question, result));
    }
    story
}

// Values

fn text(random: &mut Random, size: usize) -> &'static str {
    // Some of these have two, three or four bytes.
    let mut text = String::new();
    while text.len() < size {
        let left = size - text.len();
        let letters: &[char] = match left {
            1 => &['a', '\0', '~'],
            2 => &['a', 'ß'],
            3 => &['a', 'ß', '€'],
            _ => &['a', 'ß', '€', '😀'],
        };
        text.push(*random.choose(letters));
    }
    text.leak()
}

/// A value that the descriptor allows.
fn good_value(random: &mut Random, data: &Data) -> Value<'static> {
    match *data {
        Data::Truth => Value::Truth(random.one_in(2)),
        Data::Integer(it) => {
            let number = match random.below(5) {
                0 => it.lowest,
                1 => it.highest,
                // Near one end, so that a change is sometimes smaller than the step.
                2 => it.lowest.saturating_add(random.below(20) as i64),
                _ => any_number(random),
            };
            Value::Number(number.clamp(it.lowest, it.highest))
        }
        Data::Choice(choices) => {
            let all: Vec<i64> = (0..32).filter(|&number| choices.has(number)).collect();
            Value::Number(*random.choose(&all))
        }
        Data::Text { longest } => {
            let size = *random.choose(&[0, 1, longest.into()]);
            Value::Text(text(random, size))
        }
        Data::Bytes { longest } => {
            let size = *random.choose(&[0, 1, longest.into()]);
            Value::Bytes(random.bytes(size).leak())
        }
    }
}

/// One that may be wrong.
fn odd_value(random: &mut Random, data: &Data) -> Value<'static> {
    match (random.below(6), data) {
        (0, _) => Value::Nothing,
        (1, _) => Value::Truth(true),
        (2, _) => Value::Number(telling_number(random)),
        (3, _) => Value::Text("a"),
        (4, Data::Integer(it)) => Value::Number(match random.one_in(2) {
            true => it.lowest.wrapping_sub(1),
            false => it.highest.wrapping_add(1),
        }),
        (4, Data::Text { longest }) => Value::Text(text(random, usize::from(*longest) + 1)),
        (4, Data::Bytes { longest }) => {
            Value::Bytes(random.bytes(usize::from(*longest) + 1).leak())
        }
        _ => Value::Bytes(b"a"),
    }
}

/// As many values as there are descriptions, most of the time, and most of them right.
fn values(random: &mut Random, wanted: &Few<Data>) -> Vec<Value<'static>> {
    let oddness = *random.choose(&[usize::MAX, usize::MAX, 6, 2]);
    let mut values: Vec<Value<'static>> = wanted
        .iter()
        .map(|data| match random.one_in(oddness) {
            true => odd_value(random, &data),
            false => good_value(random, &data),
        })
        .collect();
    if random.one_in(12) {
        _ = values.pop();
    }
    if random.one_in(12) {
        values.push(odd_value(random, &Data::Truth));
    }
    values
}

/// What the board can say in the interface of the C side: a value has the right type there, or there
/// is none. Now and then it gives too few, or more than anybody has asked for.
fn board_values(random: &mut Random, wanted: &Few<Data>) -> Vec<Value<'static>> {
    let mut values: Vec<Value<'static>> = wanted
        .iter()
        .map(|data| match (random.below(8), data) {
            (0, _) => Value::Nothing,
            (1, Data::Truth) => Value::Truth(false),
            (1, data) => odd_value_of_the_same_type(random, &data),
            _ => good_value(random, &data),
        })
        .collect();
    if random.one_in(12) {
        _ = values.pop();
    } else if random.one_in(12) && values.len() < MOST_VALUES {
        values.push(Value::Number(random.below(3) as i64));
    }
    values
}

fn odd_value_of_the_same_type(random: &mut Random, data: &Data) -> Value<'static> {
    match data {
        Data::Text { longest } => Value::Text(text(random, usize::from(*longest) + 1)),
        Data::Bytes { longest } => Value::Bytes(random.bytes(usize::from(*longest) + 1).leak()),
        Data::Truth => Value::Truth(true),
        Data::Integer(_) | Data::Choice(_) => Value::Number(telling_number(random)),
    }
}

// Stories

/// A node that is asked something, again and again. Every line comes with the answer of the Rust
/// side.
pub struct Story<'r> {
    random: &'r mut Random,
    nodes: Nodes,
    pub lines: Vec<(String, String)>,
    descriptor: Vec<u8>,
    capabilities: Vec<(u8, Capability)>,
    now: u64,
    /// What the node has given out to prove that a command is new.
    proofs: Vec<Vec<u8>>,
}

impl<'r> Story<'r> {
    pub fn new(random: &'r mut Random) -> Self {
        let descriptor = random_descriptor(random);
        let mut story = Story {
            capabilities: Descriptor::read(&descriptor)
                .expect("it is good")
                .capabilities()
                .collect(),
            descriptor,
            // A clock may begin anywhere.
            now: *random.choose(&[
                0,
                0,
                0,
                (1 << 32) - 50_000,
                (1 << 53) - 50_000,
                (1 << 63) - 50_000,
                u64::MAX - 1_000_000_000,
            ]) + random.below(100_000) as u64,
            random,
            nodes: Nodes::default(),
            lines: Vec::new(),
            proofs: Vec::new(),
        };
        story.start();
        story
    }

    fn ask(&mut self, question: String) -> String {
        let result = self.nodes.answer(&question);
        self.lines.push((question, result.clone()));
        result
    }

    fn start(&mut self) {
        let drawn = match self.random.below(4) {
            0 => 0,
            1 => u64::MAX - self.random.below(20_000) as u64,
            _ => self.random.number(),
        };
        self.ask(format!("offers n {} {drawn}", hex(&self.descriptor)));
        // What nobody has said yet, nobody knows.
        for (number, capability) in self.capabilities.clone() {
            if let (Kind::Property(property), false) = (capability.kind, self.random.one_in(5)) {
                self.set(number, &property.values);
            }
        }
    }

    fn set(&mut self, number: u8, wanted: &Few<Data>) {
        let values = in_a_line(&board_values(self.random, wanted));
        self.ask(format!("board n {number} {values}"));
    }

    /// One thing that happens. Returns what has come of it, for the count of the test.
    pub fn go_on(&mut self) -> String {
        self.now += match self.random.below(8) {
            0..=2 => 0,
            3 => self.random.below(20) as u64,
            4 => self.random.below(2_000) as u64,
            5 => 100 * self.random.below(4) as u64,
            // About as long as a proof is good for.
            6 => 9_990 + self.random.below(20) as u64,
            _ => 1000 * self.random.below(100) as u64,
        };
        match self.random.below(16) {
            0 if self.random.one_in(10) => {
                self.start();
                "start".into()
            }
            0..=2 => self.change_something(),
            3..=6 => self.look_for_reports(),
            7 | 8 => self.ask_oddly(),
            _ => self.ask_as_a_head(),
        }
    }

    /// A report had to wait, or could not go out, or nobody follows this any more.
    fn change_a_follow(&mut self) -> String {
        let followed: Vec<u8> = self
            .capabilities
            .iter()
            .filter(|(_, it)| it.report().is_some())
            .map(|(number, _)| *number)
            .collect();
        if followed.is_empty() {
            return "nothing to follow".into();
        }
        let number = *self.random.choose(&followed);
        match self.random.below(3) {
            0 => {
                self.ask(format!("unfollow n {number}"));
                return "unfollow".into();
            }
            1 => {
                self.ask(format!("turn n {} {number}", self.now));
                return "turn".into();
            }
            _ => {}
        }
        let later = *self.random.choose(&[0, 1, 1000, 20_000]);
        self.ask(format!("report-at n {number} {}", self.now + later));
        "report-at".into()
    }

    fn change_something(&mut self) -> String {
        if self.random.one_in(6) {
            return self.change_a_follow();
        }
        if self.capabilities.is_empty() || self.random.one_in(6) {
            let outcome = *self
                .random
                .choose(&["done", "done", "unavailable", "failed"]);
            // They belong to one of the actions. For the others they are too many or too few, or
            // something is wrong with them.
            let actions = self
                .capabilities
                .iter()
                .filter_map(|(_, it)| match it.kind {
                    Kind::Action(action) => Some(action.results),
                    _ => None,
                });
            let results: Vec<Few<Data>> = actions.collect();
            let results = match results.as_slice() {
                [one] => in_a_line(&board_values(self.random, one)),
                _ => "-".into(),
            };
            self.ask(format!("outcome n {outcome} {results}"));
            return "outcome".into();
        }
        let (number, capability) = *self.random.choose(&self.capabilities);
        match capability.kind {
            Kind::Property(property) => {
                self.set(number, &property.values);
                "board".into()
            }
            Kind::Event(event) => {
                let values = in_a_line(&board_values(self.random, &event.values));
                self.ask(format!("happened n {} {number} {values}", self.now));
                "happened".into()
            }
            Kind::Action(_) => self.change_a_follow(),
        }
    }

    fn look_for_reports(&mut self) -> String {
        for reports in 0..10 {
            let result = self.ask(format!("reports n {}", self.now));
            let words: Vec<&str> = result.split(' ').collect();
            match words[..] {
                ["report", number, message] => {
                    // A Head that follows this understands every report.
                    let number = number.parse().expect("a number");
                    self.hear(&Request::Follow(number), message);
                }
                _ if reports == 0 => return words[0].into(),
                _ => break,
            }
        }
        "report".into()
    }

    /// What a Head makes of an answer. The node keeps to its descriptor, so nothing is refused.
    fn hear(&self, request: &Request<'_>, message: &str) -> String {
        let descriptor = Descriptor::read(&self.descriptor).expect("it is good");
        let message = unhex(message);
        let message = Message::read(&message).expect("an answer is a message");
        let heard = descriptor.hear(request, &message);
        say(&heard.unwrap_or_else(|refusal| {
            panic!(
                "{}: {request:?} {message:?} {:?}",
                refusal.name(),
                self.lines
            )
        }))
    }

    /// Somebody wants something, and the Head turns it into a message. If the Head refuses it, the
    /// node has to refuse it, too, and for the same reason.
    fn ask_as_a_head(&mut self) -> String {
        let number = match self.capabilities.as_slice() {
            [] => 1,
            _ if self.random.one_in(20) => self.random.below(256) as u8,
            all => self.random.choose(all).0,
        };
        let there = self.capabilities.iter().find(|(other, _)| *other == number);
        let wanted = there.map_or(Few::EMPTY, |(_, it)| match it.kind {
            Kind::Property(property) => property.values,
            Kind::Action(action) => action.arguments,
            Kind::Event(event) => event.values,
        });
        let values = values(self.random, &wanted);
        // Mostly something that makes sense for this kind.
        let kind = there.map(|(_, it)| it.kind);
        let request = match (self.random.below(8), kind) {
            (0, _) => Request::Write(number, &values),
            (1, _) => Request::Invoke(number, &values),
            (2, _) => Request::Read(number),
            (3, _) => Request::Follow(number),
            (_, Some(Kind::Action(_))) => Request::Invoke(number, &values),
            (4 | 5, Some(Kind::Property(it))) if it.written.is_some() => {
                Request::Write(number, &values)
            }
            (_, Some(Kind::Property(it))) if it.followed.is_none() => Request::Read(number),
            _ => Request::Follow(number),
        };

        let proof = self.proof();
        let descriptor = Descriptor::read(&self.descriptor).expect("it is good");
        let checked = descriptor.check(&request);
        let short_hash = descriptor.short_hash();
        let message = raw_message(&short_hash.to_string(), &request, proof.as_deref());
        if checked.is_ok() {
            // This is what the library writes as well.
            let mut buffer = [0; 1088];
            let proof = proof.as_deref().and_then(nona_capability::Proof::new);
            if proof.is_some() || !message_has_echo(&message) {
                let asked = descriptor.ask(&request, proof.as_ref(), &mut buffer);
                assert_eq!(asked.expect("it was checked").encoded(), message);
            }
        }

        let serve = if self.random.one_in(6) {
            "no-room"
        } else {
            "serve"
        };
        let mut result = self.ask(format!("{serve} n {} {}", self.now, hex(&message)));
        if result.contains(" follows ") && self.random.one_in(10) {
            // The conversation has no place for it. These are the lines at the head of nona/node.h.
            self.ask(format!("unfollow n {number}"));
            result = self.ask(format!("no-room n {} {}", self.now, hex(&message)));
            assert!(!result.contains(' '), "nobody follows now: {result}");
        }
        let answer = result.split(' ').next().expect("there is an answer");
        let reason = reason_in(answer);
        self.note_proof(answer);
        match checked {
            Ok(there) => {
                let is_fine = !matches!(
                    reason,
                    Some(
                        Reason::NoCapability
                            | Reason::Method
                            | Reason::Count
                            | Reason::Type
                            | Reason::OutOfRange
                            | Reason::Malformed
                    )
                );
                assert!(is_fine, "the node refuses what the Head allows: {result}");
                let heard = self.hear(&request, answer);
                match heard.split_once(' ') {
                    Some(("node-refuses", _)) | None => heard,
                    Some((what, _)) => format!("{what}{}", tier_of(there)),
                }
            }
            // To the node, a follow of something that can only be read is a plain GET.
            Err(Refusal::Method) if matches!(request, Request::Follow(_)) && reason.is_none() => {
                "read instead of followed".into()
            }
            Err(refusal) => {
                let name = reason.map_or("nothing", Reason::name);
                assert_eq!(refusal.name(), name, "{request:?}: {result}");
                format!("both refuse {name}")
            }
        }
    }

    fn note_proof(&mut self, answer: &str) {
        let answer = unhex(answer);
        let answer = Message::read(&answer).expect("an answer is a message");
        if let Some(echo) = answer.option(option::ECHO) {
            self.proofs.push(echo.to_vec());
        }
    }

    /// Mostly the newest one, sometimes an older one, a wrong one or none.
    fn proof(&mut self) -> Option<Vec<u8>> {
        match self.random.below(8) {
            0 => None,
            1 if !self.proofs.is_empty() => Some(self.random.choose(&self.proofs).clone()),
            2 => {
                let size = *self.random.choose(&[0, 7, 8, 9]);
                Some(self.random.bytes(size))
            }
            3 => {
                let mut proof = self.proofs.last()?.clone();
                self.random.damage(&mut proof);
                Some(proof)
            }
            _ => self.proofs.last().cloned(),
        }
    }

    /// A request that no Head would send.
    fn ask_oddly(&mut self) -> String {
        let descriptor = Descriptor::read(&self.descriptor).expect("it is good");
        let short_hash = descriptor.short_hash().to_string().into_bytes();
        let mut path: Vec<Vec<u8>> = match self.random.below(8) {
            0..=2 => vec![b"d".to_vec()],
            _ => {
                let number = match self.capabilities.as_slice() {
                    [] => 1,
                    all => self.random.choose(all).0,
                };
                vec![short_hash, number.to_string().into_bytes()]
            }
        };
        if self.random.one_in(4) {
            match self.random.below(4) {
                0 => path.push(b"1".to_vec()),
                1 => _ = path.pop(),
                2 => {
                    let at = self.random.below(path.len());
                    self.random.damage(&mut path[at]);
                }
                _ => path.insert(0, self.random.choose(&[b"l".to_vec(), Vec::new()]).clone()),
            }
        }
        let mut options: Vec<(u16, Vec<u8>)> = path
            .into_iter()
            .map(|segment| (option::URI_PATH, segment))
            .collect();
        for _ in 0..self.random.below(3) {
            let number = *self.random.choose(&[
                option::OBSERVE,
                option::OBSERVE,
                option::BLOCK2,
                option::BLOCK2,
                option::ECHO,
                option::ETAG,
                1,
                12,
                15,
                17,
                27,
                60,
                2049,
            ]);
            let size = match self.random.below(12) {
                // As long as options can be that need one or two more bytes for their size.
                0 => 12 + self.random.below(3),
                1 => 268 + self.random.below(3),
                _ => self.random.below(5),
            };
            let value = match self.random.below(3) {
                0 => vec![0; size],
                1 => vec![self.random.below(256) as u8],
                _ => self.random.bytes(size),
            };
            options.push((number, value));
        }
        // A good proof among others that are none. Only the first one counts.
        if let Some(proof) = self.proofs.last().filter(|_| self.random.one_in(4)) {
            options.push((option::ECHO, proof.clone()));
        }
        options.sort_by_key(|(number, _)| *number);
        let code = match self.random.below(6) {
            0..=2 => Code::GET,
            3 => Code::PUT,
            4 => Code::POST,
            _ => Code(self.random.below(32) as u8),
        };
        let mut payload = match self.random.below(4) {
            0 => Vec::new(),
            1 => self.random.bytes(3),
            _ => {
                let (_, capability) = match self.capabilities.as_slice() {
                    [] => return "nothing to ask".into(),
                    all => *self.random.choose(all),
                };
                match capability.kind {
                    Kind::Property(it) => array_of(&values(self.random, &it.values)),
                    Kind::Action(it) => array_of(&values(self.random, &it.arguments)),
                    Kind::Event(it) => array_of(&values(self.random, &it.values)),
                }
            }
        };
        if self.random.one_in(4) {
            self.random.damage(&mut payload);
        }

        let mut buffer = [0; 3000];
        let mut writer = Writer::new(&mut buffer, code);
        for (number, value) in &options {
            writer.option(*number, value);
        }
        writer.payload(&payload);
        let message = writer.finish().expect("there is room").encoded().to_vec();
        let result = self.ask(format!("serve n {} {}", self.now, hex(&message)));
        let answer = result.split(' ').next().expect("there is an answer");
        self.note_proof(answer);
        match reason_in(answer) {
            Some(reason) => format!("odd: {}", reason.name()),
            None => "odd: answered".into(),
        }
    }
}

/// For the count of the test: a command of a high tier is another case than one of tier 1.
fn tier_of(capability: Capability) -> &'static str {
    match capability.tier() {
        Some(tier) if tier.needs_proof() => " with a high tier",
        _ => "",
    }
}

fn message_has_echo(message: &[u8]) -> bool {
    let message = Message::read(message).expect("it is one");
    message.option(option::ECHO).is_some()
}

/// The message for a request, whether it is allowed or not.
fn raw_message(short_hash: &str, request: &Request<'_>, proof: Option<&[u8]>) -> Vec<u8> {
    let mut buffer = [0; 3000];
    let (code, values) = match *request {
        Request::Read(_) | Request::Follow(_) => (Code::GET, &[][..]),
        Request::Write(_, values) => (Code::PUT, values),
        Request::Invoke(_, values) => (Code::POST, values),
    };
    let mut writer = Writer::new(&mut buffer, code);
    if matches!(request, Request::Follow(_)) {
        writer.option(option::OBSERVE, &[]);
    }
    writer.option(option::URI_PATH, short_hash.as_bytes());
    writer.option(option::URI_PATH, request.number().to_string().as_bytes());
    if let Some(proof) = proof {
        writer.option(option::ECHO, proof);
    }
    if !values.is_empty() {
        writer.payload(&array_of(values));
    }
    writer.finish().expect("there is room").encoded().to_vec()
}

/// The reason in the answer of a node, if that is a refusal.
fn reason_in(answer: &str) -> Option<Reason> {
    let answer = unhex(answer);
    let answer = Message::read(&answer).expect("an answer is a message");
    if answer.code().class() == 2 {
        return None;
    }
    let number = Tree::of(&Item::read(answer.payload()).expect("a number"));
    let Tree::Int(number) = number else {
        panic!("the payload of a refusal is a number");
    };
    let reason = Reason::from_number(number.try_into().expect("a small one"));
    let reason = reason.expect("the number is in the table");
    assert_eq!(answer.code(), Code(reason.code()));
    Some(reason)
}
