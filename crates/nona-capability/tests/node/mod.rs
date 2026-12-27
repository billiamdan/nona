// SPDX-License-Identifier: MIT OR Apache-2.0

//! The node's part of `spec/03-node-interface.md`, for the tests only. The product has it in C, in
//! `firmware/core/src/node.c`. This one is written another way: it keeps everything on the heap,
//! and it goes through the checks of section 5.1 one after the other, with the values as they stand
//! in the payload. So the two can be compared, whatever a node is asked.

#![allow(dead_code)]

use std::collections::BTreeMap;

use nona_capability::{Capability, Data, Descriptor, Few, Kind, Value};
use nona_cbor::{Item, Value as Cbor};
use nona_coap::{BadBlock, Block, BlockSize, Code, Message, Part, Writer, option};
use nona_proto::Reason;
use nona_testkit::{hex, unhex};

use crate::common::{array_of, in_a_line, values_in};

/// How old a proof may be, in milliseconds.
const MOST_AGE: u64 = 10_000;

/// Nodes by their names.
#[derive(Default)]
pub struct Nodes(BTreeMap<String, Node>);

struct Node {
    descriptor: &'static Descriptor<'static>,
    random: u64,
    /// What the board has said about each property: an array of CBOR.
    values: BTreeMap<u8, Vec<u8>>,
    /// What comes of every command: `None` if it is done.
    outcome: Option<Reason>,
    results: Vec<u8>,
    followed: BTreeMap<u8, Followed>,
    events: BTreeMap<u8, Happened>,
}

/// The last report about a capability: when it went out, what it said, and when there is another one
/// in any case.
struct Followed {
    at: u64,
    said: Vec<u8>,
    latest: u64,
}

#[derive(Default)]
struct Happened {
    count: i64,
    at: u64,
    last: Vec<u8>,
}

/// What comes of a request.
struct Answer {
    message: Vec<u8>,
    follows: Option<u8>,
    command: Option<String>,
}

impl Nodes {
    /// What a line about a node gives.
    pub fn answer(&mut self, line: &str) -> String {
        let words: Vec<&str> = line.split(' ').collect();
        let number = |word: &str| -> u8 { word.parse().expect("a number up to 255") };
        let time = |word: &str| -> u64 { word.parse().expect("a time") };
        if let ["offers", name, descriptor, random] = words[..] {
            self.0.insert(name.into(), Node::new(descriptor, random));
            return "ok".into();
        }
        let node = self.0.get_mut(words[1]).expect("there is such a node");
        match words[..] {
            ["board", _, property, values] => {
                node.values.insert(number(property), unhex(values));
            }
            ["outcome", _, outcome, results] => {
                node.outcome = match outcome {
                    "done" => None,
                    "unavailable" => Some(Reason::Unavailable),
                    "failed" => Some(Reason::Failed),
                    _ => panic!("nothing comes out like that: {line}"),
                };
                node.results = unhex(results);
            }
            ["happened", _, now, event, values] => {
                node.happen(time(now), number(event), &unhex(values));
            }
            ["serve" | "no-room", _, now, message] => {
                let message = unhex(message);
                let message = Message::read(&message).expect("a message");
                let answer = node.serve(time(now), &message, words[0] == "serve");
                let follows = answer.follows.map(|number| format!(" follows {number}"));
                let command = answer.command.map(|command| format!(" {command}"));
                return hex(&answer.message)
                    + &follows.unwrap_or_default()
                    + &command.unwrap_or_default();
            }
            ["reports", _, now] => return node.poll(time(now)),
            ["turn", _, now, followed] => {
                let followed = number(followed);
                return match node.followed.contains_key(&followed) {
                    true => format!(
                        "report {followed} {}",
                        hex(&node.report(time(now), followed))
                    ),
                    false => "idle".into(),
                };
            }
            ["report-at", _, followed, at] => {
                if let Some(followed) = node.followed.get_mut(&number(followed)) {
                    followed.latest = followed.latest.min(time(at));
                }
            }
            ["unfollow", _, followed] => _ = node.followed.remove(&number(followed)),
            _ => panic!("not a case: {line}"),
        }
        "ok".into()
    }
}

fn write(code: Code, options: &[(u16, &[u8])], payload: &[u8]) -> Vec<u8> {
    let mut buffer = [0; 1200];
    let mut writer = Writer::new(&mut buffer, code);
    for (number, value) in options {
        writer.option(*number, value);
    }
    writer.payload(payload);
    let written = writer.finish().expect("there is room");
    written.encoded().to_vec()
}

fn refuse(reason: Reason, options: &[(u16, &[u8])]) -> Vec<u8> {
    let number = u8::try_from(reason.number()).expect("there are not so many");
    assert!(number < 24, "it stands in a single byte");
    write(Code(reason.code()), options, &[number])
}

fn is_right(value: &Value<'_>, data: &Data) -> bool {
    data.check(value).is_ok()
}

/// What the node states: what the board has said, but nothing where it knows nothing or says
/// something that the descriptor rules out.
fn stated(said: &[u8], wanted: &Few<Data>) -> Vec<u8> {
    let said = values_in(said);
    let values: Vec<Value<'_>> = wanted
        .iter()
        .enumerate()
        .map(|(place, data)| match said.get(place) {
            Some(value) if is_right(value, &data) => *value,
            _ => Value::Nothing,
        })
        .collect();
    array_of(&values)
}

impl Node {
    fn new(descriptor: &str, random: &str) -> Self {
        let encoded: &'static [u8] = Vec::leak(unhex(descriptor));
        let descriptor = Descriptor::read(encoded).expect("it is good");
        Node {
            descriptor: Box::leak(Box::new(descriptor)),
            random: random.parse().expect("a number of 64 bits"),
            values: BTreeMap::new(),
            outcome: None,
            results: Vec::new(),
            followed: BTreeMap::new(),
            events: BTreeMap::new(),
        }
    }

    fn capability(&self, number: u8) -> Capability {
        self.descriptor.capability(number).expect("it is there")
    }

    fn happen(&mut self, now: u64, number: u8, values: &[u8]) {
        let Kind::Event(event) = self.capability(number).kind else {
            panic!("it is no event");
        };
        let happened = self.events.entry(number).or_default();
        happened.count += 1;
        happened.at = now;
        happened.last = stated(values, &event.values);
    }

    /// The payload of an answer to a GET.
    fn state(&self, now: u64, number: u8) -> Vec<u8> {
        match &self.capability(number).kind {
            Kind::Property(property) => {
                let said = self.values.get(&number).map_or(&[][..], Vec::as_slice);
                stated(said, &property.values)
            }
            Kind::Event(_) => match self.events.get(&number) {
                Some(happened) => {
                    let seconds = i64::try_from((now - happened.at) / 1000).expect("not so long");
                    let mut all = vec![Value::Number(happened.count), Value::Number(seconds)];
                    all.extend(values_in(&happened.last));
                    array_of(&all)
                }
                None => array_of(&[Value::Number(0)]),
            },
            Kind::Action(_) => panic!("nobody can read it"),
        }
    }

    fn serve(&mut self, now: u64, request: &Message<'_>, may_follow: bool) -> Answer {
        self.try_to_serve(now, request, may_follow)
            .unwrap_or_else(|(reason, command)| {
                let proof = (now ^ self.random).to_be_bytes();
                let options: &[(u16, &[u8])] = match reason {
                    Reason::Stale => &[(option::ECHO, &proof)],
                    _ => &[],
                };
                Answer {
                    message: refuse(reason, options),
                    follows: None,
                    command,
                }
            })
    }

    /// The reason comes with the command that the board was asked to carry out, if there was one.
    fn try_to_serve(
        &mut self,
        now: u64,
        request: &Message<'_>,
        may_follow: bool,
    ) -> Result<Answer, (Reason, Option<String>)> {
        let path: Vec<&[u8]> = request
            .options()
            .filter(|option| option.number == option::URI_PATH)
            .map(|option| option.value)
            .collect();
        let only = |message| Answer {
            message,
            follows: None,
            command: None,
        };
        let refused = |reason| Err((reason, None));
        // 1
        let is_descriptor = path == [b"d"];
        let known: &[u16] = match is_descriptor {
            true => &[option::URI_PATH, option::BLOCK2],
            false => &[option::URI_PATH],
        };
        let blocks = request
            .options()
            .filter(|option| option.number == option::BLOCK2);
        if request.options().unknown_critical(known).is_some() || blocks.count() > 1 {
            return refused(Reason::BadOption);
        }
        if is_descriptor {
            if request.code() != Code::GET {
                return refused(Reason::Method);
            }
            let part = self.descriptor_part(request.option(option::BLOCK2));
            return part
                .map(only)
                .map_err(|bad_block| (reason_of(bad_block), None));
        }
        // 2
        let [hash, number] = path[..] else {
            return refused(Reason::NoResource);
        };
        if hash.len() != 4 {
            return refused(Reason::NoResource);
        }
        // 3
        if hash != self.descriptor.short_hash().as_str().as_bytes() {
            return refused(Reason::OtherDescriptor);
        }
        // 4
        let Some((number, capability)) = self
            .descriptor
            .capabilities()
            .find(|(other, _)| other.to_string().as_bytes() == number)
        else {
            return refused(Reason::NoCapability);
        };
        // 5
        let (wanted, results) = match (&capability.kind, request.code()) {
            (Kind::Property(it), Code::PUT) if it.written.is_some() => (it.values, Few::EMPTY),
            (Kind::Action(it), Code::POST) => (it.arguments, it.results),
            (_, Code::GET) if capability.is_readable() => {
                // One that takes the place of an older one needs no room.
                let has_room = may_follow || self.followed.contains_key(&number);
                let follows = has_room && asks_to_follow(request) && capability.report().is_some();
                return Ok(match follows {
                    true => Answer {
                        message: self.report(now, number),
                        follows: Some(number),
                        command: None,
                    },
                    false => only(write(Code::CONTENT, &[], &self.state(now, number))),
                });
            }
            _ => return refused(Reason::Method),
        };
        // 7
        let items: Vec<Item<'_>> = match request.payload() {
            [] => Vec::new(),
            payload => match Item::read(payload).map(|item| item.value()) {
                Ok(Cbor::Array(items)) if !items.is_empty() => items.collect(),
                _ => return refused(Reason::Malformed),
            },
        };
        // 8
        if items.len() != wanted.len() {
            return refused(Reason::Count);
        }
        // 9 and 10
        for (item, data) in items.iter().zip(wanted.iter()) {
            if let Err(reason) = check(item, &data) {
                return refused(reason);
            }
        }
        // 11
        let needs_proof = capability.tier().is_some_and(|tier| tier.number() >= 2);
        if needs_proof && !self.is_proof(now, request.option(option::ECHO)) {
            return refused(Reason::Stale);
        }
        // 12 and 13
        let values = in_a_line(&values_in(request.payload()));
        let what = match request.code() {
            Code::PUT => "write",
            _ => "invoke",
        };
        let command = Some(format!("{what} {number} {values}"));
        if let Some(reason) = self.outcome {
            return Err((reason, command));
        }
        let payload = match results.is_empty() {
            true => Vec::new(),
            false => stated(&self.results, &results),
        };
        Ok(Answer {
            message: write(Code::CHANGED, &[], &payload),
            follows: None,
            command,
        })
    }

    fn descriptor_part(&self, asked: Option<&[u8]>) -> Result<Vec<u8>, BadBlock> {
        let all = self.descriptor.encoded();
        let asked = asked.map(Block::read).transpose()?;
        let part = Part::cut(all.len(), BlockSize::LARGEST, asked)?;
        let payload = &all[part.begin..part.begin + part.size];
        Ok(match part.block {
            Some(block) => write(
                Code::CONTENT,
                &[
                    (option::ETAG, &self.descriptor.hash()[..8]),
                    (option::BLOCK2, block.value().as_slice()),
                ],
                payload,
            ),
            None => write(Code::CONTENT, &[], payload),
        })
    }

    fn is_proof(&self, now: u64, value: Option<&[u8]>) -> bool {
        let Some(given) = value.and_then(|value| <[u8; 8]>::try_from(value).ok()) else {
            return false;
        };
        let given_at = u64::from_be_bytes(given) ^ self.random;
        now.checked_sub(given_at).is_some_and(|age| age <= MOST_AGE)
    }

    fn report(&mut self, now: u64, number: u8) -> Vec<u8> {
        let report = self
            .capability(number)
            .report()
            .expect("it can be followed");
        let said = self.state(now, number);
        let holds = report.holds.to_be_bytes();
        let zeros = holds.iter().take_while(|&&byte| byte == 0).count();
        let options: [(u16, &[u8]); 2] =
            [(option::OBSERVE, &[]), (option::MAX_AGE, &holds[zeros..])];
        let message = write(Code::CONTENT, &options, &said);
        self.followed.insert(
            number,
            Followed {
                at: now,
                said,
                latest: now.saturating_add(1000 * u64::from(report.holds)),
            },
        );
        message
    }

    fn has_changed(&self, now: u64, number: u8, said: &[u8]) -> bool {
        let capability = self.capability(number);
        let now = self.state(now, number);
        let (old, new) = (values_in(said), values_in(&now));
        let step = capability.report().and_then(|report| report.step);
        match &capability.kind {
            // Only the count says whether an event has happened again.
            Kind::Event(_) => old[0] != new[0],
            Kind::Property(property) => {
                let mut all = old.iter().zip(&new).zip(property.values.iter());
                all.any(|((old, new), data)| match (old, new, data, step) {
                    (Value::Number(old), Value::Number(new), Data::Integer(_), Some(step)) => {
                        old.abs_diff(*new) >= step.unsigned_abs()
                    }
                    _ => old != new,
                })
            }
            Kind::Action(_) => false,
        }
    }

    fn poll(&mut self, now: u64) -> String {
        let due_at = |number: u8, followed: &Followed| {
            let report = self.capability(number).report().expect("it is followed");
            match self.has_changed(now, number, &followed.said) {
                true => {
                    let paused = followed.at.saturating_add(report.pause.into());
                    paused.min(followed.latest)
                }
                false => followed.latest,
            }
        };
        // The oldest report first, and then the lowest number.
        let mut all: Vec<(u64, u8, u64)> = self
            .followed
            .iter()
            .map(|(&number, followed)| (followed.at, number, due_at(number, followed)))
            .collect();
        all.sort_unstable();
        if let Some(&(_, number, _)) = all.iter().find(|(_, _, due)| *due <= now) {
            return format!("report {number} {}", hex(&self.report(now, number)));
        }
        match all.iter().map(|(_, _, due)| due).min() {
            Some(due) => format!("wait {due}"),
            None => "idle".into(),
        }
    }
}

/// Checks 9 and 10 for the value as it stands there.
fn check(item: &Item<'_>, data: &Data) -> Result<(), Reason> {
    let is_allowed = match (data, item.value()) {
        (Data::Truth, Cbor::Bool(_)) => true,
        (Data::Integer(it), Cbor::Int(value)) => it.lowest <= value && value <= it.highest,
        (Data::Choice(choices), Cbor::Int(value)) => {
            (0..32).contains(&value) && choices.set() >> value & 1 == 1
        }
        (Data::Text { longest }, Cbor::Text(text)) => text.len() <= usize::from(*longest),
        (Data::Bytes { longest }, Cbor::Bytes(bytes)) => bytes.len() <= usize::from(*longest),
        _ => return Err(Reason::Type),
    };
    is_allowed.then_some(()).ok_or(Reason::OutOfRange)
}

fn asks_to_follow(request: &Message<'_>) -> bool {
    let value = request.option(option::OBSERVE);
    value.is_some_and(|value| value.len() <= 3 && value.iter().all(|&byte| byte == 0))
}

fn reason_of(block: BadBlock) -> Reason {
    match block {
        BadBlock::Length => Reason::BlockLength,
        BadBlock::Size => Reason::BlockSize,
        BadBlock::NoSuchBlock => Reason::NoSuchBlock,
        _ => panic!("that is not about an answer: {}", block.name()),
    }
}
