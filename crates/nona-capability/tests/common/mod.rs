// SPDX-License-Identifier: MIT OR Apache-2.0

//! The notation of `spec/vectors/README.md` for descriptors and for what a Head does.

// Each test file uses its own part of this module.
#![allow(dead_code)]

use std::collections::BTreeMap;

use nona_capability::{
    Capability, Data, Descriptor, Difference, Fetch, Fetched, Few, Heard, Kind, LastEvent,
    NodeRefuses, Proof, Refusal, Report, Request, Value,
};
use nona_cbor::{Item, Value as Cbor, Writer};
use nona_coap::Message;
use nona_testkit::{hex, unhex};

/// What a line about descriptors gives. No line depends on another one.
pub fn answer(line: &str) -> String {
    let words: Vec<&str> = line.split(' ').collect();
    match words[..] {
        ["descriptor", data] => match Descriptor::read(&unhex(data)) {
            Ok(found) => show(&found),
            Err(refusal) => refused(refusal),
        },
        ["capability", data, number] => {
            let data = unhex(data);
            let found = Descriptor::read(&data).expect("the descriptor is good");
            let number = number.parse().expect("a number up to 255");
            let capability = found.capability(number).expect("it is there");
            format!("is {}", show_capability(&capability))
        }
        _ => panic!("not a case: {line}"),
    }
}

pub fn refused(refusal: Refusal) -> String {
    format!("refused {}", refusal.name())
}

/// What the whole descriptor says. What was read must also come out if it is written again.
fn show(found: &Descriptor<'_>) -> String {
    let all: Vec<(u8, Capability)> = found.capabilities().collect();
    let mut buffer = vec![0; found.encoded().len()];
    let again = Descriptor::write(found.facts(), &all, &mut buffer).expect("it is good");
    assert_eq!(again.encoded(), found.encoded());
    assert_eq!(again.compare(found), Difference::None);

    let facts = found.facts();
    let numbers: Vec<String> = all.iter().map(|(number, _)| number.to_string()).collect();
    format!(
        "is {} {} {} {} {} {} {}",
        hex(found.hash()),
        found.short_hash(),
        facts.board.0,
        hex(&facts.firmware),
        facts.links.0,
        facts.sleep,
        join(&numbers)
    )
}

fn join(words: &[String]) -> String {
    if words.is_empty() {
        "-".into()
    } else {
        words.join(",")
    }
}

pub fn show_capability(capability: &Capability) -> String {
    let what = capability.what.0;
    let report = |report: Report| {
        let step = report.step.map_or(String::new(), |step| format!(" {step}"));
        format!(" report {} {}{step}", report.pause, report.holds)
    };
    match &capability.kind {
        Kind::Property(property) => {
            let access = u8::from(property.is_readable)
                + 2 * u8::from(property.written.is_some())
                + 4 * u8::from(property.followed.is_some());
            format!(
                "property {what} access {access} values {}{}{}",
                show_data(&property.values),
                property
                    .written
                    .map_or(String::new(), |tier| format!(" tier {}", tier.number())),
                property.followed.map_or(String::new(), report),
            )
        }
        Kind::Action(action) => format!(
            "action {what} arguments {} results {} tier {} {}{}",
            show_data(&action.arguments),
            show_data(&action.results),
            action.tier.number(),
            if action.is_repeatable {
                "repeatable"
            } else {
                "once"
            },
            action
                .about
                .map_or(String::new(), |about| format!(" about {about}")),
        ),
        Kind::Event(event) => format!(
            "event {what} values {}{}",
            show_data(&event.values),
            report(event.report)
        ),
    }
}

fn show_data(values: &Few<Data>) -> String {
    let words: Vec<String> = values
        .iter()
        .map(|data| match data {
            Data::Truth => "truth".into(),
            Data::Integer(it) => format!(
                "integer:{}:{}:{}:{}",
                it.unit.0, it.decimals, it.lowest, it.highest
            ),
            Data::Choice(choices) => format!("choice:{}", choices.set()),
            Data::Text { longest } => format!("text:{longest}"),
            Data::Bytes { longest } => format!("bytes:{longest}"),
        })
        .collect();
    join(&words)
}

/// Values as they stand in a line: an array of CBOR, or nothing for `-`.
pub fn values_in(array: &[u8]) -> Vec<Value<'_>> {
    if array.is_empty() {
        return Vec::new();
    }
    let item = Item::read(array).expect("the values are in the strict form");
    let Cbor::Array(items) = item.value() else {
        panic!("the values stand in an array");
    };
    items
        .map(|item| match item.value() {
            Cbor::Null => Value::Nothing,
            Cbor::Bool(value) => Value::Truth(value),
            Cbor::Int(value) => Value::Number(value),
            Cbor::Text(content) => Value::Text(content),
            Cbor::Bytes(content) => Value::Bytes(content),
            Cbor::Array(_) | Cbor::Map(_) => panic!("no value is a list or a map"),
        })
        .collect()
}

/// The same for a line.
pub fn in_a_line(values: &[Value<'_>]) -> String {
    if values.is_empty() {
        "-".into()
    } else {
        hex(&array_of(values))
    }
}

/// An array with these values.
pub fn array_of(values: &[Value<'_>]) -> Vec<u8> {
    let mut buffer = vec![0; 16 + 300 * values.len()];
    let mut writer = Writer::new(&mut buffer);
    writer.array(values.len());
    for value in values {
        match *value {
            Value::Nothing => writer.null(),
            Value::Truth(value) => writer.bool(value),
            Value::Number(value) => writer.int(value),
            Value::Text(content) => writer.text(content),
            Value::Bytes(content) => writer.bytes(content),
        };
    }
    let written = writer.finish().expect("there is room");
    written.encoded().to_vec()
}

fn show_values(values: &Few<Value<'_>>) -> String {
    in_a_line(&values.iter().collect::<Vec<_>>())
}

/// Heads that have stored the descriptor of a node, and may be reading another one.
#[derive(Default)]
pub struct Heads {
    descriptors: BTreeMap<String, Vec<u8>>,
    fetches: BTreeMap<String, Fetch<'static>>,
    events: BTreeMap<String, LastEvent>,
}

impl Heads {
    /// What a line about a Head gives.
    pub fn answer(&mut self, line: &str) -> String {
        let words: Vec<&str> = line.split(' ').collect();
        let result = match words[..] {
            ["knows", head, descriptor] => {
                let descriptor = unhex(descriptor);
                Descriptor::read(&descriptor).expect("it is good");
                self.descriptors.insert(head.into(), descriptor);
                Ok("ok".into())
            }
            ["asks", head, what, number, values, proof] => {
                let proof = (proof != "none").then(|| Proof::new(&unhex(proof)).expect("a proof"));
                self.with(head, what, number, values, |descriptor, request| {
                    ask(descriptor, &request, proof.as_ref())
                })
            }
            ["hears", head, what, number, answer] => {
                let answer = unhex(answer);
                let answer = Message::read(&answer).expect("a message");
                self.with(head, what, number, "-", |descriptor, request| {
                    descriptor.hear(&request, &answer).map(|heard| say(&heard))
                })
            }
            ["fetch", head] => {
                // It stays for as long as the test runs.
                let space = Box::leak(Box::new([0xa5; Descriptor::MAX_SIZE]));
                self.fetches.insert(head.into(), Fetch::new(space));
                Ok(self.next_question(head))
            }
            ["part", head, answer] => {
                let answer = unhex(answer);
                let answer = Message::read(&answer).expect("a message");
                let fetch = self.fetches.get_mut(head).expect("it is reading one");
                fetch.hear(&answer).map(|fetched| match fetched {
                    Fetched::Part => format!("next {}", self.next_question(head)),
                    Fetched::All => format!("complete {}", hex(self.fetches[head].encoded())),
                    Fetched::Refused(refused) => say_refused(&refused),
                })
            }
            ["compare", old, new] => {
                let (old, new) = (unhex(old), unhex(new));
                let [old, new] = [&old, &new].map(|it| Descriptor::read(it).expect("it is good"));
                let kept: Vec<String> = (0..=255)
                    .filter(|&number| old.keeps_its_meaning(&new, number))
                    .map(|number| number.to_string())
                    .collect();
                Ok(match old.compare(&new) {
                    Difference::None => "same".into(),
                    Difference::Firmware => "firmware".into(),
                    Difference::Offer => format!("other {}", join(&kept)),
                })
            }
            ["watches", event, now] => {
                let started_at = now.parse().expect("a time");
                self.events.insert(event.into(), LastEvent::new(started_at));
                Ok("ok".into())
            }
            ["news", event, now, asked_at, count, seconds] => {
                let number = |word: &str| -> u64 { word.parse().expect("a number") };
                let asked_at = (asked_at != "-").then(|| number(asked_at));
                let last = self.events.get_mut(event).expect("the Head follows it");
                let is_new =
                    last.has_happened(number(now), asked_at, number(count), number(seconds));
                Ok(if is_new { "new" } else { "old" }.into())
            }
            _ => panic!("not a case: {line}"),
        };
        result.unwrap_or_else(refused)
    }

    fn next_question(&self, head: &str) -> String {
        let mut buffer = [0; 32];
        let asked = self.fetches[head].ask(&mut buffer).expect("there is room");
        hex(asked.encoded())
    }

    fn with(
        &self,
        head: &str,
        what: &str,
        number: &str,
        values: &str,
        work: impl FnOnce(&Descriptor<'_>, Request<'_>) -> Result<String, Refusal>,
    ) -> Result<String, Refusal> {
        let descriptor = Descriptor::read(&self.descriptors[head]).expect("it is good");
        let values = unhex(values);
        let values = values_in(&values);
        let number = number.parse().expect("a number up to 255");
        work(&descriptor, request(what, number, &values))
    }
}

pub fn request<'a>(what: &str, number: u8, values: &'a [Value<'a>]) -> Request<'a> {
    match what {
        "read" => Request::Read(number),
        "follow" => Request::Follow(number),
        "write" => Request::Write(number, values),
        "invoke" => Request::Invoke(number, values),
        _ => panic!("nobody can ask for {what}"),
    }
}

/// The message for a request, which has to fit exactly into the space that it needs.
fn ask(
    descriptor: &Descriptor<'_>,
    request: &Request<'_>,
    proof: Option<&Proof>,
) -> Result<String, Refusal> {
    let mut buffer = [0xa5; 1088];
    let asked = descriptor.ask(request, proof, &mut buffer)?;
    assert_eq!(asked.payload().is_empty(), !has_values(request));
    let asked = asked.encoded().to_vec();
    for size in [0, 1, asked.len() / 2, asked.len() - 1] {
        let refusal = descriptor.ask(request, proof, &mut buffer[..size]);
        let needed = asked.len();
        assert_eq!(refusal.unwrap_err(), Refusal::NoSpace { needed });
    }
    let again = descriptor.ask(request, proof, &mut buffer[..asked.len()]);
    assert_eq!(again.expect("there is room").encoded(), asked);
    Ok(hex(&asked))
}

fn has_values(request: &Request<'_>) -> bool {
    match request {
        Request::Write(_, values) | Request::Invoke(_, values) => !values.is_empty(),
        Request::Read(_) | Request::Follow(_) => false,
    }
}

pub fn say(heard: &Heard<'_>) -> String {
    match heard {
        Heard::Values(values) => format!("values {}", show_values(values)),
        Heard::Done(values) => format!("done {}", show_values(values)),
        Heard::Event { count: 0, .. } => "event 0".into(),
        Heard::Event {
            count,
            seconds,
            values,
        } => format!("event {count} {seconds} {}", show_values(values)),
        Heard::Again(proof) => format!("again {}", hex(proof.as_slice())),
        Heard::Refused(refused) => say_refused(refused),
    }
}

fn say_refused(refused: &NodeRefuses) -> String {
    let reason = match (refused.reason(), refused.number) {
        (Some(reason), _) => format!(" {}", reason.name()),
        (None, Some(number)) => format!(" {number}"),
        (None, None) => String::new(),
    };
    format!("node-refuses {}{reason}", refused.code)
}
