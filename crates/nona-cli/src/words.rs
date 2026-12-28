// SPDX-License-Identifier: MIT OR Apache-2.0

//! Words for people, and numbers out of what they write.
//!
//! A node only states numbers. What they stand for is in the registries of `spec/04-descriptor.md`,
//! and what the registries do not know is shown as its number.

use nona_capability::{Capability, Data, Descriptor, Difference, Few, Kind, SemanticType, Tier};
use nona_local::talk::{Cause, Owned, State, Why};
pub use nona_local::text::for_terminal;
use nona_proto::Reason;

/// Bytes in hexadecimal.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The reverse of [`hex`]. `None` if there is anything else.
pub fn unhex(text: &str) -> Option<Vec<u8>> {
    let digits: Option<Vec<u8>> = text
        .chars()
        .map(|c| c.to_digit(16).map(|digit| digit as u8))
        .collect();
    let digits = digits.filter(|digits| digits.len().is_multiple_of(2))?;
    Some(
        digits
            .chunks(2)
            .map(|pair| pair[0] << 4 | pair[1])
            .collect(),
    )
}

/// What a capability is.
pub fn name_of(what: SemanticType) -> String {
    let unknown = || format!("unknown type {}", what.0);
    what.name().map_or_else(unknown, String::from)
}

/// How much harm a command can do.
pub fn tier(tier: Tier) -> &'static str {
    match tier {
        Tier::Routine => "routine",
        Tier::Consequential => "consequential",
        Tier::Critical => "critical",
    }
}

/// Whether a truth value of this type is about something that is on or off.
fn is_switch(what: SemanticType) -> bool {
    [SemanticType::SWITCH, SemanticType::TOGGLE].contains(&what)
}

/// A single value. `data` says what it counts.
fn value(what: SemanticType, data: Option<Data>, value: &Owned) -> String {
    match (value, data) {
        (Owned::Nothing, _) => "no value at the moment".into(),
        (Owned::Truth(truth), _) => match (is_switch(what), truth) {
            (true, true) => "on".into(),
            (true, false) => "off".into(),
            (false, true) => "yes".into(),
            (false, false) => "no".into(),
        },
        (Owned::Number(number), Some(Data::Integer(integer))) => integer.show(*number).to_string(),
        (Owned::Number(1), Some(Data::Choice(_))) if what == SemanticType::BUTTON => {
            "a short press".into()
        }
        (Owned::Number(2), Some(Data::Choice(_))) if what == SemanticType::BUTTON => {
            "a long press".into()
        }
        (Owned::Number(number), _) => number.to_string(),
        (Owned::Text(text), _) => format!("\"{}\"", for_terminal(text)),
        (Owned::Bytes(bytes), _) => hex(bytes),
    }
}

/// Several values in a row.
pub fn values(what: SemanticType, data: &Few<Data>, values: &[Owned]) -> String {
    let all = values
        .iter()
        .enumerate()
        .map(|(place, it)| value(what, data.get(place), it));
    all.collect::<Vec<_>>().join(", ")
}

/// What this capability says about itself.
fn data_of(capability: &Capability) -> &Few<Data> {
    match &capability.kind {
        Kind::Property(property) => &property.values,
        Kind::Event(event) => &event.values,
        Kind::Action(action) => &action.results,
    }
}

/// The results of a command.
pub fn results(capability: &Capability, of: &[Owned]) -> String {
    values(capability.what, data_of(capability), of)
}

/// How long ago something was, given in milliseconds.
pub fn ago(age: u64) -> String {
    match age / 1000 {
        0 => "just now".into(),
        seconds @ 1..=119 => format!("{seconds} s ago"),
        seconds @ 120..=7_199 => format!("{} min ago", seconds / 60),
        seconds => format!("{} h ago", seconds / 3600),
    }
}

/// How a property or an event is.
pub fn state(capability: &Capability, state: &State) -> String {
    match state {
        State::Values(them, age) => {
            let now = values(capability.what, data_of(capability), them);
            match age / 1000 {
                0 => now,
                _ => format!("{now} ({})", ago(*age)),
            }
        }
        State::Event { count: 0, .. } => "has not happened since the node was started".into(),
        State::Event {
            count,
            seconds,
            values: them,
            age,
            ..
        } => {
            // The seconds are those at the moment when the node said so.
            let when = ago(seconds.saturating_mul(1000).saturating_add(*age));
            let last = values(capability.what, data_of(capability), them);
            let times = if *count == 1 { "once" } else { "times" };
            let count = match count {
                1 => times.to_owned(),
                _ => format!("{count} {times}"),
            };
            match last.is_empty() {
                true => format!("{when}, {count} since the node was started"),
                false => format!("{last}, {when}, {count} since the node was started"),
            }
        }
        State::OutOfDate => {
            "not known. The Head has not heard how it is since the last command".into()
        }
    }
}

/// What a value can be.
fn data(what: SemanticType, data: Data) -> String {
    match data {
        Data::Truth if is_switch(what) => "on or off".into(),
        Data::Truth => "yes or no".into(),
        Data::Integer(integer) => {
            let (lowest, highest) = (integer.show(integer.lowest), integer.show(integer.highest));
            format!("{lowest} to {highest}")
        }
        Data::Choice(choices) => {
            let all = (0..32).filter(|&number| choices.has(number));
            let all = all.map(|number| value(what, Some(data), &Owned::Number(number)));
            all.collect::<Vec<_>>().join(" or ")
        }
        Data::Text { longest } => format!("a text of up to {longest} bytes"),
        Data::Bytes { longest } => format!("up to {longest} bytes in hexadecimal"),
    }
}

fn list(what: SemanticType, few: &Few<Data>) -> String {
    let all: Vec<String> = few.iter().map(|it| data(what, it)).collect();
    all.join("; ")
}

/// A capability in one line: what one can do with it, what its values can be, and how much harm a
/// command can do.
pub fn capability(it: &Capability) -> String {
    let (can, has) = match &it.kind {
        Kind::Property(property) => {
            let mut can = Vec::new();
            can.extend(property.is_readable.then_some("read"));
            can.extend(property.written.map(|_| "write"));
            can.extend(property.followed.map(|_| "follow"));
            (can.join(", "), list(it.what, &property.values))
        }
        Kind::Event(event) => ("read, follow".into(), list(it.what, &event.values)),
        Kind::Action(action) => {
            let mut has = Vec::new();
            if !action.arguments.is_empty() {
                has.push(format!("takes {}", list(it.what, &action.arguments)));
            }
            if !action.results.is_empty() {
                has.push(format!("says {}", list(it.what, &action.results)));
            }
            has.extend(action.about.map(|number| format!("about {number}")));
            has.extend(action.is_repeatable.then(|| "can be repeated".into()));
            ("invoke".into(), has.join(", "))
        }
    };
    let tier = it
        .tier()
        .map_or(String::new(), |it| format!("  [{}]", tier(it)));
    format!("{:<18} {can:<21} {has}{tier}", name_of(it.what))
}

/// All that a node offers, one line for each capability.
pub fn offer(descriptor: &Descriptor<'_>) -> Vec<String> {
    let all = descriptor.capabilities();
    all.map(|(number, it)| format!("{number:>5}  {}", capability(&it)))
        .collect()
}

/// What a node says about itself.
pub fn facts(descriptor: &Descriptor<'_>) -> String {
    let facts = descriptor.facts();
    let unknown = || format!("unknown board {}", facts.board.0);
    let board = facts.board.name().map_or_else(unknown, String::from);
    let link = |number: usize| {
        let name = nona_capability::Links::NAMES.get(number);
        name.map_or_else(|| format!("unknown link {number}"), |name| (*name).into())
    };
    let links: Vec<String> = facts.links.numbers().map(link).collect();
    let sleeps = match facts.sleep {
        0 => "always listens".into(),
        seconds => format!("may not listen for {seconds} s"),
    };
    let firmware = hex(&facts.firmware[..4]);
    format!(
        "{board}, {}, {sleeps}, firmware {firmware}…",
        links.join(" and ")
    )
}

/// What is different in a new descriptor, for the owner who has to approve it.
pub fn differences(old: &Descriptor<'_>, new: &Descriptor<'_>) -> Vec<String> {
    let mut lines = Vec::new();
    let of = |descriptor: &Descriptor<'_>| facts(descriptor);
    if old.facts() != new.facts() {
        lines.push(format!("  before: {}", of(old)));
        lines.push(format!("  now:    {}", of(new)));
    }
    for number in 1..=u8::MAX {
        let (before, now) = (old.capability(number), new.capability(number));
        if before == now {
            continue;
        }
        if let Some(it) = &before {
            lines.push(format!("  - {number:>3}  {}", capability(it)));
        }
        if let Some(it) = &now {
            lines.push(format!("  + {number:>3}  {}", capability(it)));
        }
        if before.is_some() && now.is_some() && !old.keeps_its_meaning(new, number) {
            lines.push(format!(
                "         {number} means something else from now on"
            ));
        }
    }
    if lines.is_empty() && old.compare(new) == Difference::None {
        lines.push("  nothing is different".into());
    }
    lines
}

/// Why something has not come of a request.
pub fn cause(cause: &Cause) -> String {
    match cause {
        Cause::Refused { code, reason } => {
            let named = reason.and_then(Reason::from_number);
            match named {
                Some(Reason::Unavailable) => "the node cannot do it now".into(),
                Some(Reason::Failed) => "it did not work".into(),
                Some(Reason::Stale) => {
                    "the node wants a proof that the command is new, and has not got one in time".into()
                }
                Some(Reason::OtherDescriptor) => {
                    "the node has other firmware by now. The Head looks at what it offers within ten \
                     seconds. Please try again then"
                        .into()
                }
                Some(reason) => format!("the node has refused it ({})", reason.name()),
                None => format!("the node has refused it ({}.{:02})", code >> 5, code & 31),
            }
        }
        Cause::Silence => "the node has not answered in time".into(),
        Cause::Restarted => "the node was just started again".into(),
        Cause::Wrong(name) => {
            format!("the Head has to refuse the answer of the node ({name}). The node has a fault")
        }
        Cause::NotConnected => {
            "the Head has no session with the node. Does the node run? After a start of the Head it \
             can take a minute and a half until there is a new session"
                .into()
        }
        Cause::Busy => "the node has not answered something else that came before".into(),
        Cause::Over => "the node was set aside, withdrawn or admitted once more meanwhile".into(),
        Cause::Left => "whoever wanted it is gone".into(),
        Cause::Late => "ten seconds had passed before the Head heard of it".into(),
        Cause::NewSession => "the two have just made a new key, and the Head asks again".into(),
    }
}

/// Why the Head does not do what the owner wants.
pub fn why(why: &Why) -> String {
    match why {
        Why::Misunderstood => {
            "nona and nonad do not understand each other. Are they from the same build?".into()
        }
        Why::NoRealm => {
            "this Head has no realm. This makes one, or brings it back: nona init".into()
        }
        Why::HasRealm => "this Head belongs to another realm already".into(),
        Why::Credential(name) => format!("a key, a tag or a credential is refused ({name})"),
        Why::Descriptor(name) => format!(
            "the Head cannot use the descriptor of this node ({name}). The node needs other \
             firmware, or the Head does"
        ),
        Why::NoNode => "there is no node with this name. This shows all of them: nona nodes".into(),
        Why::NameTaken => {
            "another node has this name. If you do not have that one any more, throw it out: nona \
             withdraw"
                .into()
        }
        Why::NoName => {
            "that cannot be a name. A name has 1 to 64 bytes, no hyphen in front, no space at its \
             ends, and nothing that a terminal does not show. And it must not look like an ID"
                .into()
        }
        Why::KnownNode => "this node is admitted already. It has to be reset first".into(),
        Why::KnownKey => "this is the key of the root or of a Head".into(),
        Why::Withdrawn => "this node is withdrawn, and that is for good".into(),
        Why::SetAside => {
            "this node is set aside, because it offers something else than you have approved. \
             This shows what: nona approve NODE"
                .into()
        }
        Why::NotBack => {
            "this node is set aside until it shows what you have approved. If it runs, the Head \
             looks at it within ten seconds"
                .into()
        }
        Why::NoKeys => {
            "the Head has no keys for this node. Admit it once more. If the node says that it \
             belongs to a realm already, withdraw it, reset it, and admit it as a new one"
                .into()
        }
        Why::TooMany => "too many others are connected to nonad. Please try again".into(),
        Why::AdmittedAgain => "this node was admitted once more meanwhile. Please try again".into(),
        Why::NotOffered(name) => match &name[..] {
            "no-capability" => "the node has no such capability".into(),
            "method" => "that cannot be done with it. This shows what can: nona show NODE".into(),
            "count" => "there are too many values, or too few".into(),
            "type" => "that is not the right kind of value".into(),
            "out-of-range" => "the node does not allow this value".into(),
            other => format!("the node does not offer that ({other})"),
        },
        Why::OtherDescriptor => {
            "the node offers something else by now. Please look at it again".into()
        }
        Why::NothingWaits => "nothing waits for an approval there".into(),
        Why::NotStored => "the Head cannot store it, so it is not done".into(),
        Why::NotWithdrawn => {
            "the Head cannot store that this node is withdrawn. It is out until nonad is started \
             again, and NOT for good. Please withdraw it once more"
                .into()
        }
    }
}

/// The number of the capability that somebody means: the number itself, or the name of what it is
/// if there is only one of them.
pub fn find(descriptor: &Descriptor<'_>, word: &str) -> Result<(u8, Capability), String> {
    let mut all = descriptor.capabilities();
    if let Ok(number) = word.parse::<u8>() {
        let found = all.find(|(other, _)| *other == number);
        return found.ok_or(format!("the node has no capability {number}"));
    }
    let named: Vec<_> = all.filter(|(_, it)| it.what.name() == Some(word)).collect();
    match named[..] {
        [one] => Ok(one),
        [] => Err(format!("the node has no {word}")),
        _ => {
            let numbers: Vec<String> = named.iter().map(|(it, _)| it.to_string()).collect();
            let numbers = numbers.join(", ");
            Err(format!(
                "the node has more than one {word}. Please say which by its number: {numbers}"
            ))
        }
    }
}

/// The value that somebody has written. Whether it is allowed is up to the Head.
fn read_value(data: Data, word: &str) -> Result<Owned, String> {
    let wrong = |what: &str| format!("{word:?} is not {what}");
    Ok(match data {
        Data::Truth => match &word.to_lowercase()[..] {
            "on" | "true" | "yes" => Owned::Truth(true),
            "off" | "false" | "no" => Owned::Truth(false),
            _ => return Err(wrong("on or off")),
        },
        Data::Integer(integer) => {
            let number = read_decimal(word, integer.decimals);
            Owned::Number(number.ok_or_else(|| match integer.decimals {
                0 => wrong("a whole number"),
                decimals => wrong(&format!(
                    "a number with at most {decimals} digits behind the point"
                )),
            })?)
        }
        Data::Choice(_) => {
            Owned::Number(word.parse().map_err(|_| wrong("the number of a choice"))?)
        }
        Data::Text { .. } => Owned::Text(word.into()),
        Data::Bytes { .. } => {
            Owned::Bytes(unhex(word).ok_or_else(|| wrong("bytes in hexadecimal"))?)
        }
    })
}

/// Counts decimal parts: with one of them, `21.5` is 215. Nothing is rounded.
fn read_decimal(word: &str, decimals: u8) -> Option<i64> {
    let (sign, digits) = match word.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", word),
    };
    let (whole, part) = digits.split_once('.').unwrap_or((digits, ""));
    let are_digits = |text: &str| text.chars().all(|c| c.is_ascii_digit());
    let has_point = digits.contains('.');
    if whole.is_empty()
        || !are_digits(whole)
        || !are_digits(part)
        || part.is_empty() == has_point
        || part.len() > decimals.into()
    {
        return None;
    }
    let decimals = usize::from(decimals);
    format!("{sign}{whole}{part:0<decimals$}").parse().ok()
}

/// All values that somebody has written for a command.
pub fn read_values(wanted: &Few<Data>, words: &[String]) -> Result<Vec<Owned>, String> {
    if words.len() != wanted.len() {
        return Err(match wanted.len() {
            0 => "this takes no value".into(),
            1 => "this takes one value".into(),
            count => format!("this takes {count} values"),
        });
    }
    let pairs = wanted.iter().zip(words);
    pairs.map(|(data, word)| read_value(data, word)).collect()
}

#[cfg(test)]
mod tests {
    use nona_capability::{
        Action, Board, Capability, Choices, Data, Descriptor, Event, Facts, Few, Integer, Kind,
        Links, Property, Report, SemanticType, Tier, Unit,
    };
    use nona_local::talk::{Owned, State};

    use super::*;

    const TENTHS: Data = Data::Integer(Integer {
        unit: Unit::CELSIUS,
        decimals: 1,
        lowest: -400,
        highest: 1250,
    });

    fn report(step: Option<i64>) -> Report {
        Report {
            pause: 1000,
            holds: 60,
            step,
        }
    }

    fn property(what: SemanticType, data: Data, written: Option<Tier>) -> Capability {
        let step = matches!(data, Data::Integer(_)).then_some(2);
        Capability {
            what,
            kind: Kind::Property(Property {
                values: Few::new(&[data]).unwrap(),
                is_readable: true,
                written,
                followed: Some(report(step)),
            }),
        }
    }

    fn write(firmware: u8, all: &[(u8, Capability)]) -> Descriptor<'static> {
        let facts = Facts {
            board: Board::SIMULATED,
            firmware: [firmware; 32],
            links: Links(1),
            sleep: 0,
        };
        Descriptor::write(&facts, all, vec![0; 1000].leak()).unwrap()
    }

    fn button() -> Capability {
        Capability {
            what: SemanticType::BUTTON,
            kind: Kind::Event(Event {
                values: Few::new(&[Data::Choice(Choices::new(&[1, 2]).unwrap())]).unwrap(),
                report: report(None),
            }),
        }
    }

    #[test]
    fn numbers_are_read_as_people_write_them() {
        let read = |word| read_decimal(word, 1);
        assert_eq!(read("21.5"), Some(215));
        assert_eq!(read("-0.5"), Some(-5));
        assert_eq!(read("21"), Some(210));
        assert_eq!(read_decimal("7", 0), Some(7));
        for word in [
            "", "-", "21.55", "21.", ".5", "2e1", "+1", " 1", "1 ", "--1", "1.-5", "1,5",
        ] {
            assert_eq!(read(word), None, "{word:?}");
        }
        assert_eq!(read_decimal("7.0", 0), None);
        assert_eq!(read("99999999999999999999"), None);
    }

    #[test]
    fn a_value_is_read_by_what_it_can_be() {
        let few = |data: &[Data]| Few::new(data).unwrap();
        let read = |data: &[Data], words: &[&str]| {
            let words: Vec<String> = words.iter().map(|word| (*word).into()).collect();
            read_values(&few(data), &words)
        };
        assert_eq!(read(&[Data::Truth], &["on"]), Ok(vec![Owned::Truth(true)]));
        assert_eq!(read(&[Data::Truth], &["no"]), Ok(vec![Owned::Truth(false)]));
        assert_eq!(read(&[TENTHS], &["-3.2"]), Ok(vec![Owned::Number(-32)]));
        let text = Data::Text { longest: 9 };
        assert_eq!(read(&[text], &["on"]), Ok(vec![Owned::Text("on".into())]));
        let bytes = Data::Bytes { longest: 9 };
        assert_eq!(
            read(&[bytes], &["00ff"]),
            Ok(vec![Owned::Bytes(vec![0, 255])])
        );
        assert!(read(&[bytes], &["0"]).is_err() && read(&[bytes], &["xy"]).is_err());
        assert_eq!(
            read(&[Data::Truth], &["OFF"]),
            Ok(vec![Owned::Truth(false)])
        );
        assert!(read(&[Data::Truth], &["maybe"]).is_err());
        assert!(read(&[Data::Truth], &[]).is_err());
        assert!(read(&[], &["on"]).is_err());
    }

    #[test]
    fn a_capability_is_found_by_its_number_or_its_name() {
        let switch = property(SemanticType::SWITCH, Data::Truth, Some(Tier::Routine));
        let temperature = property(SemanticType::TEMPERATURE, TENTHS, None);
        let node = write(1, &[(1, temperature), (2, switch), (5, switch)]);
        assert_eq!(find(&node, "temperature").unwrap().0, 1);
        assert_eq!(find(&node, "5").unwrap().0, 5);
        assert!(find(&node, "switch").unwrap_err().ends_with("2, 5"));
        assert!(find(&node, "3").is_err() && find(&node, "toggle").is_err());
    }

    #[test]
    fn everything_is_shown_in_words() {
        let temperature = property(SemanticType::TEMPERATURE, TENTHS, None);
        assert_eq!(
            capability(&temperature),
            "temperature        read, follow          -40.0 °C to 125.0 °C"
        );
        let values = |value, age| state(&temperature, &State::Values(vec![value], age));
        assert_eq!(values(Owned::Number(215), 0), "21.5 °C");
        assert_eq!(values(Owned::Number(215), 5_400), "21.5 °C (5 s ago)");
        assert_eq!(values(Owned::Nothing, 0), "no value at the moment");
        let unknown = state(&temperature, &State::OutOfDate);
        assert!(unknown.starts_with("not known"), "{unknown}");
        let toggle = Capability {
            what: SemanticType::TOGGLE,
            kind: Kind::Action(Action {
                arguments: Few::EMPTY,
                results: Few::new(&[Data::Truth]).unwrap(),
                tier: Tier::Routine,
                is_repeatable: false,
                about: Some(2),
            }),
        };
        assert_eq!(
            capability(&toggle),
            "toggle             invoke                says on or off, about 2  [routine]"
        );
        assert_eq!(results(&toggle, &[Owned::Truth(true)]), "on");
        let event = |count, seconds, age| {
            let state_ = State::Event {
                count,
                seconds,
                values: vec![Owned::Number(2)],
                age,
                is_new: false,
            };
            state(&button(), &state_)
        };
        assert_eq!(
            event(3, 1, 61_000),
            "a long press, 62 s ago, 3 times since the node was started"
        );
        assert_eq!(
            event(0, 0, 0),
            "has not happened since the node was started"
        );
    }

    #[test]
    fn the_owner_sees_what_is_different() {
        let switch = |tier| property(SemanticType::SWITCH, Data::Truth, Some(tier));
        let temperature = property(SemanticType::TEMPERATURE, TENTHS, None);
        let old = write(1, &[(1, temperature), (2, switch(Tier::Routine))]);
        let all = [(1, temperature), (2, switch(Tier::Critical)), (4, button())];
        let new = write(1, &all);
        let lines = differences(&old, &new);
        assert_eq!(lines.len(), 4, "{lines:?}");
        assert!(lines[0].starts_with("  -   2  switch") && lines[0].ends_with("[routine]"));
        assert!(lines[1].starts_with("  +   2  switch") && lines[1].ends_with("[critical]"));
        assert!(lines[2].contains("2 means something else"));
        assert!(lines[3].starts_with("  +   4  button"));
        assert_eq!(differences(&old, &old), ["  nothing is different"]);
    }
}
