// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the test vectors do not cover: the writer, sizes, and what is shown to people.

use nona_capability::{
    Action, Board, Capability, Choices, Data, Descriptor, Difference, Event, Facts, Fetch, Fetched,
    Few, Heard, Integer, Kind, Links, Proof, Property, Refusal, Report, Request, SemanticType,
    Tier, Unit, Value,
};
use nona_coap::{BadBlock, Code, Message, Writer, option};
use nona_proto::Reason;

const FACTS: Facts = Facts {
    board: Board::SIMULATED,
    firmware: [7; 32],
    links: Links(1),
    sleep: 0,
};

const DEGREES: Integer = Integer {
    unit: Unit::CELSIUS,
    decimals: 1,
    lowest: -400,
    highest: 1250,
};

fn few(data: &[Data]) -> Few<Data> {
    Few::new(data).expect("up to four")
}

fn temperature() -> Capability {
    Capability {
        what: SemanticType::TEMPERATURE,
        kind: Kind::Property(Property {
            values: few(&[Data::Integer(DEGREES)]),
            is_readable: true,
            written: None,
            followed: Some(Report {
                pause: 1000,
                holds: 60,
                step: Some(2),
            }),
        }),
    }
}

fn switch() -> Capability {
    Capability {
        what: SemanticType::SWITCH,
        kind: Kind::Property(Property {
            values: few(&[Data::Truth]),
            is_readable: true,
            written: Some(Tier::Routine),
            followed: None,
        }),
    }
}

fn toggle(about: Option<u8>) -> Capability {
    Capability {
        what: SemanticType::TOGGLE,
        kind: Kind::Action(Action {
            arguments: Few::EMPTY,
            results: few(&[Data::Truth]),
            tier: Tier::Routine,
            is_repeatable: false,
            about,
        }),
    }
}

fn button() -> Capability {
    Capability {
        what: SemanticType::BUTTON,
        kind: Kind::Event(Event {
            values: few(&[Data::Choice(Choices::new(&[1, 2]).expect("two"))]),
            report: Report {
                pause: 100,
                holds: 60,
                step: None,
            },
        }),
    }
}

/// What comes of an attempt to write this.
fn write(facts: &Facts, capabilities: &[(u8, Capability)]) -> Result<Vec<u8>, Refusal> {
    let mut buffer = vec![0; 20_000];
    Descriptor::write(facts, capabilities, &mut buffer).map(|it| it.encoded().to_vec())
}

#[test]
fn a_descriptor_needs_exactly_so_much_space() {
    let all = [(1, temperature()), (2, switch()), (9, toggle(Some(2)))];
    let written = write(&FACTS, &all).expect("it is good");
    let needed = written.len();
    for size in 0..needed {
        let mut buffer = vec![0; size];
        let refusal = Descriptor::write(&FACTS, &all, &mut buffer).unwrap_err();
        assert_eq!(refusal, Refusal::NoSpace { needed });
    }
    let mut buffer = vec![0; needed];
    let again = Descriptor::write(&FACTS, &all, &mut buffer).expect("there is room");
    assert_eq!(again.encoded(), written);
    assert_eq!(again.facts(), &FACTS);
    assert_eq!(again.capabilities().collect::<Vec<_>>(), all);
    assert_eq!(again.capability(9), Some(toggle(Some(2))));
    assert_eq!(again.capability(3), None);
}

#[test]
fn nobody_can_write_what_a_reader_refuses() {
    let good = temperature();
    // The order of the numbers, a number that comes twice, and the number 0.
    for numbers in [[2, 1], [1, 1], [0, 1]] {
        let all = numbers.map(|number| (number, good));
        assert_eq!(write(&FACTS, &all), Err(Refusal::BadContent));
    }
    // A property that is not there.
    assert_eq!(
        write(&FACTS, &[(1, toggle(Some(2)))]),
        Err(Refusal::BadContent)
    );
    let wrong_unit = Capability {
        what: SemanticType::BRIGHTNESS,
        ..good
    };
    assert_eq!(write(&FACTS, &[(1, wrong_unit)]), Err(Refusal::Registry));
    // A toggle is about a switch.
    for all in [
        &[(1, good), (2, toggle(Some(1)))],
        &[(1, switch()), (2, toggle(None))],
    ] {
        assert_eq!(write(&FACTS, all), Err(Refusal::Registry));
    }
    let nowhere = Facts {
        links: Links(0),
        ..FACTS
    };
    assert_eq!(write(&nowhere, &[]), Err(Refusal::BadContent));
    let many: Vec<(u8, Capability)> = (1..=255).map(|number| (number, good)).collect();
    assert_eq!(write(&FACTS, &many), Err(Refusal::TooLong));
}

#[test]
fn a_property_that_nobody_can_use_is_none() {
    let with = |is_readable, written, followed| Capability {
        what: SemanticType(70_000),
        kind: Kind::Property(Property {
            values: few(&[Data::Truth]),
            is_readable,
            written,
            followed,
        }),
    };
    let report = Report {
        pause: 100,
        holds: 60,
        step: None,
    };
    let tier = Some(Tier::Critical);
    for (capability, is_good) in [
        (with(true, None, None), true),
        (with(false, tier, None), true),
        (with(true, tier, Some(report)), true),
        (with(false, None, None), false),
        // What can be followed can also be read.
        (with(false, None, Some(report)), false),
        (with(false, tier, Some(report)), false),
    ] {
        let written = write(&FACTS, &[(1, capability)]);
        assert_eq!(written.is_ok(), is_good, "{capability:?}");
    }
}

#[test]
fn only_the_offer_counts() {
    let old = write(&FACTS, &[(1, temperature())]).expect("it is good");
    let old = Descriptor::read(&old).expect("it is good");
    let other_firmware = Facts {
        firmware: [8; 32],
        ..FACTS
    };
    let compared = |facts: &Facts, all: &[(u8, Capability)]| {
        let new = write(facts, all).expect("it is good");
        let new = Descriptor::read(&new).expect("it is good");
        assert_eq!(old.compare(&new), new.compare(&old));
        old.compare(&new)
    };
    assert_eq!(compared(&FACTS, &[(1, temperature())]), Difference::None);
    let same_offer = compared(&other_firmware, &[(1, temperature())]);
    assert_eq!(same_offer, Difference::Firmware);
    for facts in [&FACTS, &other_firmware] {
        for all in [
            &[][..],
            &[(2, temperature())],
            &[(1, button())],
            &[(1, temperature()), (2, button())],
        ] {
            assert_eq!(compared(facts, all), Difference::Offer);
        }
    }
}

#[test]
fn numbers_are_shown_with_their_decimal_point() {
    let show = |decimals, unit, number| {
        let integer = Integer {
            unit,
            decimals,
            lowest: i64::MIN,
            highest: i64::MAX,
        };
        integer.show(number).to_string()
    };
    for (decimals, number, expected) in [
        (0, 0, "0"),
        (0, -7, "-7"),
        (1, 215, "21.5"),
        (1, 5, "0.5"),
        (1, -5, "-0.5"),
        (1, -10, "-1.0"),
        (2, 7, "0.07"),
        (3, -1001, "-1.001"),
        (9, 1, "0.000000001"),
        (9, i64::MIN, "-9223372036.854775808"),
        (9, i64::MAX, "9223372036.854775807"),
        (0, i64::MIN, "-9223372036854775808"),
    ] {
        assert_eq!(show(decimals, Unit::NONE, number), expected);
    }
    assert_eq!(show(2, Unit::METRES_PER_SECOND_SQUARED, 981), "9.81 m/s²");
    assert_eq!(show(0, Unit::PER_CENT, 40), "40 %");
    // Nobody knows this unit here.
    assert_eq!(show(0, Unit(77), 40), "40 (unit 77)");
}

#[test]
fn choices_are_numbers_below_32() {
    assert_eq!(Choices::new(&[]), None);
    assert_eq!(Choices::new(&[1, 32]), None);
    assert_eq!(Choices::from_set(0), None);
    let choices = Choices::new(&[31, 0, 31]).expect("two of them");
    assert_eq!(choices.set(), 0x8000_0001);
    for number in [i64::MIN, -1, 0, 1, 30, 31, 32, 63, 64, 1 << 32, i64::MAX] {
        assert_eq!(choices.has(number), number == 0 || number == 31, "{number}");
    }
}

#[test]
fn a_short_list_has_four_places() {
    let few = Few::new(&[1, 2, 3, 4]).expect("there are four places");
    assert_eq!((few.len(), few.first(), few.get(3)), (4, Some(1), Some(4)));
    assert_eq!((few.get(4), few.is_empty()), (None, false));
    assert_eq!(few.iter().collect::<Vec<i32>>(), [1, 2, 3, 4]);
    assert!(Few::new(&[1, 2, 3, 4, 5]).is_none());
    assert!(Few::<u8>::default().is_empty());
    assert_eq!(format!("{few:?}"), "[1, 2, 3, 4]");
}

#[test]
fn a_tier_says_whether_a_proof_is_needed() {
    let needed = [Tier::Routine, Tier::Consequential, Tier::Critical].map(Tier::needs_proof);
    assert_eq!(needed, [false, true, true]);
    assert_eq!(temperature().tier(), None);
    assert_eq!(toggle(None).tier(), Some(Tier::Routine));
    assert_eq!(button().tier(), None);
    assert!(Tier::Routine < Tier::Consequential && Tier::Consequential < Tier::Critical);
    let values = [Value::Truth(true)];
    assert!(Request::Write(1, &values).is_command() && Request::Invoke(1, &[]).is_command());
    assert!(!Request::Read(1).is_command() && !Request::Follow(1).is_command());
    assert_eq!(Request::Invoke(7, &[]).number(), 7);
}

#[test]
fn a_proof_has_8_to_40_bytes() {
    for size in 0..=50 {
        let bytes = vec![3; size];
        let proof = Proof::new(&bytes);
        assert_eq!(proof.is_some(), (8..=40).contains(&size));
        assert!(proof.is_none_or(|proof| proof.as_slice() == bytes));
    }
}

/// Text and bytes can be confidential, and nothing of them gets into a log.
#[test]
fn debug_output_shows_sizes_only() {
    let values = [Value::Text("secret"), Value::Bytes(b"secret")];
    assert_eq!(format!("{values:?}"), "[Text(6 bytes), Bytes(6 bytes)]");
    assert!(!format!("{:?}", Request::Write(1, &values)).contains("secret"));
    let heard = Heard::Values(Few::new(&values).expect("two"));
    assert!(!format!("{heard:?}").contains("secret"));
    let proof = Proof::new(b"a secret").expect("8 bytes");
    assert_eq!(format!("{proof:?}"), "Proof(8 bytes)");
    let encoded = write(&FACTS, &[]).expect("it is good");
    let shown = format!("{:?}", Descriptor::read(&encoded).expect("it is good"));
    assert!(shown.starts_with("Descriptor(") && shown.ends_with(" bytes)"));
    let mut space = [0; 100];
    let mut fetch = Fetch::new(&mut space);
    let answer = Message::read(b"\x45\xffsecret").expect("it is one");
    assert_eq!(fetch.hear(&answer), Ok(Fetched::All));
    assert_eq!(format!("{fetch:?}"), "Fetch(6 bytes so far)");
}

#[test]
fn a_node_that_refuses_says_why() {
    let all = [(1, toggle(Some(2))), (2, switch())];
    let encoded = write(&FACTS, &all).expect("it is good");
    let node = Descriptor::read(&encoded).expect("it is good");
    let request = Request::Invoke(1, &[]);
    let hear = |bytes: &[u8]| match node.hear(&request, &Message::read(bytes).expect("it is one")) {
        Ok(Heard::Refused(refused)) => refused,
        other => panic!("it refuses: {other:?}"),
    };
    let refused = hear(b"\xa3\xff\x0b");
    assert_eq!(refused.code, Code(0xa3));
    assert_eq!(refused.reason(), Some(Reason::Unavailable));
    // One that a later version has.
    let refused = hear(b"\x80\xff\x19\x01\x00");
    assert_eq!((refused.number, refused.reason()), (Some(256), None));
    // Whoever is not in the descriptor has not been asked.
    let message = Message::read(b"\x44").expect("it is one");
    let nobody = node.hear(&Request::Read(3), &message);
    assert_eq!(nobody, Err(Refusal::NoCapability));
    let not_possible = Message::read(b"\x45\xff\x81\xf5").expect("it is one");
    let nobody = node.hear(&Request::Read(1), &not_possible);
    assert_eq!(nobody, Err(Refusal::Method));
}

#[test]
fn what_never_happened_was_no_time_ago() {
    let encoded = write(&FACTS, &[(1, button())]).expect("it is good");
    let node = Descriptor::read(&encoded).expect("it is good");
    let message = Message::read(b"\x45\xff\x81\x00").expect("it is one");
    let never = Heard::Event {
        count: 0,
        seconds: 0,
        values: Few::EMPTY,
    };
    assert_eq!(node.hear(&Request::Follow(1), &message), Ok(never));
}

#[test]
fn a_descriptor_does_not_fit_into_less_space() {
    let mut space = [0; 100];
    let mut fetch = Fetch::new(&mut space);
    let mut buffer = [0; 200];
    let mut answer = Writer::new(&mut buffer, Code::CONTENT);
    answer.payload(&[1; 101]);
    let answer = answer.finish().expect("there is room");
    let refusal = fetch.hear(&answer).unwrap_err();
    assert_eq!(refusal, Refusal::Block(BadBlock::TooLarge));
    assert!(fetch.encoded().is_empty());

    let mut buffer = [0; 200];
    let mut answer = Writer::new(&mut buffer, Code::CONTENT);
    answer.option(option::ETAG, b"1").payload(&[1; 100]);
    let answer = answer.finish().expect("there is room");
    assert_eq!(fetch.hear(&answer), Ok(Fetched::All));
    assert_eq!(fetch.encoded(), [1; 100]);
}

#[test]
fn refusals_have_the_names_of_the_specification() {
    let block = Refusal::Block(BadBlock::Incomplete);
    assert_eq!(block.name(), "incomplete");
    assert_eq!(Refusal::Registry.to_string(), "refused: registry");
    assert_eq!(Refusal::NoSpace { needed: 1 }.name(), "no-space");
}
