// SPDX-License-Identifier: MIT OR Apache-2.0

//! The proofs for Kani about one capability: exactly those pass that keep the rules of
//! `spec/04-descriptor.md`, section 2, and a command gets no further than the descriptor allows.

use super::*;
use crate::data::proofs::any_data;
use crate::few::proofs::any_few;

fn any_tier() -> Tier {
    match kani::any() {
        1u8 => Tier::Routine,
        2 => Tier::Consequential,
        _ => Tier::Critical,
    }
}

fn any_report() -> Report {
    Report {
        pause: kani::any(),
        holds: kani::any(),
        step: kani::any(),
    }
}

/// Whether it is right or not.
pub(crate) fn any_capability() -> Capability {
    let kind = match kani::any() {
        1u8 => Kind::Property(Property {
            values: any_few(any_data),
            is_readable: kani::any(),
            written: kani::any::<bool>().then(any_tier),
            followed: kani::any::<bool>().then(any_report),
        }),
        2 => Kind::Action(Action {
            arguments: any_few(any_data),
            results: any_few(any_data),
            tier: any_tier(),
            is_repeatable: kani::any(),
            about: kani::any(),
        }),
        _ => Kind::Event(Event {
            values: any_few(any_data),
            report: any_report(),
        }),
    };
    Capability {
        what: SemanticType(kani::any()),
        kind,
    }
}

/// Section 2.2, once more.
fn is_good(data: &Data) -> bool {
    match data {
        Data::Truth => true,
        Data::Integer(integer) => integer.decimals < 10 && integer.highest >= integer.lowest,
        Data::Choice(choices) => choices.set() > 0,
        Data::Text { longest } | Data::Bytes { longest } => *longest != 0,
    }
}

fn are_good(values: &Few<Data>) -> bool {
    [0, 1, 2, 3]
        .iter()
        .all(|&place| values.get(place).is_none_or(|data| is_good(&data)))
}

/// Section 2.3, once more. An event has no step.
fn is_good_report(report: &Report, values: &Few<Data>, is_event: bool) -> bool {
    let has = |wanted: fn(&Data) -> bool| {
        [0, 1, 2, 3]
            .iter()
            .any(|&place| values.get(place).is_some_and(|data| wanted(&data)))
    };
    let has_integer = has(|data| matches!(data, Data::Integer(_)));
    let has_text = has(|data| matches!(data, Data::Text { .. } | Data::Bytes { .. }));
    let is_step_good = match report.step {
        Some(step) => !is_event && has_integer && step > 0,
        None => is_event || !has_integer,
    };
    is_step_good
        && !has_text
        && report.pause >= 100
        && report.pause <= 60 * 60 * 1000
        && report.holds >= 10
        && report.holds <= 60 * 60
        && report.pause.div_ceil(1000) <= report.holds
}

#[kani::proof]
#[kani::unwind(6)]
fn exactly_these_are_right() {
    let capability = any_capability();
    let is_good = capability.what != SemanticType(0)
        && match &capability.kind {
            Kind::Property(property) => {
                let report = &property.followed;
                property.values.get(0).is_some()
                    && are_good(&property.values)
                    && (property.is_readable || (property.written.is_some() && report.is_none()))
                    && report
                        .as_ref()
                        .is_none_or(|report| is_good_report(report, &property.values, false))
            }
            Kind::Action(action) => {
                are_good(&action.arguments) && are_good(&action.results) && action.about != Some(0)
            }
            Kind::Event(event) => {
                are_good(&event.values) && is_good_report(&event.report, &event.values, true)
            }
        };
    assert_eq!(capability.is_right(), is_good);
    kani::cover!(is_good && matches!(capability.kind, Kind::Property(_)));
    kani::cover!(is_good && matches!(capability.kind, Kind::Event(_)));
}

/// A command needs something that takes it, and then has a tier.
#[kani::proof]
#[kani::unwind(6)]
fn a_command_needs_a_place() {
    let capability = any_capability();
    let is_write = kani::any();
    match capability.wanted_by_command(is_write) {
        Ok(wanted) => {
            assert!(capability.tier().is_some());
            match &capability.kind {
                Kind::Property(property) => {
                    assert!(is_write && property.written.is_some() && *wanted == property.values)
                }
                Kind::Action(action) => assert!(!is_write && *wanted == action.arguments),
                Kind::Event(_) => panic!("nobody can command an event"),
            }
            kani::cover!(is_write);
            kani::cover!(!is_write);
        }
        Err(refusal) => assert_eq!(refusal, Refusal::Method),
    }
}

#[kani::proof]
fn a_tier() {
    let number = kani::any();
    match Tier::from_number(number) {
        Some(tier) => {
            assert!((1..=3).contains(&number) && i64::from(tier.number()) == number);
            assert_eq!(tier.needs_proof(), number > 1);
            kani::cover!(number == 3);
        }
        None => assert!(number < 1 || number > 3),
    }
}
