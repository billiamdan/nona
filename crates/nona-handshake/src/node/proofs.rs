// SPDX-License-Identifier: MIT OR Apache-2.0

//! Proofs for Kani: whatever happens, and in any order, there is a minute at least between the
//! beginnings of two handshakes (`spec/02-session.md`, section 3.9), and every address at which
//! the Head may be has its turn (section 3.7).
//!
//! Those about the pace work by induction. [`holds`] says what is true of a [`Pace`] at any time.
//! Each proof starts from anything for which it is true, lets one thing happen, and shows that it
//! still is. That [`Node::poll`] lets a handshake begin only at `next_at` or later is not proved
//! here. For the C side it is, and the tests compare the two sides.

use super::*;

fn holds(pace: &Pace) -> bool {
    let after = |time: u64| pace.began_at.saturating_add(time);
    // Otherwise there was no handshake.
    let has_begun = pace.soonest > 0;
    (!has_begun || (after(60_000) <= pace.soonest && pace.soonest <= after(90_000)))
        && (has_begun || pace.began_at == 0)
        && pace.next_at >= pace.soonest
        && (0..=6).any(|doubled| pace.pause == 60_000 << doubled)
}

fn any_pace() -> Pace {
    let pace = Pace {
        began_at: kani::any(),
        soonest: kani::any(),
        pause: kani::any(),
        next_at: kani::any(),
    };
    kani::assume(holds(&pace));
    pace
}

#[kani::proof]
#[kani::unwind(8)]
fn a_handshake_begins() {
    let mut pace = any_pace();
    let moment = Moment {
        now: kani::any(),
        random: kani::any(),
    };
    pace.begin(moment);
    assert!(holds(&pace) && pace.soonest > 0);
    assert!(pace.began_at == moment.now && pace.next_at == pace.soonest);
    // Up to half of the minute comes on top.
    kani::cover!(pace.next_at.checked_sub(90_000) == Some(moment.now));
}

#[kani::proof]
#[kani::unwind(8)]
fn a_handshake_fails() {
    let mut pace = any_pace();
    let (before, soonest) = (pace.pause, pace.soonest);
    pace.fail(kani::any());
    assert!(holds(&pace) && pace.soonest == soonest);
    assert_eq!(pace.pause, (2 * before).min(64 * 60_000));
    assert!(pace.next_at >= pace.began_at.saturating_add(pace.pause));
    assert!(pace.next_at <= pace.began_at.saturating_add(pace.pause / 2 * 3));
    kani::cover!(pace.pause == 64 * 60_000 && pace.next_at - pace.pause > pace.began_at);
}

/// A call says that the Head is there. That does not make the waits after it any shorter, and it
/// takes nothing away from the shortest one.
#[kani::proof]
#[kani::unwind(8)]
fn a_call_counts() {
    let mut pace = any_pace();
    let (before, pause, soonest) = (pace.next_at, pace.pause, pace.soonest);
    let more = kani::any();
    pace.shorten(more);
    assert!(holds(&pace) && pace.pause == pause && pace.soonest == soonest);
    assert_eq!(pace.next_at, before.min(soonest.saturating_add(more)));
    kani::cover!(pace.next_at < before && more > 0);
}

/// The node begins to look for its Head. Whatever has gone wrong before counts no more, except that
/// there is a shortest wait.
#[kani::proof]
#[kani::unwind(8)]
fn a_search_begins() {
    let mut pace = any_pace();
    let soonest = pace.soonest;
    pace.start_over();
    assert!(holds(&pace) && pace.pause == 60_000);
    assert!(pace.next_at == soonest && pace.soonest == soonest);
    kani::cover!(pace.soonest > 0);
}

/// Every address has one place, the first of those in which it stands.
#[kani::proof]
#[kani::unwind(8)]
fn no_address_has_two_places() {
    let all: Places<u8> = kani::any();
    let places = without_copies(all);
    let (one, other) = (kani::any::<usize>(), kani::any::<usize>());
    kani::assume(one < PLACES && other < one);
    assert!(places[one].is_none() || (places[one] == all[one] && all[other] != all[one]));
    assert!(all[one].is_none() || places.contains(&all[one]));
    kani::cover!(all[one].is_some() && places[one].is_none());
}

/// Addresses of which as many are different as there are places, and one more.
fn any_address() -> u8 {
    let address = kani::any();
    kani::assume(usize::from(address) <= PLACES);
    address
}

fn any_places() -> Places<u8> {
    without_copies(core::array::from_fn(|_| {
        kani::any::<bool>().then(any_address)
    }))
}

/// Somebody has answered, and nothing has come of it. From then on every address has its turn and
/// none has two, and the one from which the answer came is the last. One address alone has none.
#[kani::proof]
#[kani::unwind(8)]
fn every_address_has_its_turn() {
    let places = any_places();
    let from = any_address();
    let mut had = [false; PLACES];
    let mut last = None;
    let mut next = Turn::All.next(&places, Some(&from));
    for _ in 0..PLACES {
        let Some(mut turn) = next else {
            break;
        };
        let first = turn.first(&places);
        let Turn::Of { place, .. } = turn else {
            panic!("it is not for all");
        };
        assert!(first.is_some() && first == places[place] && !had[place]);
        had[place] = true;
        last = first;
        // Whether somebody answers now does not matter.
        next = turn.next(&places, kani::any::<Option<u8>>().as_ref());
    }
    assert!(next.is_none());
    if places.iter().flatten().count() < 2 {
        assert!(last.is_none());
        return;
    }
    assert!(had == places.map(|place| place.is_some()));
    assert!(last == Some(from) || !places.contains(&Some(from)));
    kani::cover!(had == [true; PLACES]);
    kani::cover!(last.is_some() && last != Some(from));
}

/// Meanwhile the addresses can come and go. There is still one to begin with, if there is any.
#[kani::proof]
#[kani::unwind(8)]
fn there_is_a_place_to_begin_with() {
    let places = any_places();
    let (place, last) = (kani::any(), kani::any());
    kani::assume(place < PLACES && last < PLACES);
    let before = match kani::any() {
        true => Turn::All,
        false => Turn::Of { place, last },
    };
    let mut turn = before;
    let first = turn.first(&places);
    let any = places.into_iter().flatten().next();
    assert_eq!(first.is_some(), any.is_some());
    match turn {
        Turn::All => assert_eq!(first, any),
        Turn::Of { place, .. } => assert_eq!(first, places[place]),
    }
    // Whoever has its turn keeps it as long as it is there.
    assert!(turn == before || (before != Turn::All && places[place].is_none()));
    kani::cover!(turn != before && turn != Turn::All);
    kani::cover!(turn != before && turn == Turn::All && any.is_some());
}

/// A question that nobody could ask comes again, after one second at first and after 64 at the
/// most.
#[kani::proof]
#[kani::unwind(8)]
fn a_question_comes_again() {
    let mut question = Question {
        at: kani::any(),
        gap: kani::any(),
    };
    let is_gap = |gap: u64| (0..=6).any(|doubled| gap == 1_000 << doubled);
    kani::assume(is_gap(question.gap));
    let (at, gap) = (question.at, question.gap);
    let now = kani::any();
    let is_due = question.is_due(now);
    assert!(is_due == (now >= at) && is_gap(question.gap));
    match is_due {
        true => {
            assert!(question.at == now.saturating_add(gap) && question.gap == (2 * gap).min(64_000))
        }
        false => assert!(question.at == at && question.gap == gap),
    }
    kani::cover!(is_due && gap == 64_000);
    kani::cover!(!is_due);
}
