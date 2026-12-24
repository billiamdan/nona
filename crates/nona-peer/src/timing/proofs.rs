// SPDX-License-Identifier: MIT OR Apache-2.0

//! Proofs for Kani: a message goes out at most five times, and the times are those of
//! `spec/02-session.md`, section 2.4, whenever the caller looks. They hold for every
//! time and every random number.
//!
//! [`holds`] says what is true of a [`Repetition`] at any time. [`one_step`] starts from
//! any for which that is true. So it is true after any number of steps.

use super::*;

const SECOND: u64 = 1_000;
const PLACES: usize = 4;
pub(crate) type Places = [Option<u8>; PLACES];

pub(crate) fn any_moment() -> Moment {
    Moment {
        now: kani::any(),
        random: kani::any(),
    }
}

/// For the proofs in `peer/proofs.rs`.
impl Repetition {
    pub(crate) fn any() -> Self {
        let repetition = Repetition {
            sent: kani::any(),
            begun: kani::any(),
            wait: kani::any(),
            due: kani::any(),
            next: kani::any(),
        };
        kani::assume(holds(&repetition));
        repetition
    }

    /// Where it goes after its first place, if that is still to be done: which place in the
    /// list, and what it is. One that stands before that already does not count.
    fn other_place(&self, places: &Places) -> Option<(usize, u8)> {
        let is_left = |at: usize| self.next > 0 && self.next <= at;
        let is_new = |at: usize| !places[..at].contains(&places[at]);
        let at = (1..places.len()).find(|&at| is_left(at) && places[at].is_some() && is_new(at))?;
        Some((at, places[at]?))
    }

    /// What [`Repetition::step`] says. [`one_step`] proves that this is right.
    pub(crate) fn expected(&self, now: u64, places: Places) -> Step<u8> {
        match self.other_place(&places) {
            Some((_, place)) => Step::Send(place),
            None if self.is_over(now) => Step::GiveUp,
            None if !self.is_due(now) => Step::Wait(self.due),
            None => places[0].map_or(Step::GiveUp, Step::Send),
        }
    }

    /// There is no place left to which it has to go.
    pub(crate) fn settled(self) -> Self {
        Repetition { next: 0, ..self }
    }

    pub(crate) fn is_due(&self, now: u64) -> bool {
        self.sent == 0 || now >= self.due
    }

    /// Whether nobody waits for it any longer. [`one_step`] proves that this is right.
    pub(crate) fn is_over(&self, now: u64) -> bool {
        let is_late = now.saturating_sub(self.begun) > 45 * SECOND;
        self.sent > 0 && now >= self.due && (self.sent == 5 || is_late)
    }

    pub(crate) fn due(&self) -> u64 {
        self.due
    }

    pub(crate) fn sent(&self) -> u8 {
        self.sent
    }
}

impl Replies {
    pub(crate) fn any() -> Self {
        let replies = Replies {
            arrived_at: kani::any(),
            since: kani::any(),
            count: kani::any(),
        };
        kani::assume(replies.count <= 4);
        replies
    }

    /// Whether another copy may have a reply. [`four_in_one_second`] proves that this is
    /// right.
    pub(crate) fn is_one_allowed(&self, now: u64) -> bool {
        let is_in_time = now < self.arrived_at.saturating_add(60 * SECOND);
        let is_new_second = now >= self.since.saturating_add(SECOND);
        is_in_time && (is_new_second || self.count < 4)
    }
}

/// The last wait has the length that belongs to the number of times. And only what is
/// repeated goes to other places than the first one.
pub(crate) fn holds(repetition: &Repetition) -> bool {
    let is_in_place = repetition.next <= PLACES && (repetition.next == 0 || repetition.sent > 1);
    is_in_place
        && match repetition.sent {
            0 => true,
            sent @ 1..=5 => {
                let first = repetition.wait >> (sent - 1);
                (2 * SECOND..=3 * SECOND).contains(&first)
                    && repetition.wait == first << (sent - 1)
                    && repetition.begun <= repetition.due
            }
            _ => false,
        }
}

#[kani::proof]
#[kani::unwind(6)]
fn one_step() {
    let before = Repetition {
        sent: kani::any(),
        begun: kani::any(),
        wait: kani::any(),
        due: kani::any(),
        next: kani::any(),
    };
    kani::assume(holds(&before));
    let (moment, places): (_, Places) = (any_moment(), kani::any());
    // Time does not go back.
    kani::assume(before.sent == 0 || moment.now >= before.begun);
    let now = moment.now;
    let mut after = before;
    let step = after.step(moment, places);
    assert!(holds(&after));
    assert_eq!(step, before.expected(now, places));
    if let Some((at, _)) = before.other_place(&places) {
        // It is the same time for all places.
        assert!(
            after
                == Repetition {
                    next: at + 1,
                    ..before
                }
        );
        kani::cover!(at == 3);
        return;
    }
    let before = before.settled();
    match step {
        Step::Wait(until) => {
            assert!(before.sent > 0 && until == before.due && until > now);
            assert!(after == before);
            kani::cover!();
        }
        Step::GiveUp if before.is_over(now) => {
            assert!(before.sent == 5 || now - before.begun > 45 * SECOND);
            assert!(after == before);
            kani::cover!(before.sent == 1);
        }
        // It goes out, or would if there was an address.
        _ => {
            assert!(after.sent == before.sent + 1 && after.sent <= 5);
            assert_eq!(after.due, now.saturating_add(after.wait));
            if before.sent > 0 {
                assert!(now >= before.due && now - before.begun <= 45 * SECOND);
                assert!(after.wait == 2 * before.wait && after.begun == before.begun);
                assert!(after.next == 1, "the other places are next");
                kani::cover!(after.sent == 5);
            } else {
                assert!(after.begun == now && after.next == 0);
                kani::cover!(after.wait == 3 * SECOND);
            }
        }
    }
}

#[kani::proof]
fn a_new_message() {
    assert!(holds(&Repetition::NEW) && !Repetition::NEW.has_begun());
}

/// Copies of a request get four replies in the second that begins with the first of them,
/// and none once a minute is over.
#[kani::proof]
fn four_in_one_second() {
    let before = Replies::any();
    let now = kani::any();
    let mut after = before;
    let gets_one = after.one_more(now);
    assert_eq!(gets_one, before.is_one_allowed(now));
    assert!(after.arrived_at == before.arrived_at && after.count <= 4);
    if !gets_one {
        assert!(after == before);
        kani::cover!(before.count == 4);
    } else if before.count == 0 || now >= before.since.saturating_add(SECOND) {
        assert!(after.since == now && after.count == 1);
        kani::cover!(before.count == 4);
    } else {
        assert!(after.since == before.since && after.count == before.count + 1);
        kani::cover!(after.count == 4);
    }
    assert!(Replies::new(now).count == 0 && Replies::new(now).arrived_at == now);
}

/// A state holds for as long as it says, and then for another 5 to 15 seconds.
#[kani::proof]
#[kani::unwind(6)]
fn silence() {
    let moment = any_moment();
    let bytes: [u8; 5] = kani::any();
    let age = kani::slice::any_slice_of_array(&bytes);
    let age = if kani::any() { Some(age) } else { None };
    let seconds = match age {
        Some([]) => 0,
        Some(&[a]) => u64::from(a),
        Some(&[a, b]) => u64::from(u16::from_be_bytes([a, b])),
        Some(&[a, b, c]) => u64::from(u32::from_be_bytes([0, a, b, c])),
        Some(&[a, b, c, d]) => u64::from(u32::from_be_bytes([a, b, c, d])),
        _ => 60,
    };
    // Time does not run out.
    kani::assume(moment.now < u64::MAX / 2);
    let grace = moment.silence(age) - moment.now - seconds * SECOND;
    assert!((5 * SECOND..=15 * SECOND).contains(&grace));
    kani::cover!(seconds > 0xff_ffff && grace == 15 * SECOND);
}
