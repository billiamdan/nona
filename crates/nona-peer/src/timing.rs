// SPDX-License-Identifier: MIT OR Apache-2.0

//! Everything that has to do with time (`spec/02-session.md`, sections 2.4 to
//! 2.7). All times are in milliseconds.

#[cfg(kani)]
pub(crate) mod proofs;

/// The first wait for an acknowledgement has this length, and up to
/// [`FIRST_WAIT_SPREAD`] more.
const FIRST_WAIT: u64 = 2_000;
const FIRST_WAIT_SPREAD: u64 = 1_000;
/// How often a message goes out at most.
const MOST_TIMES: u8 = 5;
/// How long after the first time it may still go out.
const LONGEST_SPAN: u64 = 45_000;

/// How long an application may think before the acknowledgement goes out alone.
pub(crate) const TIME_TO_ANSWER: u64 = 1_000;
/// How long to wait for an answer after an empty acknowledgement.
pub const PATIENCE: u64 = 30_000;
/// The least time between two challenges.
pub(crate) const BETWEEN_CHALLENGES: u64 = 10_000;

/// How long copies of a request get a reply, and how many of them in one second. An
/// honest sender leaves at least two between any two copies.
const TIME_FOR_COPIES: u64 = 60_000;
const ONE_SECOND: u64 = 1_000;
const MOST_IN_ONE_SECOND: u8 = 4;

/// For how many seconds a state holds if it does not say so.
const USUAL_AGE: u64 = 60;
/// How long after that a follow is over, and up to [`GRACE_SPREAD`] more.
const GRACE: u64 = 5_000;
const GRACE_SPREAD: u64 = 10_000;

/// When something happens, and a random number in case it is needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Moment {
    /// Milliseconds since any fixed time. It must never go back while the node
    /// runs.
    pub now: u64,
    /// Another one every time. It spreads out what several nodes do, and protects
    /// nothing, so it need not be a secret.
    pub random: u32,
}

impl Moment {
    /// A random number of milliseconds, `most` at the most.
    fn some(self, most: u64) -> u64 {
        u64::from(self.random)
            .checked_rem(most.saturating_add(1))
            .unwrap_or(0)
    }

    /// When a follow is over if no more news comes after this. `age` is the value of
    /// the Max-Age option.
    pub(crate) fn silence(self, age: Option<&[u8]>) -> u64 {
        let seconds = match age {
            Some(age) if age.len() <= 4 => age
                .iter()
                .fold(0, |seconds, &byte| seconds << 8 | u64::from(byte)),
            _ => USUAL_AGE,
        };
        self.now
            .saturating_add(seconds.saturating_mul(1_000))
            .saturating_add(GRACE)
            .saturating_add(self.some(GRACE_SPREAD))
    }
}

/// The replies that the copies of one request have got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Replies {
    /// When the request arrived for the first time.
    arrived_at: u64,
    /// When the present second began: with its first reply.
    since: u64,
    /// How many there have been in it.
    count: u8,
}

impl Replies {
    pub(crate) fn new(arrived_at: u64) -> Self {
        Replies {
            arrived_at,
            since: arrived_at,
            count: 0,
        }
    }

    /// With its times counted from `now`.
    #[cfg(test)]
    pub(crate) fn show(&self, now: u64) -> (u64, Option<(u64, u8)>) {
        let left = |time: u64, more: u64| time.saturating_add(more).saturating_sub(now);
        let second = (left(self.since, ONE_SECOND), self.count);
        let is_second_over = second.0 == 0 || second.1 == 0;
        let all = left(self.arrived_at, TIME_FOR_COPIES);
        (all, (!is_second_over).then_some(second))
    }

    /// Whether another copy may get a reply now. If so, it counts.
    pub(crate) fn one_more(&mut self, now: u64) -> bool {
        if now >= self.arrived_at.saturating_add(TIME_FOR_COPIES) {
            return false;
        }
        if self.count == 0 || now >= self.since.saturating_add(ONE_SECOND) {
            self.since = now;
            self.count = 0;
        }
        if self.count >= MOST_IN_ONE_SECOND {
            return false;
        }
        self.count = self.count.saturating_add(1);
        true
    }
}

/// How far the sending of a confirmable message has got (section 2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Repetition {
    /// How often it has gone out.
    sent: u8,
    /// When it went out first.
    begun: u64,
    /// The length of the present wait.
    wait: u64,
    /// When that ends.
    due: u64,
    /// Where it has to go to as well, at the same time: the place in the list. 0 is nowhere.
    next: usize,
}

/// What a confirmable message needs now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step<A> {
    /// To go out to this address, maybe not for the first time.
    Send(A),
    /// Nothing before this time.
    Wait(u64),
    /// Nobody has acknowledged it, and nobody will.
    GiveUp,
}

impl Repetition {
    /// It has not gone out yet.
    pub const NEW: Repetition = Repetition {
        sent: 0,
        begun: 0,
        wait: 0,
        due: 0,
        next: 0,
    };

    /// Whether it has gone out at least once, so that somebody can have
    /// acknowledged it.
    pub fn has_begun(&self) -> bool {
        self.sent > 0
    }

    /// Whether it has gone out once more, and with that to all other addresses. A node that
    /// sleeps for too long gives up before.
    pub fn has_repeated(&self) -> bool {
        self.sent > 1
    }

    /// With its times counted from `now`.
    #[cfg(test)]
    pub(crate) fn show(&self, now: u64) -> Option<(u8, u64, u64, u64)> {
        let since = now.saturating_sub(self.begun);
        self.has_begun()
            .then_some((self.sent, since, self.wait, self.due.saturating_sub(now)))
    }

    /// Finds out what is needed, and counts it as done. The message goes to the first of
    /// these places, and when it is repeated, to all others as well, one after the other. If
    /// there is no first one, it can only wait.
    pub fn step<A: Copy + PartialEq, const N: usize>(
        &mut self,
        moment: Moment,
        places: [Option<A>; N],
    ) -> Step<A> {
        let Moment { now, .. } = moment;
        let next = core::mem::take(&mut self.next);
        if next > 0 {
            let is_new = |&(at, place): &(usize, &Option<A>)| {
                place.is_some() && !places.iter().take(at).any(|before| before == place)
            };
            let mut others = places.iter().enumerate().skip(next);
            if let Some((at, Some(place))) = others.find(is_new) {
                self.next = at.saturating_add(1);
                return Step::Send(*place);
            }
        }
        if self.sent == 0 {
            self.begun = now;
            self.wait = FIRST_WAIT.saturating_add(moment.some(FIRST_WAIT_SPREAD));
        } else if now < self.due {
            return Step::Wait(self.due);
        } else if self.sent < MOST_TIMES && now.saturating_sub(self.begun) <= LONGEST_SPAN {
            self.wait = self.wait.saturating_mul(2);
            self.next = 1;
        } else {
            return Step::GiveUp;
        }
        self.sent = self.sent.saturating_add(1);
        self.due = now.saturating_add(self.wait);
        let first = places.first().copied().flatten();
        first.map_or(Step::GiveUp, Step::Send)
    }
}
