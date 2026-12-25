// SPDX-License-Identifier: MIT OR Apache-2.0

//! The proof of the rules, for Kani: no number is used twice, and no request is
//! carried out twice or late. It holds for every number and every order of
//! events, restarts and losses of power included.
//!
//! `every_order.rs` tries all orders of events, but only with a handful of
//! numbers. This is the other way round. [`World::holds`] says what is true at any
//! time. Each proof starts from any world of which that is true, lets one thing
//! happen, and shows that the promises are kept and that it is still true. It is
//! true at the first start. So it is true after any number of events.
//!
//! This file has the world, and the events of storing. Those of starting, sending
//! and receiving are in `context/proofs.rs`.
//!
//! Encryption is taken for granted: what arrives was protected by the other node
//! at some time, or it does not open. The other node is honest and keeps the same
//! rules. The attacker keeps every message and delivers any of them, at any time
//! and as often as wanted.

use super::*;

/// For how many messages a key may be used at most. Those of Nona are used for
/// fewer. No start has a higher number, so that no short Echo value has more
/// bytes than [`SHORT`].
const MESSAGES: u64 = 0xff_ffff;
pub(crate) const SHORT: usize = 3;

/// What a number may be in RFC 8613.
pub(crate) const NUMBERS: u64 = 1 << 40;

/// One of the two nodes, as somebody knows it who sees everything.
#[derive(Clone, Copy, kani::Arbitrary)]
pub(crate) struct Node {
    /// The stored number with which it started last.
    pub(crate) start: u64,
    /// All numbers that it has ever used are lower.
    pub(crate) unused: u64,
    /// The same of the other node, at the time of that start.
    born: u64,
    /// It has sent a challenge since then.
    challenged: bool,
}

/// What an Echo option contains.
#[derive(Clone, Copy, PartialEq, Eq, kani::Arbitrary)]
pub(crate) enum Echo {
    /// None, or one that belongs to an application.
    Other,
    /// The shortest form of a number other than 0.
    Short(u64),
}

/// A message that one node has protected for the other.
#[derive(Clone, Copy, kani::Arbitrary)]
pub(crate) enum Sent {
    Request {
        number: u64,
        echo: Echo,
    },
    /// The number can be missing.
    Answer {
        to: u64,
        number: Option<u64>,
        echo: Echo,
    },
}

impl Echo {
    pub(crate) fn read(value: Option<&[u8]>) -> Self {
        match value {
            None | Some([] | [0, ..]) => Echo::Other,
            Some(value) if value.len() >= MIN_ECHO_SIZE => Echo::Other,
            Some(value) => {
                let step = |number, &byte| number << 8 | u64::from(byte);
                Echo::Short(value.iter().fold(0, step))
            }
        }
    }
}

impl Node {
    /// It sends no short value but the numbers of its starts, and that of the
    /// last start only in a challenge.
    fn can_have_sent(&self, echo: Echo) -> bool {
        match echo {
            Echo::Other => true,
            Echo::Short(value) => value < self.start || (value == self.start && self.challenged),
        }
    }

    /// Whether this node can have protected the message for the `other` one.
    fn can_have_protected(&self, message: Sent, other: &Node) -> bool {
        match message {
            // It brings a value back. If that is the last one, the request is new.
            Sent::Request { number, echo } => {
                number < self.unused
                    && other.can_have_sent(echo)
                    && (echo != Echo::Short(other.start) || number >= other.born)
            }
            // If the request is new, so is the answer.
            Sent::Answer { to, number, echo } => {
                to < other.unused
                    && self.can_have_sent(echo)
                    && number.is_none_or(|number| {
                        number < self.unused && (to < other.start || number >= other.born)
                    })
            }
        }
    }

    /// Whether one event can turn this node into `next`. This is all that the
    /// `other` one relies on.
    fn can_become(&self, next: &Node, other: &Node) -> bool {
        let goes_on = next.start == self.start
            && next.born == self.born
            && next.unused >= self.unused
            && next.challenged >= self.challenged;
        let starts_again = next.start >= self.start
            && next.start >= self.unused
            && (next.start > self.start || !self.challenged)
            && next.born == other.unused
            && next.unused == self.unused
            && !next.challenged;
        goes_on || starts_again
    }
}

/// Everything there is around the state that is watched.
pub(crate) struct World {
    pub(crate) limits: Limits,
    /// What the watched node finds after a restart.
    pub(crate) storage: u64,
    /// All requests that it has ever carried out have lower numbers.
    pub(crate) done: u64,
    pub(crate) me: Node,
    pub(crate) other: Node,
    /// What `me` was before the event.
    before: Node,
    /// One message in each direction, any one of all that exist.
    from_me: Sent,
    from_other: Sent,
}

fn any_limits() -> Limits {
    let limits = Limits {
        messages: kani::any(),
        failures: kani::any(),
        size: kani::any(),
    };
    kani::assume(limits.messages <= MESSAGES);
    limits
}

impl World {
    /// The world before the first start under a key. The other node may have
    /// started already.
    pub(crate) fn new() -> Self {
        let other: Node = kani::any();
        kani::assume(other.unused <= NUMBERS && other.born == 0);
        let me = Node {
            start: 0,
            unused: 0,
            born: other.unused,
            challenged: false,
        };
        let (from_me, from_other) = kani::any();
        kani::assume(me.can_have_protected(from_me, &other));
        kani::assume(other.can_have_protected(from_other, &me));
        World {
            limits: any_limits(),
            storage: 0,
            done: 0,
            me,
            other,
            before: me,
            from_me,
            from_other,
        }
    }

    /// Any world and any state that fit together.
    pub(crate) fn any() -> (Self, State) {
        let limits = any_limits();
        let me = kani::any();
        let world = World {
            limits,
            storage: kani::any(),
            done: kani::any(),
            me,
            other: kani::any(),
            before: me,
            from_me: kani::any(),
            from_other: kani::any(),
        };
        let echo: [u8; SHORT] = kani::any();
        let echo = kani::slice::any_slice_of_array(&echo);
        let state = State {
            limits,
            start: kani::any(),
            stored: kani::any(),
            reserved: kani::any(),
            next: kani::any(),
            lowest: kani::any(),
            fresh_from: kani::any(),
            echo: Few::join(&[echo]).unwrap(),
            failures: kani::any(),
        };
        kani::assume(world.holds(&state));
        (world, state)
    }

    /// What is true at any moment. If the power fails, this is what is left.
    fn survives(&self) -> bool {
        let World {
            me, other, storage, ..
        } = self;
        me.unused <= *storage
            && me.start <= *storage
            && (me.start < *storage || !me.challenged)
            && *storage <= self.limits.messages
            && other.born <= me.unused
            && me.born <= other.unused
            && other.unused <= NUMBERS
            && self.done <= other.unused
            // Nothing was ever carried out before a number was stored.
            && (self.done == 0 || *storage > 0)
            && me.can_have_protected(self.from_me, other)
            && other.can_have_protected(self.from_other, me)
    }

    /// What is true between two events.
    fn holds(&self, state: &State) -> bool {
        let me = &self.me;
        let sending = state.start == me.start
            && me.start <= state.next
            && me.unused <= state.next
            && state.next <= state.stored
            && state.stored <= self.storage
            && self.storage <= state.reserved
            && state.reserved <= self.limits.messages
            && (me.start < state.stored || !me.challenged);
        // What was carried out before the start has a lower number than all that was sent
        // since, and what was carried out since then has raised the lowest one.
        let receiving = if me.start == 0 {
            self.done <= state.lowest && state.fresh_from == Some(0)
        } else {
            self.done <= state.lowest.max(me.born)
                && state.fresh_from.is_none_or(|from| me.born <= from)
        };
        let echo = Numbers::of(state).echo;
        self.survives() && sending && receiving && self.other.can_have_sent(echo)
    }

    /// One event is over.
    pub(crate) fn go_on(&self, state: &State) {
        assert!(
            self.before.can_become(&self.me, &self.other),
            "the other node cannot rely on this one"
        );
        assert!(self.holds(state), "something is not true any more");
    }

    /// The watched node has started again. The power may have failed at any
    /// moment before.
    pub(crate) fn restarted(&mut self) {
        self.me = Node {
            start: self.storage,
            unused: self.me.unused,
            born: self.other.unused,
            challenged: false,
        };
    }

    /// The watched node has protected a message.
    pub(crate) fn sent(&mut self, message: Sent) {
        let (Sent::Request { number, .. }
        | Sent::Answer {
            number: Some(number),
            ..
        }) = message
        else {
            panic!("a message has no number");
        };
        assert!(number >= self.me.unused, "a number is used twice");
        assert!(
            number < self.storage,
            "a number is used before it is stored"
        );
        assert!(number < self.limits.messages, "the key is worn out");
        self.me.unused = number + 1;
        if let Sent::Answer { echo, .. } = message {
            self.me.challenged |= echo == Echo::Short(self.me.start);
        }
        assert!(
            self.me.can_have_protected(message, &self.other),
            "the other node cannot rely on this message"
        );
        assert!(self.survives(), "the power must not fail now");
    }

    /// The watched node has opened a message. So the other one has protected it.
    pub(crate) fn opened(&self, message: Sent) {
        kani::assume(self.other.can_have_protected(message, &self.me));
    }

    /// The watched node acts upon a request.
    pub(crate) fn carried_out(&mut self, number: u64) {
        assert!(number >= self.done, "it has been carried out before");
        assert!(
            self.me.start == 0 || number >= self.me.born,
            "it is from before the start"
        );
        self.done = number + 1;
    }
}

/// What a state consists of, to compare it with a later one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Numbers {
    pub(crate) start: u64,
    pub(crate) stored: u64,
    pub(crate) reserved: u64,
    pub(crate) next: u64,
    pub(crate) lowest: u64,
    /// `None` counts as the largest.
    pub(crate) fresh_from: u64,
    pub(crate) echo: Echo,
    pub(crate) failures: u32,
}

impl Numbers {
    pub(crate) fn of(state: &State) -> Self {
        Numbers {
            start: state.start,
            stored: state.stored,
            reserved: state.reserved,
            next: state.next,
            lowest: state.lowest,
            fresh_from: state.fresh_from.unwrap_or(u64::MAX),
            echo: Echo::read(Some(state.echo.as_slice())),
            failures: state.failures,
        }
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn a_number_is_reserved() {
    let (world, mut state) = World::any();
    let before = Numbers::of(&state);
    if let Ok(number) = state.reserve(kani::any()) {
        assert!(number >= before.reserved, "the numbers must not go down");
        assert!(number > before.next && number <= world.limits.messages);
        assert_eq!(number, state.reserved);
        kani::cover!(true, "it can be reserved");
    }
    world.go_on(&state);
}

/// Whoever asks for some numbers is told whether they can be used.
#[kani::proof]
#[kani::unwind(4)]
fn numbers_are_asked_for() {
    let (world, state) = World::any();
    let count = kani::any();
    let fit_below = |end: u64| count <= end - state.next;
    match state.has(count) {
        Ok(()) => {
            assert!(fit_below(world.storage), "a number is not stored");
            kani::cover!(count == 2);
        }
        Err(Refusal::StoreFirst) => {
            assert!(!fit_below(state.stored) && fit_below(world.limits.messages));
            kani::cover!();
        }
        Err(Refusal::WornOut) => {
            assert!(!fit_below(world.limits.messages));
            kani::cover!();
        }
        Err(refusal) => panic!("{refusal:?} has nothing to do with it"),
    }
}

/// A key that is worn out is one for which another number, or another message that is not
/// authentic, is refused for good. Before that it is half worn.
#[kani::proof]
#[kani::unwind(4)]
fn how_worn_a_key_is() {
    let (world, state) = World::any();
    let has_none_left = state.next >= world.limits.messages;
    assert_eq!(state.has(1) == Err(Refusal::WornOut), has_none_left);
    let is_refused = has_none_left || state.can_open().is_err();
    assert_eq!(state.is_worn_out(), is_refused);
    assert!(state.is_half_worn() || !is_refused);
    kani::cover!(is_refused && !has_none_left);
    kani::cover!(state.is_half_worn() && !is_refused);
}

/// It can also be lost: then this never happens.
#[kani::proof]
#[kani::unwind(4)]
fn a_write_arrives() {
    let (mut world, state) = World::any();
    let before = world.storage;
    world.storage = kani::any();
    kani::assume(before <= world.storage && world.storage <= state.reserved);
    world.go_on(&state);
    kani::cover!(world.storage > before, "it changes something");
}

/// The caller says so, maybe late.
#[kani::proof]
#[kani::unwind(4)]
fn a_number_is_stored() {
    let (world, mut state) = World::any();
    let number = kani::any();
    kani::assume(number <= world.storage);
    state.stored(number);
    assert!(state.stored >= number);
    world.go_on(&state);
    kani::cover!(state.next().is_ok(), "it can be used");
}

/// That the other node does nothing else is this proof with changed roles.
#[kani::proof]
#[kani::unwind(4)]
fn the_other_node_goes_on() {
    let (mut world, state) = World::any();
    let next: Node = kani::any();
    kani::assume(world.other.can_become(&next, &world.me) && next.unused <= NUMBERS);
    world.other = next;
    world.go_on(&state);
    kani::cover!(next.start > 0, "it has been started again");
}
