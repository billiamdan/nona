// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tries every order of events for the numbers of a context, within small
//! bounds: sending, storing, delivering and restarting.
//!
//! One node is watched. The other one is honest, and everything between them
//! belongs to an attacker, who keeps every message and can deliver any of them
//! at any time and as often as wanted. Encryption is taken for granted: an
//! attacker cannot make up messages here, only repeat them.

extern crate std;

use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::vec::Vec;

use nona_crypto::Limits;

use crate::Refusal;
use crate::state::State;

/// How many numbers the watched node has under its key.
const NUMBERS: u64 = 5;
/// How many messages the other node sends.
const MESSAGES: usize = 3;
/// How often the watched node starts.
const STARTS: u8 = 3;

/// A message from the other node. Its number is its place in the list.
#[derive(Clone, Hash)]
enum Sent {
    /// It was sent during this start of the watched node, and it may contain
    /// the value of a challenge.
    Request {
        during: u8,
        echo: Option<u64>,
        accepted: bool,
    },
    /// The answer to a request of the watched node with this number.
    Response { to: u64 },
}

#[derive(Clone, Hash)]
struct World {
    state: State,
    /// What the watched node finds after a restart.
    storage: u64,
    /// The numbers on their way there, in the order in which they came out, and
    /// whether each has arrived. There are two at most.
    storing: Vec<(u64, bool)>,
    /// Counts the starts.
    start: u8,
    /// The number with which it started last.
    began_with: u64,
    /// All numbers that the watched node has used are below this one.
    unused: u64,
    /// The numbers of its requests, one bit each. Each can be answered at any
    /// time, even if the node has been restarted since.
    asked: u64,
    /// The values of all challenges so far, one bit each.
    challenges: u64,
    messages: Vec<Sent>,
}

impl World {
    fn new() -> Self {
        World {
            state: start(0),
            storage: 0,
            storing: Vec::new(),
            start: 1,
            began_with: 0,
            unused: 0,
            asked: 0,
            challenges: 0,
            messages: Vec::new(),
        }
    }

    /// The watched node protects a message.
    fn send(&mut self) -> Option<u64> {
        let number = self.state.next().ok()?;
        self.state.use_next();
        assert!(number >= self.unused, "a number was used twice");
        assert!(
            number < self.storage,
            "a number was used before it was stored"
        );
        self.unused = number + 1;
        Some(number)
    }

    /// Everything that can happen next.
    fn next(&self) -> Vec<World> {
        let mut next = Vec::new();
        let mut add = |change: &dyn Fn(&mut World) -> Option<()>| {
            let mut world = self.clone();
            if change(&mut world).is_some() {
                next.push(world);
            }
        };

        // The watched node stores a number, step by step, and maybe a second one
        // at the same time.
        if self.storing.len() < 2 {
            for count in [1, 2] {
                add(&|world| {
                    let number = world.state.reserve(count).ok()?;
                    world.storing.push((number, false));
                    Some(())
                });
            }
        }
        let moving = self.storing.iter().position(|&(_, is_written)| !is_written);
        if let Some(moving) = moving {
            add(&|world| {
                world.storing[moving].1 = true;
                world.storage = world.storing[moving].0;
                Some(())
            });
        }
        for arrived in 0..moving.unwrap_or(self.storing.len()) {
            add(&|world| {
                let (number, _) = world.storing.remove(arrived);
                world.state.stored(number);
                Some(())
            });
        }

        // It loses power.
        if self.start < STARTS {
            add(&|world| {
                world.state = start(world.storage);
                world.storing.clear();
                world.start += 1;
                world.began_with = world.storage;
                Some(())
            });
        }

        // It asks something.
        add(&|world| {
            world.asked |= 1 << world.send()?;
            Some(())
        });

        // The other node sends something: a request, with or without the value
        // of a challenge, or the answer to a request.
        if self.messages.len() < MESSAGES {
            let bits = |set: u64| (0..=NUMBERS).filter(move |bit| set & 1 << bit != 0);
            for echo in bits(self.challenges).map(Some).chain([None]) {
                add(&|world| {
                    world.messages.push(Sent::Request {
                        during: world.start,
                        echo,
                        accepted: false,
                    });
                    Some(())
                });
            }
            for to in bits(self.asked) {
                add(&|world| {
                    world.messages.push(Sent::Response { to });
                    Some(())
                });
            }
        }

        // The attacker delivers something.
        for (number, message) in (0..).zip(&self.messages) {
            match message {
                Sent::Request { .. } => add(&|world| world.deliver(number)),
                Sent::Response { to } => add(&|world| {
                    world.state.may_open().ok()?;
                    world.state.answered(*to, number);
                    Some(())
                }),
            }
        }
        next
    }

    fn deliver(&mut self, number: u64) -> Option<()> {
        self.state.may_open().ok()?;
        self.state.may_accept(number).ok()?;
        self.state.accepted(number);
        let Sent::Request {
            during,
            echo,
            accepted,
        } = &mut self.messages[number as usize]
        else {
            return None;
        };
        let value = echo.map(crate::bytes::Shortest::integer);
        if self
            .state
            .is_proven(number, value.as_ref().map(crate::bytes::Shortest::as_slice))
        {
            assert!(!*accepted, "a request was accepted twice");
            assert!(
                *during == self.start || self.began_with == 0,
                "a request from before the start was accepted"
            );
            *accepted = true;
        } else {
            // It is challenged at once, or not at all.
            let value = self.state.challenge();
            if self.send().is_some() {
                let value = value
                    .as_slice()
                    .iter()
                    .fold(0, |all, &byte| all << 8 | u64::from(byte));
                self.challenges |= 1 << value;
            }
        }
        Some(())
    }
}

/// Tells worlds apart. There are millions of them, and they would take gigabytes
/// themselves. With 128 bits, two of them will not have the same one by chance.
fn fingerprint(world: &World) -> (u64, u64) {
    let mut hasher = DefaultHasher::new();
    world.hash(&mut hasher);
    let first = hasher.finish();
    hasher.write_u8(1);
    (first, hasher.finish())
}

fn start(stored: u64) -> State {
    let limits = Limits {
        messages: NUMBERS,
        failures: 1,
        size: 0,
    };
    State::new(stored, limits).unwrap()
}

#[test]
fn no_order_of_events_breaks_the_rules() {
    let mut seen = HashSet::from([fingerprint(&World::new())]);
    let mut left = Vec::from([World::new()]);
    let mut accepted_after_restart = 0;
    while let Some(world) = left.pop() {
        let accepted = |message: &Sent| {
            matches!(
                message,
                Sent::Request {
                    during: 2..,
                    accepted: true,
                    ..
                }
            )
        };
        accepted_after_restart += usize::from(world.messages.iter().any(accepted));
        for next in world.next() {
            if seen.insert(fingerprint(&next)) {
                left.push(next);
            }
        }
    }
    // The rules must not hold only because nothing gets through.
    assert!(accepted_after_restart > seen.len() / 10);
}

#[test]
fn a_worn_out_key_reserves_nothing() {
    let mut state = start(NUMBERS);
    assert_eq!(state.reserve(1), Err(Refusal::WornOut));
    assert_eq!(state.next(), Err(Refusal::WornOut));
    state.stored(NUMBERS + 1);
    assert_eq!(state.next(), Err(Refusal::WornOut));
}
