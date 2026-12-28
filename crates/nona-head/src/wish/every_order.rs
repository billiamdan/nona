// SPDX-License-Identifier: MIT OR Apache-2.0

//! One command in every order of events, with the code that decides about it.
//!
//! Somebody wants something at the time 0. Between the Head and the node is an attacker who has
//! every datagram that was ever sent, and hands over any of them at any moment, or never. The node
//! can be started again at any moment. What the conversation does by itself is here as well
//! (`spec/02-session.md`, sections 1.4, 1.5, 2.5 and 2.6): rising numbers, the challenge after a
//! start, and that a property is written once more after a challenge without a word about it.
//!
//! Whatever happens then, now or later:
//!
//! - If the Head says that nothing has come of the command, it was not carried out and never will
//!   be. Only with a property that can do no harm may the Head be wrong.
//! - If the Head says that it is done, it was carried out.
//! - An action is not carried out twice.
//! - What can do harm is not carried out later than twenty seconds after somebody wanted it.

use std::collections::HashSet;

use nona_capability::{NodeRefuses, Proof, Tier};
use nona_coap::Code;
use nona_proto::Reason;
use nona_testkit::setting;

use super::{Ending, Verdict, Wish};

/// Time goes in steps of five seconds.
const STEP: u64 = 5_000;
/// Ten seconds: a proof is good for so long, and so much time is between two challenges.
const TEN: u8 = 2;
/// The Head has no more numbers than this.
const MOST: u8 = 9;

/// The Echo option of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Echo {
    None,
    /// The value of the challenge that the node gave after this start.
    Challenge(u8),
    /// A proof, given out after this start and at this time.
    Proof(u8, u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Request {
    number: u8,
    /// Otherwise it only asks something.
    is_command: bool,
    echo: Echo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Says {
    Done,
    /// It is only the answer to a question.
    Fine,
    Unavailable,
    Failed,
    /// Something that the Head has to refuse, although the node has done it.
    Nonsense,
    /// Any other refusal.
    Refused,
    Stale(u8, u8),
    Challenge(u8),
}

/// What the node has done: when, and when the proof was given out that it had.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Deed {
    at: u8,
    given_at: Option<u8>,
}

#[derive(Debug, Clone, Copy)]
struct Case {
    is_action: bool,
    tier: Tier,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct World {
    now: u8,

    // The node
    starts: u8,
    /// Only a higher number is accepted.
    noted: Option<u8>,
    /// From this number on a request is certainly younger than the last start.
    proven_from: Option<u8>,
    challenged_at: Option<u8>,
    /// This request waits for its challenge.
    waits: Option<u8>,
    deeds: Vec<Deed>,

    // The conversation of the Head
    next_number: u8,
    open: Option<Request>,
    /// It has sent the open request twice.
    is_second: bool,
    /// It has to have the value of this challenge in its requests.
    challenge: Option<u8>,

    // The Head
    wish: Wish,
    said: Option<Verdict>,
    has_asked: bool,

    // What the attacker has
    requests: Vec<Request>,
    answers: Vec<(u8, Says)>,
}

fn add<T: Ord>(all: &mut Vec<T>, one: T) {
    if let Err(place) = all.binary_search(&one) {
        all.insert(place, one);
    }
}

fn proof_of(start: u8, time: u8) -> Proof {
    Proof::new(&[start, time, 0, 0, 0, 0, 0, 0]).expect("it has eight bytes")
}

impl World {
    fn new(case: Case) -> Self {
        let mut world = World {
            now: 0,
            starts: 0,
            noted: None,
            proven_from: Some(0),
            challenged_at: None,
            waits: None,
            deeds: Vec::new(),
            next_number: 0,
            open: None,
            is_second: false,
            challenge: None,
            wish: Wish::new(0, case.is_action, case.tier),
            said: None,
            has_asked: false,
            requests: Vec::new(),
            answers: Vec::new(),
        };
        world.sends_command();
        world
    }

    // The Head and its conversation

    fn time(&self) -> u64 {
        u64::from(self.now) * STEP
    }

    /// The value of a challenge takes the place of whatever the application has put there.
    fn sends(&mut self, is_command: bool, echo: Echo) {
        let request = Request {
            number: self.next_number,
            is_command,
            echo: self.challenge.map_or(echo, Echo::Challenge),
        };
        self.next_number += 1;
        add(&mut self.requests, request);
        self.open = is_command.then_some(request);
    }

    fn sends_command(&mut self) {
        let echo = match self.wish.proof().map(Proof::as_slice) {
            Some(&[start, time, ..]) => Echo::Proof(start, time),
            _ => Echo::None,
        };
        self.is_second = false;
        self.sends(true, echo);
    }

    /// The request of the Head has ended. This is the code in question.
    fn ends(&mut self, ending: Ending) {
        assert!(self.open.take().is_some());
        self.said = self.wish.has_ended(self.time(), &ending);
        if self.said.is_none() {
            assert!(self.time() < self.wish.until(), "nobody wants it any more");
            self.sends_command();
        }
    }

    fn hears(&mut self, case: Case, says: Says) {
        if !matches!(says, Says::Challenge(_)) {
            self.challenge = None;
        }
        let refused = |reason: Reason| {
            Ending::Refused(NodeRefuses {
                code: Code(reason.code()),
                number: Some(reason.number()),
            })
        };
        match says {
            Says::Done => self.ends(Ending::Done),
            Says::Unavailable => self.ends(refused(Reason::Unavailable)),
            Says::Failed => self.ends(refused(Reason::Failed)),
            Says::Nonsense => self.ends(Ending::Wrong),
            Says::Refused => self.ends(refused(Reason::OtherDescriptor)),
            Says::Stale(start, time) => self.ends(Ending::Again(proof_of(start, time))),
            Says::Challenge(start) => {
                self.challenge = Some(start);
                if case.is_action || self.is_second {
                    self.ends(Ending::Restarted);
                } else {
                    // The conversation does this by itself, and says nothing.
                    self.sends(true, Echo::None);
                    self.is_second = true;
                }
            }
            Says::Fine => unreachable!("this is no answer to a command"),
        }
    }

    // The node

    fn starts_again(&mut self) {
        self.starts += 1;
        (self.noted, self.proven_from) = (None, None);
        (self.challenged_at, self.waits) = (None, None);
    }

    fn says(&mut self, number: u8, says: Says) {
        add(&mut self.answers, (number, says));
    }

    fn may_challenge(&self) -> bool {
        self.challenged_at.is_none_or(|at| self.now - at >= TEN)
    }

    fn challenges(&mut self, number: u8) {
        self.challenged_at = Some(self.now);
        self.says(number, Says::Challenge(self.starts));
    }

    /// Everything that can come of a request that arrives.
    fn serves(&self, case: Case, request: Request, mut found: impl FnMut(Self)) {
        let mut world = self.clone();
        world.noted = Some(request.number);
        world.waits = None;
        let number = request.number;
        let is_proven = self.proven_from.is_some_and(|from| number >= from)
            || request.echo == Echo::Challenge(self.starts);
        if !is_proven {
            match world.may_challenge() {
                true => world.challenges(number),
                false => world.waits = Some(number),
            }
            return found(world);
        }
        world.proven_from = world.proven_from.or(Some(number));
        if !request.is_command {
            world.says(number, Says::Fine);
            return found(world);
        }
        let given_at = match request.echo {
            Echo::Proof(start, time) if start == self.starts => Some(time),
            _ => None,
        };
        let mut other = world.clone();
        other.says(number, Says::Refused);
        found(other);
        if case.tier.needs_proof() && given_at.is_none_or(|at| self.now - at > TEN) {
            world.says(number, Says::Stale(self.starts, self.now));
            return found(world);
        }
        let mut other = world.clone();
        other.says(number, Says::Unavailable);
        found(other);
        // It begins now, and it works or not.
        let at = self.now;
        world.deeds.push(Deed { at, given_at });
        for says in [Says::Done, Says::Failed, Says::Nonsense] {
            let mut other = world.clone();
            other.says(number, says);
            found(other);
        }
    }

    // What can happen

    fn next(&self, case: Case, bounds: Bounds, mut found: impl FnMut(Self)) {
        let mut is_possible = |what: &dyn Fn(&mut Self)| {
            let mut next = self.clone();
            what(&mut next);
            found(next);
        };
        if self.now < bounds.steps {
            is_possible(&|it| it.now += 1);
        }
        if self.starts < bounds.starts {
            is_possible(&|it| it.starts_again());
        }
        let has_numbers = self.next_number < MOST;
        if self.proven_from.is_none() && has_numbers {
            // The node has asked something, and the answer has a number of the Head.
            is_possible(&|it| {
                it.next_number += 1;
                it.proven_from = Some(it.next_number);
            });
        }
        if let Some(number) = self.waits.filter(|_| self.may_challenge()) {
            is_possible(&|it| {
                it.waits = None;
                it.challenges(number);
            });
        }
        if let Some(open) = self.open.filter(|_| has_numbers) {
            for &(number, says) in &self.answers {
                if number == open.number {
                    is_possible(&|it| it.hears(case, says));
                }
            }
            // The two have another session, or the conversation has given up.
            is_possible(&|it| it.ends(Ending::Silence));
            if self.time() >= self.wish.until() {
                is_possible(&|it| {
                    it.open = None;
                    it.said = it.wish.has_ended(it.time(), &Ending::Silence);
                    assert!(it.said.is_some(), "it is over");
                });
            }
        }
        if self.said.is_some() && !self.has_asked && has_numbers {
            // The Head wants to know how things are.
            is_possible(&|it| {
                it.has_asked = true;
                it.sends(false, Echo::None);
            });
        }
        for &request in &self.requests {
            if self.noted.is_none_or(|noted| request.number > noted) {
                self.serves(case, request, &mut found);
            }
        }
    }

    /// Says what is wrong.
    fn look(&self, case: Case) -> Result<(), &'static str> {
        let may_be_wrong = !case.is_action && !case.tier.needs_proof();
        match self.said {
            Some(Verdict::Nothing) if !self.deeds.is_empty() && !may_be_wrong => {
                return Err("it was carried out, and the Head says that nothing has come of it");
            }
            Some(Verdict::Done) if self.deeds.is_empty() => {
                return Err("the Head says that it is done, and it was not");
            }
            _ => {}
        }
        if case.is_action && self.deeds.len() > 1 {
            return Err("an action was carried out twice");
        }
        if case.tier.needs_proof() {
            for deed in &self.deeds {
                if deed.at > 2 * TEN {
                    return Err("it was carried out more than twenty seconds later");
                }
                if deed.given_at.is_none_or(|at| deed.at - at > TEN) {
                    return Err("it was carried out without a proof that it is new");
                }
            }
        }
        Ok(())
    }
}

/// How much can happen.
#[derive(Debug, Clone, Copy)]
struct Bounds {
    starts: u8,
    steps: u8,
}

/// How many states there are, and how many of them have each of the verdicts.
fn look_everywhere(case: Case, bounds: Bounds) -> (usize, [usize; 3]) {
    let mut seen = HashSet::from([World::new(case)]);
    let mut open = vec![World::new(case)];
    let mut verdicts = [0; 3];
    while let Some(world) = open.pop() {
        if let Err(fault) = world.look(case) {
            panic!("{fault}: {case:?} {world:?}");
        }
        if let Some(said) = world.said {
            verdicts[said as usize] += 1;
        }
        world.next(case, bounds, |next| {
            if !seen.contains(&next) {
                seen.insert(next.clone());
                open.push(next);
            }
        });
    }
    (seen.len(), verdicts)
}

/// The four kinds of commands have nothing to do with each other, so each has a thread.
#[test]
fn the_head_never_says_more_than_it_knows() {
    let bounds = Bounds {
        starts: setting("NONA_STARTS", 1) as u8,
        steps: setting("NONA_STEPS", 5) as u8,
    };
    std::thread::scope(|scope| {
        for (is_action, tier) in [
            (false, Tier::Routine),
            (true, Tier::Routine),
            (false, Tier::Critical),
            (true, Tier::Critical),
        ] {
            scope.spawn(move || {
                let case = Case { is_action, tier };
                let (states, verdicts) = look_everywhere(case, bounds);
                println!("{case:?}: {states} states, done, nothing, unknown: {verdicts:?}");
                assert!(verdicts.iter().all(|&count| count > 100), "{verdicts:?}");
            });
        }
    });
}
