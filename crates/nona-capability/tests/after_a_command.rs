// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a Head may say about a property when somebody has given a command for it
//! (`spec/03-node-interface.md`, section 4.4), in every order of events of a small world.
//!
//! In it a Head follows one property of a node. Somebody gives a few commands for it, or wants
//! something else from the node. The node carries out each command, or refuses it. A command can also
//! change nothing, because the property is like that already. And now and then somebody changes it by
//! hand, at the node. Whatever the two say to each other arrives at any later moment, in any order,
//! or never.
//!
//! - What the Head states as the present value is never from before a command that was carried out.
//! - If nothing gets lost any more, the Head soon states how the property is, and does not have to
//!   wait until the node reports it.
//! - That is so as well if people want one thing after the other, without a pause.
//!
//! The rules can be left out one by one, which shows what they are for. Not in here are restarts,
//! new sessions and follows that end. `anew.rs` has these.

use std::collections::HashSet;

/// So often somebody wants something at most, and so many requests go out for that and for what the
/// Head wants to know after it.
const WISHES: u8 = 2;
const REQUESTS: u8 = 7;
/// So often somebody changes the property by hand.
const BY_HAND: u8 = 1;
/// If people want something all the time, so many of their requests go ahead of a question of the Head.
/// Three are enough here. `nonad` goes by how long they wait.
const AHEAD: usize = 3;

/// Each of these can be left out.
#[derive(Clone, Copy)]
struct Rules {
    /// What the Head knows is out of date as soon as the command has gone out, and not only when it
    /// has ended.
    counts_from_the_start: bool,
    /// When a command has ended, the Head asks how the property is.
    asks_after_a_command: bool,
    /// It does that as well if it has given up the command, because the node can have carried it
    /// out.
    asks_after_a_lost_command: bool,
    /// And also if the node has refused it, or it would not say any more how things are.
    asks_after_a_refusal: bool,
    /// Only the answer to that counts, and no report that arrives before.
    waits_for_the_answer: bool,
    /// The Head forgets the old follow and begins another one. Otherwise it only reads the property.
    begins_another_follow: bool,
    /// If the Head gives up this question because somebody wants something, it asks once more.
    comes_back_to_the_question: bool,
    /// After some requests of people the Head has its turn. Otherwise people always go first.
    takes_its_turn: bool,
}

const ALL: Rules = Rules {
    counts_from_the_start: true,
    asks_after_a_command: true,
    asks_after_a_lost_command: true,
    asks_after_a_refusal: true,
    waits_for_the_answer: true,
    begins_another_follow: true,
    comes_back_to_the_question: true,
    takes_its_turn: true,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Request {
    Command,
    /// Something else that somebody wants, which has nothing to do with the property.
    Other,
    Follow,
    Read,
}

/// What the node says. A value stands for how often the property has changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Says {
    /// The answers to the request with this number.
    Done(u8),
    Refused(u8),
    Other(u8),
    Is(u8, u8),
    /// News for the follow that began with the request with this number: which one of all news it
    /// is, and the value.
    News(u8, u8, u8),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct World {
    // The node
    value: u8,
    /// How it was right after the last command that was carried out.
    after_command: u8,
    /// Only a request with a higher number is accepted.
    noted: u8,
    /// The number of the request with which the follow began that it knows, and what it has said
    /// there last.
    follow: u8,
    told: u8,
    count_of_news: u8,

    /// Everything that was ever sent. The request with the number 1 is the first one.
    requests: Vec<Request>,
    said: Vec<Says>,

    // The Head
    /// The number of its open request.
    open: Option<u8>,
    /// What it follows, and the last news that it has accepted there.
    follows: u8,
    last_news: u8,
    known: u8,
    is_out_of_date: bool,
    wants_to_ask: bool,

    wishes: u8,
    by_hand: u8,
}

impl World {
    /// The Head follows the property, and knows how it is.
    fn start() -> Self {
        World {
            value: 0,
            after_command: 0,
            noted: 1,
            follow: 1,
            told: 0,
            count_of_news: 0,
            requests: vec![Request::Follow],
            said: vec![Says::Is(1, 0)],
            open: None,
            follows: 1,
            last_news: 0,
            known: 0,
            is_out_of_date: false,
            wants_to_ask: false,
            wishes: 0,
            by_hand: 0,
        }
    }

    fn request(&self, number: u8) -> Request {
        self.requests[usize::from(number) - 1]
    }

    // The Head

    /// What it states as the present value.
    fn states(&self) -> Option<u8> {
        (!self.is_out_of_date).then_some(self.known)
    }

    fn sends(&mut self, request: Request) {
        self.requests.push(request);
        self.open = Some(self.requests.len() as u8);
    }

    /// Somebody wants something. Nothing but the question of the Head itself can be open, and the
    /// Head gives that up.
    fn wants(&mut self, request: Request, rules: Rules) {
        if self.open.is_some() {
            self.wants_to_ask = rules.comes_back_to_the_question;
        }
        self.wishes += 1;
        self.sends(request);
        self.is_out_of_date |= request == Request::Command && rules.counts_from_the_start;
    }

    fn asks(&mut self, rules: Rules) {
        self.wants_to_ask = false;
        if rules.begins_another_follow {
            self.follows = 0;
            self.sends(Request::Follow);
        } else {
            self.sends(Request::Read);
        }
    }

    fn command_ends(&mut self, asks: bool, rules: Rules) {
        self.open = None;
        self.is_out_of_date = true;
        self.wants_to_ask |= asks && rules.asks_after_a_command;
    }

    /// The Head does not wait for the answer any more.
    fn gives_up(&mut self, rules: Rules) {
        let Some(open) = self.open.take() else { return };
        match self.request(open) {
            Request::Command => self.command_ends(rules.asks_after_a_lost_command, rules),
            Request::Other => {}
            // It tries that again after a while.
            Request::Follow | Request::Read => self.wants_to_ask = true,
        }
    }

    fn hears(&mut self, says: Says, rules: Rules) {
        match says {
            Says::Done(number) if self.open == Some(number) => self.command_ends(true, rules),
            Says::Refused(number) if self.open == Some(number) => {
                self.command_ends(rules.asks_after_a_refusal, rules);
            }
            Says::Other(number) if self.open == Some(number) => self.open = None,
            Says::Is(number, value) if self.open == Some(number) => {
                if self.request(number) == Request::Follow {
                    (self.follows, self.last_news) = (number, 0);
                }
                self.open = None;
                (self.known, self.is_out_of_date) = (value, false);
            }
            Says::News(follow, count, value)
                if self.follows == follow && count > self.last_news =>
            {
                (self.last_news, self.known) = (count, value);
                self.is_out_of_date &= rules.waits_for_the_answer;
            }
            // Nobody waits for that.
            _ => {}
        }
    }

    // The node

    /// Takes a request. A command changes something only if this says so.
    fn serves(&mut self, number: u8, is_refused: bool, changes: bool) {
        self.noted = number;
        let says = match self.request(number) {
            Request::Command if is_refused => Says::Refused(number),
            Request::Command => {
                self.value += u8::from(changes);
                self.after_command = self.value;
                Says::Done(number)
            }
            Request::Other => Says::Other(number),
            Request::Follow => {
                (self.follow, self.told) = (number, self.value);
                Says::Is(number, self.value)
            }
            Request::Read => Says::Is(number, self.value),
        };
        self.said.push(says);
    }

    fn has_news(&self) -> bool {
        self.told != self.value
    }

    fn reports(&mut self) {
        self.count_of_news += 1;
        self.told = self.value;
        let news = Says::News(self.follow, self.count_of_news, self.value);
        self.said.push(news);
    }

    // What can happen

    fn next(&self, rules: Rules, mut found: impl FnMut(Self)) {
        let mut is_possible = |what: &dyn Fn(&mut Self)| {
            let mut next = self.clone();
            what(&mut next);
            found(next);
        };
        let has_numbers = self.requests.len() < usize::from(REQUESTS);
        let open = self.open.map(|number| self.request(number));
        let is_free = !matches!(open, Some(Request::Command | Request::Other));
        if has_numbers && self.wishes < WISHES && is_free {
            is_possible(&|it| it.wants(Request::Command, rules));
            is_possible(&|it| it.wants(Request::Other, rules));
        }
        if has_numbers && self.wants_to_ask && open.is_none() {
            is_possible(&|it| it.asks(rules));
        }
        if open.is_some() {
            is_possible(&|it| it.gives_up(rules));
        }
        for number in self.noted + 1..=self.requests.len() as u8 {
            is_possible(&|it| it.serves(number, false, true));
            if self.request(number) == Request::Command {
                is_possible(&|it| it.serves(number, false, false));
                is_possible(&|it| it.serves(number, true, false));
            }
        }
        if self.has_news() {
            is_possible(&|it| it.reports());
        }
        if self.by_hand < BY_HAND {
            is_possible(&|it| {
                it.by_hand += 1;
                it.value += 1;
            });
        }
        for &says in &self.said {
            is_possible(&|it| it.hears(says, rules));
        }
    }

    /// The request that is open gets its answer. Returns what was asked.
    fn gets_answer(&mut self, rules: Rules) -> Option<Request> {
        let open = self.open?;
        if self.noted < open {
            self.serves(open, false, true);
        }
        let mut said = self.said.iter().copied();
        let answer = said.find(|says| match *says {
            Says::Done(number) | Says::Refused(number) | Says::Other(number) => number == open,
            Says::Is(number, _) => number == open,
            Says::News(..) => false,
        });
        // No later request goes out while this one is open, so the node has taken it.
        self.hears(answer.expect("it was answered"), rules);
        Some(self.request(open))
    }

    /// The last report of the node arrives, because the node repeats it.
    fn gets_news(&mut self, rules: Rules) {
        if self.has_news() {
            self.reports();
        }
        let is_news = |says: &&Says| matches!(says, Says::News(..));
        if let Some(&news) = self.said.iter().rfind(is_news) {
            self.hears(news, rules);
        }
    }

    /// Nothing gets lost any more, and nobody wants anything. The Head asks what it still wants to
    /// know, and then it knows how things are.
    fn finds_peace(mut self, rules: Rules) -> bool {
        for _ in 0..4 {
            if self.open.is_none() && self.wants_to_ask {
                self.asks(rules);
            }
            if self.gets_answer(rules).is_none() {
                break;
            }
        }
        self.gets_news(rules);
        self.states() == Some(self.value)
    }

    /// Nothing gets lost any more, but there is always somebody who wants the next thing of this kind.
    /// If these are commands, the Head knows how things are only until the next one. But it does get
    /// to know it, again and again.
    fn finds_out_among_people(mut self, what: Request, rules: Rules) -> bool {
        _ = self.gets_answer(rules);
        let mut knows = Vec::new();
        let mut ahead = 0;
        for _ in 0..2 * (AHEAD + 2) {
            if self.wants_to_ask && ahead == AHEAD && rules.takes_its_turn {
                self.asks(rules);
                ahead = 0;
            } else {
                // One more only counts if the Head wants something as well.
                ahead = if self.wants_to_ask { ahead + 1 } else { 0 };
                self.wants(what, rules);
            }
            _ = self.gets_answer(rules);
            self.gets_news(rules);
            knows.push(self.states() == Some(self.value));
        }
        let mut parts = knows.chunks(AHEAD + 2);
        parts.all(|part| part.contains(&true))
    }
}

/// Goes through all states, and returns how many there are. Or it says what is wrong with the rules.
fn look_everywhere(rules: Rules) -> Result<usize, String> {
    let mut seen = HashSet::from([World::start()]);
    let mut open = vec![World::start()];
    while let Some(world) = open.pop() {
        if world
            .states()
            .is_some_and(|stated| stated < world.after_command)
        {
            return Err(format!("the Head states an old value after {world:?}"));
        }
        if !world.clone().finds_peace(rules) {
            return Err(format!("the Head does not get to know it after {world:?}"));
        }
        for what in [Request::Command, Request::Other] {
            if !world.clone().finds_out_among_people(what, rules) {
                return Err(format!(
                    "people keep the Head from getting to know it after {world:?}"
                ));
            }
        }
        world.next(rules, |next| {
            if !seen.contains(&next) {
                seen.insert(next.clone());
                open.push(next);
            }
        });
    }
    Ok(seen.len())
}

#[test]
fn a_head_never_states_what_was_before_a_command() {
    let states = look_everywhere(ALL).expect("all is well");
    println!("{states} states");
    assert!(states > 10_000, "{states}");
}

#[test]
fn each_of_the_rules_is_needed() {
    type Change = fn(&mut Rules);
    let changes: [(&str, Change); 9] = [
        ("only the end of a command makes it old", |it| {
            it.counts_from_the_start = false
        }),
        ("the Head waits for a report", |it| {
            it.asks_after_a_command = false
        }),
        ("the Head waits for any report", |it| {
            (it.asks_after_a_command, it.waits_for_the_answer) = (false, false)
        }),
        ("nobody asks after a lost command", |it| {
            it.asks_after_a_lost_command = false
        }),
        ("nobody asks after a refusal", |it| {
            it.asks_after_a_refusal = false
        }),
        ("a report is good enough", |it| {
            it.waits_for_the_answer = false
        }),
        ("the old follow goes on", |it| {
            it.begins_another_follow = false
        }),
        ("the Head forgets its question", |it| {
            it.comes_back_to_the_question = false
        }),
        ("people always go first", |it| it.takes_its_turn = false),
    ];
    for (what, change) in changes {
        let mut rules = ALL;
        change(&mut rules);
        let fault = look_everywhere(rules).expect_err(what);
        println!("{what}: {fault:?}");
    }
}
