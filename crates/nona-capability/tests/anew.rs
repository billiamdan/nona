// SPDX-License-Identifier: MIT OR Apache-2.0

//! When a Head begins anew with a node, and what it does then (`spec/03-node-interface.md`, section
//! 1.3, and `spec/04-descriptor.md`, section 5), in every order of events of a small world.
//!
//! In it are a Head, the owner, and a node with two capabilities that the Head wants to follow. The
//! node and the Head can be started again, the node also with other firmware. Messages get lost or
//! come too late, somebody forges a reset, or holds back a report while the node gets other
//! firmware. Somebody gives a command for the second capability, also in the middle of a beginning,
//! or the Head gives up its own request for somebody. The answer about the descriptor can be one that
//! the Head has to refuse. And the first capability can have a fault for a while. All of this can
//! happen at any moment and any number of times.
//!
//! From every state that can be reached the test then tries peace: nothing goes wrong any more.
//!
//! - In whatever order things come then, the Head begins anew only a few times more, however often
//!   the values change.
//! - If what is sent arrives before anything else changes, the Head soon follows everything but what
//!   the node has refused and what has run out. When it has asked for that once more, it follows
//!   whatever the node lets it follow. Or the node is set aside for the right reason.
//!
//! The rules in question can be left out here one by one, which shows what they are for. Not in here
//! are sessions, numbers and repeating, because chapter 2 has models of its own for them. How long
//! something takes is not in here either: a pause can be over at any moment. Only the silence of a
//! node, which can take an hour, counts as something that goes wrong.

use std::collections::HashMap;

use nona_capability::{
    Board, Capability, Data, Descriptor, Difference, Facts, Few, Kind, Links, Property, Report,
    SemanticType, Tier,
};

/// The descriptors that a node can show. The Head has stored the first one in the beginning.
const OLD: u8 = 0;
/// The same offer with other firmware.
const UPDATED: u8 = 1;
/// Another offer.
const OTHER: u8 = 2;
/// One that this Head refuses, because it is of a later version.
const LATER: u8 = 3;

/// What the crate says about each pair of a stored descriptor and one that is shown.
struct Judge([[Option<Difference>; 4]; 4]);

impl Judge {
    fn new() -> Self {
        let switch = |tier| Capability {
            what: SemanticType::SWITCH,
            kind: Kind::Property(Property {
                values: Few::new(&[Data::Truth]).unwrap(),
                is_readable: true,
                written: Some(tier),
                followed: Some(Report {
                    pause: 100,
                    holds: 60,
                    step: None,
                }),
            }),
        };
        let write = |firmware, tier| {
            let facts = Facts {
                board: Board::SIMULATED,
                firmware: [firmware; 32],
                links: Links(1),
                sleep: 0,
            };
            let all = [(1, switch(Tier::Routine)), (2, switch(tier))];
            let mut buffer = [0; 200];
            let written = Descriptor::write(&facts, &all, &mut buffer).unwrap();
            written.encoded().to_vec()
        };
        let old = write(1, Tier::Routine);
        let mut later = old.clone();
        later[2] = 1; // the version
        let shown = [
            old,
            write(2, Tier::Routine),
            write(3, Tier::Critical),
            later,
        ];
        let read = shown.each_ref().map(|it| Descriptor::read(it).ok());
        let compare = |stored: usize, shown: usize| {
            Some(read[stored].as_ref()?.compare(read[shown].as_ref()?))
        };
        Self([0, 1, 2, 3].map(|stored| [0, 1, 2, 3].map(|shown| compare(stored, shown))))
    }

    fn compare(&self, stored: u8, shown: u8) -> Option<Difference> {
        self.0[usize::from(stored)][usize::from(shown)]
    }
}

/// Each of these can be left out.
#[derive(Clone, Copy)]
struct Rules {
    /// A node that wants to report and finds that nobody follows any more asks something.
    asks_if_nobody_follows: bool,
    /// The node asks until it gets an answer.
    asks_until_there_is_an_answer: bool,
    /// If the node refuses to let the Head follow something, that is no reason to begin anew.
    has_no_reason_in_its_own_requests: bool,
    /// But then the Head goes on with the others.
    goes_on_after_a_refusal: bool,
    /// If the Head gets no answer to such a request, that is a reason as soon as it hears anything.
    needs_an_answer: bool,
    /// If the descriptor cannot be read to the end, the Head tries that again after a while.
    tries_again_to_read: bool,
    /// If the Head gives up reading the descriptor because somebody wants something, that is a
    /// reason, too.
    comes_back_to_the_descriptor: bool,
    /// If that was a request for a follow, the Head makes it once more at once.
    comes_back_to_a_follow: bool,
    /// What the Head wants to follow and does not, it asks for again after a while.
    asks_again_for_a_follow: bool,
    /// An answer that the Head has to refuse has begun the follow all the same.
    keeps_the_follow_of_a_wrong_answer: bool,
    /// A beginning runs to its end before the next one.
    runs_to_its_end: bool,
    /// A reason that comes in the ten seconds counts when they are over.
    remembers_a_reason: bool,
    /// The Head begins anew when the owner has approved something.
    begins_after_an_approval: bool,
    /// A command that gets no answer does not end the beginning in which it went out.
    goes_on_after_a_lost_command: bool,
    /// A Head that sets a node aside forgets what it follows there.
    forgets_what_it_sets_aside: bool,
}

const ALL: Rules = Rules {
    asks_if_nobody_follows: true,
    asks_until_there_is_an_answer: true,
    has_no_reason_in_its_own_requests: true,
    goes_on_after_a_refusal: true,
    needs_an_answer: true,
    tries_again_to_read: true,
    comes_back_to_the_descriptor: true,
    comes_back_to_a_follow: true,
    asks_again_for_a_follow: true,
    keeps_the_follow_of_a_wrong_answer: true,
    runs_to_its_end: true,
    remembers_a_reason: true,
    begins_after_an_approval: true,
    goes_on_after_a_lost_command: true,
    forgets_what_it_sets_aside: true,
};

/// What a follow is to the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Follow {
    Nothing,
    /// The one that the Head has now, or that it is about to hear of.
    Present,
    /// One that the Head has forgotten.
    Forgotten,
    /// It has ended, and the node finds out with its next report.
    Ended,
}

/// How the first capability is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Health {
    Works,
    /// The node refuses every request for it.
    Refuses,
    /// What the node says about it is not allowed by the descriptor.
    IsWrong,
}

/// What is on its way: a request of the Head, or the answer to it. There is only one at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Way {
    Nothing,
    AsksForDescriptor,
    /// The place of a capability, and the descriptor for which the request was made.
    AsksToFollow(u8, u8),
    Shows(u8),
    /// The follow has begun, and whether the values are right.
    Follows(u8, bool),
    Refuses(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct World {
    way: Way,
    /// What is on its way does not belong to a beginning. The Head only asks for a follow again.
    is_single: bool,
    /// The next follow of a beginning. Its request has not gone out yet, so a command can go first.
    comes_next: Option<u8>,

    // The node
    shows: u8,
    follows: [Follow; 2],
    has_news: [bool; 2],
    wants_to_ask: bool,
    first: Health,

    // The Head
    stored: u8,
    is_set_aside: bool,
    question: Option<u8>,
    follows_there: [bool; 2],
    /// The node has refused it, or it has run out. The Head asks for it again after a while.
    is_for_later: [bool; 2],
    /// The Head asks for it at once, because somebody has given a command for it, or because it has
    /// given up a single request for it before.
    is_for_now: [bool; 2],
    has_reason: bool,
    is_waiting: bool,
    /// It has accepted nothing from the node since the session is new or a message was given up.
    is_in_doubt: bool,
    /// Or since a request of its own got no answer.
    has_no_answer: bool,
    /// Somebody has held back a report since before the node was started again: the place, and the
    /// descriptor for which it was made.
    held_back: Option<(u8, u8)>,
}

/// Just admitted. The node asks something, because the session is new.
const START: World = World {
    way: Way::Nothing,
    is_single: false,
    comes_next: None,
    shows: OLD,
    follows: [Follow::Nothing; 2],
    has_news: [false; 2],
    wants_to_ask: true,
    first: Health::Works,
    stored: OLD,
    is_set_aside: false,
    question: None,
    follows_there: [false; 2],
    is_for_later: [false; 2],
    is_for_now: [false; 2],
    has_reason: false,
    is_waiting: false,
    is_in_doubt: true,
    has_no_answer: false,
    held_back: None,
};

impl World {
    // What the Head does

    fn has_reason(&mut self, rules: Rules) {
        self.has_reason |= rules.remembers_a_reason || !self.is_waiting;
    }

    /// Something arrives from the node, whatever it is.
    fn accepts_something(&mut self, rules: Rules) {
        if self.has_no_answer && rules.needs_an_answer {
            self.has_reason(rules);
        }
        (self.is_in_doubt, self.has_no_answer) = (false, false);
    }

    /// Nobody waits for the answer any more.
    fn gives_up(&mut self) {
        if let Way::Follows(place, _) = self.way {
            self.forgets(place);
        }
        (self.way, self.comes_next) = (Way::Nothing, None);
    }

    /// The Head forgets what it follows there. If the node reports to it, there is a reset.
    fn forgets(&mut self, place: u8) {
        // What somebody has held back belongs to this follow, and not to the next one.
        self.held_back = self.held_back.filter(|&(it, _)| it != place);
        let place = usize::from(place);
        self.follows_there[place] = false;
        if self.follows[place] == Follow::Present {
            self.follows[place] = Follow::Forgotten;
        }
    }

    fn begins(&mut self) {
        self.gives_up();
        (self.has_reason, self.has_no_answer) = (false, false);
        (self.is_waiting, self.is_single) = (true, false);
        self.way = Way::AsksForDescriptor;
    }

    fn asks_to_follow(&mut self, place: u8) {
        self.forgets(place);
        self.is_for_later[usize::from(place)] = false;
        self.is_for_now[usize::from(place)] = false;
        self.comes_next = None;
        self.way = Way::AsksToFollow(place, self.stored);
    }

    /// Goes on with the second step of a beginning.
    fn goes_on_behind(&mut self, place: u8) {
        self.way = Way::Nothing;
        if place == 0 && !self.is_single {
            self.comes_next = Some(1);
        }
    }

    /// Nothing is on its way, and there is no beginning.
    fn is_idle(&self) -> bool {
        self.way == Way::Nothing && self.comes_next.is_none()
    }

    /// The place of the capability for which a request is open.
    fn asks_for(&self) -> Option<u8> {
        match self.way {
            Way::AsksToFollow(place, _) | Way::Follows(place, _) | Way::Refuses(place) => {
                Some(place)
            }
            _ => None,
        }
    }

    fn asks_already_for(&self, place: usize) -> bool {
        matches!(self.way, Way::AsksToFollow(it, _) if usize::from(it) == place)
    }

    fn can_ask_again(&self, place: u8, rules: Rules) -> bool {
        let place = usize::from(place);
        rules.asks_again_for_a_follow
            && !self.is_in_doubt
            && self.is_idle()
            && !self.is_set_aside
            && (!self.follows_there[place] || self.is_for_now[place])
    }

    fn asks_again(&mut self, place: u8) {
        self.is_single = true;
        self.asks_to_follow(place);
    }

    /// An answer arrives.
    fn hears(&mut self, judge: &Judge, rules: Rules) {
        self.accepts_something(rules);
        match self.way {
            Way::Shows(shown) => {
                let difference = judge.compare(self.stored, shown);
                self.is_set_aside = matches!(difference, None | Some(Difference::Offer));
                self.question = (difference == Some(Difference::Offer)).then_some(shown);
                self.way = Way::Nothing;
                if !self.is_set_aside {
                    self.stored = shown;
                    self.comes_next = Some(0);
                } else if rules.forgets_what_it_sets_aside {
                    (0..2).for_each(|place| self.forgets(place));
                }
                // It follows all of it now, or nothing.
                self.is_for_now = [false; 2];
            }
            Way::Follows(place, is_right) => {
                if is_right || rules.keeps_the_follow_of_a_wrong_answer {
                    self.follows_there[usize::from(place)] = true;
                } else {
                    self.forgets(place);
                }
                self.goes_on_behind(place);
            }
            Way::Refuses(place) => {
                self.is_for_later[usize::from(place)] = true;
                if !rules.has_no_reason_in_its_own_requests {
                    self.has_reason(rules);
                }
                if rules.goes_on_after_a_refusal {
                    self.goes_on_behind(place);
                } else {
                    self.way = Way::Nothing;
                }
            }
            _ => unreachable!("this is no answer"),
        }
    }

    /// The owner approves what the Head has asked about.
    fn approves(&mut self, rules: Rules) {
        let approved = self.question.take().expect("there is a question");
        assert_ne!(approved, self.stored, "nobody asks about what is approved");
        self.stored = approved;
        if rules.begins_after_an_approval {
            self.has_reason(rules);
        }
    }

    // What the node does

    /// A request arrives.
    fn serves(&mut self) {
        self.way = match self.way {
            Way::AsksForDescriptor => Way::Shows(self.shows),
            Way::AsksToFollow(place, made_for) => {
                let health = if place == 0 {
                    self.first
                } else {
                    Health::Works
                };
                if made_for != self.shows || health == Health::Refuses {
                    Way::Refuses(place)
                } else {
                    self.follows[usize::from(place)] = Follow::Present;
                    self.has_news[usize::from(place)] = false;
                    Way::Follows(place, health == Health::Works)
                }
            }
            _ => unreachable!("this is no request"),
        };
    }

    /// The node has something to report, and says it to whoever follows it.
    fn reports(&mut self, place: usize, rules: Rules) {
        self.has_news[place] = false;
        match self.follows[place] {
            // What arrives there was made for the descriptor by which the Head reads it.
            Follow::Present => {
                assert_eq!(self.shows, self.stored);
                self.accepts_something(rules);
            }
            // The reset comes behind the request for the new follow, and then it says nothing.
            Follow::Forgotten if self.asks_already_for(place) => {}
            Follow::Forgotten => self.follows[place] = Follow::Ended,
            Follow::Ended => {
                self.follows[place] = Follow::Nothing;
                self.wants_to_ask |= rules.asks_if_nobody_follows;
            }
            Follow::Nothing => {}
        }
    }

    fn asks(&mut self, rules: Rules) {
        self.wants_to_ask = false;
        self.accepts_something(rules);
        self.has_reason(rules);
    }

    /// Whether the Head would read the report that was held back by a descriptor in which the number
    /// means something else.
    fn reads_wrongly(&self, judge: &Judge) -> bool {
        self.held_back.is_some_and(|(place, made_for)| {
            self.follows_there[usize::from(place)]
                && !self.is_set_aside
                && !matches!(
                    judge.compare(made_for, self.stored),
                    Some(Difference::None | Difference::Firmware)
                )
        })
    }

    // What can happen

    /// Everything that can come next if nothing goes wrong, and whether it is a beginning.
    fn next(&self, judge: &Judge, rules: Rules, mut found: impl FnMut(Self, bool)) {
        let mut is_possible = |what: &dyn Fn(&mut Self)| {
            let mut next = *self;
            what(&mut next);
            found(next, false);
        };
        match self.way {
            Way::Nothing => {
                if let Some(place) = self.comes_next {
                    is_possible(&|it| it.asks_to_follow(place));
                }
            }
            Way::AsksForDescriptor | Way::AsksToFollow(..) => is_possible(&|it| it.serves()),
            _ => is_possible(&|it| it.hears(judge, rules)),
        }
        if self.wants_to_ask {
            is_possible(&|it| it.asks(rules));
        }
        if self.is_waiting {
            is_possible(&|it| it.is_waiting = false);
        }
        if self.question.is_some() {
            is_possible(&|it| it.approves(rules));
        }
        if self.is_in_doubt {
            // The Head calls the node.
            is_possible(&|it| it.wants_to_ask = true);
        }
        if self.way == Way::Nothing && !self.is_set_aside {
            // Somebody gives a command for the second capability, perhaps in the middle of a
            // beginning. The node carries it out, or it refuses it because it has another descriptor.
            is_possible(&|it| {
                it.is_for_now[1] = true;
                it.accepts_something(rules);
                if it.shows != it.stored {
                    it.has_reason(rules);
                }
            });
        }
        for place in 0..2 {
            if self.can_ask_again(place, rules) {
                is_possible(&|it| it.asks_again(place));
            }
            let place = usize::from(place);
            if self.has_news[place] {
                is_possible(&|it| it.reports(place, rules));
            } else if self.follows[place] != Follow::Nothing {
                is_possible(&|it| it.has_news[place] = true);
            }
        }
        let is_free = self.is_idle() || !rules.runs_to_its_end;
        if self.has_reason && !self.is_waiting && !self.is_in_doubt && is_free {
            let mut next = *self;
            next.begins();
            found(next, true);
        }
    }

    /// Everything that can go wrong next.
    fn trouble(&self, rules: Rules, mut found: impl FnMut(Self)) {
        if !rules.asks_until_there_is_an_answer {
            // The question gets lost, however often it is repeated.
            found(Self {
                wants_to_ask: false,
                ..*self
            });
        }
        if self.way == Way::Nothing && !self.is_set_aside {
            // A command gets no answer. The Head gives it up after ten seconds, or later the
            // conversation does, and only then the Head doubts.
            for is_in_doubt in [self.is_in_doubt, true] {
                let mut next = Self {
                    is_in_doubt,
                    ..*self
                };
                next.is_for_now[1] = true;
                if !rules.goes_on_after_a_lost_command {
                    next.comes_next = None;
                }
                found(next);
            }
        }
        if let Way::Shows(_) = self.way {
            // The answer is one that the Head has to refuse.
            let mut next = *self;
            next.accepts_something(rules);
            next.way = Way::Nothing;
            if rules.tries_again_to_read {
                next.has_reason(rules);
            }
            found(next);
        }
        if self.way != Way::Nothing {
            // The Head gives up its request, because somebody wants something. That is no doubt.
            let mut next = *self;
            next.gives_up();
            if let Some(place) = self.asks_for() {
                // The next step of a beginning is the same once more.
                if self.is_single {
                    next.is_for_now[usize::from(place)] = rules.comes_back_to_a_follow;
                } else if rules.comes_back_to_a_follow {
                    next.comes_next = Some(place);
                }
            } else {
                next.has_no_answer = true;
                if rules.comes_back_to_the_descriptor {
                    next.has_reason(rules);
                }
            }
            found(next);
            // The request or its answer gets lost, however often it is repeated.
            let mut next = *self;
            next.gives_up();
            (next.is_in_doubt, next.has_no_answer) = (true, true);
            found(next);
        }
        for place in 0..2 {
            // A report comes so late that the Head has given up the follow.
            if self.follows_there[place] {
                let mut next = *self;
                next.forgets(place as u8);
                next.is_for_later[place] = true;
                found(next);
            }
            if matches!(self.follows[place], Follow::Present | Follow::Forgotten) {
                // Somebody forges a reset, or one overtakes a request.
                let mut next = *self;
                next.follows[place] = Follow::Ended;
                found(next);
                // A report gets lost, however often it is repeated.
                next.has_news[place] = false;
                next.wants_to_ask = true;
                found(next);
            }
        }
        for first in [Health::Works, Health::Refuses, Health::IsWrong] {
            found(Self { first, ..*self });
        }
        // The node is started again, perhaps with other firmware.
        for shows in [OLD, UPDATED, OTHER, LATER] {
            found(Self {
                shows,
                follows: [Follow::Nothing; 2],
                has_news: [false; 2],
                wants_to_ask: true,
                ..*self
            });
            for place in 0..2 {
                // Its last report is still on its way.
                if self.follows[usize::from(place)] == Follow::Present && self.held_back.is_none() {
                    found(Self {
                        shows,
                        follows: [Follow::Nothing; 2],
                        has_news: [false; 2],
                        wants_to_ask: true,
                        held_back: Some((place, self.shows)),
                        ..*self
                    });
                }
            }
        }
        if self.held_back.is_some() {
            // It arrives, or it is lost.
            let mut next = *self;
            next.accepts_something(rules);
            next.held_back = None;
            found(next);
            found(Self {
                held_back: None,
                ..*self
            });
        }
        // The Head is started again. It has stored the descriptor and the question. The session is
        // new, so nobody follows anything.
        found(Self {
            way: Way::Nothing,
            is_single: false,
            comes_next: None,
            follows: [Follow::Nothing; 2],
            wants_to_ask: true,
            follows_there: [false; 2],
            is_for_later: [false; 2],
            is_for_now: [false; 2],
            has_reason: false,
            is_waiting: false,
            is_in_doubt: true,
            has_no_answer: false,
            held_back: None,
            ..*self
        });
    }

    // What has to come of it

    /// Whatever is on its way arrives, and what follows from that.
    fn settles(&mut self, judge: &Judge, rules: Rules) {
        while !self.is_idle() {
            match (self.way, self.comes_next) {
                (Way::Nothing, Some(place)) => self.asks_to_follow(place),
                (Way::AsksForDescriptor | Way::AsksToFollow(..), _) => self.serves(),
                _ => self.hears(judge, rules),
            }
        }
    }

    /// Nothing goes wrong any more, and what is sent arrives before anything else changes. After a
    /// while there is rest. If not, this returns false.
    fn comes_to_rest(&mut self, judge: &Judge, rules: Rules, owner_approves: bool) -> bool {
        // Often enough for the node to notice who follows it.
        for _ in 0..12 {
            self.settles(judge, rules);
            (0..2).for_each(|place| self.reports(place, rules));
            self.wants_to_ask |= self.is_in_doubt;
            if self.wants_to_ask {
                self.asks(rules);
            }
            if owner_approves && self.question.is_some() {
                self.approves(rules);
            }
            self.is_waiting = false;
            if self.has_reason && !self.is_in_doubt {
                self.begins();
            }
            for place in 0..2 {
                if self.is_for_now[usize::from(place)] && self.can_ask_again(place, rules) {
                    self.asks_again(place);
                    self.settles(judge, rules);
                }
            }
        }
        self.way == Way::Nothing && !self.has_reason
    }

    /// Whether everything gets as it should be: soon, but for what the Head asks for again only after
    /// a while, and then also that.
    fn finds_peace(mut self, judge: &Judge, rules: Rules, owner_approves: bool) -> bool {
        let is_soon_right = self.comes_to_rest(judge, rules, owner_approves)
            && self.is_right(judge, |world, place| world.is_for_later[place]);
        for place in 0..2 {
            if self.can_ask_again(place, rules) {
                self.asks_again(place);
                self.settles(judge, rules);
            }
        }
        is_soon_right
            && self.comes_to_rest(judge, rules, owner_approves)
            && self.is_right(judge, |world, place| {
                place == 0 && world.first == Health::Refuses
            })
    }

    /// Whether the Head follows everything but where something else is all right as well, or has set
    /// the node aside for the right reason.
    fn is_right(&self, judge: &Judge, or: fn(&Self, usize) -> bool) -> bool {
        match judge.compare(self.stored, self.shows) {
            Some(Difference::None) => {
                let is_followed = |place: usize| {
                    self.follows_there[place]
                        && self.follows[place] == Follow::Present
                        && !self.is_for_now[place]
                };
                !self.is_set_aside
                    && self.question.is_none()
                    && (0..2).all(|place| is_followed(place) || or(self, place))
            }
            Some(Difference::Firmware) => false,
            Some(Difference::Offer) => self.is_set_aside && self.question == Some(self.shows),
            None => self.is_set_aside && self.question.is_none(),
        }
    }
}

/// Goes through all states. Returns how many there are, and how often the Head begins anew at most
/// when nothing goes wrong any more. Or it says what is wrong with the rules.
fn look_everywhere(rules: Rules) -> Result<(usize, usize), String> {
    let judge = Judge::new();
    let mut numbers = HashMap::from([(START, 0)]);
    let mut worlds = vec![START];
    // From which states each can come if nothing goes wrong, and what every beginning leads to.
    let mut before = vec![Vec::new()];
    let mut beginnings = Vec::new();
    let mut at = 0;
    while let Some(&world) = worlds.get(at) {
        if world.reads_wrongly(&judge) {
            return Err(format!(
                "a report is read by the wrong descriptor after {world:?}"
            ));
        }
        if ![false, true]
            .map(|it| world.finds_peace(&judge, rules, it))
            .iter()
            .all(|&it| it)
        {
            return Err(format!("nothing gets as it should be after {world:?}"));
        }
        let mut number = |next: World| {
            *numbers.entry(next).or_insert_with(|| {
                worlds.push(next);
                worlds.len() - 1
            })
        };
        let mut found = Vec::new();
        world.next(&judge, rules, |next, is_beginning| {
            found.push((number(next), is_beginning))
        });
        world.trouble(rules, |next| _ = number(next));
        before.resize_with(worlds.len(), Vec::new);
        for (next, is_beginning) in found {
            before[next].push(at);
            if is_beginning {
                beginnings.push((at, next));
            }
        }
        at += 1;
    }
    // In each round, the beginnings that at least so many others can follow.
    let mut most = 0;
    while !beginnings.is_empty() {
        let mut leads_to_one = vec![false; worlds.len()];
        let mut open: Vec<usize> = beginnings.iter().map(|&(from, _)| from).collect();
        while let Some(at) = open.pop() {
            if !std::mem::replace(&mut leads_to_one[at], true) {
                open.extend(&before[at]);
            }
        }
        let size = beginnings.len();
        beginnings.retain(|&(_, to)| leads_to_one[to]);
        if beginnings.len() == size {
            return Err("the Head can begin anew without end".to_owned());
        }
        most += 1;
    }
    Ok((worlds.len(), most))
}

#[test]
fn a_head_finds_back_to_a_node_whatever_has_happened() {
    let (states, most) = look_everywhere(ALL).expect("there is always peace");
    println!("{states} states, at most {most} beginnings until there is rest");
    assert!(states > 100_000 && most <= 4, "{states} {most}");
}

#[test]
fn each_of_the_rules_is_needed() {
    type Change = fn(&mut Rules);
    let changes: [(&str, Change); 15] = [
        ("a node need not ask", |it| {
            it.asks_if_nobody_follows = false
        }),
        ("the node asks only once", |it| {
            it.asks_until_there_is_an_answer = false
        }),
        ("a refused follow is a reason", |it| {
            it.has_no_reason_in_its_own_requests = false
        }),
        ("a refusal ends the beginning", |it| {
            it.goes_on_after_a_refusal = false
        }),
        ("no answer is no reason", |it| it.needs_an_answer = false),
        ("a descriptor that cannot be read is no reason", |it| {
            it.tries_again_to_read = false
        }),
        ("the Head forgets the descriptor", |it| {
            it.comes_back_to_the_descriptor = false
        }),
        ("the Head forgets a follow", |it| {
            it.comes_back_to_a_follow = false
        }),
        ("nobody asks for a follow again", |it| {
            it.asks_again_for_a_follow = false
        }),
        ("a wrong answer begins no follow", |it| {
            it.keeps_the_follow_of_a_wrong_answer = false
        }),
        ("the next beginning cuts off the one before", |it| {
            it.runs_to_its_end = false
        }),
        ("a reason can come too early", |it| {
            it.remembers_a_reason = false
        }),
        ("an approval is no reason", |it| {
            it.begins_after_an_approval = false
        }),
        ("a lost command ends the beginning", |it| {
            it.goes_on_after_a_lost_command = false
        }),
        ("a node that is set aside is still followed", |it| {
            it.forgets_what_it_sets_aside = false
        }),
    ];
    for (what, change) in changes {
        let mut rules = ALL;
        change(&mut rules);
        let fault = look_everywhere(rules).expect_err(what);
        println!("{what}: {fault:?}");
    }
}
