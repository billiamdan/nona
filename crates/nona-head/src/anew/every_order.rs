// SPDX-License-Identifier: MIT OR Apache-2.0

//! The code that decides when a Head begins anew, in every order of events of a small world.
//!
//! `crates/nona-capability/tests/anew.rs` has a model of the same rules, and shows what goes wrong
//! without each of them. Here the code of the Head itself takes the place of the model, and the
//! world around it is the same: a node with two capabilities, which can be started again, also with
//! other firmware; messages that get lost or come too late; somebody who forges a reset, or holds
//! back a report while the node gets other firmware; commands, also in the middle of a beginning,
//! after which the Head has to ask how things are; a descriptor that the Head has to refuse; and a
//! capability that has a fault for a while.
//!
//! From every state that can be reached the test tries peace: nothing goes wrong any more. Then the
//! Head begins anew only a few times more, whatever comes when, and it follows everything that the
//! node lets it follow, or the node is set aside for the right reason.
//!
//! The time stands still here. What has to wait for a while waits until the test says that this
//! while is over, which can be at any moment.
//!
//! In the end the test tries peace in a crowd as well: two people want one thing after the other from
//! the node, without a pause. There the time goes on, and the code also says when the Head has its
//! turn.

use std::collections::HashMap;
use std::sync::OnceLock;

use nona_capability::{
    Board, Capability, Data, Descriptor, Difference, Facts, Few, Kind, Links, Property, Report,
    SemanticType, Tier,
};

use super::{Anew, Next, Stage};

const NOW: u64 = 1;
/// So long it takes in the crowd until a request is answered.
const WAY: u64 = 1_000;

/// The descriptors that a node can show. The Head has stored the first one in the beginning.
const OLD: u8 = 0;
/// The same offer with other firmware.
const UPDATED: u8 = 1;
/// Another offer.
const OTHER: u8 = 2;
/// One that this Head refuses, because it is of a later version.
const LATER: u8 = 3;

/// They are read once and for all, because the test needs them very often.
fn descriptor(which: u8) -> Option<&'static Descriptor<'static>> {
    static READ: OnceLock<[Option<Descriptor<'static>>; 4]> = OnceLock::new();
    let read = |which| Descriptor::read(encode(which).leak()).ok();
    let all = READ.get_or_init(|| [OLD, UPDATED, OTHER, LATER].map(read));
    all[usize::from(which)].as_ref()
}

fn encode(which: u8) -> Vec<u8> {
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
    let facts = Facts {
        board: Board::SIMULATED,
        firmware: [which; 32],
        links: Links(1),
        sleep: 0,
    };
    let tier = match which {
        OTHER => Tier::Critical,
        _ => Tier::Routine,
    };
    let all = [(1, switch(Tier::Routine)), (2, switch(tier))];
    let mut buffer = [0; 200];
    let written = Descriptor::write(&facts, &all, &mut buffer).unwrap();
    let mut encoded = written.encoded().to_vec();
    if which == LATER {
        encoded[2] = 1; // the version
    }
    encoded
}

/// What the crate says about a stored descriptor and one that is shown.
fn compare(stored: u8, shown: u8) -> Option<Difference> {
    Some(descriptor(stored)?.compare(descriptor(shown)?))
}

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

/// What is on its way: a request of the Head, or the answer to it. There is only one at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Way {
    Nothing,
    AsksForDescriptor,
    /// The place of a capability, and the descriptor for which the request was made.
    AsksToFollow(u8, u8),
    Shows(u8),
    Follows(u8),
    Refuses(u8),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct World {
    /// This is always [`NOW`], but for the crowd.
    now: u64,
    way: Way,
    /// The code in question. A follow is named by the place of its capability.
    head: Anew<u8>,
    stored: u8,
    question: Option<u8>,
    /// The node has refused it, or it has run out. So it is right if the Head follows it only after
    /// a while.
    is_for_later: [bool; 2],
    /// What the conversation of the Head follows, and whether it has a reason for doubt. The code
    /// in question has to believe the same.
    is_followed: [bool; 2],
    is_in_doubt: bool,

    // The node
    shows: u8,
    follows: [Follow; 2],
    wants_to_ask: bool,
    /// It refuses every request for the first capability.
    refuses_first: bool,

    /// Somebody has held back a report since before the node was started again: the place, and the
    /// descriptor for which it was made.
    held_back: Option<(u8, u8)>,
}

impl World {
    /// Just admitted. The node asks something, because the session is new.
    fn start() -> Self {
        World {
            now: NOW,
            way: Way::Nothing,
            head: Anew::new(descriptor(OLD).unwrap(), false),
            stored: OLD,
            question: None,
            is_for_later: [false; 2],
            is_followed: [false; 2],
            is_in_doubt: true,
            shows: OLD,
            follows: [Follow::Nothing; 2],
            wants_to_ask: true,
            refuses_first: false,
            held_back: None,
        }
    }

    // What the Head does

    fn follows_there(&self, place: usize) -> bool {
        self.head.wanted[place].follow.is_some()
    }

    fn is_in_beginning(&self) -> bool {
        self.head.stage != Stage::Rest
    }

    /// The conversation has forgotten a follow. If the node reports to it, there is a reset.
    fn forgets(&mut self, place: u8) {
        // What somebody has held back belongs to this follow, and not to the next one.
        self.held_back = self.held_back.filter(|&(it, _)| it != place);
        let place = usize::from(place);
        self.is_followed[place] = false;
        if self.follows[place] == Follow::Present {
            self.follows[place] = Follow::Forgotten;
        }
    }

    /// Nothing is open, and the Head does what comes next. Returns whether it has asked something,
    /// and whether a beginning has begun with that.
    fn goes_on(&mut self) -> Option<bool> {
        assert_eq!(self.way, Way::Nothing);
        let was_in_beginning = self.is_in_beginning();
        let next = self.head.next(self.now);
        if self.is_in_doubt && !was_in_beginning {
            assert_eq!(next, Next::Nothing(None), "the Head only calls");
        }
        if self.head.is_set_aside() {
            assert!(!matches!(next, Next::Follow(..)), "nothing else goes there");
        }
        match next {
            Next::Read | Next::ReadOn => self.way = Way::AsksForDescriptor,
            Next::Follow(number, before) => {
                let place = number - 1;
                assert!(before.is_none_or(|before| before == place));
                self.forgets(place);
                self.is_for_later[usize::from(place)] = false;
                self.way = Way::AsksToFollow(place, self.stored);
            }
            Next::Nothing(_) => return None,
        }
        Some(next == Next::Read)
    }

    /// The conversation has accepted something from the node.
    fn accepts(&mut self) {
        self.is_in_doubt = false;
        self.head.has_accepted();
    }

    /// It has given up a message to the node.
    fn gives_up(&mut self) {
        self.is_in_doubt = true;
        self.head.has_doubt();
    }

    /// An answer arrives.
    fn hears(&mut self) {
        self.accepts();
        match std::mem::replace(&mut self.way, Way::Nothing) {
            Way::Shows(shown) => {
                let difference = compare(self.stored, shown);
                self.question = (difference == Some(Difference::Offer)).then_some(shown);
                if matches!(difference, Some(Difference::None | Difference::Firmware)) {
                    self.stored = shown;
                    self.head.is_as_approved(self.now);
                } else {
                    for place in self.head.is_other(self.now) {
                        self.forgets(place);
                    }
                }
            }
            // Whether the values are right or not: the follow has begun.
            Way::Follows(place) => {
                self.is_followed[usize::from(place)] = true;
                self.head.has_answered(self.now, place + 1, Some(place));
            }
            Way::Refuses(place) => {
                self.is_for_later[usize::from(place)] = true;
                self.head.has_answered(self.now, place + 1, None);
            }
            other => unreachable!("this is no answer: {other:?}"),
        }
    }

    /// The conversation has given up the request.
    fn gets_no_answer(&mut self) {
        let asked = match std::mem::replace(&mut self.way, Way::Nothing) {
            Way::AsksToFollow(place, _) | Way::Refuses(place) => Some(place),
            Way::Follows(place) => {
                // The node believes that it has begun.
                self.forgets(place);
                Some(place)
            }
            _ => None,
        };
        self.head
            .has_no_answer(self.now, asked.map(|place| place + 1));
        assert!(!self.is_in_beginning(), "then the beginning is over");
    }

    /// The owner approves what the Head has asked about.
    fn approves(&mut self) {
        let approved = self.question.take().expect("there is a question");
        assert_ne!(approved, self.stored, "nobody asks about what is approved");
        self.stored = approved;
        self.head.is_approved(descriptor(approved).unwrap());
    }

    // What the node does

    /// A request arrives.
    fn serves(&mut self) {
        self.way = match self.way {
            Way::AsksForDescriptor => Way::Shows(self.shows),
            Way::AsksToFollow(place, made_for) => {
                if made_for != self.shows || (place == 0 && self.refuses_first) {
                    Way::Refuses(place)
                } else {
                    self.follows[usize::from(place)] = Follow::Present;
                    Way::Follows(place)
                }
            }
            other => unreachable!("this is no request: {other:?}"),
        };
    }

    /// The node has something to report, and says it to whoever follows it.
    fn reports(&mut self, place: usize) {
        let asks_for_it = matches!(self.way, Way::AsksToFollow(it, _) if usize::from(it) == place);
        match self.follows[place] {
            // What arrives there was made for the descriptor by which the Head reads it.
            Follow::Present => {
                assert_eq!(self.shows, self.stored);
                self.accepts();
                _ = self.head.has_news(self.now, place as u8);
            }
            // The reset comes behind the request for the new follow, and then it says nothing.
            Follow::Forgotten if asks_for_it => {}
            Follow::Forgotten => self.follows[place] = Follow::Ended,
            Follow::Ended => {
                self.follows[place] = Follow::Nothing;
                self.wants_to_ask = true;
            }
            Follow::Nothing => {}
        }
    }

    fn asks(&mut self) {
        self.wants_to_ask = false;
        self.accepts();
        self.head.has_reason();
    }

    /// Whether the Head would read the report that was held back by a descriptor in which the
    /// number means something else.
    fn reads_wrongly(&self) -> bool {
        self.held_back.is_some_and(|(place, made_for)| {
            self.follows_there(usize::from(place))
                && !matches!(
                    compare(made_for, self.stored),
                    Some(Difference::None | Difference::Firmware)
                )
        })
    }

    /// The node is started again, perhaps with other firmware.
    fn starts_again(&mut self, shows: u8) {
        self.shows = shows;
        self.follows = [Follow::Nothing; 2];
        self.wants_to_ask = true;
    }

    // What can happen

    /// Everything that can come next if nothing goes wrong, and whether it is a beginning.
    fn next(&self, mut found: impl FnMut(Self, bool)) {
        let mut is_possible = |what: &dyn Fn(&mut Self)| {
            let mut next = self.clone();
            what(&mut next);
            found(next, false);
        };
        match self.way {
            Way::Nothing => {}
            Way::AsksForDescriptor | Way::AsksToFollow(..) => is_possible(&|it| it.serves()),
            _ => is_possible(&|it| it.hears()),
        }
        if self.wants_to_ask {
            is_possible(&|it| it.asks());
        }
        if self.question.is_some() {
            is_possible(&|it| it.approves());
        }
        if self.is_in_doubt {
            // The Head calls the node.
            is_possible(&|it| it.wants_to_ask = true);
        }
        if self.way == Way::Nothing && !self.head.is_set_aside() {
            // Somebody gives a command for the second capability, perhaps in the middle of a
            // beginning. The node carries it out, or it refuses it because it has another
            // descriptor.
            is_possible(&|it| {
                it.head.has_command(NOW, 2);
                it.accepts();
                if it.shows != it.stored {
                    it.head.has_reason();
                }
            });
        }
        // What had to wait has waited long enough.
        if self.head.not_before > NOW {
            is_possible(&|it| it.head.not_before = 0);
        }
        for place in 0..2 {
            if self.head.wanted[place].last.is_some() {
                is_possible(&|it| it.head.wanted[place].last = None);
            }
            if self.follows[place] != Follow::Nothing {
                // Something has changed there.
                is_possible(&|it| it.reports(place));
            }
        }
        if self.way == Way::Nothing {
            let mut next = self.clone();
            if let Some(is_beginning) = next.goes_on() {
                found(next, is_beginning);
            }
        }
    }

    /// Everything that can go wrong next.
    fn trouble(&self, mut found: impl FnMut(Self)) {
        let changed = |what: &dyn Fn(&mut Self)| {
            let mut next = self.clone();
            what(&mut next);
            next
        };
        if self.way == Way::Nothing && !self.head.is_set_aside() {
            // A command gets no answer. The Head gives it up after ten seconds, or later the
            // conversation does, and only then the Head doubts.
            found(changed(&|it| it.head.has_command(NOW, 2)));
            found(changed(&|it| {
                it.head.has_command(NOW, 2);
                it.gives_up();
            }));
        }
        if let Way::Shows(_) = self.way {
            // The answer is one that the Head has to refuse.
            found(changed(&|it| {
                it.accepts();
                it.way = Way::Nothing;
                it.head.cannot_read(NOW);
                assert!(!it.is_in_beginning());
            }));
        }
        if self.way != Way::Nothing {
            // The Head gives up its request, because somebody wants something and does not get to it.
            // That is no doubt. One for a follow it only makes once more.
            found(changed(&|it| match it.way {
                Way::AsksToFollow(place, _) | Way::Follows(place) | Way::Refuses(place) => {
                    it.way = Way::Nothing;
                    it.forgets(place);
                }
                _ => {
                    it.gets_no_answer();
                    it.head.has_reason();
                }
            }));
            // The request or its answer gets lost, however often it is repeated.
            found(changed(&|it| {
                it.gives_up();
                it.gets_no_answer();
            }));
        }
        for place in 0..2 {
            // A report comes so late that the Head has given up the follow.
            if self.follows_there(place) {
                found(changed(&|it| {
                    assert_eq!(it.head.has_ended(place as u8), Some(place as u8 + 1));
                    it.forgets(place as u8);
                    it.is_for_later[place] = true;
                }));
            }
            if matches!(self.follows[place], Follow::Present | Follow::Forgotten) {
                // Somebody forges a reset, or one overtakes a request.
                found(changed(&|it| it.follows[place] = Follow::Ended));
                // A report gets lost, however often it is repeated.
                found(changed(&|it| {
                    it.follows[place] = Follow::Ended;
                    it.wants_to_ask = true;
                }));
            }
        }
        found(changed(&|it| it.refuses_first = !it.refuses_first));
        for shows in [OLD, UPDATED, OTHER, LATER] {
            found(changed(&|it| it.starts_again(shows)));
            for place in 0..2 {
                // Its last report is still on its way.
                if self.follows[usize::from(place)] == Follow::Present && self.held_back.is_none() {
                    found(changed(&|it| {
                        it.held_back = Some((place, it.shows));
                        it.starts_again(shows);
                    }));
                }
            }
        }
        if self.held_back.is_some() {
            // It arrives, or it is lost.
            found(changed(&|it| {
                it.accepts();
                it.held_back = None;
            }));
            found(changed(&|it| it.held_back = None));
        }
        // The Head is started again. It has stored the descriptor, the question and whether the
        // node is set aside. The session is new, so nobody follows anything.
        found(changed(&|it| {
            it.head = Anew::new(descriptor(it.stored).unwrap(), it.head.is_set_aside());
            (it.is_followed, it.is_in_doubt) = ([false; 2], true);
            it.way = Way::Nothing;
            it.is_for_later = [false; 2];
            it.follows = [Follow::Nothing; 2];
            it.wants_to_ask = true;
            it.held_back = None;
        }));
        // The two make another session while both are running. What was open is lost, and the node
        // asks something right after it.
        found(changed(&|it| {
            it.is_in_doubt = true;
            it.head.has_new_session(NOW);
            assert!(!it.is_in_beginning());
            if it.way != Way::Nothing {
                it.gets_no_answer();
            }
            for place in 0..2 {
                _ = it.head.has_ended(place as u8);
                it.is_followed[place] = false;
            }
            it.follows = [Follow::Nothing; 2];
            it.wants_to_ask = true;
            it.held_back = None;
        }));
    }

    // What has to come of it

    /// Whatever is on its way arrives, and what follows from that, until the Head is at rest.
    fn settles(&mut self) {
        while self.way != Way::Nothing || self.is_in_beginning() {
            match self.way {
                Way::Nothing => assert!(self.goes_on().is_some(), "a beginning goes on"),
                Way::AsksForDescriptor | Way::AsksToFollow(..) => self.serves(),
                _ => self.hears(),
            }
        }
    }

    /// Nothing goes wrong any more, and what is sent arrives before anything else changes. After a
    /// while there is rest. If not, this returns false.
    fn comes_to_rest(&mut self, owner_approves: bool) -> bool {
        // Often enough for the node to notice who follows it.
        for _ in 0..12 {
            self.settles();
            (0..2).for_each(|place| self.reports(place));
            self.wants_to_ask |= self.is_in_doubt;
            if self.wants_to_ask {
                self.asks();
            }
            if owner_approves && self.question.is_some() {
                self.approves();
            }
            self.head.not_before = 0;
            if self.head.has_reason {
                assert_eq!(self.goes_on(), Some(true), "there is a reason");
            } else if self.goes_on() == Some(false) {
                // It asks for what is missing, and does not have to wait.
                self.settles();
            }
        }
        self.way == Way::Nothing && !self.head.has_reason
    }

    /// Whether everything gets as it should be: soon, but for what the Head asks for again only
    /// after a while, and then also that.
    fn finds_peace(mut self, owner_approves: bool) -> bool {
        let is_soon_right = self.comes_to_rest(owner_approves)
            && self.is_right(|world, place| world.is_for_later[place]);
        for place in 0..2 {
            self.head.wanted[place].last = None;
        }
        while self.goes_on().is_some() {
            self.settles();
        }
        is_soon_right
            && self.comes_to_rest(owner_approves)
            && self.is_right(|world, place| place == 0 && world.refuses_first)
    }

    /// The same if two people want something all the time, and the next thing as soon as there is an
    /// answer. They read something else, or they switch the first capability. Then the Head knows
    /// how that one is only for moments, but again and again. For the rest it is as if they were not
    /// there. And nobody waits for more than one request of the Head's own. One more goes out after each
    /// refusal because the node shows another descriptor. With that the Head reads the new descriptor. If
    /// it may not do that yet, it asks for something else that it wants.
    fn finds_peace_in_a_crowd(mut self, they_switch: bool) -> bool {
        let mut was_refused = false;
        // The one who has waited longer, and how many of these each of them has waited for.
        let mut person = 0;
        let mut waited = [0; 2];
        let mut has_known = [false; 2];
        // By then every wait is over, however long, and some beginnings have come to their end.
        let end = 1_600;
        for time in 0..end {
            (0..2).for_each(|place| self.reports(place));
            self.wants_to_ask |= self.is_in_doubt;
            if self.wants_to_ask {
                self.asks();
            }
            if self.question.is_some() {
                self.approves();
            }
            let is_free = self.way == Way::Nothing;
            let is_in_use = !self.head.is_set_aside();
            // Each of them waits for the answer of the other one, and then for their own.
            let they_wait = if was_refused { 0 } else { 2 * WAY };
            if is_free && is_in_use && !self.head.has_turn(self.now, they_wait) {
                assert!(waited[person] <= 1, "{} requests", waited[person]);
                assert!(
                    !was_refused || self.now < self.head.not_before,
                    "the Head has to read the descriptor first"
                );
                if they_switch {
                    self.head.has_command(self.now, 1);
                }
                self.now += WAY;
                self.accepts();
                was_refused = self.shows != self.stored;
                if was_refused {
                    self.head.has_reason();
                }
                waited[person] = 0;
                person = 1 - person;
            } else {
                if is_free {
                    let has_asked = self.goes_on().is_some();
                    assert!(
                        has_asked || !is_in_use,
                        "it has its turn, and wants nothing"
                    );
                    waited = waited.map(|count| count + u32::from(!was_refused));
                    was_refused = false;
                }
                if !is_in_use {
                    // Nobody gets anything from this node.
                    waited = [0; 2];
                }
                if let Way::AsksForDescriptor | Way::AsksToFollow(..) = self.way {
                    self.serves();
                }
                self.now += WAY;
                if self.way != Way::Nothing {
                    self.hears();
                }
            }
            if time >= end - 300 {
                (0..2).for_each(|place| has_known[place] |= self.knows(place));
            }
        }
        let is_known = (has_known[0] || self.refuses_first) && has_known[1];
        let is_right = match they_switch {
            true => self.is_right(|_, place| place == 0),
            false => self.is_right(|world, place| place == 0 && world.refuses_first),
        };
        is_right && (self.head.is_set_aside() || is_known)
    }

    /// Whether the Head knows how this capability is.
    fn knows(&self, place: usize) -> bool {
        self.follows_there(place)
            && self.follows[place] == Follow::Present
            && self.head.wanted[place].out_of_date.is_none()
    }

    /// Whether the Head follows everything but where something else is all right as well, or has
    /// set the node aside for the right reason.
    fn is_right(&self, or: fn(&Self, usize) -> bool) -> bool {
        let is_set_aside = self.head.is_set_aside();
        match compare(self.stored, self.shows) {
            Some(Difference::None) => {
                !is_set_aside
                    && self.question.is_none()
                    && (0..2).all(|place| self.knows(place) || or(self, place))
            }
            Some(Difference::Firmware) => false,
            Some(Difference::Offer) => is_set_aside && self.question == Some(self.shows),
            None => is_set_aside && self.question.is_none(),
        }
    }
}

/// Says what is wrong with the first of these states that has a fault. They have nothing to do with
/// each other, so every processor gets a part of them.
fn look_at_each(worlds: &[World]) -> Result<(), String> {
    let look = |world: &World| {
        let believes = [0, 1].map(|place| world.follows_there(place));
        if believes != world.is_followed {
            return Err(format!(
                "the conversation follows something else after {world:?}"
            ));
        }
        if world.reads_wrongly() {
            return Err(format!(
                "a report is read by the wrong descriptor after {world:?}"
            ));
        }
        if ![false, true]
            .iter()
            .all(|&it| world.clone().finds_peace(it))
        {
            return Err(format!("nothing gets as it should be after {world:?}"));
        }
        for they_switch in [false, true] {
            if !world.clone().finds_peace_in_a_crowd(they_switch) {
                return Err(format!("people keep the Head out for good after {world:?}"));
            }
        }
        Ok(())
    };
    let count = std::thread::available_parallelism().map_or(1, usize::from);
    let part = worlds.len().div_ceil(count);
    std::thread::scope(|scope| {
        let parts = worlds
            .chunks(part)
            .map(|part| scope.spawn(move || part.iter().try_for_each(look)));
        let parts: Vec<_> = parts.collect();
        let mut results = parts.into_iter().map(|part| part.join().expect("it ends"));
        results.find(Result::is_err).unwrap_or(Ok(()))
    })
}

/// Goes through all states. Returns how many there are, and how often the Head begins anew at most
/// when nothing goes wrong any more. Or it says what is wrong.
fn look_everywhere() -> Result<(usize, usize), String> {
    let mut numbers = HashMap::from([(World::start(), 0)]);
    let mut worlds = vec![World::start()];
    // From which states each can come if nothing goes wrong, and what every beginning leads to.
    let mut before = vec![Vec::new()];
    let mut beginnings = Vec::new();
    let mut at = 0;
    while let Some(world) = worlds.get(at).cloned() {
        let mut number = |next: World| {
            *numbers.entry(next).or_insert_with_key(|next| {
                worlds.push(next.clone());
                worlds.len() - 1
            })
        };
        let mut found = Vec::new();
        world.next(|next, is_beginning| found.push((number(next), is_beginning)));
        world.trouble(|next| _ = number(next));
        before.resize_with(worlds.len(), Vec::new);
        for (next, is_beginning) in found {
            before[next].push(at);
            if is_beginning {
                beginnings.push((at, next));
            }
        }
        at += 1;
    }
    look_at_each(&worlds)?;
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
    let (states, most) = look_everywhere().expect("there is always peace");
    println!("{states} states, at most {most} beginnings until there is rest");
    assert!(states > 100_000 && most <= 4, "{states} {most}");
}
