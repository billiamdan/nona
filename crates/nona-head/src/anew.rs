// SPDX-License-Identifier: MIT OR Apache-2.0

//! When a Head begins anew with a node, and what it does then (`spec/03-node-interface.md`, section
//! 1.3, and `spec/04-descriptor.md`, section 5). And when that goes before what people want.
//!
//! This only decides. Whoever owns it sends what it says, one request at a time, and tells it what
//! has come of that. Times are in milliseconds.

#[cfg(test)]
mod every_order;

use nona_capability::{Descriptor, Kind};

/// So much time passes between the end of a beginning and the next one.
const REST: u64 = 10_000;
/// And so much if the descriptor could not be read.
const LONG_REST: u64 = 60_000;
/// If the Head has not found out so long after a command how things are, everybody hears that nobody
/// knows it. Usually it takes a moment, and then nobody has to hear of that.
const MOMENT: u64 = 2_000;
/// If people want something all the time, the Head waits so many times as long as they do, and then it
/// goes first. On a link that they fill completely, that can cost each of them a command or two. In
/// trials with many links, full ones and others, about one command in a hundred came too late because of
/// it, on average (`docs/decisions/0048-how-nonad-works.md`, which also names the worst).
const TIMES_AS_LONG: u64 = 20;

/// Something that the Head wants to follow at a node. `F` stands for a follow of the conversation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Wanted<F> {
    /// The number of the capability.
    number: u8,
    /// How long a report of it holds.
    holds: u64,
    follow: Option<F>,
    /// When the last attempt to follow it has ended, or when the last report has arrived. `None`
    /// before the first of these, and after a command: then the Head does not wait.
    last: Option<u64>,
    /// What the Head has heard of it is out of date since this time. Then a command has gone out that
    /// is about it, and the Head has got no answer about it since.
    out_of_date: Option<u64>,
}

impl<F> Wanted<F> {
    /// Whether the Head has to ask for it.
    fn is_missing(&self) -> bool {
        self.follow.is_none() || self.out_of_date.is_some()
    }

    /// From when on the Head asks for it, if it is missing.
    fn due_at(&self) -> u64 {
        match self.last {
            Some(last) => last.saturating_add(self.holds),
            None => self.out_of_date.unwrap_or(0),
        }
    }
}

/// How far a beginning has come.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Stage {
    /// None is under way.
    Rest,
    /// The descriptor is not there yet.
    Reads,
    /// The one at this place comes next, or the Head has asked for it already.
    Follows(usize),
}

/// The next request that the Head makes by itself. If the Head gives up one to follow something, it
/// need not say so: [`Anew::next`] comes back to that.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub(crate) enum Next<F> {
    /// Read the descriptor from the start.
    Read,
    /// Read the next part of it.
    ReadOn,
    /// Forget this follow of the capability, if there is one, and ask to follow it again.
    Follow(u8, Option<F>),
    /// Nothing, or not before this time.
    Nothing(Option<u64>),
}

/// What the Head has to know about a node to find out when it begins anew.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Anew<F> {
    /// The events first, because what they say is soon worth nothing.
    wanted: Vec<Wanted<F>>,
    stage: Stage,
    /// There is a reason for a beginning, or more than one.
    has_reason: bool,
    /// The next one does not start before this time.
    not_before: u64,
    is_set_aside: bool,
    /// The Head has accepted nothing from the node since the session is new, or since it had
    /// another reason to doubt. So it may be that the node does not have this session.
    is_in_doubt: bool,
    /// The same since a request of the Head's own has got no answer.
    is_unanswered: bool,
    /// Since when the Head wants something and people go first. Each turn of its own ends that.
    waits_since: Option<u64>,
}

impl<F: Copy + PartialEq> Anew<F> {
    /// The descriptor is the one that the owner has approved.
    pub fn new(descriptor: &Descriptor<'_>, is_set_aside: bool) -> Self {
        Anew {
            wanted: Self::list(descriptor),
            stage: Stage::Rest,
            has_reason: false,
            not_before: 0,
            is_set_aside,
            is_in_doubt: true,
            is_unanswered: false,
            waits_since: None,
        }
    }

    /// Everything that can be followed.
    fn list(descriptor: &Descriptor<'_>) -> Vec<Wanted<F>> {
        let all = descriptor.capabilities().filter_map(|(number, it)| {
            let wanted = Wanted {
                number,
                holds: u64::from(it.report()?.holds) * 1000,
                follow: None,
                last: None,
                out_of_date: None,
            };
            Some((matches!(it.kind, Kind::Event(_)), wanted))
        });
        let (events, properties): (Vec<_>, Vec<_>) = all.partition(|(is_event, _)| *is_event);
        let both = events.into_iter().chain(properties);
        both.map(|(_, wanted)| wanted).collect()
    }

    /// Whether the Head has its turn now, although somebody wants something. If not, what they want
    /// goes out. This is for a moment at which no other request is open. `they_wait` is how long the next
    /// person will have waited when they have what they want.
    ///
    /// **What people want goes first,** because it is not good for long. But if they want one thing
    /// after the other, they must not keep the Head from its own requests for good. So if it wants
    /// something as well, it has its turn when it has waited twenty times as long as they do
    /// ([`TIMES_AS_LONG`]).
    pub fn has_turn(&mut self, now: u64, they_wait: u64) -> bool {
        if matches!(self.wants(now), Next::Nothing(_)) {
            return false;
        }
        let since = *self.waits_since.get_or_insert(now);
        now.saturating_sub(since) >= TIMES_AS_LONG.saturating_mul(they_wait)
    }

    /// What the Head asks next by itself. This is for a moment at which no other request is open,
    /// and nobody wants anything or the Head has its turn ([`Anew::has_turn`]).
    pub fn next(&mut self, now: u64) -> Next<F> {
        let next = self.wants(now);
        match next {
            Next::Read => {
                // However many reasons there were, there is one beginning.
                (self.has_reason, self.is_unanswered) = (false, false);
                self.stage = Stage::Reads;
            }
            Next::Follow(number, _) => {
                if let Some(wanted) = self.wanted.iter_mut().find(|it| it.number == number) {
                    wanted.follow = None;
                }
            }
            Next::ReadOn | Next::Nothing(_) => {}
        }
        self.waits_since = None;
        next
    }

    /// The same, and nothing changes.
    fn wants(&self, now: u64) -> Next<F> {
        let follow = |it: &Wanted<F>| Next::Follow(it.number, it.follow);
        match self.stage {
            Stage::Reads => return Next::ReadOn,
            Stage::Follows(place) if place < self.wanted.len() => {
                return follow(&self.wanted[place]);
            }
            // The list has become shorter since then.
            Stage::Follows(_) | Stage::Rest => {}
        }
        if self.is_in_doubt {
            // The Head only calls. Then the node asks something first, and that is a reason, too.
            return Next::Nothing(None);
        }
        if self.has_reason && now >= self.not_before {
            return Next::Read;
        }
        let mut until = self.has_reason.then_some(self.not_before);
        let missing = self.wanted.iter().filter(|it| it.is_missing());
        // What the Head has wanted for longest. Otherwise somebody who gives one command after the
        // other for one property could keep it from all behind that one.
        if !self.is_set_aside
            && let Some(first) = missing.min_by_key(|it| it.due_at())
        {
            let at = first.due_at();
            if now >= at {
                return follow(first);
            }
            until = Some(until.map_or(at, |until| until.min(at)));
        }
        Next::Nothing(until)
    }

    /// The beginning is over, whatever has come of it.
    fn end(&mut self, now: u64) {
        self.stage = Stage::Rest;
        self.not_before = now.saturating_add(REST);
    }

    fn follow_from(&mut self, now: u64, place: usize) {
        if place < self.wanted.len() {
            self.stage = Stage::Follows(place);
        } else {
            self.end(now);
        }
    }

    // What has happened

    /// The two have a new session. What the Head followed in the one before is over, and the
    /// conversation says so by itself. If this was in the middle of a beginning, that is over, too.
    pub fn has_new_session(&mut self, now: u64) {
        self.is_in_doubt = true;
        if self.stage != Stage::Rest {
            self.end(now);
        }
    }

    /// The Head has accepted something from the node, whatever it is.
    pub fn has_accepted(&mut self) {
        // This request of its own had got no answer. Now the node is there, and may not know that
        // the Head wants something.
        self.has_reason |= self.is_unanswered;
        (self.is_in_doubt, self.is_unanswered) = (false, false);
    }

    /// The conversation has given up a message to the node, or there is another reason to doubt
    /// that the node has the session (`spec/02-session.md`, section 3.10).
    pub fn has_doubt(&mut self) {
        self.is_in_doubt = true;
    }

    /// The node has asked something. Or the Head has given up a request of its own, because somebody
    /// wanted something. Or the owner has approved a descriptor. Or the node has refused somebody's
    /// request in a way that shows that the two do not agree about what it has. **If it does
    /// not let the Head follow something, that is no reason,** because then a single capability with
    /// a fault would keep the Head busy without end.
    pub fn has_reason(&mut self) {
        self.has_reason = true;
    }

    /// The node shows the approved descriptor, or one that is only of other firmware.
    pub fn is_as_approved(&mut self, now: u64) {
        self.is_set_aside = false;
        self.follow_from(now, 0);
    }

    /// The node shows something else. It is set aside, and the Head must forget these follows.
    /// Otherwise a report that somebody has held back could be read by another descriptor one day.
    pub fn is_other(&mut self, now: u64) -> Vec<F> {
        self.is_set_aside = true;
        self.end(now);
        let follows = self.wanted.iter_mut().filter_map(|it| {
            it.out_of_date = None;
            it.follow.take()
        });
        follows.collect()
    }

    /// The descriptor cannot be read to the end. The Head has learned nothing, and tries it again a
    /// little later, from the start.
    pub fn cannot_read(&mut self, now: u64) {
        self.end(now);
        self.has_reason = true;
        self.not_before = now.saturating_add(LONG_REST);
    }

    /// The owner has approved this descriptor. The node is not back before it has shown that it has
    /// this one.
    pub fn is_approved(&mut self, descriptor: &Descriptor<'_>) {
        self.wanted = Self::list(descriptor);
        self.has_reason = true;
    }

    /// The follow of this capability has begun, also if the Head had to refuse the first values. Or
    /// there is none, because the node has refused it or has no room for it.
    pub fn has_answered(&mut self, now: u64, number: u8, follow: Option<F>) {
        self.ends_attempt(now, number, follow);
        if let Some(wanted) = self.wanted.iter_mut().find(|it| it.number == number) {
            // There is one request at a time. So this one went out when no command was open, and the
            // answer is younger than all of them.
            wanted.out_of_date = None;
        }
        if let Stage::Follows(place) = self.stage {
            self.follow_from(now, place + 1);
        }
    }

    /// The wait until the next attempt counts from here. Otherwise a Head would ask without a pause
    /// where an answer takes longer than that.
    fn ends_attempt(&mut self, now: u64, number: u8, follow: Option<F>) {
        if let Some(wanted) = self.wanted.iter_mut().find(|it| it.number == number) {
            (wanted.follow, wanted.last) = (follow, Some(now));
        }
    }

    /// A request of the Head's own has got no answer: the one to follow this capability, or one to
    /// read the descriptor.
    pub fn has_no_answer(&mut self, now: u64, number: Option<u8>) {
        self.is_unanswered = true;
        if let Some(number) = number {
            self.ends_attempt(now, number, None);
        }
        if self.stage != Stage::Rest {
            self.end(now);
        }
    }

    /// Something has arrived for this follow. Returns the number of the capability.
    pub fn has_news(&mut self, now: u64, follow: F) -> Option<u8> {
        let wanted = self.wanted.iter_mut().find(|it| it.follow == Some(follow));
        wanted.map(|it| {
            if it.out_of_date.is_none() {
                it.last = Some(now);
            }
            it.number
        })
    }

    /// A command has gone out that is about this property. From now on, what the Head has heard of it
    /// is out of date, and it asks for it again when it has its turn. **A report does not end that,**
    /// because it can be from before the command and arrive after it (`spec/03-node-interface.md`,
    /// section 4.4).
    pub fn has_command(&mut self, now: u64, number: u8) {
        if let Some(wanted) = self.wanted.iter_mut().find(|it| it.number == number) {
            wanted.out_of_date.get_or_insert(now);
            wanted.last = None;
        }
    }

    /// Whether what the Head has heard of this can be from before a command.
    pub fn is_out_of_date(&self, number: u8) -> bool {
        let mut wanted = self.wanted.iter();
        wanted.any(|it| it.number == number && it.out_of_date.is_some())
    }

    /// This follow is over. Returns the number of the capability.
    pub fn has_ended(&mut self, follow: F) -> Option<u8> {
        let wanted = self.wanted.iter_mut().find(|it| it.follow == Some(follow));
        wanted.map(|it| {
            it.follow = None;
            it.number
        })
    }

    /// Whether the Head has accepted nothing from the node since the session is new, or since it
    /// had another reason to doubt that the node has it.
    pub fn is_in_doubt(&self) -> bool {
        self.is_in_doubt
    }

    /// The numbers of the capabilities of which nobody can say any more how they are, and when there
    /// is another one: what the Head would have to ask for by now and does not, because it only calls,
    /// and what it does not find out after a command.
    pub fn is_unknown(&self, now: u64) -> (Vec<u8>, Option<u64>) {
        let is_silent = self.is_in_doubt && self.stage == Stage::Rest;
        let from = |it: &Wanted<F>| {
            let missing = (is_silent && it.follow.is_none()).then(|| it.due_at());
            let old = it.out_of_date.map(|since| since.saturating_add(MOMENT));
            missing.into_iter().chain(old).min()
        };
        let wanted = self.wanted.iter();
        let all = wanted.filter_map(|it| Some((it.number, from(it)?)));
        let (unknown, later): (Vec<_>, Vec<_>) = all.partition(|(_, from)| *from <= now);
        let until = later.iter().map(|(_, from)| *from).min();
        (unknown.iter().map(|(number, _)| *number).collect(), until)
    }

    /// Whether the node waits for the owner, or for other firmware.
    pub fn is_set_aside(&self) -> bool {
        self.is_set_aside
    }
}

#[cfg(test)]
mod tests {
    use nona_capability::{
        Board, Capability, Data, Descriptor, Event, Facts, Few, Kind, Links, Property, Report,
        SemanticType,
    };

    use super::{Anew, Next};

    const SWITCH: Capability = Capability {
        what: SemanticType::SWITCH,
        kind: Kind::Property(Property {
            values: Few::EMPTY,
            is_readable: true,
            written: None,
            followed: Some(Report {
                pause: 100,
                holds: 60,
                step: None,
            }),
        }),
    };

    /// These switches, and these buttons whose reports hold for an hour.
    fn descriptor(switches: &[u8], buttons: &[u8]) -> Descriptor<'static> {
        let of_switch = |&number: &u8| {
            let Kind::Property(mut property) = SWITCH.kind else {
                unreachable!("a switch is a property");
            };
            property.values = Few::new(&[Data::Truth]).unwrap();
            let kind = Kind::Property(property);
            (number, Capability { kind, ..SWITCH })
        };
        let of_button = |&number: &u8| {
            let choices = nona_capability::Choices::new(&[1, 2]).unwrap();
            let event = Event {
                values: Few::new(&[Data::Choice(choices)]).unwrap(),
                report: Report {
                    pause: 100,
                    holds: 3600,
                    step: None,
                },
            };
            let what = SemanticType::BUTTON;
            let kind = Kind::Event(event);
            (number, Capability { what, kind })
        };
        let facts = Facts {
            board: Board::SIMULATED,
            firmware: [0; 32],
            links: Links(1),
            sleep: 0,
        };
        let mut all: Vec<_> = switches.iter().map(of_switch).collect();
        all.extend(buttons.iter().map(of_button));
        all.sort_by_key(|(number, _)| *number);
        Descriptor::write(&facts, &all, vec![0; 4096].leak()).unwrap()
    }

    /// The node has asked something at this time, and shows what it should. Every follow begins.
    fn begin(head: &mut Anew<u8>, now: u64) -> Vec<u8> {
        assert_eq!(head.next(now), Next::Read);
        head.is_as_approved(now);
        let mut asked = Vec::new();
        while let Next::Follow(number, _) = head.next(now) {
            head.has_answered(now, number, Some(number));
            asked.push(number);
        }
        asked
    }

    #[test]
    fn the_events_come_first() {
        let mut head = Anew::new(&descriptor(&[1, 3], &[2, 4]), false);
        head.has_accepted();
        head.has_reason();
        assert_eq!(begin(&mut head, 1_000), [2, 4, 1, 3]);
        assert_eq!(head.next(1_000), Next::Nothing(None));
    }

    #[test]
    fn a_descriptor_that_cannot_be_read_is_asked_for_again_after_a_minute() {
        let mut head = Anew::new(&descriptor(&[1], &[]), false);
        head.has_accepted();
        head.has_reason();
        assert_eq!(begin(&mut head, 1_000), [1]);
        head.has_reason();
        assert_eq!(head.next(11_000), Next::Read);
        head.cannot_read(12_000);
        // Until then the Head goes on with what it has, and other reasons change nothing.
        head.has_reason();
        assert_eq!(head.has_news(13_000, 1), Some(1));
        assert_eq!(head.next(13_000), Next::Nothing(Some(72_000)));
        assert_eq!(begin(&mut head, 72_000), [1]);
        assert_eq!(head.next(100_000), Next::Nothing(None));
    }

    #[test]
    fn ten_seconds_pass_between_the_end_of_a_beginning_and_the_next_one() {
        let mut head = Anew::new(&descriptor(&[1], &[]), false);
        head.has_accepted();
        head.has_reason();
        assert_eq!(head.next(1_000), Next::Read);
        // The answer takes a while, and there are two more reasons in the meantime.
        head.has_reason();
        head.is_as_approved(5_000);
        assert_eq!(head.next(5_000), Next::Follow(1, None));
        head.has_reason();
        head.has_answered(7_000, 1, Some(9));
        assert_eq!(head.next(7_000), Next::Nothing(Some(17_000)));
        assert_eq!(head.next(16_999), Next::Nothing(Some(17_000)));
        assert_eq!(head.next(17_000), Next::Read);
        // It takes its own follow back with the next request for it, and there is one beginning
        // only.
        head.is_as_approved(17_000);
        assert_eq!(head.next(17_000), Next::Follow(1, Some(9)));
        head.has_answered(17_000, 1, Some(10));
        assert_eq!(head.next(40_000), Next::Nothing(None));
    }

    /// Whatever ends a beginning, the next one waits. Otherwise a node that shows another offer could
    /// make the Head read its descriptor again and again.
    #[test]
    fn a_beginning_that_comes_to_nothing_is_followed_by_ten_seconds_as_well() {
        let ends: [fn(&mut Anew<u8>); 4] = [
            |head| assert!(head.is_other(1_000).is_empty()),
            |head| head.has_no_answer(1_000, None),
            |head| head.has_new_session(1_000),
            |head| head.is_as_approved(1_000),
        ];
        for end in ends {
            let mut head = Anew::new(&descriptor(&[], &[]), false);
            head.has_accepted();
            head.has_reason();
            assert_eq!(head.next(1_000), Next::Read);
            end(&mut head);
            if head.is_in_doubt() {
                head.has_accepted();
            }
            head.has_reason();
            assert_eq!(head.next(1_000), Next::Nothing(Some(11_000)));
            assert_eq!(head.next(11_000), Next::Read);
            // However many reasons there were, that was the one beginning for all of them.
            head.is_as_approved(12_000);
            head.has_accepted();
            assert_eq!(head.next(12_000), Next::Nothing(None));
        }
    }

    /// A command goes out at 5,000. Nobody knows after that how the property is, until the Head has an
    /// answer to a question that went out later.
    #[test]
    fn only_an_answer_says_how_things_are_after_a_command() {
        let mut head = Anew::new(&descriptor(&[1], &[]), false);
        head.has_accepted();
        assert_eq!(head.next(0), Next::Follow(1, None));
        head.has_answered(0, 1, Some(7));
        head.has_command(5_000, 1);
        assert_eq!(head.is_unknown(6_999), (vec![], Some(7_000)));
        // The old follow goes on until the question goes out. What arrives there does not count.
        assert_eq!(head.has_news(6_000, 7), Some(1));
        assert!(head.is_out_of_date(1));
        assert_eq!(head.next(6_000), Next::Follow(1, Some(7)));
        // There is no answer, so the Head tries it again after a while. Another command does not wait.
        head.has_no_answer(7_000, Some(1));
        assert_eq!(head.is_unknown(7_000), (vec![1], None));
        assert_eq!(head.next(7_000), Next::Nothing(Some(67_000)));
        head.has_command(8_000, 1);
        assert_eq!(head.next(8_000), Next::Follow(1, None));
        assert_eq!(head.is_unknown(8_000), (vec![1], None));
        head.has_answered(9_000, 1, Some(8));
        assert!(!head.is_out_of_date(1) && head.is_unknown(9_000) == (vec![], None));
        // If the node shows something else, all of this is over.
        head.has_command(10_000, 1);
        assert_eq!(head.is_other(10_000), [8]);
        assert!(!head.is_out_of_date(1));
        // And if it does not let the Head follow that any more, this is an answer as well.
        head.is_as_approved(11_000);
        assert_eq!(head.next(11_000), Next::Follow(1, None));
        head.has_answered(11_000, 1, Some(9));
        head.has_command(12_000, 1);
        assert_eq!(head.next(12_000), Next::Follow(1, Some(9)));
        head.has_answered(12_000, 1, None);
        assert!(!head.is_out_of_date(1));
        assert_eq!(head.next(12_000), Next::Nothing(Some(72_000)));
    }

    /// What people want goes first, until the Head has waited twenty times as long as they do. Of its
    /// own requests the one goes first that it has wanted for longest.
    #[test]
    fn the_head_waits_much_longer_than_people_and_then_has_its_turn() {
        let mut head = Anew::new(&descriptor(&[1, 2], &[]), false);
        head.has_accepted();
        head.has_reason();
        assert_eq!(begin(&mut head, 1_000), [1, 2]);
        assert!(!head.has_turn(2_000, 0), "it wants nothing");
        head.has_command(3_000, 2);
        head.has_command(4_000, 1);
        // It counts from when somebody goes first, and not from the command.
        assert!(!head.has_turn(5_000, 100));
        assert!(!head.has_turn(6_999, 100));
        assert!(head.has_turn(7_000, 100));
        // If something else is more urgent, it has its turn right after that. But not if people wait
        // for longer by now.
        assert!(head.has_turn(7_000, 100));
        assert!(!head.has_turn(7_000, 101));
        assert_eq!(head.next(7_000), Next::Follow(2, Some(2)));
        head.has_answered(7_050, 2, Some(3));
        // Then the wait starts from nothing again.
        assert!(!head.has_turn(7_050, 100));
        assert!(head.has_turn(9_050, 100));
        // The Head need not wait at all if they wait for nothing.
        assert!(head.has_turn(7_050, 0));
        head.has_command(9_050, 2);
        assert_eq!(head.next(9_050), Next::Follow(1, Some(1)));
        // A doubt does not begin the wait anew. Otherwise a stranger who brings about one after the other
        // could keep the Head from its turn.
        assert!(!head.has_turn(20_000, 100));
        head.has_doubt();
        assert!(!head.has_turn(21_000, 0), "it only calls");
        head.has_accepted();
        assert!(head.has_turn(22_000, 100));
    }

    /// A long descriptor comes in parts, and the Head asks for one after the other. People must not be
    /// able to keep it from the next part for good either.
    #[test]
    fn the_head_has_its_turn_in_the_middle_of_a_descriptor() {
        let mut head: Anew<u8> = Anew::new(&descriptor(&[1], &[]), false);
        head.has_accepted();
        head.has_reason();
        assert_eq!(head.next(1_000), Next::Read);
        // The first part is there, and somebody wants something.
        assert!(!head.has_turn(1_100, 100));
        assert!(!head.has_turn(3_099, 100));
        assert!(head.has_turn(3_100, 100));
        assert_eq!(head.next(3_100), Next::ReadOn);
    }

    #[test]
    fn what_is_missing_is_asked_for_again_when_a_report_would_be_over() {
        let mut head = Anew::new(&descriptor(&[1], &[2]), false);
        head.has_accepted();
        head.has_reason();
        begin(&mut head, 1_000);
        assert_eq!(head.has_news(30_000, 1), Some(1));
        // It runs out, and an hour is over only later.
        assert_eq!((head.has_ended(1), head.has_ended(2)), (Some(1), Some(2)));
        assert_eq!(head.next(80_000), Next::Nothing(Some(90_000)));
        assert_eq!(head.next(90_000), Next::Follow(1, None));
        // The node refuses that some seconds later. The wait begins then.
        head.has_answered(95_000, 1, None);
        assert_eq!(head.next(154_999), Next::Nothing(Some(155_000)));
        assert_eq!(head.next(155_000), Next::Follow(1, None));
        // Nothing comes back. As long as the Head doubts, it only calls.
        head.has_doubt();
        head.has_no_answer(200_000, Some(1));
        assert_eq!(head.next(3_000_000), Next::Nothing(None));
        // Anything from the node is a reason now.
        head.has_accepted();
        assert_eq!(head.next(3_000_000), Next::Read);
    }

    #[test]
    fn an_approved_offer_takes_the_place_of_the_old_one() {
        let mut head = Anew::new(&descriptor(&[1, 2], &[]), false);
        head.has_accepted();
        head.has_reason();
        begin(&mut head, 1_000);
        head.has_reason();
        assert_eq!(head.next(20_000), Next::Read);
        assert_eq!(head.is_other(20_000), [1, 2]);
        assert!(head.is_set_aside());
        // Something that was still on its way.
        assert_eq!(head.has_news(20_100, 1), None);
        assert_eq!(head.next(500_000), Next::Nothing(None));
        head.is_approved(&descriptor(&[3], &[7]));
        assert!(head.is_set_aside(), "the node has not shown it yet");
        assert_eq!(begin(&mut head, 500_000), [7, 3]);
        assert!(!head.is_set_aside());
    }
}
