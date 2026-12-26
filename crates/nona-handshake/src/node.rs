// SPDX-License-Identifier: MIT OR Apache-2.0

//! The node that begins, and what it keeps about its Head. The sections named here are those
//! of `spec/02-session.md`.

#[cfg(kani)]
mod proofs;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use core::mem::replace;

use nona_cbor::Writer;
use nona_coap::{Code, Datagram, Kind, Token};
use nona_edhoc::{Refusal as Edhoc, Sent1, Sent3, Suite, put_short};
use nona_peer::{Health, Moment, PATIENCE, Repetition, Step};

use crate::key::{Addresses, Key, Pair, SUITE, Session};
use crate::{Refusal, message};

/// All times are in milliseconds (sections 3.9 and 3.10).
const MINUTE: u64 = 60_000;
const LONGEST_PAUSE: u64 = 64 * MINUTE;
/// How much longer than the shortest wait the next one is after a call from another Head.
const MORE_IN_VAIN: u64 = 15 * MINUTE;
/// So many handshakes with the same address can come to nothing after message 3 before its calls
/// count no more than those of another Head.
pub(crate) const TOO_OFTEN: u8 = 16;
/// How long the Head has to show that it still has the session: at least, and at the most.
const TIME_TO_SHOW: u64 = 15_000;
const MOST_TIME_TO_SHOW: u64 = 2 * MINUTE;
/// How long a call has to wait after a doubt that was wrong.
const QUIET: u64 = MINUTE;
/// How long a handshake that can wait does so until nothing is open.
const MOST_PATIENCE: u64 = 2 * MINUTE;
/// When a question that could not be asked comes again: the first time, and at the most.
const FIRST_GAP: u64 = 1_000;
const LONGEST_GAP: u64 = 64_000;

/// How many random bytes a handshake takes.
pub const RANDOM_SIZE: usize = 44;

/// The first byte of what goes out with message 1.
const BEGINNING: &[u8] = b"\xf5";

/// How many addresses of calls a node notes, and at how many its Head may be with those of section
/// 2.2.
const CALLERS: usize = 3;
const PLACES: usize = 3 + CALLERS;
type Places<A> = [Option<A>; PLACES];

/// What the owner can choose for a node. All times are in milliseconds, and `None` stands for
/// never, as does 0. The default is what the specification recommends: a day, and ten minutes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// After this time a session gets another key. Every start of the node begins to count anew.
    pub longest_session: Option<u64>,
    /// If nothing has come from the Head for so long, the node asks it something.
    pub longest_silence: Option<u64>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            longest_session: Some(24 * 60 * MINUTE),
            longest_silence: Some(10 * MINUTE),
        }
    }
}

/// What a datagram has brought.
#[derive(Debug)]
#[must_use]
pub enum Received<A> {
    /// The handshake has succeeded. Put this key and this session into the storage, both at
    /// once and in the place of the old ones, or the key first. Then replace the key of the
    /// conversation, and call [`Node::stored`]. If the storage fails, call that as well, and keep
    /// both until [`Due::Store`] says when to try again. Use neither of them before that has
    /// worked.
    Finished(Key, Session<A>),
    /// Nothing for the caller.
    Nothing,
}

/// What has to be done now.
#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum Due<'n, A> {
    /// Send this datagram to this address.
    Send(A, &'n [u8]),
    /// It is time for a handshake: read the shared key from the storage and call
    /// [`Node::begin`]. This comes once. If the node cannot begin now, it comes again after a
    /// minute at least.
    Begin,
    /// Try once more to store what [`Received::Finished`] has brought, and call
    /// [`Node::stored`] again. This comes once.
    Store,
    /// Ask the Head something under the session. Any request will do. The answer shows that
    /// the Head still has the session. If the conversation cannot take it at that moment, this
    /// comes again after a second, and then less and less often.
    Ask,
    /// Nothing before this time, unless something else happens. As long as a handshake is under way
    /// ([`Node::may_ask`] says no), a node must not sleep beyond that time. Otherwise the handshake
    /// may come to nothing every time (section 3.7).
    Wait(u64),
    /// Nothing until something else happens.
    Idle,
}

/// What a node does to have a session with one Head. One that has several Heads needs one of
/// these for each.
///
/// `A` is an address, whatever that is on the link in question.
///
/// It never keeps the shared key beyond a handshake. The caller reads it from the storage each
/// time.
///
/// **After every start the caller writes once more what it has read,** before it uses the session
/// or the key. Nobody knows whether the last write before the start had worked, and what comes from
/// a cache can be gone after the next loss of power. Then the Head does not have the key any more
/// that comes back (section 3.6). If this write fails, the caller tries again after 1, 2, 4 and up
/// to 64 minutes, and uses neither of them until it has worked.
pub struct Node<A> {
    pair: Pair,
    settings: Settings,
    /// Where the Head is, as the caller has said.
    given: Option<A>,
    /// Where the last accepted message came from, in a session or in a handshake. And the other
    /// address that the conversation has learned.
    seen: Option<A>,
    other: Option<A>,
    /// Where calls have come from that were from somewhere else.
    callers: [Option<Caller<A>>; CALLERS],
    turn: Turn,
    pace: Pace,
    /// There was an urgent reason for a handshake when the node looked last.
    was_urgent: bool,
    /// A handshake could have begun then, but something was open.
    held_since: Option<u64>,
    /// What is known of the present session.
    session: Option<Known>,
    /// The Head has asked for another one.
    is_wished: bool,
    /// There is a call that the node has not taken up yet. If the reason is urgent, the next
    /// handshake need not wait any longer than the shortest wait and this.
    noted: Option<u64>,
    /// After a doubt that was wrong a call has to wait.
    quiet_until: u64,
    /// How many handshakes with the address in this place have come to nothing after message 3. If
    /// they are [`TOO_OFTEN`], another Head seems to have it (section 3.10).
    in_vain: [u8; PLACES],
    /// How long the Head has to show that it still has the session.
    time_to_show: u64,
    stage: Stage<A>,
    /// An empty acknowledgement that has to go out.
    acknowledgement: [u8; 4],
    acknowledge_to: Option<A>,
}

/// Where a call has come from (section 3.10).
#[derive(Clone, Copy)]
struct Caller<A> {
    address: A,
    /// It has not had its chance yet. Until then no other one gets its place.
    is_owed: bool,
    /// Message 1 of the present handshake has gone there.
    is_asked: bool,
}

/// Where message 1 goes (section 3.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Turn {
    /// To the first address, and to all of them when it is repeated.
    All,
    /// Somebody has answered, and nothing has come of it. So every address has a handshake of its
    /// own, this one now, and that one last of all.
    Of { place: usize, last: usize },
}

impl Turn {
    /// That of the next place with an address after this one, all the way round to the last one.
    fn after<A>(places: &Places<A>, place: usize, last: usize) -> Option<Self> {
        let is_there = |at: &usize| places.get(*at).is_some_and(Option::is_some);
        let next = place.saturating_add(1);
        let next = match next <= last {
            true => (next..=last).find(is_there),
            false => (next..PLACES).chain(0..=last).find(is_there),
        };
        next.map(|place| Turn::Of { place, last })
    }

    /// The turn after this one, or none if the next message 1 is for all again. Turns begin only
    /// after a message for all, and only if there is an address behind which they have to. That
    /// one has the last turn. One address alone has none.
    fn next<A: PartialEq>(self, places: &Places<A>, behind: Option<&A>) -> Option<Self> {
        match self {
            Turn::Of { place, last } if place == last => None,
            Turn::Of { place, last } => Turn::after(places, place, last),
            Turn::All => {
                let from = places.iter().position(|place| place.as_ref() == behind);
                let first = places.iter().position(Option::is_some);
                let from = behind.and(from.or(first))?;
                let last = Turn::Of {
                    place: from,
                    last: from,
                };
                Turn::after(places, from, from).filter(|turn| *turn != last)
            }
        }
    }

    /// Where message 1 of the next handshake goes at first. If the address that has its turn is
    /// gone meanwhile, the next one has it.
    fn first<A: Copy>(&mut self, places: &Places<A>) -> Option<A> {
        let there = |place: usize| places.get(place).copied().flatten();
        if let Turn::Of { place, last } = *self
            && there(place).is_none()
        {
            let next = (place != last).then(|| Turn::after(places, place, last));
            *self = next.flatten().unwrap_or(Turn::All);
        }
        match *self {
            Turn::All => places.iter().copied().flatten().next(),
            Turn::Of { place, .. } => there(place),
        }
    }
}

/// What a node knows of its session.
struct Known {
    /// The counts of [`Health`] when it was looked at last.
    accepted: u64,
    given_up: u64,
    since: u64,
    heard_at: u64,
    /// The Head seems to have lost it.
    is_lost: bool,
    /// Half of what its key can bear is used up, or all of it. Or its time is over.
    is_half_worn: bool,
    is_worn_out: bool,
    is_old: bool,
    /// Something is open, or it is a request.
    is_open: bool,
    is_asking: bool,
    /// The last doubt has begun then, and nothing has been accepted since.
    doubted_at: Option<u64>,
    /// The node doubts, and the Head has until then to show that it still has the session.
    doubts_until: Option<u64>,
    question: Option<Question>,
}

/// The node has to ask something, until it has accepted an answer.
struct Question {
    at: u64,
    /// The wait after that if it could not be asked.
    gap: u64,
}

impl Question {
    fn new(now: u64) -> Self {
        Question {
            at: now,
            gap: FIRST_GAP,
        }
    }

    /// Whether to try it now. If nothing comes of that, there is another time for it.
    fn is_due(&mut self, now: u64) -> bool {
        let is_due = now >= self.at;
        if is_due {
            self.at = now.saturating_add(self.gap);
            self.gap = self.gap.saturating_mul(2).min(LONGEST_GAP);
        }
        is_due
    }
}

impl Known {
    /// A session begins, or the node starts with one. It asks something to see whether the
    /// Head has it, too.
    fn new(now: u64, accepted: u64, given_up: u64) -> Self {
        Known {
            accepted,
            given_up,
            since: now,
            heard_at: now,
            is_lost: false,
            is_half_worn: false,
            is_worn_out: false,
            is_old: false,
            is_open: false,
            is_asking: false,
            doubted_at: None,
            doubts_until: None,
            question: Some(Question::new(now)),
        }
    }

    /// When its age or the silence of the Head will be a reason to do something.
    fn next(&self, settings: &Settings) -> Option<u64> {
        let longest_session = settings.longest_session.filter(|_| !self.is_old);
        let old_at = longest_session.map(|time| self.since.saturating_add(time));
        let silence = settings.longest_silence.filter(|_| !self.is_lost);
        earlier(
            old_at,
            silence.map(|time| self.heard_at.saturating_add(time)),
        )
    }
}

/// Why a node needs another session (section 3.9).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reason {
    /// The present one is of no use any more, or there is none.
    Urgent,
    /// It still works. What is open should come to its end first.
    CanWait,
}

/// When the next handshake may begin (section 3.9).
struct Pace {
    /// When the last one has begun, and when the shortest wait after that is over. That one is
    /// drawn at the beginning, and nothing makes the next handshake begin sooner. Both are 0 if
    /// there was none.
    began_at: u64,
    soonest: u64,
    /// The wait after the present handshake if that fails is twice as long.
    pause: u64,
    next_at: u64,
}

impl Pace {
    /// This much, and up to half as much again.
    fn spread(pause: u64, random: u32) -> u64 {
        let half = u32::try_from(pause / 2).unwrap_or(u32::MAX);
        let more = random.checked_rem(half.saturating_add(1)).unwrap_or(0);
        pause.saturating_add(more.into())
    }

    fn begin(&mut self, moment: Moment) {
        let wait = Self::spread(MINUTE, moment.random);
        self.began_at = moment.now;
        self.soonest = moment.now.saturating_add(wait);
        self.next_at = self.soonest;
    }

    /// That one has failed, and the wait gets longer.
    fn fail(&mut self, random: u32) {
        self.pause = self.pause.saturating_mul(2).min(LONGEST_PAUSE);
        let wait = Self::spread(self.pause, random);
        self.next_at = self.began_at.saturating_add(wait);
    }

    /// The node begins to look for its Head. That is urgent, however long it has waited before.
    fn start_over(&mut self) {
        self.pause = MINUTE;
        self.shorten(0);
    }

    /// The next handshake need not wait any longer than the shortest wait and this. If it fails,
    /// the waits go on growing from where they were.
    fn shorten(&mut self, more: u64) {
        self.next_at = self.next_at.min(self.soonest.saturating_add(more));
    }
}

enum Stage<A> {
    /// No handshake is under way.
    Idle,
    /// Message 1 is on its way.
    First(Box<First>, Request<A>),
    /// Message 3 is.
    Second(Box<Sent3>, Request<A>),
    /// Message 4 has arrived. The caller stores what has come out.
    Storing(Storing<A>),
}

struct Storing<A> {
    /// Where message 4 came from.
    from: A,
    /// The storage has failed, and gets another try then. The wait after that is this long.
    again_at: Option<u64>,
    gap: u64,
}

struct First {
    edhoc: Sent1,
    key: Key,
    /// The token and the message ID of the second request.
    token: Token,
    id: u16,
}

/// A request on its way (section 3.7).
struct Request<A> {
    datagram: Vec<u8>,
    token: Token,
    id: u16,
    /// Where it goes at first.
    first: A,
    /// Message 1 has gone to this address and to no other one.
    only: Option<A>,
    repetition: Repetition,
    /// The Head has got message 3, or somebody says so. The right answer has to come before
    /// this time.
    heard_until: Option<u64>,
}

/// The random bytes for one handshake: those of the key exchange, two tokens and two message
/// IDs.
struct Parts<'r> {
    key: &'r [u8],
    tokens: [Token; 2],
    ids: [u16; 2],
}

impl<'r> Parts<'r> {
    const TOKEN_SIZE: usize = 4;
    const ID_SIZE: usize = 2;

    fn of(random: &'r [u8; RANDOM_SIZE]) -> Option<Self> {
        let (key, rest) = random.split_at_checked(SUITE.kem().pair_random_size())?;
        let (first, rest) = rest.split_at_checked(Self::TOKEN_SIZE)?;
        let (second, rest) = rest.split_at_checked(Self::TOKEN_SIZE)?;
        let (one, other) = rest.split_at_checked(Self::ID_SIZE)?;
        let id = |bytes: &[u8]| bytes.try_into().map(u16::from_be_bytes).ok();
        Some(Parts {
            key,
            tokens: [Token::new(first)?, Token::new(second)?],
            ids: [id(one)?, id(other)?],
        })
    }
}

/// The longest ID that a node gives itself (section 3.4).
const MAX_ID_SIZE: usize = 5;

impl<A: Copy + PartialEq> Node<A> {
    /// Begins with nothing under way.
    ///
    /// `known` says where the Head may be. If no address is known, the node waits for a call.
    ///
    /// Whatever a node before this one knew is forgotten, unless it comes from the storage: whether
    /// it doubted its session and how much time its Head needs, whose turn it is, which addresses
    /// have led nowhere and from where calls came, when the last handshake began and how long the
    /// node wanted to wait after that, and since when it has its session. That matters if a node is
    /// started at every wake-up:
    ///
    /// - It may never notice that its Head has lost the session. For that it has to be awake for 15
    ///   seconds after a call, and for nearly two minutes if it hears nothing at all.
    /// - It may never get to its Head if another one has the last address, because every start
    ///   begins with that address again.
    /// - If it does not reach any Head, it begins a handshake every time and not less and less
    ///   often (section 3.9).
    /// - Its session never gets old, so [`Settings::longest_session`] has no effect.
    ///
    /// All of this is only for a Head whose credential the node accepts. If it does not any more,
    /// the caller drops this and ends the conversation. The shared key stays in the storage. When
    /// the node has the new credential of the Head, the caller begins again
    /// (`spec/01-credentials.md`, section 6).
    pub fn new(pair: Pair, known: Addresses<A>, settings: Settings) -> Self {
        let some_time = |time: Option<u64>| time.filter(|&time| time > 0);
        Node {
            pair,
            settings: Settings {
                longest_session: some_time(settings.longest_session),
                longest_silence: some_time(settings.longest_silence),
            },
            given: known.given,
            seen: known.seen,
            other: known.other,
            callers: [None; CALLERS],
            turn: Turn::All,
            pace: Pace {
                began_at: 0,
                soonest: 0,
                pause: MINUTE,
                next_at: 0,
            },
            was_urgent: false,
            held_since: None,
            session: None,
            is_wished: false,
            noted: None,
            quiet_until: 0,
            in_vain: [0; PLACES],
            time_to_show: TIME_TO_SHOW,
            stage: Stage::Idle,
            acknowledgement: [0; 4],
            acknowledge_to: None,
        }
    }

    /// Learns another address of the Head, or that the caller knows none any more. With another one
    /// the node looks for its Head from the beginning, if it needs it: soon, and at all addresses.
    pub fn set_address(&mut self, given: Option<A>) {
        if given.is_some() && given != self.given {
            self.was_urgent = false;
        }
        let before = self.all_places();
        self.given = given;
        self.forget_replaced(&before);
    }

    /// The Head has asked for another handshake under the protection of the session: see
    /// [`asks_for_handshake`](crate::asks_for_handshake).
    pub fn asked(&mut self) {
        self.is_wished = true;
    }

    /// Whether the node may send a new request under the session. During a handshake it may
    /// not, because its answer could be lost, and before the result is stored it has no session.
    pub fn may_ask(&self) -> bool {
        matches!(self.stage, Stage::Idle)
    }

    /// Every address that the node knows, in its place.
    fn all_places(&self) -> Places<A> {
        let [one, two, three] = self.callers.map(|caller| caller.map(|c| c.address));
        [self.seen, self.other, self.given, one, two, three]
    }

    /// Where the Head can be (section 3.7). One that stands before that already is left out. As
    /// long as the session works, the Head is not where only a call has come from.
    fn places(&self) -> Places<A> {
        let [seen, other, given, callers @ ..] = self.all_places();
        let is_urgent = self.reason() == Some(Reason::Urgent);
        let [one, two, three] = callers.map(|address| address.filter(|_| is_urgent));
        without_copies([seen, other, given, one, two, three])
    }

    /// The last message of the Head came from there. The address before that is the other one now
    /// (section 2.2), because somebody can have passed on the message.
    fn came_from(&mut self, address: Option<A>) {
        if address.is_some() && address != self.seen {
            self.other = self.seen.or(self.other);
            self.seen = address;
        }
    }

    /// Some addresses have changed. What the node has learned about one of them does not hold for
    /// the one that has taken its place.
    fn forget_replaced(&mut self, before: &Places<A>) {
        let now = self.all_places();
        let places = before.iter().zip(&now);
        for (in_vain, (before, now)) in self.in_vain.iter_mut().zip(places) {
            if before != now {
                *in_vain = 0;
            }
        }
    }

    /// A handshake has come to nothing. Message 2 came from this address, or nobody has answered.
    ///
    /// Whoever has answered may have been another Head, and it may be quicker than the right one
    /// every time. So then every address gets a turn, the others first. And so they do if the node
    /// has slept for so long that message 1 has gone to the first one only.
    fn fail(&mut self, moment: Moment, answered: Option<A>, only_asked: Option<A>) {
        // The address of a call had its chance if it had its turn, or if nobody at all has
        // answered. Otherwise somebody else was quicker.
        if answered.is_none() || self.turn != Turn::All {
            for caller in self.callers.iter_mut().flatten() {
                caller.is_owed &= !caller.is_asked;
            }
        }
        let behind = answered.or(only_asked);
        let next = self.turn.next(&self.places(), behind.as_ref());
        self.turn = next.unwrap_or(Turn::All);
        // While the addresses have their turns, the next one begins after the shortest wait.
        if next.is_none() || self.reason() != Some(Reason::Urgent) {
            self.pace.fail(moment.random);
        }
        if answered.is_some() {
            // Message 3 may have arrived, and then the Head has ended the session. And if the node
            // was wrong when it took the session for lost, this is how it finds out.
            self.doubt(moment.now);
        }
    }

    /// The Head may have lost the session (section 3.10). So the node asks, and the Head has some
    /// time to show that it still has it.
    fn doubt(&mut self, now: u64) {
        let until = now.saturating_add(self.time_to_show);
        if let Some(session) = &mut self.session
            && session.doubts_until.is_none()
            && !session.is_worn_out
        {
            session.doubted_at = Some(now);
            session.doubts_until = Some(until);
            session.question = Some(Question::new(now));
        }
    }

    /// Notes a call, and where it has come from, if that is new and there is a place for it.
    fn note_call(&mut self, from: A) {
        let before = self.all_places();
        let mut places = before.iter().zip(&self.in_vain);
        let is_in_vain =
            places.any(|(place, in_vain)| *in_vain >= TOO_OFTEN && *place == Some(from));
        let more = if is_in_vain { MORE_IN_VAIN } else { 0 };
        self.noted = Some(self.noted.map_or(more, |noted| noted.min(more)));
        if before.contains(&Some(from)) {
            return;
        }
        let empty = self.callers.iter().position(Option::is_none);
        let has_had_chance = |caller: &Option<Caller<A>>| caller.is_some_and(|c| !c.is_owed);
        let place = empty.or_else(|| self.callers.iter().position(has_had_chance));
        if let Some(place) = place.and_then(|place| self.callers.get_mut(place)) {
            *place = Some(Caller {
                address: from,
                is_owed: true,
                is_asked: false,
            });
        }
        self.forget_replaced(&before);
    }

    /// Message 2 came from this address, and then nothing has come of message 3. That counts once.
    /// If it was refused there, it counts as [`TOO_OFTEN`]: this is another Head, as far as the
    /// node can tell. The same goes for the only address to which message 1 had gone, because a
    /// Head may answer from another one.
    fn led_nowhere(&mut self, first: A, only: Option<A>, times: u8) {
        let there =
            |place: &Option<A>| place.is_some() && (*place == Some(first) || *place == only);
        let places = self.all_places();
        for (in_vain, place) in self.in_vain.iter_mut().zip(&places) {
            if there(place) {
                *in_vain = in_vain.saturating_add(times).min(TOO_OFTEN);
            }
        }
    }

    /// Begins a handshake with the shared key that is in the storage now.
    ///
    /// `own_id` is the ID that the node wants to have after it, 1 to 5 bytes. It must be
    /// none that this node uses at the moment, in a session or in another handshake, with this
    /// Head or with another one. But it must have the same size as those. Choose it at random.
    ///
    /// `random` has to come from a cryptographic random number generator. The private key of this
    /// handshake is among these bytes. So this wipes them, whatever comes of it, and there must be
    /// no other copy. One time in four billion they are no key. Then call this again with other
    /// bytes.
    pub fn begin(
        &mut self,
        key: Key,
        own_id: &[u8],
        random: &mut [u8; RANDOM_SIZE],
    ) -> Result<(), Refusal> {
        let result = self.begin_with(key, own_id, random);
        nona_crypto::wipe(random);
        result
    }

    fn begin_with(
        &mut self,
        key: Key,
        own_id: &[u8],
        random: &[u8; RANDOM_SIZE],
    ) -> Result<(), Refusal> {
        if !matches!(self.stage, Stage::Idle) {
            return Err(Refusal::Busy);
        }
        const BAD: Refusal = Refusal::Handshake(Edhoc::BadParameter);
        let parts = Parts::of(random).ok_or(BAD)?;
        let first = self.turn.first(&self.places()).ok_or(BAD)?;
        if own_id.is_empty() || own_id.len() > MAX_ID_SIZE {
            return Err(BAD);
        }
        let mut buffer = [0; Suite::MAX_MESSAGE_SIZE];
        let (edhoc, message) = Sent1::new(SUITE, own_id, parts.key, &mut buffer)?;
        let ([token, next_token], [id, next_id]) = (parts.tokens, parts.ids);
        let request = Request {
            datagram: message::request(id, token, BEGINNING, message),
            token,
            id,
            first,
            only: Some(first),
            repetition: Repetition::NEW,
            heard_until: None,
        };
        let first = First {
            edhoc,
            key,
            token: next_token,
            id: next_id,
        };
        for caller in self.callers.iter_mut().flatten() {
            caller.is_asked = false;
        }
        self.stage = Stage::First(Box::new(first), request);
        Ok(())
    }

    /// Takes a datagram that belongs to no session. `now` is the time in milliseconds, as in
    /// [`Moment`].
    ///
    /// A call does not say which Head it comes from. A node that has several gives it to all
    /// of them.
    pub fn receive(&mut self, now: u64, from: A, datagram: &[u8]) -> Result<Received<A>, Refusal> {
        let datagram = Datagram::read(datagram)?;
        if datagram.code.is_request() {
            // Somebody who believes in a session that is not there is as good as a call.
            if !message::is_call(&datagram) && !message::is_protected(&datagram) {
                return Err(Refusal::Unexpected);
            }
            self.note_call(from);
            return Ok(Received::Nothing);
        }

        // The token shows that this answers the request, wherever it comes from: a Head can have
        // several addresses. But message 3 is only for the one that has sent message 2. If it
        // comes from there, an acknowledgement or an error is worth something, too.
        let (request, is_for_one) = match &mut self.stage {
            Stage::First(_, request) => (request, false),
            Stage::Second(_, request) => (request, true),
            Stage::Idle | Stage::Storing(_) => return Err(Refusal::Unexpected),
        };
        let is_from_there = from == request.first;
        let is_acknowledgement = datagram.kind == Kind::Acknowledgement;
        let is_expected = match datagram.code == Code::EMPTY {
            true => {
                is_acknowledgement && is_for_one && is_from_there && request.heard_until.is_none()
            }
            false => {
                datagram.token == request.token
                    && datagram.options().unknown_critical(&[]).is_none()
            }
        };
        if !request.repetition.has_begun()
            || (is_acknowledgement && datagram.id != request.id)
            || !is_expected
        {
            return Err(Refusal::Unexpected);
        }
        if datagram.kind == Kind::Confirmable {
            self.acknowledgement = Datagram::empty(Kind::Acknowledgement, datagram.id);
            self.acknowledge_to = Some(from);
        }
        if datagram.code != Code::CHANGED {
            let is_error = datagram.code != Code::EMPTY;
            if is_for_one && is_from_there {
                let until = now.saturating_add(PATIENCE);
                request.heard_until.get_or_insert(until);
                let (first, only) = (request.first, request.only);
                if is_error {
                    self.led_nowhere(first, only, TOO_OFTEN);
                }
            }
            return match is_error {
                true => Err(Refusal::Error),
                false => Ok(Received::Nothing),
            };
        }
        self.receive_message(from, datagram.payload())
    }

    /// Takes up a call (section 3.10). If the session works, that is a reason to doubt it.
    /// Otherwise the Head is there, and the next handshake may begin sooner.
    fn take_call(&mut self, now: u64) {
        match self.reason() {
            Some(Reason::Urgent) => {
                self.pace.shorten(self.noted.unwrap_or(0));
                // While the addresses have their turns the next one begins soon anyway. So the call
                // counts once more after that.
                if self.turn != Turn::All {
                    return;
                }
            }
            _ => self.doubt(now),
        }
        self.noted = None;
    }

    /// The answer to the request that is open. If it is not the right one, nothing changes.
    fn receive_message(&mut self, from: A, message: &[u8]) -> Result<Received<A>, Refusal> {
        match &mut self.stage {
            Stage::First(first, request) => {
                let got = first.edhoc.receive(message)?;
                let mut front = [0; 1 + 7]; // the longest ID that there is, and its head
                let mut writer = Writer::new(&mut front);
                put_short(&mut writer, got.other_id());
                let front = writer
                    .finish()
                    .map_err(|_| Refusal::Handshake(Edhoc::Failed))?;
                let mut buffer = [0; Suite::MAX_MESSAGE_SIZE];
                let credentials = self.pair.credentials()?;
                // If this fails, the next message 2 is another chance. After it nothing may fail
                // any more, because a handshake makes one message 3 and no other.
                let (edhoc, message) =
                    got.answer(&first.key.shared(), &credentials, &mut buffer)?;
                let (token, id, only) = (first.token, first.id, request.only);
                let request = Request {
                    datagram: message::request(id, token, front.encoded(), message),
                    token,
                    id,
                    first: from,
                    only,
                    repetition: Repetition::NEW,
                    heard_until: None,
                };
                self.stage = Stage::Second(Box::new(edhoc), request);
                Ok(Received::Nothing)
            }
            Stage::Second(edhoc, _) => {
                let finished = edhoc.receive(message)?;
                let result = (Key::next(&finished)?, Session::new(&finished, from)?);
                self.stage = Stage::Storing(Storing {
                    from,
                    again_at: None,
                    gap: MINUTE,
                });
                Ok(Received::Finished(result.0, result.1))
            }
            Stage::Idle | Stage::Storing(_) => Err(Refusal::Unexpected),
        }
    }

    /// The caller has tried to store what [`Received::Finished`] has brought. If that has
    /// succeeded, the conversation has its new key now. If not, the node has no session until it
    /// has succeeded, because the Head has ended the old one, and [`Due::Store`] says when to try
    /// again. A write has failed only when nothing of it can reach the storage any more.
    pub fn stored(&mut self, now: u64, has_succeeded: bool) {
        let Stage::Storing(storing) = &mut self.stage else {
            return;
        };
        if !has_succeeded {
            storing.again_at = Some(now.saturating_add(storing.gap));
            storing.gap = storing.gap.saturating_mul(2).min(LONGEST_PAUSE);
            return;
        }
        let from = storing.from;
        self.came_from(Some(from));
        self.stage = Stage::Idle;
        self.pace.pause = MINUTE;
        self.turn = Turn::All;
        self.is_wished = false;
        // The Head is found, wherever the calls before that came from.
        self.callers = [None; CALLERS];
        self.noted = None;
        self.in_vain = [0; PLACES];
        self.session = Some(Known::new(now, 0, 0));
    }

    /// Learns how the session goes.
    fn look_at(&mut self, now: u64, health: Option<&Health<'_, A>>) {
        let Some(health) = health else {
            self.session = None;
            return;
        };
        let before = self.all_places();
        self.came_from(health.seen);
        self.other = health.other.or(self.other);
        self.forget_replaced(&before);
        let (accepted, given_up) = (health.accepted, health.given_up);
        let session = self
            .session
            .get_or_insert_with(|| Known::new(now, accepted, given_up));
        session.is_half_worn = health.is_half_worn;
        session.is_worn_out = health.is_worn_out;
        session.is_open = health.is_open;
        session.is_asking = health.is_asking;
        if session.accepted != accepted {
            session.accepted = accepted;
            session.heard_at = now;
            session.is_lost = false;
            session.question = None;
            session.doubts_until = None;
            self.noted = None;
            if let Some(at) = session.doubted_at.take() {
                let needed = now.saturating_sub(at).saturating_mul(2);
                self.time_to_show = needed.clamp(TIME_TO_SHOW, MOST_TIME_TO_SHOW);
                self.quiet_until = now.saturating_add(QUIET);
            }
        }
        // An answer that the Head has promised may still come.
        let is_over = |until: &mut u64| now >= *until && !health.is_promised;
        if session.doubts_until.take_if(is_over).is_some() {
            session.is_lost = true;
            session.question = None;
        }
        let has_passed = |since: u64, time: Option<u64>| {
            time.is_some_and(|time| now >= since.saturating_add(time))
        };
        session.is_old = has_passed(session.since, self.settings.longest_session);
        if !session.is_lost && has_passed(session.heard_at, self.settings.longest_silence) {
            session.heard_at = now;
            session.question.get_or_insert_with(|| Question::new(now));
        }
    }

    /// If something was given up, the Head may have lost the session. That can have been during a
    /// handshake, and then it counts now.
    fn look_for_losses(&mut self, now: u64, health: Option<&Health<'_, A>>) {
        if let (Some(session), Some(health)) = (&mut self.session, health)
            && replace(&mut session.given_up, health.given_up) != health.given_up
            && !session.is_lost
        {
            self.doubt(now);
        }
    }

    /// Why the node needs another session, if it does.
    fn reason(&self) -> Option<Reason> {
        let Some(session) = &self.session else {
            return Some(Reason::Urgent);
        };
        if session.is_lost || session.is_worn_out {
            return Some(Reason::Urgent);
        }
        let can_wait = self.is_wished || session.is_half_worn || session.is_old;
        can_wait.then_some(Reason::CanWait)
    }

    /// Until when the Head has to show that it still has the session, if the node doubts that.
    fn doubts_until(&self) -> Option<u64> {
        self.session
            .as_ref()
            .and_then(|session| session.doubts_until)
    }

    /// When a handshake has to begin. It does not as long as the node doubts, unless the key is
    /// used up, and one that can wait does so until nothing is open, but not for long.
    fn wants_session(&mut self, now: u64) -> Option<u64> {
        let Some(reason) = self.reason() else {
            self.held_since = None;
            return None;
        };
        let session = self.session.as_ref();
        if session.is_some_and(|s| s.doubts_until.is_some() && !s.is_worn_out)
            || self.places() == [None; PLACES]
        {
            return None;
        }
        let is_open = session.is_some_and(|session| session.is_open);
        if reason == Reason::Urgent || !is_open || now < self.pace.next_at {
            return Some(self.pace.next_at);
        }
        let since = *self.held_since.get_or_insert(now);
        Some(since.saturating_add(MOST_PATIENCE))
    }

    /// Says what has to be done now, one thing at a time. What has arrived by now should be
    /// [received](Node::receive) before. And what is due in the conversation should be done
    /// before: a new one has a number to store before it can ask anything. `health` is that of
    /// the present session, and `None` if there is none.
    pub fn poll(&mut self, moment: Moment, health: Option<&Health<'_, A>>) -> Due<'_, A> {
        let now = moment.now;
        if let Some(to) = self.acknowledge_to.take() {
            return Due::Send(to, &self.acknowledgement);
        }
        self.look_at(now, health);

        let mut until = None;
        // First to one of them, and what is repeated to the others, too, unless that one has its
        // turn. The first one stands in this list twice, and that does not matter.
        let is_first = matches!(self.stage, Stage::First(..));
        let others = match is_first && self.turn != Turn::All {
            true => [None; PLACES],
            false => self.places(),
        };
        let places = |first: A| {
            let [one, two, three, four, five, six] = others;
            [Some(first), one, two, three, four, five, six]
        };
        let step = match &mut self.stage {
            Stage::First(_, request) | Stage::Second(_, request) => {
                Some(match request.heard_until {
                    Some(time) if now < time => Step::Wait(time),
                    Some(_) => Step::GiveUp,
                    None => request.repetition.step(moment, places(request.first)),
                })
            }
            _ => None,
        };
        match step {
            Some(Step::Send(to)) => {
                let callers = self.callers.iter_mut().flatten();
                for caller in callers.filter(|caller| is_first && caller.address == to) {
                    caller.is_asked = true;
                }
                let (Stage::First(_, request) | Stage::Second(_, request)) = &mut self.stage else {
                    return Due::Idle; // it is one of the two, or there would be no step
                };
                if is_first {
                    request.only = request.only.filter(|only| *only == to);
                }
                return Due::Send(to, &request.datagram);
            }
            Some(Step::Wait(time)) => until = Some(time),
            Some(Step::GiveUp) => {
                // Message 3 goes to where message 2 came from.
                let (answered, only_asked) = match &self.stage {
                    Stage::Second(_, request) => {
                        let (first, only) = (request.first, request.only);
                        self.led_nowhere(first, only, 1);
                        (Some(first), None)
                    }
                    Stage::First(_, request) if !request.repetition.has_repeated() => {
                        (None, Some(request.first))
                    }
                    _ => (None, None),
                };
                self.stage = Stage::Idle;
                self.fail(moment, answered, only_asked);
            }
            None => {}
        }

        if let Stage::Storing(storing) = &mut self.stage {
            if storing.again_at.take_if(|at| now >= *at).is_some() {
                return Due::Store;
            }
            until = storing.again_at;
        }
        if matches!(self.stage, Stage::Idle) {
            self.look_for_losses(now, health);
            let is_urgent = self.reason() == Some(Reason::Urgent);
            if !replace(&mut self.was_urgent, is_urgent) && is_urgent {
                self.turn = Turn::All;
                self.pace.start_over();
            }
            if self.noted.is_some() && self.doubts_until().is_none() {
                match now >= self.quiet_until {
                    true => self.take_call(now),
                    false => until = earlier(until, Some(self.quiet_until)),
                }
            }
            let begins_at = self.wants_session(now);
            if begins_at.is_some_and(|time| now >= time) {
                self.pace.begin(moment);
                self.held_since = None;
                return Due::Begin;
            }
            until = earlier(until, begins_at);
            if let Some(session) = &mut self.session {
                if let Some(question) = &mut session.question
                    && !session.is_asking
                {
                    if question.is_due(now) {
                        return Due::Ask;
                    }
                    until = earlier(until, Some(question.at));
                }
                until = earlier(until, session.next(&self.settings));
            }
        }
        // If that time is over already, the promised answer decides.
        let doubts_until = self.doubts_until().filter(|&until| now < until);
        earlier(until, doubts_until).map_or(Due::Idle, Due::Wait)
    }
}

fn without_copies<A: Copy + PartialEq>(all: Places<A>) -> Places<A> {
    core::array::from_fn(|at| {
        let address = all.get(at).copied().flatten();
        address.filter(|_| !all.iter().take(at).any(|before| *before == address))
    })
}

fn earlier(one: Option<u64>, other: Option<u64>) -> Option<u64> {
    [one, other].into_iter().flatten().min()
}

/// Without anything secret.
impl<A: fmt::Debug> fmt::Debug for Node<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let stage = match self.stage {
            Stage::Idle => "idle",
            Stage::First(..) => "message 1 is on its way",
            Stage::Second(..) => "message 3 is on its way",
            Stage::Storing(_) => "finished, but not stored",
        };
        f.debug_struct("Node")
            .field("has_session", &self.session.is_some())
            .field("stage", &stage)
            .field("next_at", &self.pace.next_at)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
impl<A> Node<A> {
    /// From now on the node remembers this about where its Head may be: the addresses of calls and
    /// whether each still has to get its chance, which place has its turn and which one the last,
    /// and how many handshakes with each address have come to nothing after message 3.
    pub(crate) fn remember(
        &mut self,
        callers: [Option<(A, bool)>; CALLERS],
        turn: Option<(usize, usize)>,
        in_vain: [u8; PLACES],
    ) {
        self.callers = callers.map(|caller| {
            caller.map(|(address, is_owed)| Caller {
                address,
                is_owed,
                is_asked: false,
            })
        });
        self.turn = turn.map_or(Turn::All, |(place, last)| Turn::Of { place, last });
        self.in_vain = in_vain;
    }

    /// The last handshake has begun then, and it was not the first one that has failed.
    pub(crate) fn has_failed_for_long(&mut self, began_at: u64, pause: u64) {
        self.pace = Pace {
            began_at,
            soonest: began_at.saturating_add(MINUTE),
            pause,
            next_at: began_at.saturating_add(pause),
        };
        self.was_urgent = true;
    }

    /// The last answer has needed so long that the Head has as much time as it can get.
    pub(crate) fn has_waited_for_long(&mut self) {
        self.time_to_show = MOST_TIME_TO_SHOW;
    }
}

#[cfg(test)]
impl<A: fmt::Debug> Node<A> {
    /// Everything that is in here, with all times counted from `now`, so that two of them can
    /// be compared.
    pub(crate) fn show_all(&self, now: u64) -> alloc::string::String {
        let left = |time: u64| time.saturating_sub(now);
        let stage = match &self.stage {
            Stage::Idle => "idle".into(),
            Stage::First(first, request) => {
                alloc::format!("{:?} {}", first.edhoc, request.show_all(now))
            }
            Stage::Second(edhoc, request) => {
                alloc::format!("{edhoc:?} {}", request.show_all(now))
            }
            Stage::Storing(storing) => alloc::format!(
                "storing {:?} {:?} {}",
                storing.from,
                storing.again_at.map(left),
                storing.gap
            ),
        };
        let pace = (self.pace.pause, left(self.pace.next_at));
        let began = (
            now.saturating_sub(self.pace.began_at),
            left(self.pace.soonest),
        );
        let session = self.session.as_ref().map(|s| {
            let flags = (
                s.is_lost,
                s.is_half_worn,
                s.is_worn_out,
                s.is_old,
                s.is_asking,
            );
            let question = s.question.as_ref().map(|q| (left(q.at), q.gap));
            let doubt = (
                s.doubted_at.map(|at| now.saturating_sub(at)),
                s.doubts_until.map(left),
            );
            (s.accepted, s.given_up, flags, s.is_open, question, doubt)
        });
        let callers = self.callers.each_ref();
        let callers = callers.map(|c| c.as_ref().map(|c| (&c.address, c.is_owed, c.is_asked)));
        let addresses = (&self.given, &self.seen, &self.other, callers, self.turn);
        let calls = (self.noted, left(self.quiet_until), &self.in_vain);
        let held = self.held_since.map(|at| now.saturating_sub(at));
        let rest = (self.is_wished, self.was_urgent, held, self.time_to_show);
        alloc::format!("{stage} {pace:?} {began:?} {session:?} {addresses:?} {calls:?} {rest:?}")
    }
}

#[cfg(test)]
impl<A: fmt::Debug> Request<A> {
    fn show_all(&self, now: u64) -> alloc::string::String {
        // The times of the repetition are all relative to this one. Nothing else is compared here.
        let has_begun = self.repetition.has_begun();
        let until = self.heard_until.map(|time| time.saturating_sub(now));
        let addresses = (&self.first, &self.only);
        alloc::format!("{:?} {addresses:?} {has_begun} {until:?}", self.datagram)
    }
}
