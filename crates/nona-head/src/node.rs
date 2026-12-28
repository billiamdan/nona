// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the Head does about one node: which request goes out next, and what it makes of every
//! answer and every report (`spec/03-node-interface.md`, and section 5 of `spec/04-descriptor.md`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;

use nona_capability::{
    Descriptor, Difference, Fetch, Fetched, Few, Heard, LastEvent, NodeRefuses, Request, Value,
};
use nona_coap::{Datagram, Message, option};
use nona_credential::Id;
use nona_handshake::{Addresses, Session, WISH};
use nona_local::talk::{Cause, NodeView, Outcome, Owned, Reply, Standing, State, Want, Why};
use nona_oscore::Context;
use nona_peer::{Due, Follow, Health, Moment, Peer, Received, Tokens};
use nona_proto::Reason;

use crate::anew::{Anew, Next};
use crate::gate::{self, Who};
use crate::records::{Registered, Shared, file_of};
use crate::surroundings::Surroundings;
use crate::wish::{Ending, Verdict, Wish};
use crate::words;

/// How long a person waits for a value. After that the request is given up, or it would keep
/// everything else from the node for a minute and a half. Once the node has acknowledged it, they wait
/// for [`PROMISE`] from then on.
const PATIENCE: u64 = 10_000;
/// And how long somebody waits at least while the Head asks to follow something. It does so after
/// every command. If that gets lost, it must not hold up the next one. After this time the
/// conversation sends its first copy.
const SHORT_PATIENCE: u64 = 2_000;
/// On a slow link it is a little more than the last answer to such a request took, and if the Head has
/// to give one up, the next one gets twice as much time. Otherwise somebody who wants something every
/// few seconds could keep it from following anything. If the Head goes before somebody because it has
/// waited for so long, it is at least as long as they have to wait. But it is never more than this.
/// Then a command that waits is still good for half a second, which is enough on a fast link. On a slow
/// one its answer comes too late, but the Head has its own (`docs/decisions/0048-how-nonad-works.md`).
const MOST_PATIENCE: u64 = 9_500;
/// If the node has acknowledged a request, an answer or a challenge is on its way, and the Head has to
/// wait for so long (`spec/02-session.md`, section 1.5).
const PROMISE: u64 = 15_000;
/// The Head stores where the node is at most once in this time, because whoever passes on messages
/// can change that with each of them. It must not take long either: if the Head is started again
/// before it has stored the new address, the node hears nothing from it for ten minutes.
const BETWEEN_ADDRESSES: u64 = 10_000;
/// A node can give reason for a line in the log with each of its messages, and make a handshake as
/// often as it likes. An honest one seldom needs more than this in a minute. Of the lines the rest
/// is only counted. A handshake has to wait, so that one node cannot wear out the disk.
const LINES_IN_A_MINUTE: u32 = 30;
const HANDSHAKES_IN_A_MINUTE: u32 = 5;
/// The Head may follow everything that a descriptor can have.
const PLACES: usize = 255;
/// No request is longer (`spec/02-session.md`, section 2.1).
const LONGEST: usize = 1088;
/// The answer to every request of a node: 4.04, and the reason `no-resource`. A Head offers nothing
/// so far, and the node only wants to know whether it is there.
const NOTHING_HERE: &[u8] = b"\x84\xff\x02";

/// Something that a person wants, and the connection over which they wait for it.
struct Errand {
    client: u64,
    /// Since when they wait.
    since: u64,
    /// Nobody is at this connection any more.
    is_left: bool,
    want: Want,
    kind: Kind,
}

enum Kind {
    Command(Wish),
    /// Until this time.
    Read(u64),
}

impl Errand {
    fn until(&self) -> u64 {
        match &self.kind {
            Kind::Command(wish) => wish.until(),
            Kind::Read(until) => *until,
        }
    }

    /// The node has asked for a proof that this command is new, and the next request has it.
    fn has_proof(&self) -> bool {
        matches!(&self.kind, Kind::Command(wish) if wish.proof().is_some())
    }

    /// How long they will have waited when they have what they want, if each answer takes as long as the
    /// last one. At most until it is too late for that.
    fn waits(&self, now: u64, took: u64) -> u64 {
        let answers = match &self.kind {
            Kind::Command(wish) if wish.takes_two() => 2,
            _ => 1,
        };
        let waited = now.saturating_sub(self.since);
        waited
            .saturating_add(took.saturating_mul(answers))
            .min(PATIENCE)
    }
}

/// The request that is open. There is one at a time.
enum Open {
    /// The Head wants another session.
    Renewal,
    /// The descriptor, or a part of it.
    Descriptor,
    /// To follow this capability, and when the request went out.
    Follow(u8, u64),
    Errand(Errand),
}

/// Where something that the Head learns about a capability comes from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    /// A follow has begun with this. The request for it went out at this time.
    Beginning(u64),
    Report,
    /// The answer to a request that should have begun a follow, and has not. A report can have
    /// overtaken it.
    Answer,
}

/// What the Head has heard last about a capability, and when.
struct Known {
    at: u64,
    said: Said,
}

enum Said {
    Values(Vec<Owned>),
    /// The count, the seconds and the values.
    Event(u64, u64, Vec<Owned>),
}

/// So much of something in a minute, and no more.
struct Budget {
    most: u32,
    since: u64,
    used: u32,
}

impl Budget {
    fn new(most: u32) -> Self {
        let (since, used) = (0, 0);
        Budget { most, since, used }
    }

    /// Takes one, if there is one left.
    fn take(&mut self, now: u64) -> Taken {
        let mut before = 0;
        if now >= self.since.saturating_add(60_000) {
            before = self.used.saturating_sub(self.most);
            (self.since, self.used) = (now, 0);
        }
        self.used = self.used.saturating_add(1);
        Taken {
            is_left: self.used <= self.most,
            is_first_too_many: self.used == self.most.saturating_add(1),
            before,
        }
    }
}

/// What there is to know when somebody takes one.
#[derive(Debug, PartialEq, Eq)]
struct Taken {
    is_left: bool,
    /// There was none left for the first time in this minute.
    is_first_too_many: bool,
    /// So many were too many in the minute that has just ended.
    before: u32,
}

/// Everything about one node.
pub(crate) struct Node {
    /// The number under which the handshakes know it. Every start of the Head counts anew.
    pub number: u32,
    pub id: Id,
    pub registered: Registered,
    /// `None` if the node is withdrawn, or if the power has failed while it was being admitted.
    pub shared: Option<Shared>,
    /// The owner has withdrawn it. Nothing goes to it any more.
    pub is_out: bool,
    /// That is stored, so it is for good.
    pub is_withdrawn: bool,

    /// The session. It lives here and never in a file, so nobody can bring one back with a backup.
    conversation: Option<Peer<SocketAddr>>,
    /// The counts of [`Health`] when the Head looked last: accepted, and given up.
    counts: (u64, u64),
    heard_at: Option<u64>,
    /// The Head has given up a request to it after ten seconds, somebody's or one of its own, and has
    /// heard nothing since. For the session that is no doubt, but people want to know it.
    is_quiet: bool,
    /// When the Head has stored the last time where the node is.
    addresses_at: Option<u64>,

    anew: Anew<Follow>,
    fetch: Option<Fetch<Vec<u8>>>,
    open: Option<Open>,
    /// When that request went out.
    asked_at: u64,
    /// How long the last answer took, whatever it was about.
    took: u64,
    /// The node has acknowledged that request at this time, and has not answered yet.
    promised_at: Option<u64>,
    /// How long the next request to follow something can hold somebody up.
    patience: u64,
    /// What people want, the oldest first.
    errands: VecDeque<Errand>,
    /// The Head wants another session, and this is the next request.
    wants_renewal: bool,
    /// The node has refused somebody's request in a way that shows that the two do not agree.
    has_disagreed: bool,
    /// The last answer to a person says that the node shows another descriptor, and nothing has gone out
    /// since. So the Head goes first once for each refusal of this kind.
    shows_another: bool,
    /// The Head could not read its descriptor the last time, and has said so in the log.
    is_unreadable: bool,

    known: BTreeMap<u8, Known>,
    /// What the Head remembers of each event, as long as it runs.
    events: BTreeMap<u8, LastEvent>,
    /// From this time on it wants to know of them.
    since: u64,
    /// What the node does not let it follow. It says so in the log once.
    declined: BTreeSet<u8>,
    /// Connections that hear of every change, and of which capability.
    watchers: Vec<(u64, Option<u8>)>,

    lines: Budget,
    handshakes: Budget,
}

/// The approved one, or the one that waits. Both have passed every check before they were stored,
/// and again at the start. This is done for each message, so it must not take long.
fn read(descriptor: &[u8]) -> Descriptor<'_> {
    Descriptor::read_again(descriptor).expect("it was read before")
}

fn owned(values: &Few<Value<'_>>) -> Vec<Owned> {
    values.iter().map(|value| Owned::of(&value)).collect()
}

/// Looks at what somebody wants as a request.
fn as_request<T>(want: &Want, look: impl FnOnce(&Request<'_>) -> T) -> T {
    match want {
        Want::Read(number) => look(&Request::Read(*number)),
        Want::Write(number, values) => {
            let values: Vec<_> = values.iter().map(Owned::value).collect();
            look(&Request::Write(*number, &values))
        }
        Want::Invoke(number, values) => {
            let values: Vec<_> = values.iter().map(Owned::value).collect();
            look(&Request::Invoke(*number, &values))
        }
    }
}

fn number_of(want: &Want) -> u8 {
    match want {
        Want::Read(number) | Want::Write(number, _) | Want::Invoke(number, _) => *number,
    }
}

fn cause_of(refused: &NodeRefuses) -> Cause {
    Cause::Refused {
        code: refused.code.0,
        reason: refused.number,
    }
}

/// The number in an option.
fn number_in(bytes: &[u8]) -> u64 {
    let more = |number: u64, &byte: &u8| number << 8 | u64::from(byte);
    bytes.iter().take(8).fold(0, more)
}

/// The earlier one, if there are two.
pub(crate) fn sooner(one: Option<u64>, other: Option<u64>) -> Option<u64> {
    one.into_iter().chain(other).min()
}

fn moment(now: u64, around: &mut impl Surroundings) -> Moment {
    let mut random = [0; 4];
    around.random(&mut random);
    Moment {
        now,
        random: u32::from_ne_bytes(random),
    }
}

impl Node {
    pub fn new(
        number: u32,
        id: Id,
        registered: Registered,
        shared: Option<Shared>,
        now: u64,
    ) -> Self {
        let is_set_aside = registered.standing != Standing::InUse;
        Node {
            number,
            id,
            anew: Anew::new(&read(&registered.descriptor), is_set_aside),
            registered,
            shared,
            is_out: false,
            is_withdrawn: false,
            conversation: None,
            counts: (0, 0),
            heard_at: None,
            is_quiet: false,
            addresses_at: None,
            fetch: None,
            open: None,
            asked_at: 0,
            took: 0,
            promised_at: None,
            patience: SHORT_PATIENCE,
            errands: VecDeque::new(),
            wants_renewal: false,
            has_disagreed: false,
            shows_another: false,
            is_unreadable: false,
            known: BTreeMap::new(),
            events: BTreeMap::new(),
            since: now,
            declined: BTreeSet::new(),
            watchers: Vec::new(),
            lines: Budget::new(LINES_IN_A_MINUTE),
            handshakes: Budget::new(HANDSHAKES_IN_A_MINUTE),
        }
    }

    fn log(&self, around: &mut impl Surroundings, line: &str) {
        around.log(&format!("{}: {line}", self.registered.name));
    }

    /// A line for which the node has given reason, and not the owner.
    fn notes(&mut self, now: u64, around: &mut impl Surroundings, line: &str) {
        let taken = self.lines.take(now);
        if taken.before > 0 {
            let line = format!("{} lines about what it said were left out", taken.before);
            self.log(around, &line);
        }
        if taken.is_left {
            self.log(around, line);
        } else if taken.is_first_too_many {
            self.log(around, "it says too much, and the next lines are left out");
        }
    }

    /// Whether the result of another handshake may go to the storage now. Otherwise the node
    /// repeats its last message, and can be lucky then.
    pub fn may_shake_hands(&mut self, now: u64) -> bool {
        self.handshakes.take(now).is_left
    }

    pub fn standing(&self) -> Standing {
        match (self.is_out, self.is_withdrawn) {
            (_, true) => Standing::Withdrawn,
            (true, false) => Standing::OutForNow,
            (false, false) if self.shared.is_none() => Standing::WithoutKeys,
            (false, false) => self.registered.standing.clone(),
        }
    }

    /// Puts this into the registry in the place of what stands there about the node.
    pub fn store(&self, around: &mut impl Surroundings, registered: &Registered) -> bool {
        let file = file_of(Registered::FOLDER, &self.id);
        around.store(&file, &registered.write())
    }

    /// What the owner gets to see.
    pub fn view(&self, now: u64) -> NodeView {
        let approved = read(&self.registered.descriptor);
        let all = approved.capabilities();
        let states = all.filter_map(|(number, _)| Some((number, self.state(now, number)?)));
        NodeView {
            name: self.registered.name.clone(),
            id: *self.id.as_bytes(),
            tags: self.registered.tags.clone(),
            descriptor: self.registered.descriptor.clone(),
            standing: self.standing(),
            heard: self.heard_at.map(|at| now.saturating_sub(at)),
            is_silent: self.is_quiet || self.anew.is_in_doubt(),
            states: states.collect(),
        }
    }

    /// How this is, if there is anything to say about it.
    fn state(&self, now: u64, number: u8) -> Option<State> {
        self.conversation.as_ref()?;
        if self.anew.is_out_of_date(number) {
            return Some(State::OutOfDate);
        }
        let known = self.known.get(&number)?;
        Some(state_of(known, now.saturating_sub(known.at), false))
    }

    // The session

    /// The two have a new session. Everything that was open under the one before is over, and the
    /// conversation says so.
    pub fn has_session(
        &mut self,
        now: u64,
        around: &mut impl Surroundings,
        session: &Session<SocketAddr>,
    ) {
        let Ok(context) = Context::start(&session.parameters(), 0) else {
            // The library has failed. The node asks something, gets no answer, and begins again.
            return self.log(around, "the session cannot begin");
        };
        match &mut self.conversation {
            Some(peer) => peer.replace_key(context),
            None => {
                let first_id = moment(now, around).random as u16;
                let mut peer = Peer::new(context, None, first_id, PLACES, Tokens::Known);
                // What the storage holds comes first, the older address before the newer one.
                let known = self.shared.as_ref().map(|shared| shared.known);
                let known = known.unwrap_or_default();
                let learned = [known.other, known.seen].into_iter().flatten();
                learned.for_each(|address| peer.came_from(address));
                self.conversation = Some(peer);
            }
        }
        if let Some(peer) = &mut self.conversation {
            peer.came_from(session.address());
        }
        self.counts = (0, 0);
        self.wants_renewal = false;
        self.anew.has_new_session(now);
        self.log(around, "a new session");
        // What the Head has followed is over, and that is no silence.
        let known: Vec<u8> = self.known.keys().copied().collect();
        for number in known {
            self.does_not_know(around, number, Cause::NewSession);
        }
    }

    /// Where the node is, as far as the conversation knows, or else the storage.
    pub fn addresses(&self) -> Addresses<SocketAddr> {
        let stored = self.shared.as_ref().map(|shared| shared.known);
        let health = self.conversation.as_ref().map(Peer::health);
        match health.filter(|health| health.seen.is_some()) {
            Some(health) => Addresses {
                given: None,
                seen: health.seen,
                other: health.other,
            },
            None => stored.unwrap_or_default(),
        }
    }

    pub fn health(&self) -> Option<Health<'_, SocketAddr>> {
        self.conversation.as_ref().map(Peer::health)
    }

    /// Half of what the key can bear is used up.
    pub fn needs_renewal(&mut self) {
        self.wants_renewal = true;
    }

    pub fn is_for(&self, from: SocketAddr, datagram: &[u8]) -> bool {
        let conversation = self.conversation.as_ref();
        conversation.is_some_and(|peer| peer.is_for(from, datagram))
    }

    /// Finds out whether something was accepted, or a message was given up. This has to be known
    /// before anybody looks at what has arrived.
    fn look(&mut self, now: u64) {
        let Some(health) = self.conversation.as_ref().map(Peer::health) else {
            return;
        };
        let promised_at = self.promised_at.unwrap_or(now);
        self.promised_at = health.is_promised.then_some(promised_at);
        if let Some(at) = self.promised_at
            && let Some(Open::Errand(errand)) = &mut self.open
            && let Kind::Read(until) = &mut errand.kind
        {
            // The answer to this question is on its way, or a challenge, after which the
            // conversation asks once more by itself.
            *until = at.saturating_add(PROMISE);
        }
        let counts = (health.accepted, health.given_up);
        let before = std::mem::replace(&mut self.counts, counts);
        if counts.0 != before.0 {
            (self.heard_at, self.is_quiet) = (Some(now), false);
            self.anew.has_accepted();
        }
        if counts.1 != before.1 {
            self.anew.has_doubt();
        }
    }

    /// The Head calls the node, because it doubts that the two have a session.
    pub fn is_called(&mut self) {
        self.anew.has_doubt();
    }

    /// Takes a datagram that belongs to this conversation.
    pub fn receive(
        &mut self,
        now: u64,
        around: &mut impl Surroundings,
        from: SocketAddr,
        datagram: &[u8],
    ) {
        let Some(peer) = &mut self.conversation else {
            return;
        };
        let mut content = [0; Datagram::MAX_SIZE];
        let received = peer.receive(moment(now, around), from, datagram, &mut content);
        self.look(now);
        match received {
            Ok(Received::Request(ticket, _)) => {
                let answer = Message::read(NOTHING_HERE).expect("it is a message");
                if let Some(peer) = &mut self.conversation {
                    // If the library fails, the node asks once more.
                    _ = peer.answer(ticket, 0, &answer);
                }
                self.anew.has_reason();
            }
            Ok(Received::Answer(message)) => self.hears(now, around, &message, None),
            Ok(Received::Follow(follow, message)) => {
                self.hears(now, around, &message, Some(follow));
                self.looks_at_age(now, around, follow, &message);
            }
            Ok(Received::News(follow, message)) => {
                if let Some(number) = self.anew.has_news(now, follow) {
                    self.learns(now, around, number, &message, Source::Report);
                    self.looks_at_age(now, around, follow, &message);
                }
            }
            Ok(Received::End(follow, message)) => {
                if let Some(number) = self.anew.has_ended(follow) {
                    self.learns(now, around, number, &message, Source::Report);
                }
            }
            Ok(Received::Restarted) => self.ends_without_answer(now, around, Cause::Restarted),
            Ok(Received::Nothing) | Err(_) => {}
        }
    }

    /// A report says for how many seconds it holds. If that is more than in the descriptor, nobody
    /// would notice for so long that the node has gone silent. Then this follow is over, and the
    /// Head asks for it again as for any other that is over.
    fn looks_at_age(
        &mut self,
        now: u64,
        around: &mut impl Surroundings,
        follow: Follow,
        message: &Message<'_>,
    ) {
        let Some(number) = self.anew.has_news(now, follow) else {
            return;
        };
        let approved = read(&self.registered.descriptor);
        let report = approved.capability(number).and_then(|it| it.report());
        let holds = report.map_or(0, |report| u64::from(report.holds));
        if message
            .option(option::MAX_AGE)
            .is_none_or(|age| number_in(age) <= holds)
        {
            return;
        }
        self.anew.has_ended(follow);
        if let Some(peer) = &mut self.conversation {
            peer.forget(follow);
        }
        let what = self.word(number);
        let line = format!("it has a fault: a report of {what} holds for too long");
        self.notes(now, around, &line);
    }

    // What goes out

    /// Does everything that is due, and returns the time until which there is nothing more.
    pub fn go_on(&mut self, now: u64, around: &mut impl Surroundings) -> Option<u64> {
        self.gives_up_what_is_too_late(now, around);
        loop {
            let until = self.converse(now, around);
            let next = match self.asks_next(now, around) {
                // Its datagram is due now.
                Asked::Something => continue,
                Asked::Nothing(next) => next,
            };
            let mut until = sooner(until, next);
            until = sooner(until, self.forgets(now, around));
            until = sooner(until, self.errands.iter().map(Errand::until).min());
            if let Some(Open::Errand(errand)) = &self.open {
                until = sooner(until, Some(errand.until()));
            }
            return sooner(until, self.keeps_addresses(now, around));
        }
    }

    /// Does what is due in the conversation.
    fn converse(&mut self, now: u64, around: &mut impl Surroundings) -> Option<u64> {
        loop {
            let moment = moment(now, around);
            let due = self.conversation.as_mut()?.poll(moment);
            match due {
                Due::Send(to, datagram) => around.send(to, datagram),
                Due::Store(key, number) => {
                    // The session is in memory only. If the power fails, the key is gone as well,
                    // so no number can come back.
                    if let Some(peer) = &mut self.conversation {
                        peer.stored(key, number);
                    }
                }
                Due::NoAnswer => {
                    self.look(now);
                    self.ends_without_answer(now, around, Cause::Silence);
                }
                Due::Silent(follow) => {
                    if let Some(number) = self.anew.has_ended(follow) {
                        self.does_not_know(around, number, Cause::Silence);
                    }
                }
                // Nobody follows anything at a Head.
                Due::Behind(_) => {}
                Due::Wait(until) => {
                    self.look(now);
                    return Some(until);
                }
                Due::Idle => {
                    self.look(now);
                    return None;
                }
            }
        }
    }

    /// A value for which nobody makes sure that it is still right holds for no longer than a report
    /// of it. If the Head cannot ask then, it does not know the value any more. After a command that
    /// is so much sooner.
    fn forgets(&mut self, now: u64, around: &mut impl Surroundings) -> Option<u64> {
        let (unknown, until) = self.anew.is_unknown(now);
        for number in unknown {
            match self.anew.is_out_of_date(number) {
                true => self.takes_back(around, number),
                false => self.does_not_know(around, number, Cause::Silence),
            }
        }
        until
    }

    /// The last value can be from before a command. Everybody who follows it hears that, once.
    fn takes_back(&mut self, around: &mut impl Surroundings, number: u8) {
        if self.known.remove(&number).is_some() {
            self.tells(around, number, |number| {
                Reply::State(number, State::OutOfDate)
            });
        }
    }

    /// Asks the next thing, if nothing is open. What a person wants goes first, because it is not good
    /// for long. But now and then the Head has its turn.
    fn asks_next(&mut self, now: u64, around: &mut impl Surroundings) -> Asked {
        if self.conversation.is_none() {
            return Asked::Nothing(None);
        }
        if let Some(open) = &self.open {
            if matches!(open, Open::Errand(_)) || self.errands.is_empty() {
                return Asked::Nothing(None);
            }
            // This is a request of the Head's own. The node may have been away, and then the next
            // copy of it can take most of a minute. Nobody has to wait for that.
            let follow = match open {
                Open::Follow(number, _) => Some(*number),
                _ => None,
            };
            let patience = follow.map_or(PATIENCE, |_| self.patience);
            let until = match self.promised_at {
                Some(at) => at.saturating_add(PROMISE),
                None => self.asked_at.saturating_add(patience),
            };
            if now < until {
                return Asked::Nothing(Some(until));
            }
            // To give it up is no doubt, so nobody calls the node, and it may have nothing to say.
            // The Head has to come back to this by itself. Only the wish for a new key comes again
            // anyway.
            let has_to_begin = !matches!(open, Open::Renewal);
            if let Some(peer) = &mut self.conversation {
                peer.give_up();
            }
            if let Some(number) = follow {
                // This goes out once more as soon as it is the turn of the Head. Until then there is no
                // follow, so nobody would say that the last value does not hold any more.
                self.patience = MOST_PATIENCE.min(2 * self.patience);
                self.open = None;
                self.does_not_know(around, number, Cause::Silence);
            } else {
                self.is_quiet = true;
                self.ends_without_answer(now, around, Cause::Silence);
                if has_to_begin {
                    self.anew.has_reason();
                }
            }
        }
        if self.wants_renewal {
            let wish = Message::read(WISH).expect("it is a message");
            if self.asks(now, &wish, || Open::Renewal) {
                self.wants_renewal = false;
                return Asked::Something;
            }
            return Asked::Nothing(None);
        }
        let shows_another = std::mem::take(&mut self.shows_another);
        let (took, mut they_wait) = (self.took, 0);
        while let Some(errand) = self.errands.pop_front_if(|errand| {
            // If the node shows another descriptor, this person would only be refused as well. So the
            // Head goes first once, because it has to read that descriptor. If it may not do that yet, a
            // beginning is under way or has just ended, and something else goes out that the Head wants.
            they_wait = if shows_another {
                0
            } else {
                errand.waits(now, took)
            };
            // A proof goes back at once, whoever has their turn.
            errand.has_proof() || !self.anew.has_turn(now, they_wait)
        }) {
            match self.sends(now, around, errand) {
                Sent::Yes => return Asked::Something,
                // It waits at the front for as long as it is good.
                Sent::NotNow(errand) => {
                    self.errands.push_front(errand);
                    return Asked::Nothing(None);
                }
                Sent::Never => {}
            }
        }
        if !self.errands.is_empty() {
            // The Head goes before somebody. It will be a while until it can do that again, so it does
            // not give up its question too soon.
            self.patience = they_wait.clamp(self.patience, MOST_PATIENCE);
        }
        let next = self.anew.next(now);
        let mut space = [0; LONGEST];
        match next {
            Next::Read => {
                self.fetch = Some(Fetch::new(vec![0; Descriptor::MAX_SIZE]));
                self.asks_for_descriptor(now);
            }
            Next::ReadOn => self.asks_for_descriptor(now),
            Next::Follow(number, before) => {
                if let (Some(peer), Some(before)) = (&mut self.conversation, before) {
                    peer.forget(before);
                }
                let descriptor = self.registered.descriptor.clone();
                let request = Request::Follow(number);
                let message = read(&descriptor).ask(&request, None, &mut space);
                let is_sent = message
                    .is_ok_and(|message| self.asks(now, &message, || Open::Follow(number, now)));
                if !is_sent {
                    self.does_not_follow(now, around, number, Cause::Busy);
                }
            }
            Next::Nothing(until) => return Asked::Nothing(until),
        }
        // If the conversation did not take it, the beginning is over, and there is something else
        // to do or nothing.
        Asked::Something
    }

    fn asks_for_descriptor(&mut self, now: u64) {
        let mut space = [0; 64];
        let message = self.fetch.as_ref().map(|fetch| fetch.ask(&mut space));
        let is_out =
            matches!(message, Some(Ok(message)) if self.asks(now, &message, || Open::Descriptor));
        if !is_out {
            self.fetch = None;
            self.anew.has_no_answer(now, None);
        }
    }

    /// Hands a request to the conversation. If that does not take it, nothing has changed.
    fn asks(&mut self, now: u64, message: &Message<'_>, open: impl FnOnce() -> Open) -> bool {
        let peer = self.conversation.as_mut();
        let is_out = peer.is_some_and(|peer| peer.ask(message).is_ok());
        if is_out {
            self.open = Some(open());
            self.asked_at = now;
        }
        is_out
    }

    fn sends(&mut self, now: u64, around: &mut impl Surroundings, errand: Errand) -> Sent {
        let descriptor = self.registered.descriptor.clone();
        let approved = read(&descriptor);
        let mut space = [0; LONGEST];
        let proof = match &errand.kind {
            Kind::Command(wish) => wish.proof().copied(),
            Kind::Read(_) => None,
        };
        let message = as_request(&errand.want, |request| {
            // Once more, because the node can have been set aside since somebody has wanted this.
            gate::decide(Who::Owner, &self.standing(), &approved, request).ok()?;
            approved.ask(request, proof.as_ref(), &mut space).ok()
        });
        let Some(message) = message else {
            self.never_goes_out(now, around, errand, Cause::Over);
            return Sent::Never;
        };
        let peer = self.conversation.as_mut();
        if peer.is_some_and(|peer| peer.ask(&message).is_ok()) {
            if let Some(number) = self.changes(&errand.want) {
                self.anew.has_command(now, number);
            }
            (self.open, self.asked_at) = (Some(Open::Errand(errand)), now);
            Sent::Yes
        } else {
            Sent::NotNow(errand)
        }
    }

    fn keeps_addresses(&mut self, now: u64, around: &mut impl Surroundings) -> Option<u64> {
        let addresses = self.addresses();
        let shared = self.shared.as_mut()?;
        if shared.known == addresses {
            return None;
        }
        let due = self.addresses_at.map(|at| at + BETWEEN_ADDRESSES);
        if due.is_some_and(|due| now < due) {
            return due;
        }
        self.addresses_at = Some(now);
        let before = std::mem::replace(&mut shared.known, addresses);
        if !around.store(&file_of(Shared::FOLDER, &self.id), &shared.write()) {
            // Nothing depends on it as long as the Head runs.
            shared.known = before;
            return Some(now + BETWEEN_ADDRESSES);
        }
        None
    }

    // What comes back

    /// The answer to the open request. If that was one to follow something, this is the follow.
    fn hears(
        &mut self,
        now: u64,
        around: &mut impl Surroundings,
        message: &Message<'_>,
        follow: Option<Follow>,
    ) {
        self.took = now.saturating_sub(self.asked_at);
        match self.open.take() {
            // Whatever the node says to that: it begins a handshake, or the Head asks again.
            Some(Open::Renewal) | None => {}
            Some(Open::Descriptor) => self.reads(now, around, message),
            Some(Open::Follow(number, asked_at)) => {
                let patience = self.took.saturating_add(self.took / 4);
                self.patience = patience.clamp(SHORT_PATIENCE, MOST_PATIENCE);
                // If the values are wrong, the follow has begun all the same.
                self.anew.has_answered(now, number, follow);
                let is_new = follow.is_none() && self.declined.insert(number);
                if follow.is_some() {
                    self.declined.remove(&number);
                } else if is_new {
                    let line = format!("the Head cannot follow {}", self.word(number));
                    self.notes(now, around, &line);
                }
                let source = follow.map_or(Source::Answer, |_| Source::Beginning(asked_at));
                self.learns(now, around, number, message, source);
            }
            Some(Open::Errand(errand)) => self.hears_about(now, around, errand, message),
        }
    }

    fn word(&self, number: u8) -> String {
        words::capability(&read(&self.registered.descriptor), number)
    }

    /// A part of the descriptor.
    fn reads(&mut self, now: u64, around: &mut impl Surroundings, message: &Message<'_>) {
        let Some(mut fetch) = self.fetch.take() else {
            return self.anew.cannot_read(now);
        };
        match fetch.hear(message) {
            // There is more to ask for.
            Ok(Fetched::Part) => self.fetch = Some(fetch),
            Ok(Fetched::All) => self.compares(now, around, fetch.encoded()),
            Ok(Fetched::Refused(_)) | Err(_) => {
                if !std::mem::replace(&mut self.is_unreadable, true) {
                    let line = "its descriptor cannot be read to the end. The Head tries it again \
                                once a minute";
                    self.log(around, line);
                }
                self.anew.cannot_read(now);
            }
        }
    }

    /// The node shows this descriptor (`spec/04-descriptor.md`, section 5).
    fn compares(&mut self, now: u64, around: &mut impl Surroundings, shown: &[u8]) {
        self.is_unreadable = false;
        let has_disagreed = std::mem::take(&mut self.has_disagreed);
        let difference = Descriptor::read(shown).map(|shown| {
            let approved = read(&self.registered.descriptor);
            approved.compare(&shown)
        });
        let was_set_aside = self.anew.is_set_aside();
        let new = Registered {
            descriptor: shown.to_vec(),
            standing: Standing::InUse,
            ..self.registered.clone()
        };
        match difference {
            Ok(Difference::None | Difference::Firmware) => {
                // If it cannot be stored, the first beginning after the next start finds out again.
                // Until then every number means the same in both descriptors.
                if new != self.registered && !self.store(around, &new) {
                    self.log(around, "its descriptor cannot be stored");
                }
                self.registered = new;
                if difference == Ok(Difference::Firmware) {
                    self.log(around, "it runs other firmware, and offers the same");
                } else if has_disagreed {
                    self.log(
                        around,
                        "it refuses what was made for the descriptor that it shows. The node or the \
                         Head has a fault",
                    );
                }
                if was_set_aside {
                    self.log(around, "it is back");
                }
                self.anew.is_as_approved(now);
            }
            Ok(Difference::Offer) => {
                let standing = Standing::SetAside(shown.to_vec());
                self.sets_aside(now, around, standing, "it offers something else");
            }
            Err(refusal) => {
                let why = format!("the Head cannot use its descriptor ({})", refusal.name());
                let standing = Standing::Unusable(refusal.name().into());
                self.sets_aside(now, around, standing, &why);
            }
        }
    }

    /// Nothing but its descriptor is of interest until it shows the approved one.
    fn sets_aside(
        &mut self,
        now: u64,
        around: &mut impl Surroundings,
        standing: Standing,
        why: &str,
    ) {
        for follow in self.anew.is_other(now) {
            if let Some(peer) = &mut self.conversation {
                peer.forget(follow);
            }
        }
        let new = Registered {
            standing,
            ..self.registered.clone()
        };
        if new == self.registered {
            // There is one question for the owner, and it has been asked.
            return;
        }
        // If it cannot be stored, the next beginning after a start finds out again. Until then no
        // request is carried out either, because each of them names the approved descriptor.
        _ = self.store(around, &new);
        self.registered = new;
        self.log(around, &format!("set aside, because {why}"));
        self.known.clear();
        self.declined.clear();
        if let Err(why) = gate::is_in_use(&self.standing()) {
            self.ends_everything(now, around, &why);
        }
    }

    /// Nobody gets anything from this node any more, for this reason. A request that is open stays
    /// open for the conversation, and its answer finds nobody.
    pub fn ends_everything(&mut self, now: u64, around: &mut impl Surroundings, why: &Why) {
        if matches!(self.open, Some(Open::Errand(_)))
            && let Some(Open::Errand(errand)) = self.open.take()
        {
            if let Some(peer) = &mut self.conversation {
                peer.give_up();
            }
            self.ends(now, around, errand, &Ending::Silence, Cause::Over, &[]);
        }
        while let Some(errand) = self.errands.pop_front() {
            self.never_goes_out(now, around, errand, Cause::Over);
        }
        for (client, _) in std::mem::take(&mut self.watchers) {
            around.tell(client, Reply::Refused(why.clone()));
        }
    }

    /// The owner withdraws the node. Its session ends here, before that is stored. Whoever waits
    /// for something hears of it only after that.
    pub fn stops(&mut self) {
        self.is_out = true;
        self.conversation = None;
        (self.fetch, self.heard_at) = (None, None);
        self.known.clear();
    }

    /// The node says how a capability is.
    fn learns(
        &mut self,
        now: u64,
        around: &mut impl Surroundings,
        number: u8,
        message: &Message<'_>,
        source: Source,
    ) {
        let descriptor = self.registered.descriptor.clone();
        let heard = read(&descriptor).hear(&Request::Follow(number), message);
        let (said, is_new) = match heard {
            Ok(Heard::Values(values)) => (Said::Values(owned(&values)), false),
            Ok(Heard::Event {
                count,
                seconds,
                values,
            }) => {
                let since = self.since;
                let last = self.events.entry(number);
                let last = last.or_insert_with(|| LastEvent::new(since));
                let is_new = match source {
                    Source::Beginning(at) => last.has_happened(now, Some(at), count, seconds),
                    Source::Report => last.has_happened(now, None, count, seconds),
                    Source::Answer => false,
                };
                (Said::Event(count, seconds, owned(&values)), is_new)
            }
            Ok(Heard::Refused(refused)) => {
                return self.does_not_know(around, number, cause_of(&refused));
            }
            // Nobody has given a command here.
            Ok(Heard::Done(_) | Heard::Again(_)) => return,
            Err(refusal) => {
                self.has_fault(now, around, number, refusal.name());
                let cause = Cause::Wrong(refusal.name().into());
                return self.does_not_know(around, number, cause);
            }
        };
        if let (true, Said::Event(_, seconds, values)) = (is_new, &said) {
            // Nothing acts by itself in this phase. Whatever does it one day has to look at the
            // seconds: only what is less than ten seconds old is still wanted.
            let what = self.word(number);
            let values = words::values(values);
            let line = format!("{what} has happened {seconds} s ago: {values}");
            self.notes(now, around, &line);
        }
        if self.anew.is_out_of_date(number) {
            // This can be from before a command. The Head is about to ask how things are
            // (`spec/03-node-interface.md`, section 4.4).
            return;
        }
        let is_same = match (self.known.get(&number).map(|known| &known.said), &said) {
            (Some(Said::Values(before)), Said::Values(now)) => before == now,
            (Some(Said::Event(before, ..)), Said::Event(now, ..)) => before == now && !is_new,
            _ => false,
        };
        let known = Known { at: now, said };
        let state = state_of(&known, 0, is_new);
        self.known.insert(number, known);
        // Whoever follows wants to hear of changes. A node also reports when there is none.
        if !is_same {
            self.tells(around, number, |number| Reply::State(number, state.clone()));
        }
    }

    /// The Head has forgotten the follow that it had, and there is no other one. So nobody would
    /// say that the last value does not hold any more.
    fn does_not_follow(
        &mut self,
        now: u64,
        around: &mut impl Surroundings,
        number: u8,
        cause: Cause,
    ) {
        self.anew.has_no_answer(now, Some(number));
        self.does_not_know(around, number, cause);
    }

    fn does_not_know(&mut self, around: &mut impl Surroundings, number: u8, cause: Cause) {
        if self.known.remove(&number).is_some() {
            self.tells(around, number, |number| {
                Reply::NoState(number, cause.clone())
            });
        }
    }

    fn has_fault(&mut self, now: u64, around: &mut impl Surroundings, number: u8, name: &str) {
        let what = self.word(number);
        let line = format!("it has a fault: what it says about {what} is refused ({name})");
        self.notes(now, around, &line);
    }

    /// Tells everybody who wants to hear of this.
    fn tells(&mut self, around: &mut impl Surroundings, number: u8, reply: impl Fn(u8) -> Reply) {
        self.watchers.retain(|&(client, wanted)| {
            wanted.is_some_and(|wanted| wanted != number) || around.tell(client, reply(number))
        });
    }

    // What people want

    /// Whether this may be asked of the node, for the descriptor with this hash.
    pub fn may_be_asked(&self, hash: &[u8; 32], want: &Want) -> Result<(), Why> {
        let approved = read(&self.registered.descriptor);
        let standing = self.standing();
        if standing == Standing::InUse && approved.hash() != hash {
            // The words of the owner were made into numbers with another one.
            return Err(Why::OtherDescriptor);
        }
        as_request(want, |request| {
            gate::decide(Who::Owner, &standing, &approved, request).map(|_| ())
        })
    }

    /// The owner has wanted something since a certain time. The answers go to this connection.
    pub fn is_wanted(
        &mut self,
        (now, since): (u64, u64),
        around: &mut impl Surroundings,
        client: u64,
        hash: &[u8; 32],
        want: Want,
    ) {
        let what = format!(
            "the owner wants to {} {}",
            match &want {
                Want::Read(_) => "read",
                Want::Write(..) => "write",
                Want::Invoke(..) => "invoke",
            },
            match &want {
                Want::Write(number, values) =>
                    format!("{}: {}", self.word(*number), words::values(values)),
                _ => self.word(number_of(&want)),
            }
        );
        if let Err(why) = self.may_be_asked(hash, &want) {
            self.log(around, &format!("{what}. Denied: {why}"));
            around.tell(client, Reply::Refused(why));
            return;
        }
        self.log(around, &format!("{what}. Permitted"));
        let descriptor = self.registered.descriptor.clone();
        let tier = read(&descriptor)
            .capability(number_of(&want))
            .and_then(|it| it.tier());
        let kind = match (&want, tier) {
            (Want::Write(..), Some(tier)) => Kind::Command(Wish::new(since, false, tier)),
            (Want::Invoke(..), Some(tier)) => Kind::Command(Wish::new(since, true, tier)),
            _ => Kind::Read(since.saturating_add(PATIENCE)),
        };
        let errand = Errand {
            client,
            since,
            is_left: false,
            want,
            kind,
        };
        if now >= errand.until() {
            // The computer has slept, or the Head had too much to do.
            return self.never_goes_out(now, around, errand, Cause::Late);
        }
        self.errands.push_back(errand);
    }

    /// Somebody wants to hear of every change. First they get to know how things are.
    pub fn is_watched(
        &mut self,
        now: u64,
        around: &mut impl Surroundings,
        client: u64,
        number: Option<u8>,
    ) -> Result<(), Why> {
        let descriptor = self.registered.descriptor.clone();
        let approved = read(&descriptor);
        let all = approved
            .capabilities()
            .filter(|(_, it)| it.report().is_some());
        let mut numbers = all.map(|(number, _)| number);
        let numbers: Vec<u8> = match number {
            Some(number) => vec![number],
            // There has to be something that can be followed.
            None => numbers.next().into_iter().chain(numbers).collect(),
        };
        let first = numbers.first().copied().unwrap_or_default();
        let request = Request::Follow(first);
        let what = match number {
            Some(number) => self.word(number),
            None => "everything".into(),
        };
        let decided = gate::decide(Who::Owner, &self.standing(), &approved, &request);
        let words = match &decided {
            Ok(_) => "Permitted".into(),
            Err(why) => format!("Denied: {why}"),
        };
        self.log(
            around,
            &format!("the owner wants to follow {what}. {words}"),
        );
        decided?;
        for number in numbers {
            if self.anew.is_out_of_date(number) {
                // Or nobody would tell them the next value if it is the same as before.
                self.takes_back(around, number);
            }
            if let Some(state) = self.state(now, number) {
                around.tell(client, Reply::State(number, state));
            }
        }
        self.watchers.push((client, number));
        Ok(())
    }

    /// Whoever was at this connection is gone. What they wanted and has not gone out yet, nobody
    /// wants any more. If it has gone out, and comes back without having been done, that is the end
    /// of it.
    pub fn is_left(&mut self, now: u64, around: &mut impl Surroundings, client: u64) {
        self.watchers.retain(|(other, _)| *other != client);
        if let Some(Open::Errand(errand)) = &mut self.open {
            errand.is_left |= errand.client == client;
        }
        let (theirs, rest) = std::mem::take(&mut self.errands)
            .into_iter()
            .partition(|errand| errand.client == client);
        self.errands = rest;
        let theirs: VecDeque<Errand> = theirs;
        for mut errand in theirs {
            errand.is_left = true;
            self.never_goes_out(now, around, errand, Cause::Left);
        }
    }

    /// The answer to something that a person wants.
    fn hears_about(
        &mut self,
        now: u64,
        around: &mut impl Surroundings,
        errand: Errand,
        message: &Message<'_>,
    ) {
        let descriptor = self.registered.descriptor.clone();
        let approved = read(&descriptor);
        let heard = as_request(&errand.want, |request| approved.hear(request, message));
        if let Ok(Heard::Refused(refused)) = &heard
            && refused.code.class() == 4
        {
            // The Head has checked the request before. So the two do not agree about what the node
            // has.
            self.has_disagreed = true;
            self.shows_another = refused.reason() == Some(Reason::OtherDescriptor);
            self.anew.has_reason();
        }
        match heard {
            Ok(Heard::Values(values)) => {
                let said = Said::Values(owned(&values));
                self.shows(around, &errand, &Known { at: now, said });
            }
            Ok(Heard::Event {
                count,
                seconds,
                values,
            }) => {
                let said = Said::Event(count, seconds, owned(&values));
                self.shows(around, &errand, &Known { at: now, said });
            }
            Ok(Heard::Done(results)) => {
                let results = owned(&results);
                self.ends(now, around, errand, &Ending::Done, Cause::Over, &results);
            }
            Ok(Heard::Again(proof)) => {
                let cause = Cause::Refused {
                    code: message.code().0,
                    reason: Some(Reason::Stale.number()),
                };
                self.ends(now, around, errand, &Ending::Again(proof), cause, &[]);
            }
            Ok(Heard::Refused(refused)) => {
                let cause = cause_of(&refused);
                self.ends(now, around, errand, &Ending::Refused(refused), cause, &[]);
            }
            Err(refusal) => {
                self.has_fault(now, around, number_of(&errand.want), refusal.name());
                let cause = Cause::Wrong(refusal.name().into());
                self.ends(now, around, errand, &Ending::Wrong, cause, &[]);
            }
        }
    }

    /// The answer to a question of a person. What the Head knows by following stays as it is,
    /// because a report that has arrived meanwhile can be newer.
    fn shows(&self, around: &mut impl Surroundings, errand: &Errand, known: &Known) {
        let number = number_of(&errand.want);
        around.tell(
            errand.client,
            Reply::State(number, state_of(known, 0, false)),
        );
        around.tell(errand.client, Reply::Done);
    }

    /// The open request got no answer, or the node was started again.
    fn ends_without_answer(&mut self, now: u64, around: &mut impl Surroundings, cause: Cause) {
        match self.open.take() {
            None | Some(Open::Renewal) => {}
            Some(Open::Descriptor) => {
                self.fetch = None;
                self.anew.has_no_answer(now, None);
            }
            Some(Open::Follow(number, _)) => self.does_not_follow(now, around, number, cause),
            Some(Open::Errand(errand)) => {
                let ending = match cause {
                    Cause::Restarted => Ending::Restarted,
                    _ => Ending::Silence,
                };
                self.ends(now, around, errand, &ending, cause, &[]);
            }
        }
    }

    /// A request for this has ended. Either it goes out once more, or its person hears what has
    /// come of it.
    fn ends(
        &mut self,
        now: u64,
        around: &mut impl Surroundings,
        mut errand: Errand,
        ending: &Ending,
        cause: Cause,
        results: &[Owned],
    ) {
        let verdict = match &mut errand.kind {
            Kind::Command(wish) => wish.has_ended(now, ending),
            Kind::Read(_) => {
                self.tells_no_state(around, &errand, cause);
                around.tell(errand.client, Reply::Done);
                return;
            }
        };
        match verdict {
            // It has not been done so far, and nobody wants it any more.
            None if errand.is_left => self.never_goes_out(now, around, errand, Cause::Left),
            // At once, and before anything else.
            None => self.errands.push_front(errand),
            Some(verdict) => self.says(now, around, errand, verdict, cause, results),
        }
    }

    /// Tells the person what has come of a command. If nobody knows, the Head also asks how the
    /// property is now that this was about.
    fn says(
        &mut self,
        now: u64,
        around: &mut impl Surroundings,
        errand: Errand,
        verdict: Verdict,
        cause: Cause,
        results: &[Owned],
    ) {
        let may_ask = !errand.is_left && cause != Cause::Over;
        self.tells_outcome(around, &errand, verdict, cause, results);
        if verdict == Verdict::Unknown
            && may_ask
            && let Some(number) = self.shows_what_came_of(&errand.want)
        {
            self.errands.push_front(Errand {
                client: errand.client,
                since: errand.since,
                is_left: false,
                want: Want::Read(number),
                kind: Kind::Read(now.saturating_add(PATIENCE)),
            });
        } else {
            around.tell(errand.client, Reply::Done);
        }
    }

    fn tells_outcome(
        &self,
        around: &mut impl Surroundings,
        errand: &Errand,
        verdict: Verdict,
        cause: Cause,
        results: &[Owned],
    ) {
        let (words, outcome) = match verdict {
            Verdict::Done if results.is_empty() => ("done".into(), Outcome::Done(Vec::new())),
            Verdict::Done => (
                format!("done, {}", words::values(results)),
                Outcome::Done(results.to_vec()),
            ),
            Verdict::Nothing => (
                format!("nothing has come of it: {cause}"),
                Outcome::Nothing(cause),
            ),
            Verdict::Unknown => (
                format!("nobody knows what has come of it: {cause}"),
                Outcome::Unknown(cause),
            ),
        };
        let what = self.word(number_of(&errand.want));
        self.log(around, &format!("{what}: {words}"));
        around.tell(errand.client, Reply::Outcome(outcome));
    }

    /// The property that a command is about, if this is one and there is one.
    fn changes(&self, want: &Want) -> Option<u8> {
        let approved = read(&self.registered.descriptor);
        match want {
            Want::Read(_) => None,
            Want::Write(number, _) => Some(*number),
            Want::Invoke(number, _) => approved.capability(*number)?.about(),
        }
    }

    /// The same, if one can see there what has come of the command.
    fn shows_what_came_of(&self, want: &Want) -> Option<u8> {
        let number = self.changes(want)?;
        let approved = read(&self.registered.descriptor);
        let is_readable = approved.check(&Request::Read(number)).is_ok();
        is_readable.then_some(number)
    }

    /// Something that does not go out, for this reason. So nothing has come of it. But a command
    /// can have gone out before, without success.
    fn never_goes_out(
        &mut self,
        now: u64,
        around: &mut impl Surroundings,
        errand: Errand,
        cause: Cause,
    ) {
        match &errand.kind {
            Kind::Command(wish) => match wish.without_success() {
                Verdict::Unknown if cause == Cause::Busy => {
                    let cause = Cause::Silence;
                    self.says(now, around, errand, Verdict::Unknown, cause, &[]);
                }
                verdict => self.says(now, around, errand, verdict, cause, &[]),
            },
            Kind::Read(_) => {
                self.tells_no_state(around, &errand, cause);
                around.tell(errand.client, Reply::Done);
            }
        }
    }

    /// Nobody can say how the capability is about which somebody has asked.
    fn tells_no_state(&self, around: &mut impl Surroundings, errand: &Errand, cause: Cause) {
        let number = number_of(&errand.want);
        self.log(around, &format!("{}: {cause}", self.word(number)));
        around.tell(errand.client, Reply::NoState(number, cause));
    }

    /// Nobody wants any more what was wanted ten seconds ago.
    fn gives_up_what_is_too_late(&mut self, now: u64, around: &mut impl Surroundings) {
        let is_late = |errand: &Errand| now >= errand.until();
        if matches!(&self.open, Some(Open::Errand(errand)) if is_late(errand))
            && let Some(Open::Errand(errand)) = self.open.take()
        {
            // It is not repeated any more. The next request takes its place at the node.
            if let Some(peer) = &mut self.conversation {
                peer.give_up();
            }
            self.is_quiet = true;
            self.ends(now, around, errand, &Ending::Silence, Cause::Silence, &[]);
        }
        let cause = match self.conversation {
            Some(_) => Cause::Busy,
            None => Cause::NotConnected,
        };
        let (late, rest) = std::mem::take(&mut self.errands)
            .into_iter()
            .partition(is_late);
        self.errands = rest;
        let late: VecDeque<Errand> = late;
        for errand in late {
            self.never_goes_out(now, around, errand, cause.clone());
        }
    }

    /// The owner approves the descriptor with this hash. It takes the place of the old one,
    /// together with the end of whatever was stored for that, in one write.
    pub fn is_approved(
        &mut self,
        now: u64,
        around: &mut impl Surroundings,
        hash: &[u8; 32],
    ) -> Result<(), Why> {
        let waiting = match self.standing() {
            Standing::Withdrawn => return Err(Why::Withdrawn),
            Standing::SetAside(shown) => shown,
            _ => return Err(Why::NothingWaits),
        };
        let approved = read(&waiting);
        if approved.hash() != hash {
            // The node shows yet another one by now, and the owner has not seen that.
            return Err(Why::OtherDescriptor);
        }
        let new = Registered {
            descriptor: waiting.clone(),
            // It is back as soon as it has shown this one.
            standing: Standing::Approved,
            ..self.registered.clone()
        };
        if !self.store(around, &new) {
            return Err(Why::NotStored);
        }
        self.registered = new;
        self.anew.is_approved(&approved);
        // A number can mean something else from now on.
        self.events.clear();
        self.since = now;
        self.log(around, "the owner has approved what it offers now");
        Ok(())
    }
}

/// What the Head has asked by itself or for somebody.
enum Asked {
    Something,
    /// Nothing, and there is nothing to ask before this time.
    Nothing(Option<u64>),
}

/// What became of the try to send something.
enum Sent {
    Yes,
    /// The conversation does not take it at the moment.
    NotNow(Errand),
    Never,
}

fn state_of(known: &Known, age: u64, is_new: bool) -> State {
    match &known.said {
        Said::Values(values) => State::Values(values.clone(), age),
        Said::Event(count, seconds, values) => State::Event {
            count: *count,
            seconds: *seconds,
            values: values.clone(),
            age,
            is_new,
        },
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use nona_capability::{
        Board, Capability, Data, Descriptor, Facts, Few, Kind as What, Links, Property,
        SemanticType,
    };
    use nona_coap::{Block, BlockSize, Code, Message, Part, Writer, option};
    use nona_credential::Id;
    use nona_local::Secret;
    use nona_local::talk::{Reply, Standing, Want};
    use nona_proto::Reason;

    use super::{Budget, Errand, Kind, Node, Open, Taken};
    use crate::records::Registered;
    use crate::surroundings::Surroundings;

    /// A computer that does nothing.
    struct Nowhere;

    impl Surroundings for Nowhere {
        fn random(&mut self, _: &mut [u8]) {}
        fn read(&mut self, _: &str) -> Result<Option<Secret>, String> {
            Ok(None)
        }
        fn names(&mut self, _: &str) -> Result<Vec<String>, String> {
            Ok(Vec::new())
        }
        fn store(&mut self, _: &str, _: &[u8]) -> bool {
            true
        }
        fn erase(&mut self, _: &str) -> bool {
            true
        }
        fn send(&mut self, _: SocketAddr, _: &[u8]) {}
        fn tell(&mut self, _: u64, _: Reply) -> bool {
            true
        }
        fn log(&mut self, _: &str) {}
        fn last_lines(&mut self, _: usize) -> Vec<String> {
            Vec::new()
        }
    }

    /// So many switches that nobody can follow, with this firmware.
    fn offer(count: u8, firmware: u8) -> Vec<u8> {
        let switch = Capability {
            what: SemanticType::SWITCH,
            kind: What::Property(Property {
                values: Few::new(&[Data::Truth]).unwrap(),
                is_readable: true,
                written: None,
                followed: None,
            }),
        };
        let facts = Facts {
            board: Board::SIMULATED,
            firmware: [firmware; 32],
            links: Links(1),
            sleep: 0,
        };
        let all: Vec<_> = (1..=count).map(|number| (number, switch)).collect();
        let mut space = [0; Descriptor::MAX_SIZE];
        let written = Descriptor::write(&facts, &all, &mut space).unwrap();
        written.encoded().to_vec()
    }

    /// The owner has approved this descriptor.
    fn node(descriptor: Vec<u8>) -> Node {
        let registered = Registered {
            name: "lamp".into(),
            tags: Vec::new(),
            credential: Vec::new(),
            descriptor,
            standing: Standing::InUse,
        };
        Node::new(1, Id::from_bytes([1; 32]), registered, None, 0)
    }

    /// If the node shows another descriptor, it refuses the next person as well, and the Head goes first.
    /// If it only refuses a single thing, whoever wants that all the time must not hold up the others.
    #[test]
    fn only_another_descriptor_lets_the_head_go_first() {
        let refuses = |reason: Reason| {
            let mut node = node(offer(1, 1));
            node.open = Some(Open::Errand(Errand {
                client: 1,
                since: 0,
                is_left: false,
                want: Want::Read(1),
                kind: Kind::Read(10_000),
            }));
            let answer = [reason.code(), 0xff, reason.number() as u8];
            node.hears(0, &mut Nowhere, &Message::read(&answer).unwrap(), None);
            (node.has_disagreed, node.shows_another)
        };
        assert_eq!(refuses(Reason::OtherDescriptor), (true, true));
        assert_eq!(refuses(Reason::NoCapability), (true, false));
        assert_eq!(refuses(Reason::Method), (true, false));
        assert_eq!(refuses(Reason::Unavailable), (false, false));
    }

    /// The descriptor of the simulated node fits into one message. That of a larger one comes in
    /// parts, and the Head asks for one after the other.
    #[test]
    fn a_long_descriptor_is_read_part_by_part() {
        let (approved, shown) = (offer(200, 1), offer(200, 2));
        assert!(shown.len() > 2 * 1024, "{}", shown.len());
        let mut node = node(approved);
        node.fetch = Some(super::Fetch::new(vec![0; Descriptor::MAX_SIZE]));
        let mut parts = 0;
        while let Some(fetch) = &node.fetch {
            let mut space = [0; 64];
            let asked = fetch.ask(&mut space).unwrap().option(option::BLOCK2);
            let asked = asked.map(|block| Block::read(block).unwrap());
            let part = Part::cut(shown.len(), BlockSize::LARGEST, asked).unwrap();
            let mut space = [0; 1200];
            let mut answer = Writer::new(&mut space, Code::CONTENT);
            answer.option(option::ETAG, &[7; 8]);
            let block = part.block.expect("it is too long for one");
            answer.option(option::BLOCK2, block.value().as_slice());
            answer.payload(&shown[part.begin..part.begin + part.size]);
            let answer = answer.finish().unwrap().encoded().to_vec();
            node.open = Some(Open::Descriptor);
            node.hears(0, &mut Nowhere, &Message::read(&answer).unwrap(), None);
            parts += 1;
        }
        assert!(parts > 2 && node.registered.descriptor == shown, "{parts}");
        assert_eq!(node.standing(), Standing::WithoutKeys);
    }

    #[test]
    fn there_is_so_much_in_a_minute() {
        // The computer has just been started.
        let mut budget = Budget::new(2);
        let taken = |is_left, is_first_too_many, before| Taken {
            is_left,
            is_first_too_many,
            before,
        };
        let expected = [
            (0, taken(true, false, 0)),
            (1, taken(true, false, 0)),
            (2, taken(false, true, 0)),
            (59_999, taken(false, false, 0)),
            (60_000, taken(true, false, 2)),
            (200_000, taken(true, false, 0)),
        ];
        for (now, taken) in expected {
            assert_eq!(budget.take(now), taken, "{now}");
        }
    }
}
