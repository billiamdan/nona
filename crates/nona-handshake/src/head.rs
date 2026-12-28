// SPDX-License-Identifier: MIT OR Apache-2.0

//! The Head that answers, and what it keeps about its nodes. The sections named here are
//! those of `spec/02-session.md`.

#[cfg(kani)]
mod proofs;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use nona_cbor::{Item, Items, Value};
use nona_coap::{Datagram, Kind, Token};
use nona_edhoc::{Got1, Message3, Refusal as Edhoc, Sent2, Suite, get_short};
use nona_peer::Health;

use crate::key::{Addresses, Key, Pair, SUITE, Session};
use crate::{Refusal, message};

/// All times are in milliseconds (sections 3.6 and 3.8 to 3.10).
const MINUTE: u64 = 60_000;
const ONE_SECOND: u64 = 1_000;
/// How long a handshake waits for message 3, and how long it stays for copies after message 4.
const TIME_FOR_MESSAGE_3: u64 = 100_000;
const TIME_FOR_COPIES: u64 = MINUTE;
const MOST_CALLS_IN_A_SECOND: u8 = 10;
/// The wait after the first call to a node. Each one after that is twice as long as the one
/// before, up to the longest one.
const FIRST_GAP: u64 = 10_000;
const LONGEST_GAP: u64 = 16 * MINUTE;
/// After so much silence every node is called.
const LONGEST_SILENCE: u64 = 64 * MINUTE;
/// How long a node has after a handshake to show its session before it is called.
const GAP_AFTER_HANDSHAKE: u64 = 2 * MINUTE;
/// A Head needs so many places, or somebody with one address could take all of them.
const FEWEST_PLACES: usize = 2;
/// How long to wait for the storage before the old key is erased once more.
const BETWEEN_ERASURES: u64 = MINUTE;
/// How often to ask a node for another handshake.
const BETWEEN_WISHES: u64 = 2 * MINUTE;

/// How many random bytes [`Head::receive`] takes: those of the key exchange, and four IDs of
/// which one has to be free.
pub const RANDOM_SIZE: usize = 40;

/// The size of the IDs that a Head gives itself (section 3.4).
const ID_SIZE: usize = 2;

const FAILED: Refusal = Refusal::Handshake(Edhoc::Failed);
const BAD_PARAMETER: Refusal = Refusal::Handshake(Edhoc::BadParameter);

/// Stands for one thing that has to be stored. No two are ever the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ticket(u64);

impl Ticket {
    /// The first one has 1, the next one 2, and so on.
    pub fn number(self) -> u64 {
        self.0
    }
}

/// The shared keys that the storage has to hold for a node from now on, these and no others.
///
/// They have to be written at once, so that after a loss of power there is either this or
/// what was there before. What belongs to the same node has to be written in the order in
/// which it came.
///
/// The node waits for its answer a minute at least, and then begins again. So if several results
/// wait, they should go into the storage together, and one that cannot be on its way there within
/// 45 seconds should be reported as failed instead (section 3.8).
#[derive(Debug)]
pub struct Store<'h> {
    /// The number under which the caller knows the node.
    pub node: u32,
    /// For [`Head::stored`].
    pub ticket: Ticket,
    /// The key with which the node has begun the last handshake, as long as it may still
    /// need it.
    pub older: Option<&'h Key>,
    /// The key that takes its place.
    pub newer: &'h Key,
}

/// What a datagram has brought.
#[derive(Debug)]
#[must_use]
pub enum Received<'h> {
    /// A node has proved who it is. Store this, and then call [`Head::stored`]. The node gets
    /// its answer only after that.
    Store(Store<'h>),
    /// Nothing for the caller.
    Nothing,
}

/// What has to be done now.
#[derive(Debug)]
#[must_use]
pub enum Due<'h, A> {
    /// Send this datagram to this address, from the one at which this Head takes message 1. A node
    /// notes where a call comes from, with the port, and sends message 1 there.
    Send(A, &'h [u8]),
    /// The old key of a node has to go. Store this, and then call [`Head::stored`].
    Store(Store<'h>),
    /// Half of what the key of this node can bear is used up. Ask it for another handshake,
    /// under the session: [`WISH`](crate::WISH). If a request is still open there, this one has to
    /// be the next. An application that asks one thing after the other would never leave a gap
    /// for it.
    Renew(u32),
    /// Nothing before this time, unless something else happens.
    Wait(u64),
    /// Nothing until something else happens.
    Idle,
}

/// What a Head does so that its nodes have a session with it.
///
/// `A` is an address, whatever that is on the link in question.
///
/// The sessions themselves belong to the caller. A Head keeps them in memory only, so that
/// nobody can bring one back with a backup.
///
/// Every request of a node gets an answer at once, also one that the application does not know. A
/// node that gets none takes the session for lost (section 3.10).
pub struct Head<A> {
    /// The handshakes that are under way, and those that are over but may get copies.
    places: Vec<Option<Place<A>>>,
    nodes: Vec<Node<A>>,
    /// How many handshakes there have been.
    count: u64,
    /// How many times something had to be stored.
    ticket_count: u64,
    /// How many calls there have been, for their message IDs.
    call_count: u16,
    /// What may still go out in this second to the nodes that the Head knows, and to others.
    /// So nobody can use up the calls that the nodes need.
    to_nodes: Budget,
    to_others: Budget,
    /// The answer to the last datagram, or a call. A call can go to several addresses.
    reply: Vec<u8>,
    reply_to: [Option<A>; 3],
}

/// One handshake.
struct Place<A> {
    /// The place among all handshakes, in the order in which they began.
    order: u64,
    address: A,
    began_at: u64,
    /// `None` as long as the caller is storing the result.
    ends_at: Option<u64>,
    own_id: [u8; ID_SIZE],
    /// `None` as soon as nothing can come of it any more.
    edhoc: Option<Box<Sent2>>,
    /// The payloads that have arrived, each with its answer. The second one has none until
    /// the caller has stored something.
    first: (Vec<u8>, Vec<u8>),
    second: Option<(Vec<u8>, Option<Vec<u8>>)>,
}

impl<A> Place<A> {
    /// Message 3 has been accepted, and the caller is storing what comes of it.
    fn is_storing(&self) -> bool {
        self.ends_at.is_none()
    }
}

/// What the Head keeps about one node.
struct Node<A> {
    number: u32,
    pair: Pair,
    /// Where the node is, as the caller has said, and where its last accepted message came
    /// from. Somebody else can have passed that on, so there is another one from the
    /// conversation.
    given: Option<A>,
    seen: Option<A>,
    other: Option<A>,
    /// The older one is there as long as the node may not have the newer one.
    older: Option<Key>,
    newer: Key,
    /// The last handshake that was accepted.
    last_order: u64,
    accepted: Option<Accepted<A>>,
    /// The ID of the present session, by which the node names it.
    session: Option<[u8; ID_SIZE]>,
    /// The counts of [`Health`] when it was looked at last, and whether its key was used up.
    counts: (u64, u64),
    is_worn_out: bool,
    calls: Calls,
    /// The older key has to be erased, at this time. If that has begun already, these are the
    /// first ticket and the last one that stand for it.
    erase_at: Option<u64>,
    erasing: Option<(Ticket, Ticket)>,
    /// Half of what its session can bear is used up, and the Head can ask for another one.
    needs_another: bool,
    wish_at: u64,
}

/// A handshake that has been accepted, before its result is stored.
struct Accepted<A> {
    ticket: Ticket,
    order: u64,
    /// Whether the node has used the older one of its keys.
    has_used_older: bool,
    next: Key,
    session: Session<A>,
    own_id: [u8; ID_SIZE],
    /// Message 4, for the request with this message ID and token.
    message_4: Vec<u8>,
    header: (u16, Token),
}

impl<A> Node<A> {
    /// What to store before the node gets its answer: the key that it has used, and the one
    /// that comes after that.
    fn to_store(&self) -> Option<Store<'_>> {
        let accepted = self.accepted.as_ref()?;
        Some(Store {
            node: self.number,
            ticket: accepted.ticket,
            older: match accepted.has_used_older {
                true => self.older.as_ref(),
                false => Some(&self.newer),
            },
            newer: &accepted.next,
        })
    }

    /// When the older key has to be erased. Not before the last handshake has been stored,
    /// because that decides which one is the older.
    fn to_erase(&self) -> Option<u64> {
        self.erase_at.filter(|_| self.accepted.is_none())
    }

    /// The last message of the node came from there. The address before that is the other one now
    /// (section 2.2), because somebody can have passed on the message.
    fn came_from(&mut self, address: Option<A>)
    where
        A: Copy + PartialEq,
    {
        if address.is_some() && address != self.seen {
            self.other = self.seen.or(self.other);
            self.seen = address;
        }
    }

    /// Where to call the node, once at each address.
    fn addresses(&self) -> [Option<A>; 3]
    where
        A: Copy + PartialEq,
    {
        let other = self.other.filter(|_| self.other != self.seen);
        let is_new = self.given != self.seen && self.given != self.other;
        [self.seen, other, self.given.filter(|_| is_new)]
    }
}

/// When a node is called (section 3.10).
struct Calls {
    /// When the last call went out, and how long it is until the next one as long as the Head
    /// doubts that the node has a session.
    last: Option<u64>,
    gap: u64,
    is_doubted: bool,
    /// There is another reason for a call since the last one.
    is_owed: bool,
    /// When the Head has accepted something from the node.
    heard_at: u64,
}

impl Calls {
    /// A Head that has started calls at once.
    const NEW: Self = Calls {
        last: None,
        gap: FIRST_GAP,
        is_doubted: true,
        is_owed: false,
        heard_at: 0,
    };

    /// The node has just made a handshake, and has some time to show its session.
    fn after_handshake(now: u64) -> Self {
        Calls {
            last: Some(now),
            gap: GAP_AFTER_HANDSHAKE,
            ..Calls::NEW
        }
    }

    /// The Head has a reason to doubt that the node has the session.
    fn doubt(&mut self) {
        if !self.is_doubted {
            self.is_doubted = true;
            self.gap = FIRST_GAP;
        }
        self.is_owed = true;
    }

    /// The node has shown it.
    fn hear(&mut self, now: u64) {
        self.is_doubted = false;
        self.is_owed = false;
        self.heard_at = now;
    }

    /// When the next one is due. If the node has been quiet for that long, this is a reason to
    /// doubt, too.
    fn next(&self) -> u64 {
        match (self.last, self.is_owed, self.is_doubted) {
            (None, ..) => 0,
            (Some(last), true, _) => last.saturating_add(ONE_SECOND),
            (Some(last), false, true) => last.saturating_add(self.gap),
            (Some(_), false, false) => self.heard_at.saturating_add(LONGEST_SILENCE),
        }
    }

    /// One goes out.
    fn go_out(&mut self, now: u64) {
        let is_first = self.last.replace(now).is_none();
        match self.is_doubted {
            false => self.gap = FIRST_GAP,
            true if !self.is_owed && !is_first => {
                self.gap = self.gap.saturating_mul(2).min(LONGEST_GAP);
            }
            true => {}
        }
        (self.is_doubted, self.is_owed) = (true, false);
    }
}

/// How many calls have gone out in the present second.
#[derive(Default)]
struct Budget {
    since: u64,
    count: u8,
}

impl Budget {
    /// Whether there may be another one now.
    fn take(&mut self, now: u64) -> bool {
        if self.count == 0 || now >= self.next_second() {
            self.since = now;
            self.count = 0;
        }
        let is_left = self.count < MOST_CALLS_IN_A_SECOND;
        self.count = self.count.saturating_add(is_left.into());
        is_left
    }

    fn next_second(&self) -> u64 {
        self.since.saturating_add(ONE_SECOND)
    }
}

/// The payload of a request (section 3.7).
enum Payload<'m> {
    First(&'m [u8]),
    /// The ID that stands in front of message 3, and the message.
    Second(&'m [u8], &'m [u8]),
}

impl<'m> Payload<'m> {
    fn read(payload: &'m [u8]) -> Result<Self, Refusal> {
        const MALFORMED: Refusal = Refusal::Handshake(Edhoc::Malformed);
        let mut items = Items::read(payload).map_err(|_| MALFORMED)?;
        let front = items.next().ok_or(MALFORMED)?;
        let message = items.encoded();
        if message.is_empty() {
            return Err(MALFORMED);
        }
        if let Value::Bool(true) = front.value() {
            return Ok(Payload::First(message));
        }
        let id = get_short(&front).ok_or(MALFORMED)?;
        // An error has a number and one more item, and message 3 does not look like that.
        let is_number = |item: Item<'_>| matches!(item.value(), Value::Int(_));
        match items.next().is_some_and(is_number) && items.count() == 1 {
            true => Err(Refusal::Error),
            false => Ok(Payload::Second(id, message)),
        }
    }
}

impl<A: Copy + PartialEq> Head<A> {
    /// Begins without nodes. There should be twice as many `places` for handshakes as there are
    /// nodes, so that all can come back at the same time, although a node of another Head may
    /// try this one by mistake. There are two at least.
    pub fn new(places: usize) -> Self {
        Head {
            places: (0..places.max(FEWEST_PLACES)).map(|_| None).collect(),
            nodes: Vec::new(),
            count: 0,
            ticket_count: 0,
            call_count: 0,
            to_nodes: Budget::default(),
            to_others: Budget::default(),
            reply: Vec::new(),
            reply_to: [None; 3],
        }
    }

    /// Adds a node, with what the storage holds for it. `number` is the one under which the
    /// caller knows it, and no other node may have it. `older` is `None` if there is only one
    /// key.
    ///
    /// To add a node once more while the Head is running, [remove](Head::remove) it first and end
    /// its conversation. Wait until no write for it is on its way to the storage any more, and only
    /// then read what the storage holds. What was read earlier can lack the key that the node has
    /// just got, and then the node is locked out.
    ///
    /// `known` says where the node may be. If an address is known, the Head calls the node: it has
    /// no session with it, because it keeps none in the storage. What has begun before this belongs
    /// to nobody, so a handshake that somebody has held back cannot push a newer key aside.
    pub fn add(
        &mut self,
        number: u32,
        pair: Pair,
        older: Option<Key>,
        newer: Key,
        known: Addresses<A>,
    ) -> Result<(), Refusal> {
        if self.nodes.iter().any(|node| node.number == number) {
            return Err(BAD_PARAMETER);
        }
        self.nodes.push(Node {
            number,
            pair,
            given: known.given,
            seen: known.seen,
            other: known.other,
            older,
            newer,
            last_order: self.count.saturating_add(1),
            accepted: None,
            session: None,
            counts: (0, 0),
            is_worn_out: false,
            calls: Calls::NEW,
            erase_at: None,
            erasing: None,
            needs_another: false,
            wish_at: 0,
        });
        Ok(())
    }

    /// Learns another address of this node, or that the caller knows none any more. If this one
    /// is new, and the Head doubts that the node has a session, it calls at once.
    pub fn set_address(&mut self, number: u32, given: Option<A>) {
        let mut nodes = self.nodes.iter_mut();
        if let Some(node) = nodes.find(|node| node.number == number) {
            let is_new = given.is_some() && !node.addresses().contains(&given);
            node.given = given;
            node.calls.is_owed |= is_new && node.calls.is_doubted;
        }
    }

    /// Forgets a node and its keys. Its handshakes come to nothing. Its session belongs to the
    /// caller and goes on. If the node is out for good, the caller has to end that as well.
    ///
    /// The same goes for a node whose credential is not accepted at the moment
    /// (`spec/01-credentials.md`, section 6). Its keys stay in the storage then. When the
    /// credential is accepted again, [add](Head::add) the node with them. If the Head knows an
    /// address, it calls the node at once.
    pub fn remove(&mut self, number: u32) {
        let mut begun = None;
        self.nodes.retain(|node| {
            let stays = node.number != number;
            if let (false, Some(accepted)) = (stays, &node.accepted) {
                begun = Some(accepted.order);
            }
            stays
        });
        self.free(begun);
    }

    /// What this handshake has brought is of no use any more, and neither is its place.
    fn free(&mut self, order: Option<u64>) {
        for place in &mut self.places {
            place.take_if(|place| Some(place.order) == order);
        }
    }

    fn call(&mut self) -> Vec<u8> {
        let id = self.call_count;
        self.call_count = id.wrapping_add(1);
        message::call(id)
    }

    /// Learns how the session with this node goes. The caller says so after everything that
    /// has happened there. The first message that was accepted shows that the node has its
    /// new key, and then the old one has to go. `now` is the time in milliseconds.
    pub fn look_at(&mut self, now: u64, number: u32, health: &Health<'_, A>) {
        let Some(node) = self.nodes.iter_mut().find(|node| node.number == number) else {
            return;
        };
        // What another session has shown says nothing about this one.
        if node.session.as_ref().map(<[u8; ID_SIZE]>::as_slice) != Some(health.recipient_id) {
            return;
        }
        node.came_from(health.seen);
        node.other = health.other.or(node.other);
        // If the key is used up, a wish would be in vain.
        node.needs_another = health.is_half_worn && !health.is_worn_out;
        let counts = (health.accepted, health.given_up);
        let before = core::mem::replace(&mut node.counts, counts);
        let was_worn_out = core::mem::replace(&mut node.is_worn_out, health.is_worn_out);
        let mut of_another = None;
        if counts.0 != before.0 {
            // With a key that is used up the Head cannot answer it any more.
            if !health.is_worn_out {
                node.calls.hear(now);
            }
            if node.older.take().is_some() {
                node.erase_at = Some(0);
                // Whoever has begun a handshake with the old key since is not the node.
                of_another = node.accepted.take_if(|accepted| accepted.has_used_older);
            }
        }
        if counts.1 != before.1 || (health.is_worn_out && !was_worn_out) {
            node.calls.doubt();
        }
        self.free(of_another.map(|accepted| accepted.order));
    }

    /// Whether the Head doubts that this node has a session with it (section 3.10). As long as it
    /// does, it should begin nothing new by itself (chapter 3, section 1.3).
    pub fn doubts(&self, number: u32) -> bool {
        let mut nodes = self.nodes.iter();
        nodes.any(|node| node.number == number && node.calls.is_doubted)
    }

    /// Takes a datagram that belongs to no session. `now` is the time in milliseconds, as in
    /// [`Moment`](nona_peer::Moment).
    ///
    /// `random` has to come from a cryptographic random number generator, other bytes with
    /// every call. A private key can be among them. So this wipes them, whatever comes of it, and
    /// there must be no other copy.
    pub fn receive(
        &mut self,
        now: u64,
        from: A,
        datagram: &[u8],
        random: &mut [u8; RANDOM_SIZE],
    ) -> Result<Received<'_>, Refusal> {
        let result = self.receive_datagram(now, from, datagram, random);
        nona_crypto::wipe(random);
        result
    }

    fn receive_datagram(
        &mut self,
        now: u64,
        from: A,
        datagram: &[u8],
        random: &[u8; RANDOM_SIZE],
    ) -> Result<Received<'_>, Refusal> {
        let datagram = Datagram::read(datagram)?;
        if message::is_protected(&datagram) {
            // Somebody believes in a session that is not there. That may be any node which was
            // at this address before.
            let mut is_known = false;
            for node in &mut self.nodes {
                if node.addresses().contains(&Some(from)) {
                    node.calls.doubt();
                    is_known = true;
                }
            }
            if !is_known && self.to_others.take(now) {
                self.reply = self.call();
                self.reply_to = [Some(from), None, None];
            }
            return Err(Refusal::Unexpected);
        }
        if datagram.kind != Kind::Confirmable || !message::is_for_handshake(&datagram) {
            return Err(Refusal::Unexpected);
        }
        self.look_at_places(now);
        let header = (datagram.id, datagram.token);
        match self.receive_message(now, from, header, datagram.payload(), random) {
            Ok(Answer::Now(message)) => {
                self.reply = message::answer(datagram.id, datagram.token, &message);
                self.reply_to = [Some(from), None, None];
                Ok(Received::Nothing)
            }
            Ok(Answer::Later) => Ok(Received::Nothing),
            Ok(Answer::AfterStoring(at)) => {
                let store = self.nodes.get(at).and_then(Node::to_store);
                Ok(store.map_or(Received::Nothing, Received::Store))
            }
            // The node repeats its message, and then this one may be able to do its part. And an
            // error must not answer an error (RFC 9528, section 6).
            Err(refusal @ (FAILED | Refusal::Error)) => Err(refusal),
            Err(refusal) => {
                let is_about_suite = refusal == Refusal::Handshake(Edhoc::Suite);
                self.reply = message::error(datagram.id, datagram.token, is_about_suite);
                self.reply_to = [Some(from), None, None];
                Err(refusal)
            }
        }
    }

    /// Frees those whose time is over.
    fn look_at_places(&mut self, now: u64) {
        for place in &mut self.places {
            place.take_if(|place| place.ends_at.is_some_and(|end| now >= end));
        }
    }

    /// Which place a handshake from there gets (section 3.8): a free one, or that of the
    /// oldest one, or if half of them or more belong to this address, of the oldest one from
    /// there. One whose result is being stored keeps its place, so there may be none.
    fn place_for(&self, from: A) -> Option<usize> {
        let all = self.places.iter().flatten();
        let there = all.filter(|place| place.address == from).count();
        let has_half = there.saturating_mul(2) >= self.places.len();
        let places = self.places.iter().enumerate();
        let can_go = places.filter(|(_, place)| match place {
            None => true,
            Some(place) => !place.is_storing() && (!has_half || place.address == from),
        });
        // A free one has no order, and that comes first.
        let first = can_go.min_by_key(|(_, place)| place.as_ref().map(|place| place.order));
        first.map(|(at, _)| at)
    }

    fn receive_message(
        &mut self,
        now: u64,
        from: A,
        header: (u16, Token),
        payload: &[u8],
        random: &[u8; RANDOM_SIZE],
    ) -> Result<Answer, Refusal> {
        let read = Payload::read(payload)?;
        for place in self.places.iter().flatten() {
            if place.first.0 == payload {
                return Ok(Answer::Now(place.first.1.clone()));
            }
            if let Some((second, answer)) = &place.second
                && second == payload
            {
                return Ok(answer.clone().map_or(Answer::Later, Answer::Now));
            }
        }
        match read {
            Payload::First(message) => {
                let answer = self.receive_1(now, from, payload, message, random)?;
                Ok(Answer::Now(answer))
            }
            Payload::Second(id, message) => {
                let at = self.receive_3(from, header, payload, id, message)?;
                Ok(Answer::AfterStoring(at))
            }
        }
    }

    /// An ID that is not in use. One of these is free, unless the Head has tens of thousands.
    fn free_id(&self, candidates: &[u8], other_id: &[u8]) -> Option<[u8; ID_SIZE]> {
        // A handshake whose result is being stored still has its place.
        let is_free = |id: &[u8; ID_SIZE]| {
            id.as_slice() != other_id
                && self.places.iter().flatten().all(|p| p.own_id != *id)
                && self.nodes.iter().all(|node| node.session != Some(*id))
        };
        let (candidates, _) = candidates.as_chunks::<ID_SIZE>();
        candidates.iter().copied().find(is_free)
    }

    /// Message 1. Returns message 2.
    fn receive_1(
        &mut self,
        now: u64,
        from: A,
        payload: &[u8],
        message: &[u8],
        random: &[u8; RANDOM_SIZE],
    ) -> Result<Vec<u8>, Refusal> {
        let got = Got1::new(SUITE, message)?;
        let size = SUITE.kem().answer_random_size();
        let (random, candidates) = random.split_at_checked(size).ok_or(BAD_PARAMETER)?;
        let own_id = self.free_id(candidates, got.other_id()).ok_or(FAILED)?;
        let at = self.place_for(from).ok_or(FAILED)?;
        let mut buffer = [0; Suite::MAX_MESSAGE_SIZE];
        let (edhoc, answer) = got.answer(&own_id, random, &mut buffer)?;

        let place = self.places.get_mut(at).ok_or(FAILED)?;
        self.count = self.count.saturating_add(1);
        *place = Some(Place {
            order: self.count,
            address: from,
            began_at: now,
            ends_at: Some(now.saturating_add(TIME_FOR_MESSAGE_3)),
            own_id,
            edhoc: Some(Box::new(edhoc)),
            first: (payload.to_vec(), answer.to_vec()),
            second: None,
        });
        Ok(answer.to_vec())
    }

    /// Message 3. Returns the place of the node that has sent it.
    fn receive_3(
        &mut self,
        from: A,
        header: (u16, Token),
        payload: &[u8],
        id: &[u8],
        message: &[u8],
    ) -> Result<usize, Refusal> {
        let mut places = self.places.iter_mut().flatten();
        let place = places
            .find(|place| place.own_id == id && place.second.is_none())
            .ok_or(Refusal::UnknownHandshake)?;
        let edhoc = place.edhoc.as_mut().ok_or(Refusal::UnknownHandshake)?;
        let message = edhoc.read(message)?;
        let (at, has_used_older, got) = find_key(&self.nodes, edhoc, &message)?;
        let node = self.nodes.get_mut(at).ok_or(FAILED)?;
        if place.order < node.last_order {
            return Err(Refusal::TooOld);
        }
        let mut buffer = [0; Suite::MAX_MESSAGE_SIZE];
        let (finished, message_4) = got.answer(&mut buffer)?;
        let (next, session) = (Key::next(&finished)?, Session::new(&finished, from)?);
        self.ticket_count = self.ticket_count.saturating_add(1);
        node.last_order = place.order;
        let before = node.accepted.replace(Accepted {
            ticket: Ticket(self.ticket_count),
            order: place.order,
            has_used_older,
            next,
            session,
            own_id: place.own_id,
            message_4: message_4.to_vec(),
            header,
        });
        place.ends_at = None;
        place.second = Some((payload.to_vec(), None));
        // What the node has begun before that comes to nothing.
        self.free(before.map(|accepted| accepted.order));
        Ok(at)
    }

    /// The caller has tried to store what [`Received::Store`] or [`Due::Store`] has brought.
    /// `now` is the time in milliseconds. A write has failed only when nothing of it can reach
    /// the storage any more, or it could take the place of something newer.
    ///
    /// After a handshake this returns the new session. Whatever the caller has of an old one
    /// with this node is over. If the storage has failed, there is no new session, and the
    /// node will try again.
    pub fn stored(
        &mut self,
        now: u64,
        number: u32,
        ticket: Ticket,
        has_succeeded: bool,
    ) -> Option<Session<A>> {
        let node = self.nodes.iter_mut().find(|node| node.number == number)?;
        let stands_for_erasure =
            |&mut (first, last): &mut (Ticket, Ticket)| first <= ticket && ticket <= last;
        if has_succeeded && node.erasing.take_if(stands_for_erasure).is_some() {
            node.erase_at = None;
        }
        let accepted = node
            .accepted
            .take_if(|accepted| accepted.ticket == ticket)?;
        let mut places = self.places.iter_mut().flatten();
        let place = places.find(|place| place.order == accepted.order);
        if !has_succeeded {
            // As if message 3 had not arrived. A copy of it makes the Head try again.
            if let Some(place) = place {
                place.ends_at = Some(place.began_at.saturating_add(TIME_FOR_MESSAGE_3));
                place.second = None;
            }
            return None;
        }
        if !accepted.has_used_older {
            node.older = Some(core::mem::replace(&mut node.newer, accepted.next));
        } else {
            node.newer = accepted.next;
        }
        node.session = Some(accepted.own_id);
        node.counts = (0, 0);
        node.is_worn_out = false;
        node.calls = Calls::after_handshake(now);
        node.came_from(Some(accepted.session.address()));
        node.erase_at = None;
        node.erasing = None;
        node.needs_another = false;
        node.wish_at = 0;
        let (id, token) = accepted.header;
        self.reply = message::answer(id, token, &accepted.message_4);
        self.reply_to = [node.seen, None, None];
        if let Some(place) = place
            && let Some((_, answer)) = &mut place.second
        {
            place.edhoc = None;
            place.ends_at = Some(now.saturating_add(TIME_FOR_COPIES));
            *answer = Some(accepted.message_4);
        }
        Some(accepted.session)
    }

    /// Says what has to be done now, one thing at a time. `now` is the time in milliseconds.
    ///
    /// The caller asks this after every other call, until there is nothing more. Only then it
    /// takes the next datagram, or says that something is stored: what goes out because of that
    /// takes the place of an answer or a call that has not gone out yet.
    pub fn poll(&mut self, now: u64) -> Due<'_, A> {
        match self.next(now) {
            Next::Send(to) => Due::Send(to, &self.reply),
            Next::Erase(at, ticket) => self.nodes.get(at).map_or(Due::Idle, |node| {
                Due::Store(Store {
                    node: node.number,
                    ticket,
                    older: None,
                    newer: &node.newer,
                })
            }),
            Next::Renew(number) => Due::Renew(number),
            Next::Nothing(until) => until.map_or(Due::Idle, Due::Wait),
        }
    }

    fn next(&mut self, now: u64) -> Next<A> {
        if let Some(to) = self.reply_to.iter_mut().find_map(Option::take) {
            return Next::Send(to);
        }
        self.look_at_places(now);
        let mut until: Option<u64> = None;
        let mut wait = |time: u64| until = Some(until.map_or(time, |until| until.min(time)));
        let places = self.places.iter().flatten();
        places.filter_map(|place| place.ends_at).for_each(&mut wait);

        for (at, node) in self.nodes.iter_mut().enumerate() {
            let Some(time) = node.to_erase() else {
                continue;
            };
            if now >= time {
                self.ticket_count = self.ticket_count.saturating_add(1);
                let ticket = Ticket(self.ticket_count);
                node.erase_at = Some(now.saturating_add(BETWEEN_ERASURES));
                let first = node.erasing.map_or(ticket, |(first, _)| first);
                node.erasing = Some((first, ticket));
                return Next::Erase(at, ticket);
            }
            wait(time);
        }

        // The one that has waited longest comes first.
        let nodes = self.nodes.iter_mut();
        let known = nodes.filter(|node| node.addresses() != [None; 3]);
        if let Some(node) = known.min_by_key(|node| node.calls.next()) {
            let time = node.calls.next();
            if now < time {
                wait(time);
            } else if self.to_nodes.take(now) {
                node.calls.go_out(now);
                let mut addresses = node.addresses();
                let first = addresses.iter_mut().find_map(Option::take);
                self.reply = self.call();
                self.reply_to = addresses;
                return first.map_or(Next::Nothing(None), Next::Send);
            } else {
                wait(self.to_nodes.next_second());
            }
        }

        for node in &mut self.nodes {
            if node.session.is_none() || !node.needs_another {
                continue;
            }
            if now >= node.wish_at {
                node.wish_at = now.saturating_add(BETWEEN_WISHES);
                return Next::Renew(node.number);
            }
            wait(node.wish_at);
        }
        Next::Nothing(until)
    }
}

/// What is due, without borrowing anything yet.
enum Next<A> {
    /// The last answer or call.
    Send(A),
    /// The older key of the node in this place has to go.
    Erase(usize, Ticket),
    Renew(u32),
    Nothing(Option<u64>),
}

/// What the other node gets for its message.
enum Answer {
    Now(Vec<u8>),
    /// The same message has arrived before, and its answer is not ready.
    Later,
    /// The result of the handshake with the node in this place has to be stored first.
    AfterStoring(usize),
}

/// Tries every key that has the name in the message: the place of its node, whether it is
/// the older one, and what comes of it.
fn find_key<A>(
    nodes: &[Node<A>],
    edhoc: &mut Sent2,
    message: &Message3,
) -> Result<(usize, bool, nona_edhoc::Got3), Refusal> {
    let mut wrong = Edhoc::UnknownKey;
    for (at, node) in nodes.iter().enumerate() {
        let keys = [(true, node.older.as_ref()), (false, Some(&node.newer))];
        for (is_older, key) in keys {
            let Some(key) = key.filter(|key| key.name() == message.name()) else {
                continue;
            };
            match edhoc.accept(message, &key.shared(), &node.pair.credentials()?) {
                Ok(got) => return Ok((at, is_older, got)),
                Err(Edhoc::NotAuthentic) => wrong = Edhoc::NotAuthentic,
                Err(refusal) => return Err(refusal.into()),
            }
        }
    }
    Err(wrong.into())
}

/// Without anything secret.
impl<A> fmt::Debug for Head<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Head")
            .field("nodes", &self.nodes.len())
            .field("places", &self.places.len())
            .field("handshakes", &self.places.iter().flatten().count())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
impl<A: fmt::Debug> Head<A> {
    /// Everything that is in here, with all times counted from `now`, so that two of them can
    /// be compared. Orders and tickets are counted from the last one.
    pub(crate) fn show_all(&self, now: u64) -> alloc::string::String {
        let left = |time: u64| time.saturating_sub(now);
        let mut all = alloc::string::String::new();
        let mut places: Vec<_> = self.places.iter().flatten().collect();
        places.sort_by_key(|place| place.order);
        for place in places {
            let times = (place.ends_at.map(left), now.saturating_sub(place.began_at));
            let order = self.count.saturating_sub(place.order);
            let content = (&place.first, &place.second, &place.edhoc);
            let place = alloc::format!("{order} {:?} {times:?} {content:?} ", place.address);
            all.push_str(&place);
        }
        for node in &self.nodes {
            let known = (
                &node.older,
                &node.newer,
                &node.given,
                &node.seen,
                &node.other,
            );
            let accepted = node.accepted.as_ref().map(|accepted| {
                let order = self.count.saturating_sub(accepted.order);
                (order, accepted.has_used_older, &accepted.next)
            });
            let order = self.count.saturating_add(1).saturating_sub(node.last_order);
            let erasing = (node.erase_at.map(left), node.erasing.is_some());
            let calls = &node.calls;
            let next_call = left(calls.next());
            let calls = (next_call, calls.gap, calls.is_owed, calls.is_doubted);
            let session = (node.session, node.counts, node.is_worn_out);
            let rest = (order, session, erasing, node.needs_another, calls);
            let number = node.number;
            all.push_str(&alloc::format!("{number} {known:?} {accepted:?} {rest:?} "));
        }
        all
    }

    /// How many handshakes have begun.
    pub(crate) fn count(&self) -> u64 {
        self.count
    }

    /// It has been calling its nodes for long, and the next call is due now.
    pub(crate) fn has_called_for_long(&mut self, now: u64) {
        for node in &mut self.nodes {
            node.calls.last = Some(now.saturating_sub(LONGEST_GAP));
            node.calls.gap = LONGEST_GAP;
        }
    }
}
