// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a node keeps about one other node, and what it does with it. The sections
//! named here are those of `spec/02-session.md`.

#[cfg(kani)]
mod proofs;

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use nona_coap::{Code, Datagram, Kind, Message, Options, Token, Writer, option};
use nona_oscore::Refusal as Protection;
#[cfg(not(kani))]
use nona_oscore::{Context, Exchange, Origin, Received as Opened, Unproven};
#[cfg(kani)]
use proofs::oscore::{Context, Exchange, Origin, Received as Opened, Unproven};

use crate::Refusal;
use crate::timing::{
    BETWEEN_CHALLENGES, Moment, PATIENCE, Repetition, Replies, Step, TIME_TO_ANSWER,
};

/// With fewer numbers left than this, it is time to store a new one.
const FEW_NUMBERS: u64 = 20;
/// For how many messages that one is good.
const BLOCK_OF_NUMBERS: u32 = 100;
/// A Recipient ID can have so many bytes, so that a number fits behind it.
const MAX_ID_SIZE: usize = 5;
/// The tag at the end of a ciphertext has at least this many bytes.
const TAG_SIZE: usize = 8;
/// Shorter Echo values than this are challenges (section 1.5).
const MIN_ECHO_SIZE: usize = 8;
/// The longest message that an application can send, before protection (section
/// 2.1).
const MAX_CONTENT_SIZE: usize = 1088;

/// The conversation with one other node.
///
/// `A` is an address, whatever that is on the link in question. This only compares
/// addresses and hands them back. One place should always have the same one: a socket for
/// IPv4 and IPv6 at once, for example, knows two forms of an IPv4 address.
///
/// There must be one of these for each [`Context`], and it has to last as long as
/// the node runs. After every call ask [`poll`](Peer::poll) what is due, until it
/// says [`Due::Wait`] or [`Due::Idle`].
pub struct Peer<A> {
    context: Context,
    /// Where the other node is, as the caller has said.
    given: Option<A>,
    /// Where the last accepted message came from.
    seen: Option<A>,
    /// The last other address from which one came, or a copy of a request.
    other: Option<A>,
    tokens: Tokens,
    next_id: u16,
    /// How many follows there can be in each direction.
    places: usize,
    /// How many keys there have been so far.
    key_count: u64,
    /// How many messages have been accepted under the present one.
    accepted: u64,
    /// How many of this node have got neither an answer nor an acknowledgement.
    given_up: u64,
    /// The highest number that is known to be stored for the present one.
    stored: u64,
    /// A number on its way to the storage.
    storing: Option<u64>,

    /// The request of this node that is still open.
    asking: Option<Asking>,
    /// A request was open when the key was replaced. The caller does not know yet
    /// that it is over.
    is_lost: bool,
    /// The other node has been restarted, and no request with its proof has got
    /// through yet.
    is_challenged: bool,
    follows: Vec<Following>,
    /// How many there have been so far.
    follow_count: u64,

    /// The last request of the other node.
    asked: Option<Asked<A>>,
    /// How many there have been so far.
    ticket_count: u64,
    /// When the last challenge under this key was made.
    challenged_at: Option<u64>,
    followers: Vec<Follower>,
    /// The notification that is on its way.
    news: Option<News>,
    /// Counts the messages to followers, to see who was told last.
    told_count: u64,

    /// An acknowledgement or a reset, and where it has to go if it is due.
    empty: [u8; 4],
    empty_to: Option<A>,
    /// The last answer with its header. That can be another one every time.
    outgoing: Vec<u8>,
}

/// A request of this node that is still open.
struct Asking {
    /// What the application wants to send.
    content: Vec<u8>,
    /// The same, protected.
    datagram: Vec<u8>,
    id: u16,
    token: Token,
    exchange: Exchange,
    phase: Phase,
    /// It contains the value of a challenge.
    has_proof: bool,
    /// It is the second version of a request that was challenged.
    is_second: bool,
}

impl Asking {
    /// Whether this can be the answer, as far as its header says.
    fn waits_for(&self, answer: &Datagram<'_>) -> bool {
        self.token == answer.token && (answer.kind != Kind::Acknowledgement || self.id == answer.id)
    }
}

enum Phase {
    Sending(Repetition),
    /// It has arrived. The answer has to come before this time.
    Acknowledged(u64),
}

/// Something that this node follows.
struct Following {
    follow: Follow,
    token: Token,
    /// `None` if the key has been replaced since. Then nothing can arrive any more.
    exchange: Option<Exchange>,
    /// It is over at this time if there is no news before.
    ends_at: u64,
}

/// The last request of the other node.
struct Asked<A> {
    /// `None` if the application has not got it, because it was not proven.
    ticket: Option<Ticket>,
    /// The number under which it was protected.
    number: u64,
    /// What stands outside the protection, in the copy that came first.
    first: Outside<A>,
    /// The end of its ciphertext. All copies have the same, whatever stands outside.
    tag: [u8; TAG_SIZE],
    replies: Replies,
    /// When it has to be acknowledged if there is no answer.
    acknowledge_at: u64,
    stage: Stage,
    /// The answer or the challenge, protected.
    answer: Option<Vec<u8>>,
    /// What the answer gets around it if it is due inside an acknowledgement, or once
    /// because the request was not confirmable.
    to_first: Option<Outside<A>>,
    /// The same for a copy. There may be no answer yet.
    to_copy: Option<Outside<A>>,
}

/// What stands outside the protection of a message, where anybody can change it. The token
/// is the one that an answer gets.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Outside<A> {
    kind: Kind,
    id: u16,
    token: Token,
    address: A,
}

enum Stage {
    /// The application works on it. Then comes whether an acknowledgement has gone out,
    /// or nobody wants one.
    Open(Origin, bool),
    /// It is not proven, and gets its challenge at this time.
    Waiting(Unproven, u64),
    /// The answer goes out by itself, under this message ID.
    Separate(u16, Repetition),
    /// The answer has gone out, or is about to go in an acknowledgement.
    Done,
}

/// The other node follows something here.
struct Follower {
    topic: u32,
    token: Token,
    origin: Origin,
    /// It has changed while its news had to wait.
    is_behind: bool,
    /// The place of its last message among all of them.
    told: u64,
}

struct News {
    /// The number of the request with which its follow began.
    number: u64,
    id: u16,
    datagram: Vec<u8>,
    repetition: Repetition,
}

/// Who chooses the tokens of the other node's requests (section 2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tokens {
    /// It is a node of Nona. So this node knows them without looking, and nobody gains
    /// anything by changing one on the way.
    Known,
    /// It is another implementation and may choose any. It gets back what has arrived.
    Any,
}

/// Stands for one key of a conversation. The keys are counted, so that nobody takes the
/// stored number of the one for that of the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Key(u64);

impl Key {
    /// The first key has 1, the next one 2, and so on. This begins again with every [`Peer`], so it
    /// is no name for a place in the storage: see [`Due::Store`].
    pub fn number(self) -> u64 {
        self.0
    }
}

/// Stands for one request of the other node. No two are ever the same, not even
/// under different keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ticket(u64);

impl Ticket {
    /// The first request has 1, the next one 2, and so on.
    pub fn number(self) -> u64 {
        self.0
    }
}

/// Stands for something that this node follows. No two are ever the same, not even
/// under different keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Follow(u64);

impl Follow {
    /// The first one has 1, the next one 2, and so on.
    pub fn number(self) -> u64 {
        self.0
    }
}

/// What a datagram has brought.
#[derive(Debug)]
#[must_use]
pub enum Received<'o> {
    /// A request. The ticket belongs to its answer.
    Request(Ticket, Message<'o>),
    /// The answer to the request of this node.
    Answer(Message<'o>),
    /// The same, and it is the first news from something that this node follows now.
    Follow(Follow, Message<'o>),
    /// Something that this node follows has changed.
    News(Follow, Message<'o>),
    /// The answer that ends a follow.
    End(Follow, Message<'o>),
    /// The other node has been restarted, and the request of this node is over.
    /// Nobody knows whether it was carried out before. If doing it twice does no
    /// harm, the application can ask again.
    Restarted,
    /// Nothing for the application.
    Nothing,
}

/// What has to be done now.
#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum Due<'p, A> {
    /// Send this datagram to this address.
    Send(A, &'p [u8]),
    /// Write this number into storage that survives a loss of power, over the one
    /// before it for the same key, and call [`Peer::stored`] with both when it is there.
    ///
    /// Every key needs a place of its own there, which no other key has ever had (section 2.10).
    /// The number of a [`Key`] is no name for it, because every [`Peer`] counts from the beginning.
    /// Take the place of the session itself, or a number that is stored together with it and goes
    /// up with each one.
    ///
    /// This comes once for each number. If the write fails, try the same number again soon, in the
    /// same place, until it has worked or the key has been replaced. Without it the node can
    /// neither ask nor answer anything as soon as the numbers before are used up, and that can
    /// last for an hour. But once the key has been replaced, that write must not happen any more:
    /// it could take the place of a higher number, which belongs to the next key.
    ///
    /// A Head keeps its sessions in memory only (section 1.3). So it writes nothing here, and calls
    /// [`Peer::stored`] at once.
    Store(Key, u64),
    /// The request of this node is over without an answer. Nobody knows whether it was
    /// carried out.
    NoAnswer,
    /// This topic has changed while its news had to wait. Call [`Peer::tell`] with how it
    /// is now.
    Behind(u32),
    /// This follow is over. There was no news for too long, or the key was replaced, or
    /// the other node has been restarted. Whoever still wants to follow asks again.
    Silent(Follow),
    /// Nothing before this time, unless something else happens.
    Wait(u64),
    /// Nothing until something else happens.
    Idle,
}

/// How a conversation goes under its present key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Health<'p, A> {
    /// The Recipient ID of this key, which stands for the session.
    pub recipient_id: &'p [u8],
    /// How many messages of the other node have been accepted. The first one shows that it
    /// has the key, and every further one that it still has it.
    pub accepted: u64,
    /// How many messages of this node it has given up: requests that got no answer, and
    /// answers and notifications that got no acknowledgement. A challenge does not count,
    /// because anybody can bring one about with an old request.
    pub given_up: u64,
    /// Half of what the key can bear is used up.
    pub is_half_worn: bool,
    /// All of it is.
    pub is_worn_out: bool,
    /// A request of either side has no answer yet, or a message of this node no
    /// acknowledgement.
    pub is_open: bool,
    /// The request is one of this node. Until it has ended, the node can ask nothing else.
    pub is_asking: bool,
    /// The other node has acknowledged that request, and still owes the answer.
    pub is_promised: bool,
    /// Where the last accepted message came from.
    pub seen: Option<A>,
    /// The other address that this node has learned (section 2.2). If somebody has passed on
    /// the last message, it can be the right one.
    pub other: Option<A>,
}

/// What came of telling the other node how something is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum Told {
    /// It goes out now.
    Sent,
    /// Other news is on its way, or a number has to be stored first. [`Due::Behind`] says
    /// when it is time.
    Later,
    /// The other node does not follow this.
    Nobody,
}

/// What an acknowledgement or a reset can be about.
#[derive(Clone, Copy)]
enum About {
    /// The request of this node.
    Request,
    /// The answer that goes by itself.
    Answer,
    News,
}

/// What is due, without borrowing anything yet.
enum Next<A> {
    Empty(A),
    Answer(Outside<A>),
    Request(A),
    News(A),
    Other(Due<'static, A>),
}

/// For a protected message. There is room for any content that passes
/// [`check_size`].
fn room() -> Vec<u8> {
    vec![0; Datagram::MAX_MESSAGE_SIZE]
}

fn check_size(content: &Message<'_>) -> Result<(), Refusal> {
    match content.encoded().len() {
        0..=MAX_CONTENT_SIZE => Ok(()),
        _ => Err(Refusal::Protection(Protection::TooLong)),
    }
}

const FAILED: Refusal = Refusal::Protection(Protection::Failed);

/// There is room for every message that is not too long, but for one with a long ID
/// Context, which Nona does not use.
fn too_long(refusal: Protection) -> Refusal {
    Refusal::Protection(match refusal {
        Protection::NoSpace { .. } => Protection::TooLong,
        other => other,
    })
}

fn datagram(kind: Kind, id: u16, token: Token, message: &Message<'_>) -> Result<Vec<u8>, Refusal> {
    let mut buffer = vec![0; Datagram::MAX_SIZE];
    let written = Datagram::write(kind, id, token, message, &mut buffer);
    let size = written.map_err(|_| FAILED)?.len();
    buffer.truncate(size);
    Ok(buffer)
}

/// The token that a node gives to its request: its Recipient ID, and the number of the
/// request as it stands in the OSCORE option (section 2.2). `None` if that is too long.
fn token_of(id: &[u8], number: u64) -> Option<Token> {
    let bytes = number.to_be_bytes();
    let zeros = bytes.iter().take(7).take_while(|&&byte| byte == 0).count();
    let token: Vec<u8> = id.iter().chain(bytes.iter().skip(zeros)).copied().collect();
    Token::new(&token)
}

/// The same request with this Echo value and no other (section 2.5).
fn with_echo(request: &Message<'_>, echo: &[u8]) -> Result<Vec<u8>, Refusal> {
    // The option and what may change around it take less than 16 bytes more.
    let mut buffer = vec![0; request.encoded().len().saturating_add(16)];
    let mut writer = Writer::new(&mut buffer, request.code());
    let others = || request.options().filter(|o| o.number != option::ECHO);
    for option in others().take_while(|o| o.number < option::ECHO) {
        writer.option(option.number, option.value);
    }
    writer.option(option::ECHO, echo);
    for option in others().skip_while(|o| o.number < option::ECHO) {
        writer.option(option.number, option.value);
    }
    writer.payload(request.payload());
    let size = writer.finish().map_err(|_| FAILED)?.encoded().len();
    buffer.truncate(size);
    Ok(buffer)
}

/// Whether carrying out such a request twice is the same as once (RFC 7252, section
/// 5.1, and RFC 8132).
fn does_no_harm_twice(method: Code) -> bool {
    matches!(
        method,
        Code::GET | Code::PUT | Code::DELETE | Code::FETCH | Code::IPATCH
    )
}

/// The tag of a protected message. A copy has the same, and nothing else does.
fn tag_of(datagram: &Datagram<'_>) -> Option<[u8; TAG_SIZE]> {
    datagram.payload().last_chunk().copied()
}

fn is_challenge(answer: &Message<'_>) -> bool {
    let echo = answer.option(option::ECHO).unwrap_or(&[]);
    answer.code() == Code::UNAUTHORIZED && !echo.is_empty() && echo.len() < MIN_ECHO_SIZE
}

/// Whether a follow begins or goes on with this answer. One that is not of class 2
/// must not say so.
fn goes_on(answer: &Message<'_>) -> Result<bool, Refusal> {
    match answer.option(option::OBSERVE) {
        None => Ok(false),
        Some(_) if answer.code().class() == 2 => Ok(true),
        Some(_) => Err(Refusal::Protection(Protection::BadContent)),
    }
}

/// Whether a follow can begin with this request, or with this answer to such a request: the Observe
/// option is empty and there once. Any other one begins none, so it needs no room (section 2.7).
fn can_begin_follow(message: &Message<'_>) -> bool {
    let mut observes = message.options().filter(|o| o.number == option::OBSERVE);
    observes.next().is_some_and(|o| o.value.is_empty()) && observes.next().is_none()
}

/// Whether a request asks to end a follow (section 1.6 says how the option is read).
fn asks_to_stop(request: &Message<'_>) -> bool {
    match request.option(option::OBSERVE) {
        Some([zeros @ .., 1]) => zeros.len() < 3 && zeros.iter().all(|&byte| byte == 0),
        _ => false,
    }
}

impl<A: Copy + PartialEq> Peer<A> {
    /// Begins the conversation. After that it has to learn the addresses that the storage holds:
    /// see [`came_from`](Peer::came_from).
    ///
    /// `address` is what somebody has stated, if that is known. `first_id` is the
    /// first message ID, and should be random. `places` says how many follows there
    /// can be in each direction. That should be as many as there are topics. `tokens`
    /// says whether the other node is one of Nona.
    ///
    /// A node that talks to several others needs a different Recipient ID for each of
    /// them, and all of the same size. That is how requests and answers find their
    /// conversation. With more than five bytes there it can answer, but not ask.
    pub fn new(
        context: Context,
        address: Option<A>,
        first_id: u16,
        places: usize,
        tokens: Tokens,
    ) -> Self {
        Peer {
            context,
            given: address,
            seen: None,
            other: None,
            tokens,
            next_id: first_id,
            places,
            key_count: 1,
            accepted: 0,
            given_up: 0,
            stored: 0,
            storing: None,
            asking: None,
            is_lost: false,
            is_challenged: false,
            follows: Vec::new(),
            follow_count: 0,
            asked: None,
            ticket_count: 0,
            challenged_at: None,
            followers: Vec::new(),
            news: None,
            told_count: 0,
            empty: [0; 4],
            empty_to: None,
            outgoing: Vec::new(),
        }
    }

    /// Learns another address of the other node, or that the caller knows none any more. A
    /// message goes to where the last accepted one came from, and when it is repeated, to all
    /// addresses that this node knows (section 2.2). This is the only one that nobody else
    /// can change.
    pub fn set_address(&mut self, address: Option<A>) {
        self.given = address;
    }

    /// The last message of the other node came from there: the last one of a handshake, or the last
    /// one before this node was started again. So what this node sends goes there from now on,
    /// until it learns something better. The address before that becomes the other one.
    ///
    /// A conversation that begins has to learn first what the storage holds: [`Health::other`], and
    /// then [`Health::seen`]. If it begins with a handshake, the address of that comes after these.
    /// Otherwise somebody who has passed on one message could part the two (section 2.2).
    ///
    /// This is also why these are not addresses for [`Peer::new`] and
    /// [`set_address`](Peer::set_address), which nobody else can change.
    pub fn came_from(&mut self, address: A) {
        let before = self.seen.replace(address);
        self.other = before.filter(|&before| before != address).or(self.other);
    }

    /// Replaces the key. Whatever was open under the old one is over, and
    /// [`poll`](Peer::poll) says so (section 2.10).
    pub fn replace_key(&mut self, context: Context) {
        self.context = context;
        self.key_count = self.key_count.saturating_add(1);
        self.accepted = 0;
        self.given_up = 0;
        self.stored = 0;
        self.storing = None;
        self.is_lost |= self.asking.take().is_some();
        self.is_challenged = false;
        self.end_follows(|_| true);
        self.asked = None;
        self.challenged_at = None;
        self.followers.clear();
        self.news = None;
        self.empty_to = None;
    }

    /// Learns that this number is stored **now** for this key, not that it soon will be.
    /// If the key has been replaced since, that does not matter any more.
    ///
    /// Every [`Peer`] counts its keys from the beginning. So a number that was on its way
    /// to the storage must not be reported to another one that has taken its place.
    pub fn stored(&mut self, key: Key, number: u64) {
        if key != Key(self.key_count) {
            return;
        }
        self.context.stored(number);
        self.stored = self.stored.max(number);
        self.storing = self.storing.filter(|&storing| storing > number);
    }

    /// How the conversation goes under the present key. Whoever decides about another
    /// handshake needs to know that.
    pub fn health(&self) -> Health<'_, A> {
        Health {
            recipient_id: self.context.recipient_id(),
            accepted: self.accepted,
            given_up: self.given_up,
            is_half_worn: self.context.is_half_worn(),
            is_worn_out: self.context.is_worn_out(),
            is_asking: self.asking.is_some(),
            is_promised: matches!(&self.asking, Some(a) if matches!(a.phase, Phase::Acknowledged(_))),
            is_open: self.asking.is_some()
                || self.news.is_some()
                || matches!(&self.asked, Some(asked) if !matches!(asked.stage, Stage::Done)),
            seen: self.seen,
            other: self.other,
        }
    }

    /// Asks the other node something. There is one answer, or none, and until then
    /// no other request can go.
    ///
    /// With an empty Observe option it asks to follow a resource.
    pub fn ask(&mut self, request: &Message<'_>) -> Result<(), Refusal> {
        if self.asking.is_some() || self.is_lost {
            return Err(Refusal::Busy);
        }
        if self.address().is_none() {
            return Err(Refusal::NoAddress);
        }
        if self.context.recipient_id().len() > MAX_ID_SIZE {
            return Err(Refusal::Protection(Protection::BadParameter));
        }
        self.has_number()?;
        check_size(request)?;
        if can_begin_follow(request) && self.follows.len() >= self.places {
            return Err(Refusal::NoRoom);
        }
        self.send_request(request, false)
    }

    /// Does not wait for the answer any more, because something else is more urgent.
    /// Nobody knows then whether the request was carried out, or still will be before
    /// the next one arrives.
    pub fn give_up(&mut self) {
        self.asking = None;
        self.is_lost = false;
    }

    /// Whether there is a number for another message. While a request of the other node
    /// waits, one more has to be left for its answer or its challenge (section 1.7).
    fn has_number(&self) -> Result<(), Protection> {
        let waits = |asked: &Asked<A>| matches!(asked.stage, Stage::Open(..) | Stage::Waiting(..));
        match self.asked.as_ref().is_some_and(waits) {
            true => self.context.has_numbers(2),
            false => self.context.has_numbers(1),
        }
    }

    fn send_request(&mut self, request: &Message<'_>, is_second: bool) -> Result<(), Refusal> {
        let has_proof = self.is_challenged;
        let content = match has_proof {
            true => with_echo(request, self.context.echo())?,
            false => request.encoded().to_vec(),
        };
        let request = Message::read(&content).map_err(|_| FAILED)?;
        let mut buffer = room();
        let (message, exchange) = self
            .context
            .protect_request(&request, Options::default(), &mut buffer)
            .map_err(too_long)?;
        let token = token_of(self.context.recipient_id(), exchange.number()).ok_or(FAILED)?;
        let id = self.count_id();
        self.asking = Some(Asking {
            datagram: datagram(Kind::Confirmable, id, token, &message)?,
            content,
            id,
            token,
            exchange,
            phase: Phase::Sending(Repetition::NEW),
            has_proof,
            is_second,
        });
        Ok(())
    }

    /// Answers a request. If the answer has an Observe option, a follow begins, and
    /// `topic` is the number under which the caller knows the resource.
    ///
    /// There is always a number for the answer: whatever else this node sends leaves one. And every
    /// request should get an answer at once, also one that the application does not know. With some
    /// of them the other node only wants to see whether the session still works (section 3.10). If
    /// there is no answer, it makes another one, again and again.
    pub fn answer(
        &mut self,
        ticket: Ticket,
        topic: u32,
        answer: &Message<'_>,
    ) -> Result<(), Refusal> {
        let asked = self.asked.as_mut().ok_or(Refusal::Gone)?;
        let Stage::Open(origin, is_acknowledged) = &asked.stage else {
            return Err(Refusal::Gone);
        };
        if asked.ticket != Some(ticket) {
            return Err(Refusal::Gone);
        }
        check_size(answer)?;
        let token = asked.first.token;
        let asks_to_follow = origin.follows();
        let begins = goes_on(answer)? && asks_to_follow && can_begin_follow(answer);
        // Other implementations renew a follow with a request that has its token.
        let takes_place_of =
            |f: &Follower| (asks_to_follow && f.token == token) || (begins && f.topic == topic);
        let others = self.followers.iter().filter(|f| !takes_place_of(f));
        if begins && others.count() >= self.places {
            return Err(Refusal::NoRoom);
        }
        let mut buffer = room();
        let message = self
            .context
            .protect_response(origin, answer, &mut buffer)
            .map_err(too_long)?;

        let is_acknowledged = *is_acknowledged;
        let before = core::mem::replace(&mut asked.stage, Stage::Done);
        self.give(&message, is_acknowledged);
        self.end_followers(takes_place_of);
        if let (true, Stage::Open(origin, _)) = (begins, before) {
            let told = self.count_told();
            self.followers.push(Follower {
                topic,
                token,
                origin,
                is_behind: false,
                told,
            });
        }
        Ok(())
    }

    /// Puts a protected answer on its way to the last request.
    fn give(&mut self, message: &Message<'_>, is_acknowledged: bool) {
        let next_id = self.next_id;
        let Some(asked) = &mut self.asked else {
            return;
        };
        asked.answer = Some(message.encoded().to_vec());
        asked.stage = Stage::Done;
        match (asked.first.kind, is_acknowledged) {
            (Kind::Confirmable, true) => asked.stage = Stage::Separate(next_id, Repetition::NEW),
            (Kind::Confirmable, false) => {
                asked.to_first = Some(Outside {
                    kind: Kind::Acknowledgement,
                    ..asked.first
                });
                return;
            }
            _ => {
                asked.to_first = Some(Outside {
                    id: next_id,
                    ..asked.first
                });
            }
        }
        self.count_id();
    }

    /// Tells the other node how something is now, if it follows that. As long as it
    /// can go on following, `state` has an empty Observe option. Without it, this is
    /// the last news.
    pub fn tell(&mut self, topic: u32, state: &Message<'_>) -> Result<Told, Refusal> {
        let number = self.has_number();
        let Some(follower) = self.followers.iter_mut().find(|f| f.topic == topic) else {
            return Ok(Told::Nobody);
        };
        if self.news.is_some() || number == Err(Protection::StoreFirst) {
            follower.is_behind = true;
            return Ok(Told::Later);
        }
        number?;
        check_size(state)?;
        let goes_on = goes_on(state)?;
        let mut buffer = room();
        let message = self
            .context
            .protect_response(&follower.origin, state, &mut buffer)
            .map_err(too_long)?;
        let (token, number) = (follower.token, follower.origin.number());
        follower.is_behind = false;
        self.told_count = self.told_count.saturating_add(1);
        follower.told = self.told_count;
        if !goes_on {
            self.followers.retain(|f| f.topic != topic);
        }
        let id = self.count_id();
        self.news = Some(News {
            number,
            id,
            datagram: datagram(Kind::Confirmable, id, token, &message)?,
            repetition: Repetition::NEW,
        });
        Ok(Told::Sent)
    }

    /// Does not follow this any more. The other node hears of it when it sends the
    /// next news.
    pub fn forget(&mut self, follow: Follow) {
        self.follows.retain(|f| f.follow != follow);
    }

    /// Whether a datagram from this address belongs to this conversation, as far as that
    /// can be seen without opening it. It proves nothing and changes nothing.
    ///
    /// A node with several conversations asks each of them first, and calls
    /// [`receive`](Peer::receive) only where the answer is yes. A datagram that belongs to
    /// none can be part of a handshake, or come from a node that believes in a session which
    /// is not there (section 3.10).
    pub fn is_for(&self, from: A, datagram: &[u8]) -> bool {
        let Ok(datagram) = Datagram::read(datagram) else {
            return false;
        };
        if datagram.code == Code::EMPTY {
            return match datagram.kind {
                Kind::Confirmable => self.is_from(from, self.address()),
                _ => self
                    .message_with(datagram.kind, datagram.id, from)
                    .is_some(),
            };
        }
        if datagram.code.is_request() {
            let mut buffer = vec![0; Datagram::MAX_SIZE];
            let message = datagram.message(&mut buffer);
            return message.is_ok_and(|request| self.context.is_stated_in(&request));
        }
        self.is_named_in(&datagram)
    }

    /// Whether this answer or notification is for this conversation, whether it waits for that
    /// or not: the ID of this node here stands in front of the token (section 2.2). One that
    /// is not protected belongs to no conversation.
    fn is_named_in(&self, answer: &Datagram<'_>) -> bool {
        let is_protected = answer.options().any(|o| o.number == option::OSCORE);
        let token = answer.token.as_slice();
        is_protected && token.starts_with(self.context.recipient_id())
    }

    /// Whether something from there can be about a message that goes to this place at first.
    fn is_from(&self, from: A, first: Option<A>) -> bool {
        self.places(first).contains(&Some(from))
    }

    /// Which message on its way an acknowledgement or a reset from there is about.
    fn message_with(&self, kind: Kind, id: u16, from: A) -> Option<About> {
        let is_from = |place: Option<A>| self.is_from(from, place);
        if let Some(asking) = &self.asking
            && let Phase::Sending(repetition) = &asking.phase
            && (kind == Kind::Acknowledgement && asking.id == id && repetition.has_begun())
            && is_from(self.address())
        {
            return Some(About::Request);
        }
        if let Some(asked) = &self.asked
            && let Stage::Separate(own_id, repetition) = &asked.stage
            && (*own_id == id && repetition.has_begun() && is_from(Some(asked.first.address)))
        {
            return Some(About::Answer);
        }
        let news = self.news.as_ref()?;
        let is_news = news.id == id && news.repetition.has_begun() && is_from(self.address());
        is_news.then_some(About::News)
    }

    /// Takes a datagram that has arrived from this address, and writes the content
    /// of its message into `out`, which should have room for
    /// [`Datagram::MAX_SIZE`] bytes.
    pub fn receive<'o>(
        &mut self,
        moment: Moment,
        from: A,
        datagram: &[u8],
        out: &'o mut [u8],
    ) -> Result<Received<'o>, Refusal> {
        let datagram = Datagram::read(datagram)?;
        if datagram.code == Code::EMPTY {
            return self.receive_empty(moment.now, from, &datagram);
        }
        let mut buffer = vec![0; Datagram::MAX_SIZE];
        let message = datagram.message(&mut buffer).map_err(|_| FAILED)?;
        if datagram.code.is_request() {
            self.receive_request(moment.now, from, &datagram, &message, out)
        } else {
            self.receive_answer(moment, from, &datagram, &message, out)
        }
    }

    /// Section 2.3: none of this proves anything.
    fn receive_empty<'o>(
        &mut self,
        now: u64,
        from: A,
        datagram: &Datagram<'_>,
    ) -> Result<Received<'o>, Refusal> {
        let (kind, id) = (datagram.kind, datagram.id);
        if kind == Kind::Confirmable {
            self.send_empty(Kind::Reset, id, from);
            return Ok(Received::Nothing);
        }
        let number = match self.message_with(kind, id, from) {
            None => return Err(Refusal::Unexpected),
            Some(About::Request) => {
                if let Some(asking) = &mut self.asking {
                    asking.phase = Phase::Acknowledged(now.saturating_add(PATIENCE));
                }
                return Ok(Received::Nothing);
            }
            Some(About::Answer) => self.asked.as_mut().map(|asked| {
                asked.stage = Stage::Done;
                asked.number
            }),
            Some(About::News) => self.news.take().map(|news| news.number),
        };
        if kind == Kind::Reset {
            self.end_followers(|f| Some(f.origin.number()) == number);
        }
        Ok(Received::Nothing)
    }

    /// Section 2.6.
    fn receive_request<'o>(
        &mut self,
        now: u64,
        from: A,
        datagram: &Datagram<'_>,
        message: &Message<'_>,
        out: &'o mut [u8],
    ) -> Result<Received<'o>, Refusal> {
        let is_confirmable = datagram.kind == Kind::Confirmable;
        let arrived = Outside {
            kind: datagram.kind,
            id: datagram.id,
            token: datagram.token,
            address: from,
        };
        let asked = |ticket, number, token, stage| Asked {
            ticket,
            number,
            first: Outside { token, ..arrived },
            tag: tag_of(datagram).unwrap_or_default(),
            replies: Replies::new(now),
            acknowledge_at: now.saturating_add(TIME_TO_ANSWER),
            stage,
            answer: None,
            to_first: None,
            to_copy: None,
        };
        match self.context.verify_request(message, out) {
            Ok(Opened::Accepted(content, origin)) => {
                self.accept_from(from);
                self.ticket_count = self.ticket_count.saturating_add(1);
                let (ticket, number) = (Ticket(self.ticket_count), origin.number());
                let token = self.token_for(number, arrived.token);
                let stage = Stage::Open(origin, !is_confirmable);
                self.asked = Some(asked(Some(ticket), number, token, stage));
                if asks_to_stop(&content) {
                    self.end_followers(|f| f.token == token);
                }
                Ok(Received::Request(ticket, content))
            }
            Ok(Opened::Unproven(unproven)) => {
                let next = |at: u64| at.saturating_add(BETWEEN_CHALLENGES);
                let at = self.challenged_at.map_or(0, next);
                let number = unproven.number();
                let token = self.token_for(number, arrived.token);
                self.asked = Some(asked(None, number, token, Stage::Waiting(unproven, at)));
                if now >= at {
                    self.challenge(now, false);
                }
                if is_confirmable && self.is_waiting() {
                    self.send_empty(Kind::Acknowledgement, datagram.id, from);
                }
                Ok(Received::Nothing)
            }
            Err(Protection::NotNew) if self.reply_to_copy(now, arrived, datagram) => {
                Ok(Received::Nothing)
            }
            Err(refusal) => Err(refusal.into()),
        }
    }

    /// The token for an answer to the request with this number, which has arrived with the
    /// other one (section 2.2).
    fn token_for(&self, number: u64, arrived: Token) -> Token {
        match self.tokens {
            Tokens::Known => token_of(self.context.sender_id(), number).unwrap_or(arrived),
            Tokens::Any => arrived,
        }
    }

    /// If this is a copy of the last request, it may get a reply, now or later.
    fn reply_to_copy(&mut self, now: u64, arrived: Outside<A>, datagram: &Datagram<'_>) -> bool {
        let is_copy = |asked: &&Asked<A>| {
            arrived.kind == Kind::Confirmable && tag_of(datagram) == Some(asked.tag)
        };
        let Some(number) = self
            .asked
            .as_ref()
            .filter(is_copy)
            .map(|asked| asked.number)
        else {
            return false;
        };
        let token = self.token_for(number, arrived.token);
        let copy = Outside { token, ..arrived };
        let Some(asked) = &mut self.asked else {
            return false;
        };
        if !asked.replies.one_more(now) {
            return false;
        }
        if asked.ticket.is_some() && self.seen != Some(copy.address) {
            self.other = Some(copy.address);
        }
        if asked.answer.is_some() || copy != asked.first {
            asked.to_copy = Some(Outside {
                kind: Kind::Acknowledgement,
                ..copy
            });
            return true;
        }
        if let Stage::Open(_, is_acknowledged) = &mut asked.stage {
            *is_acknowledged = true;
        }
        // This keeps its sender from asking again, and the answer will go to there.
        self.send_empty(Kind::Acknowledgement, copy.id, copy.address);
        true
    }

    fn is_waiting(&self) -> bool {
        matches!(&self.asked, Some(asked) if matches!(asked.stage, Stage::Waiting(..)))
    }

    /// Challenges the request that waits for it (section 1.5). There is a number for that. If
    /// the library fails, there is another try in ten seconds.
    fn challenge(&mut self, now: u64, is_acknowledged: bool) {
        let Some(asked) = &mut self.asked else {
            return;
        };
        let Stage::Waiting(unproven, at) = &mut asked.stage else {
            return;
        };
        self.challenged_at = Some(now);
        let mut buffer = room();
        match self.context.challenge(unproven, &mut buffer) {
            Ok(message) => self.give(&message, is_acknowledged),
            Err(_) => *at = now.saturating_add(BETWEEN_CHALLENGES),
        }
    }

    /// An answer or a notification.
    fn receive_answer<'o>(
        &mut self,
        moment: Moment,
        from: A,
        datagram: &Datagram<'_>,
        message: &Message<'_>,
        out: &'o mut [u8],
    ) -> Result<Received<'o>, Refusal> {
        let (kind, id, token) = (datagram.kind, datagram.id, datagram.token);
        let is_acknowledgement = kind == Kind::Acknowledgement;
        let is_confirmable = kind == Kind::Confirmable;
        let asking = self.asking.take_if(|asking| asking.waits_for(datagram));
        if let Some(mut asking) = asking {
            let content = match self
                .context
                .verify_response(&mut asking.exchange, message, out)
            {
                Ok(content) => content,
                Err(refusal) => {
                    self.asking = Some(asking);
                    return Err(refusal.into());
                }
            };
            self.accepted(from, datagram, message, &content);
            return Ok(self.answered(moment, asking, content));
        }

        let mut following = self.follows.iter_mut();
        let Some((follow, ends_at, exchange)) = following.find_map(|f| match &mut f.exchange {
            Some(exchange) if f.token == token && !is_acknowledgement => {
                Some((f.follow, &mut f.ends_at, exchange))
            }
            _ => None,
        }) else {
            if is_confirmable && self.is_named_in(datagram) {
                self.send_empty(Kind::Reset, id, from);
            }
            return Err(Refusal::Unexpected);
        };
        match self.context.verify_response(exchange, message, out) {
            Ok(content) => {
                let goes_on = goes_on(&content) == Ok(true);
                if goes_on {
                    *ends_at = moment.silence(content.option(option::MAX_AGE));
                } else {
                    self.forget(follow);
                }
                self.accepted(from, datagram, message, &content);
                Ok(match goes_on {
                    true => Received::News(follow, content),
                    false => Received::End(follow, content),
                })
            }
            Err(refusal) => {
                // It has been here before, and the acknowledgement was lost.
                if refusal == Protection::NotNew && is_confirmable {
                    self.send_empty(Kind::Acknowledgement, id, from);
                }
                Err(refusal.into())
            }
        }
    }

    /// What every accepted answer brings about. The message is protected, the content is
    /// not any more.
    fn accepted(
        &mut self,
        from: A,
        datagram: &Datagram<'_>,
        message: &Message<'_>,
        content: &Message<'_>,
    ) {
        self.accept_from(from);
        if is_challenge(content) {
            // The other node has been restarted, and has forgotten who followed it before.
            self.is_challenged = true;
            self.end_follows(|exchange| exchange.is_older_than(message));
        }
        if datagram.kind == Kind::Confirmable {
            self.send_empty(Kind::Acknowledgement, datagram.id, from);
        }
    }

    /// Ends a request with its answer, or goes on with the second version of it
    /// (section 2.5).
    fn answered<'o>(
        &mut self,
        moment: Moment,
        asking: Asking,
        content: Message<'o>,
    ) -> Received<'o> {
        if is_challenge(&content) {
            let is_sent_again = !asking.is_second
                && self.has_number().is_ok()
                && Message::read(&asking.content).is_ok_and(|request| {
                    does_no_harm_twice(request.code()) && self.send_request(&request, true).is_ok()
                });
            return match is_sent_again {
                true => Received::Nothing,
                false => Received::Restarted,
            };
        }
        if asking.has_proof {
            self.is_challenged = false;
        }
        if !asking.exchange.is_open() || content.code().class() != 2 {
            return Received::Answer(content);
        }
        self.follow_count = self.follow_count.saturating_add(1);
        let follow = Follow(self.follow_count);
        self.follows.push(Following {
            follow,
            token: asking.token,
            exchange: Some(asking.exchange),
            ends_at: moment.silence(content.option(option::MAX_AGE)),
        });
        Received::Follow(follow, content)
    }

    /// Says what has to be done now, one thing at a time. What has arrived by now should be
    /// [received](Peer::receive) before.
    pub fn poll(&mut self, moment: Moment) -> Due<'_, A> {
        let (to, datagram) = match self.next(moment) {
            Next::Empty(to) => (to, Some(&self.empty[..])),
            Next::Answer(outside) => {
                let answer = self.asked.as_ref().and_then(|asked| asked.answer.as_ref());
                let answer = answer.and_then(|answer| Message::read(answer).ok());
                let built = answer.and_then(|answer| {
                    datagram(outside.kind, outside.id, outside.token, &answer).ok()
                });
                self.outgoing = built.unwrap_or_default();
                (outside.address, Some(&self.outgoing[..]))
            }
            Next::Request(to) => (to, self.asking.as_ref().map(|a| &a.datagram[..])),
            Next::News(to) => (to, self.news.as_ref().map(|n| &n.datagram[..])),
            Next::Other(due) => return due,
        };
        // What is due is always there.
        datagram.map_or(Due::Idle, |datagram| Due::Send(to, datagram))
    }

    /// The first thing that is due.
    fn next(&mut self, moment: Moment) -> Next<A> {
        let now = moment.now;
        if let Some(to) = self.empty_to.take() {
            return Next::Empty(to);
        }
        if self.storing.is_none()
            && self.context.left() < FEW_NUMBERS
            && let Ok(number) = self.context.reserve(BLOCK_OF_NUMBERS)
            && number > self.stored
        {
            self.storing = Some(number);
            return Next::Other(Due::Store(Key(self.key_count), number));
        }

        let mut until: Option<u64> = None;
        let mut wait = |time: u64| until = Some(until.map_or(time, |until| until.min(time)));
        let places = self.places(self.address());
        let asker = self.asked.as_ref().map(|asked| asked.first.address);
        let places_for_answer = self.places(asker);

        let challenge_at = self.asked.as_ref().and_then(|asked| match asked.stage {
            Stage::Waiting(_, at) => Some(at),
            _ => None,
        });
        if challenge_at.is_some_and(|at| now >= at) {
            self.challenge(now, true);
        }
        if let Some(asked) = &mut self.asked {
            if asked.answer.is_some()
                && let Some(outside) = asked.to_first.take().or_else(|| asked.to_copy.take())
            {
                return Next::Answer(outside);
            }
            match &mut asked.stage {
                Stage::Open(_, is_acknowledged) if !*is_acknowledged => {
                    if now >= asked.acknowledge_at {
                        *is_acknowledged = true;
                        let (id, from) = (asked.first.id, asked.first.address);
                        self.empty = Datagram::empty(Kind::Acknowledgement, id);
                        return Next::Empty(from);
                    }
                    wait(asked.acknowledge_at);
                }
                Stage::Waiting(_, at) => wait(*at),
                Stage::Separate(id, repetition) => {
                    match repetition.step(moment, places_for_answer) {
                        Step::Send(address) => {
                            return Next::Answer(Outside {
                                kind: Kind::Confirmable,
                                id: *id,
                                token: asked.first.token,
                                address,
                            });
                        }
                        Step::Wait(time) => wait(time),
                        Step::GiveUp => {
                            let is_challenge = asked.ticket.is_none();
                            self.given_up = self.given_up.saturating_add((!is_challenge).into());
                            asked.stage = Stage::Done;
                            let number = asked.number;
                            self.end_followers(|f| f.origin.number() == number);
                        }
                    }
                }
                Stage::Open(..) | Stage::Done => {}
            }
        }

        if self.is_lost {
            self.is_lost = false;
            return Next::Other(Due::NoAnswer);
        }
        if let Some(asking) = &mut self.asking {
            let step = match &mut asking.phase {
                Phase::Sending(repetition) => repetition.step(moment, places),
                Phase::Acknowledged(time) if now < *time => Step::Wait(*time),
                Phase::Acknowledged(_) => Step::GiveUp,
            };
            match step {
                Step::Send(address) => return Next::Request(address),
                Step::Wait(time) => wait(time),
                Step::GiveUp => {
                    self.given_up = self.given_up.saturating_add(1);
                    self.asking = None;
                    return Next::Other(Due::NoAnswer);
                }
            }
        }

        if let Some(news) = &mut self.news {
            match news.repetition.step(moment, places) {
                Step::Send(address) => return Next::News(address),
                Step::Wait(time) => wait(time),
                Step::GiveUp => {
                    self.given_up = self.given_up.saturating_add(1);
                    let number = news.number;
                    self.news = None;
                    self.end_followers(|f| f.origin.number() == number);
                }
            }
        }
        if self.news.is_none() && self.has_number().is_ok() {
            let behind = self.followers.iter_mut().filter(|f| f.is_behind);
            if let Some(follower) = behind.min_by_key(|f| f.told) {
                follower.is_behind = false;
                return Next::Other(Due::Behind(follower.topic));
            }
        }

        if let Some(over) = self.follows.iter().find(|f| now >= f.ends_at) {
            let follow = over.follow;
            self.forget(follow);
            return Next::Other(Due::Silent(follow));
        }
        self.follows.iter().for_each(|f| wait(f.ends_at));
        Next::Other(until.map_or(Due::Idle, Due::Wait))
    }

    /// Where to send something that is not a reply.
    fn address(&self) -> Option<A> {
        self.seen.or(self.given)
    }

    /// Where a message goes that goes to this address at first. The others get only what is
    /// repeated (section 2.2). One can be in this list more than once.
    fn places(&self, first: Option<A>) -> [Option<A>; 4] {
        [first, self.seen, self.given, self.other]
    }

    /// A message has been accepted.
    fn accept_from(&mut self, address: A) {
        self.accepted = self.accepted.saturating_add(1);
        self.came_from(address);
    }

    fn send_empty(&mut self, kind: Kind, id: u16, to: A) {
        self.empty = Datagram::empty(kind, id);
        self.empty_to = Some(to);
    }

    /// These follows of this node are over. The caller hears of it when it asks what is
    /// due.
    fn end_follows(&mut self, which: impl Fn(&Exchange) -> bool) {
        for following in &mut self.follows {
            if following
                .exchange
                .take_if(|exchange| which(exchange))
                .is_some()
            {
                following.ends_at = 0;
            }
        }
    }

    /// The other node does not follow these any more. What is on its way to them goes
    /// no further.
    fn end_followers(&mut self, which: impl Fn(&Follower) -> bool) {
        for follower in self.followers.iter().filter(|f| which(f)) {
            self.news
                .take_if(|news| news.number == follower.origin.number());
        }
        self.followers.retain(|f| !which(f));
    }

    fn count_id(&mut self) -> u16 {
        let id = self.next_id;
        self.next_id = id.wrapping_add(1);
        id
    }

    fn count_told(&mut self) -> u64 {
        self.told_count = self.told_count.saturating_add(1);
        self.told_count
    }
}

/// Without anything that was said.
impl<A> fmt::Debug for Peer<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Peer")
            .field("context", &self.context)
            .field("is_asking", &self.asking.is_some())
            .field("follows", &self.follows.len())
            .field("followers", &self.followers.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
impl<A: fmt::Debug> Peer<A> {
    /// Everything that is in here, with all times counted from `now`, so that two of
    /// them can be compared.
    pub(crate) fn show_all(&self, now: u64) -> alloc::string::String {
        let left = |time: u64| time.saturating_sub(now);
        let asking = self.asking.as_ref().map(|a| {
            let phase = match &a.phase {
                Phase::Sending(repetition) => (repetition.show(now), 0),
                Phase::Acknowledged(time) => (None, left(*time)),
            };
            let flags = (a.has_proof, a.is_second);
            (&a.content, &a.datagram, &a.exchange, phase, flags)
        });
        let asked = self.asked.as_ref().map(|a| {
            let stage = match &a.stage {
                Stage::Open(origin, is_acknowledged) => {
                    let wait = (!is_acknowledged).then_some(left(a.acknowledge_at));
                    alloc::format!("{origin:?} {wait:?}")
                }
                Stage::Waiting(unproven, at) => alloc::format!("{unproven:?} {}", left(*at)),
                Stage::Separate(id, repetition) => {
                    alloc::format!("{id} {:?}", repetition.show(now))
                }
                Stage::Done => "done".into(),
            };
            let headers = (&a.first, &a.to_first, &a.to_copy, a.tag);
            (a.ticket, headers, a.replies.show(now), stage, &a.answer)
        });
        let news = self.news.as_ref();
        let news = news.map(|n| (n.number, &n.datagram, n.repetition.show(now)));
        let challenged_at = self
            .challenged_at
            .map(|at| left(at.saturating_add(BETWEEN_CHALLENGES)));
        let counts = (self.next_id, self.key_count);
        let numbers = (self.stored, self.storing, counts, challenged_at);
        let addresses = (&self.empty_to, &self.seen, &self.other);
        let flags = (self.is_lost, self.is_challenged, addresses);
        let mut all = alloc::format!(
            "{:?} {numbers:?} {flags:?} {asking:?} {asked:?} {news:?}",
            self.context
        );
        for f in &self.follows {
            let exchange = (&f.exchange, left(f.ends_at));
            all.push_str(&alloc::format!(
                " {:?} {:?} {exchange:?}",
                f.follow,
                f.token
            ));
        }
        for f in &self.followers {
            let origin = (&f.origin, f.is_behind);
            all.push_str(&alloc::format!(" {} {:?} {origin:?}", f.topic, f.token));
        }
        all
    }
}
