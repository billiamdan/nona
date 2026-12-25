// SPDX-License-Identifier: MIT OR Apache-2.0

//! Proofs for Kani: whatever time it is, a request comes to an end, an answer and a
//! notification do not wait for each other, a challenge waits its ten seconds, a copy of a
//! request gets a reply, and there is always a number for an answer. And the options that
//! begin or end something are read as `spec/02-session.md`, section 2, says.
//!
//! What is proved is the code in `peer.rs` as it is. The module [`oscore`] takes the place
//! of the crate `nona-oscore` and does whatever that can do, and more. [`small_datagram`]
//! and [`small_room`] take the place of functions that reserve memory for the largest
//! message.
//!
//! Each proof has one or two things under way and nothing besides, because a peer with
//! everything at once is too large for Kani. For that there are other checks:
//! `every_order.rs` tries all orders of events in small worlds, the tests compare every
//! step with the C side, and `firmware/core/proofs/peer.c` proves for the C side that the
//! rules hold after any number of events.

use super::*;
use crate::timing::proofs::any_moment;

/// What the peer needs of the crate `nona-oscore`.
pub(super) mod oscore {
    use nona_coap::{Message, Options};
    use nona_oscore::Refusal;

    /// Nothing is in it but what the claims are about. Every answer can be anything.
    #[derive(Debug)]
    pub struct Context {
        /// So many messages can still be protected.
        pub numbers: u64,
        /// How many challenges have been made since the proof began.
        pub challenges: u8,
        /// The last number that was reported as stored since then.
        pub last_stored: Option<u64>,
        pub echo: [u8; 1],
        /// Of this node, and of the other one.
        pub ids: [[u8; 1]; 2],
    }

    #[derive(Debug, kani::Arbitrary)]
    pub struct Exchange {
        pub number: u64,
        pub is_open: bool,
        pub is_older: bool,
    }

    #[derive(Debug, kani::Arbitrary)]
    pub struct Origin {
        pub number: u64,
        pub follows: bool,
    }

    #[derive(Debug, kani::Arbitrary)]
    pub struct Unproven {
        pub number: u64,
    }

    pub enum Received<'o> {
        Accepted(Message<'o>, Origin),
        Unproven(Unproven),
    }

    impl Exchange {
        pub fn number(&self) -> u64 {
            self.number
        }

        pub fn is_open(&self) -> bool {
            self.is_open
        }

        pub fn is_older_than(&self, _: &Message<'_>) -> bool {
            self.is_older
        }
    }

    impl Origin {
        pub fn number(&self) -> u64 {
            self.number
        }

        pub fn follows(&self) -> bool {
            self.follows
        }
    }

    impl Unproven {
        pub fn number(&self) -> u64 {
            self.number
        }
    }

    fn no_number() -> Refusal {
        match kani::any() {
            true => Refusal::StoreFirst,
            false => Refusal::WornOut,
        }
    }

    /// Any message of a code alone, or a refusal that has nothing to do with numbers.
    fn any_message(out: &mut [u8]) -> Result<Message<'_>, Refusal> {
        match kani::any() {
            0 => Err(Refusal::NotNew),
            1 => Err(Refusal::NotAuthentic),
            _ => {
                let out = out.get_mut(..1).ok_or(Refusal::NoSpace { needed: 1 })?;
                out[0] = kani::any();
                Message::read(out).map_err(|_| Refusal::BadContent)
            }
        }
    }

    impl Context {
        /// A message is protected, unless there is no number for it.
        fn protect<'o>(&mut self, out: &'o mut [u8]) -> Result<Message<'o>, Refusal> {
            self.has_numbers(1)?;
            let message = any_message(out)?;
            self.numbers -= 1;
            Ok(message)
        }

        pub fn has_numbers(&self, count: u64) -> Result<(), Refusal> {
            match count <= self.numbers {
                true => Ok(()),
                false => Err(no_number()),
            }
        }

        pub fn is_half_worn(&self) -> bool {
            kani::any()
        }

        pub fn is_worn_out(&self) -> bool {
            kani::any()
        }

        pub fn left(&self) -> u64 {
            kani::any()
        }

        pub fn reserve(&mut self, count: u32) -> Result<u64, Refusal> {
            assert_eq!(count, 100);
            if kani::any() {
                Ok(kani::any())
            } else {
                Err(Refusal::WornOut)
            }
        }

        pub fn stored(&mut self, number: u64) {
            self.last_stored = Some(number);
        }

        pub fn echo(&self) -> &[u8] {
            &self.echo
        }

        pub fn sender_id(&self) -> &[u8] {
            &self.ids[0]
        }

        pub fn recipient_id(&self) -> &[u8] {
            &self.ids[1]
        }

        pub fn is_stated_in(&self, _: &Message<'_>) -> bool {
            kani::any()
        }

        pub fn protect_request<'o>(
            &mut self,
            _: &Message<'_>,
            _: Options<'_>,
            out: &'o mut [u8],
        ) -> Result<(Message<'o>, Exchange), Refusal> {
            Ok((self.protect(out)?, kani::any()))
        }

        pub fn protect_response<'o>(
            &mut self,
            _: &Origin,
            _: &Message<'_>,
            out: &'o mut [u8],
        ) -> Result<Message<'o>, Refusal> {
            self.protect(out)
        }

        pub fn challenge<'o>(
            &mut self,
            _: &Unproven,
            out: &'o mut [u8],
        ) -> Result<Message<'o>, Refusal> {
            let message = self.protect(out)?;
            self.challenges += 1;
            Ok(message)
        }

        /// Whatever is accepted here can be answered.
        pub fn verify_request<'o>(
            &mut self,
            _: &Message<'_>,
            out: &'o mut [u8],
        ) -> Result<Received<'o>, Refusal> {
            self.has_numbers(1)?;
            let message = any_message(out)?;
            Ok(match kani::any() {
                true => Received::Accepted(message, kani::any()),
                false => Received::Unproven(kani::any()),
            })
        }

        pub fn verify_response<'o>(
            &mut self,
            exchange: &mut Exchange,
            _: &Message<'_>,
            out: &'o mut [u8],
        ) -> Result<Message<'o>, Refusal> {
            if kani::any() {
                return Err(no_number());
            }
            let message = any_message(out)?;
            exchange.is_open = kani::any();
            Ok(message)
        }
    }
}

// The conversation

/// Stands in for the function that puts a header in front of a message. What the bytes
/// are does not matter here, only which of them go out.
fn small_datagram(_: Kind, _: u16, _: Token, _: &Message<'_>) -> Result<Vec<u8>, Refusal> {
    Ok(vec![kani::any(); 1])
}

/// Stands in for the function that reserves memory for a protected message.
fn small_room() -> Vec<u8> {
    vec![0; 1]
}

fn any_token() -> Token {
    Token::new(&[kani::any()]).expect("it is short")
}

fn any_datagram() -> Vec<u8> {
    vec![kani::any(); 1]
}

fn any_asking() -> Asking {
    let number = kani::any();
    kani::assume(number < 0x100);
    Asking {
        content: vec![kani::any(); 1],
        datagram: any_datagram(),
        id: kani::any(),
        token: token_of(&[0x0b], number).expect("it is short"),
        exchange: Exchange {
            number,
            is_open: true,
            is_older: kani::any(),
        },
        phase: match kani::any() {
            true => Phase::Sending(Repetition::any()),
            false => Phase::Acknowledged(kani::any()),
        },
        has_proof: kani::any(),
        is_second: kani::any(),
    }
}

fn any_outside(kind: Kind) -> Outside<u8> {
    Outside {
        kind,
        id: kani::any(),
        token: any_token(),
        address: kani::any(),
    }
}

/// The last request of the other node has got this far, and another copy of it may have
/// arrived.
fn any_asked(stage: Stage, has_answer: bool) -> Asked<u8> {
    let kind = match kani::any() {
        true => Kind::Confirmable,
        false => Kind::NotConfirmable,
    };
    let number = match &stage {
        Stage::Open(origin, _) => origin.number,
        Stage::Waiting(unproven, _) => unproven.number,
        _ => kani::any(),
    };
    Asked {
        ticket: kani::any::<bool>().then(|| Ticket(kani::any())),
        number,
        first: any_outside(kind),
        tag: kani::any(),
        replies: Replies::any(),
        acknowledge_at: kani::any(),
        stage,
        answer: has_answer.then(|| vec![kani::any(); 1]),
        to_first: None,
        to_copy: kani::any::<bool>().then(|| any_outside(Kind::Acknowledgement)),
    }
}

fn any_news() -> News {
    News {
        number: kani::any(),
        id: kani::any(),
        datagram: any_datagram(),
        repetition: Repetition::any(),
    }
}

/// A peer with nothing under way. Each proof puts in what it is about.
fn quiet_peer() -> Peer<u8> {
    Peer {
        context: Context {
            numbers: kani::any(),
            challenges: 0,
            last_stored: None,
            echo: [kani::any()],
            ids: [[0x0a], [0x0b]],
        },
        given: kani::any(),
        seen: Some(kani::any()),
        other: kani::any(),
        tokens: match kani::any() {
            true => Tokens::Known,
            false => Tokens::Any,
        },
        next_id: kani::any(),
        places: 2,
        key_count: kani::any(),
        accepted: kani::any(),
        given_up: kani::any(),
        stored: kani::any(),
        storing: Some(kani::any()),
        asking: None,
        is_lost: false,
        is_challenged: kani::any(),
        follows: Vec::new(),
        follow_count: kani::any(),
        asked: None,
        ticket_count: kani::any(),
        challenged_at: kani::any(),
        followers: Vec::new(),
        news: None,
        told_count: kani::any(),
        empty: kani::any(),
        empty_to: None,
        outgoing: Vec::new(),
    }
}

/// A request of this node always comes to an end, and not before its time. Then it is counted
/// as given up, and at no other time.
#[kani::proof]
#[kani::unwind(9)]
fn a_request() {
    let mut peer = quiet_peer();
    let asking = any_asking();
    let id = asking.id;
    let moment = any_moment();
    let now = moment.now;
    let places = [peer.seen, peer.seen, peer.given, peer.other];
    let expected = match &asking.phase {
        Phase::Sending(repetition) => repetition.expected(now, places),
        Phase::Acknowledged(at) if now < *at => Step::Wait(*at),
        Phase::Acknowledged(_) => Step::GiveUp,
    };
    peer.asking = Some(asking);
    let given_up = peer.given_up;
    kani::assume(given_up < u64::MAX);
    match (peer.poll(moment), expected) {
        (Due::Send(to, datagram), Step::Send(place)) => {
            assert!(to == place && datagram.len() == 1);
            assert!(peer.asking.as_ref().is_some_and(|asking| asking.id == id));
            kani::cover!(Some(place) != places[0]);
        }
        (Due::Wait(until), Step::Wait(time)) => {
            assert!(until == time && until > now && peer.asking.is_some());
            kani::cover!();
        }
        (Due::NoAnswer, Step::GiveUp) => {
            assert!(peer.asking.is_none());
            kani::cover!();
        }
        (due, step) => panic!("{due:?} instead of {step:?}"),
    }
    assert_eq!(peer.given_up, given_up + u64::from(peer.asking.is_none()));
}

/// An answer that goes by itself, and a notification: each goes out in its own time, and
/// the answer first. If nobody acknowledges one of them, its follow ends, and no other. And it is
/// counted, unless it was a challenge, to a request of which the application knows nothing.
#[kani::proof]
#[kani::stub(datagram, small_datagram)]
#[kani::unwind(4)]
fn an_answer_and_news() {
    let mut peer = quiet_peer();
    // To where else they go is the matter of `one_step` in `timing/proofs.rs`.
    (peer.given, peer.other) = (None, None);
    let (answer, news) = (Repetition::any(), any_news());
    let mut asked = any_asked(Stage::Separate(kani::any(), answer), true);
    asked.to_copy = None;
    let (from, answers, tells) = (asked.first.address, asked.number, news.number);
    let is_challenge = asked.ticket.is_none();
    peer.asked = Some(asked);
    kani::assume(peer.given_up < u64::MAX - 2);
    let given_up = peer.given_up;
    let told = kani::any::<bool>().then_some(news.repetition);
    peer.news = told.map(|_| news);
    let follower = any_follower();
    let number = follower.origin.number;
    peer.followers.push(follower);
    let moment = any_moment();
    let now = moment.now;
    let places = |first| [first, peer.seen, peer.given, peer.other];
    let answer_now = answer.expected(now, places(Some(from)));
    let news_now = told.map(|told| told.expected(now, places(peer.seen)));
    let to = match peer.poll(moment) {
        Due::Send(to, _) => Some(to),
        Due::Wait(until) => {
            assert!(until > now);
            None
        }
        Due::Idle => None,
        due => panic!("{due:?} has nothing to do with it"),
    };
    let news = peer.news.as_ref().map(|news| news.repetition);
    let is_followed = !peer.followers.is_empty();
    let stage = &peer.asked.as_ref().expect("the last request").stage;
    let ends_with_answer = answer_now == Step::GiveUp && number == answers;
    let is_news_gone = ends_with_answer && number == tells;
    let counts_answer = answer_now == Step::GiveUp && !is_challenge;
    let counts_news = news_now == Some(Step::GiveUp) && !is_news_gone;
    let has_answer = matches!(answer_now, Step::Send(_));
    let expected = u64::from(counts_answer) + u64::from(counts_news && !has_answer);
    assert_eq!(peer.given_up, given_up + expected);
    kani::cover!(answer_now == Step::GiveUp && expected == 0);
    match (answer_now, stage) {
        (Step::Send(place), Stage::Separate(..)) => {
            assert!(to == Some(place) && news == told && is_followed);
            kani::cover!(news_now == Some(Step::GiveUp));
            return;
        }
        (Step::Wait(_), Stage::Separate(_, after)) => assert!(*after == answer.settled()),
        (Step::GiveUp, Stage::Done) => {}
        (step, _) => panic!("the answer does not stand where it should after {step:?}"),
    }
    match news_now {
        Some(Step::Send(place)) if !is_news_gone => {
            assert!(to == Some(place) && news.is_some());
            kani::cover!(ends_with_answer);
        }
        Some(Step::Wait(_)) if !is_news_gone => {
            assert!(to.is_none() && news == told.map(Repetition::settled));
        }
        _ => assert!(to.is_none() && news.is_none()),
    }
    let ends_with_news = news_now == Some(Step::GiveUp) && !is_news_gone && number == tells;
    assert_eq!(is_followed, !ends_with_answer && !ends_with_news);
    kani::cover!(ends_with_news);
    kani::cover!(news_now == Some(Step::GiveUp) && is_followed);
}

fn any_follower() -> Follower {
    Follower {
        topic: kani::any(),
        token: any_token(),
        origin: kani::any(),
        is_behind: false,
        told: kani::any(),
    }
}

/// Whatever stands outside its protection, a copy of the last request gets a reply, unless
/// there were too many. If there is no answer yet, it goes there later. Its token matters
/// only if the other node may choose any.
#[kani::proof]
#[kani::stub(token_of, plain_token)]
#[kani::unwind(16)]
fn a_copy() {
    let mut peer = quiet_peer();
    let (stage, has_answer) = match kani::any() {
        0 => (Stage::Open(kani::any(), kani::any()), false),
        1 => (Stage::Waiting(kani::any(), kani::any()), false),
        2 => (Stage::Separate(kani::any(), Repetition::any()), true),
        _ => (Stage::Done, true),
    };
    let is_open = matches!(stage, Stage::Open(..));
    let mut asked = any_asked(stage, has_answer);
    let known = plain_token(&[0x0a], asked.number).filter(|_| peer.tokens == Tokens::Known);
    asked.first.token = known.unwrap_or(asked.first.token);
    let (first, tag, was_accepted) = (asked.first, asked.tag, asked.ticket.is_some());
    let (replies, before) = (asked.replies, asked.to_copy);
    let (seen, other) = (peer.seen, peer.other);
    peer.asked = Some(asked);

    // A request with a token of one byte, and a ciphertext of up to nine.
    let mut bytes: [u8; 15] = kani::any();
    let size: usize = kani::any();
    kani::assume(size > 6 && size <= bytes.len());
    (bytes[0], bytes[1], bytes[5]) = (0x41 | bytes[0] & 0x10, 0x02, 0xff);
    let datagram = Datagram::read(&bytes[..size]).expect("a datagram");
    let arrived = Outside {
        kind: datagram.kind,
        id: datagram.id,
        token: datagram.token,
        address: kani::any(),
    };
    let is_copy = arrived.kind == Kind::Confirmable && size >= 14 && bytes[size - 8..size] == tag;
    let now = kani::any();
    let gets_one = peer.reply_to_copy(now, arrived, &datagram);
    assert_eq!(gets_one, is_copy && replies.is_one_allowed(now));
    let shows_address = gets_one && was_accepted && seen != Some(arrived.address);
    assert!(
        peer.other
            == if shows_address {
                Some(arrived.address)
            } else {
                other
            }
    );
    let after = peer.asked.as_ref().expect("the last request");
    assert!(after.first == first && peer.seen == seen);
    let token = known.unwrap_or(arrived.token);
    let copy = Outside { token, ..arrived };
    if !gets_one {
        assert!(peer.empty_to.is_none() && after.to_copy == before);
    } else if !has_answer && copy == first {
        // The answer will go there by itself.
        assert!(after.to_copy == before);
        assert!(!is_open || matches!(after.stage, Stage::Open(_, true)));
        assert!(peer.empty_to == Some(copy.address));
        assert!(peer.empty == [0x60, 0, bytes[2], bytes[3]]);
        kani::cover!(arrived.token != first.token);
    } else {
        assert!(peer.empty_to.is_none());
        let kind = Kind::Acknowledgement;
        assert!(after.to_copy == Some(Outside { kind, ..copy }));
        kani::cover!(has_answer);
        kani::cover!(!has_answer);
    }
}

/// Stands in for [`token_of`], which [`a_token`] is about: every request has another one.
fn plain_token(id: &[u8], number: u64) -> Option<Token> {
    Token::new(&[id[0], number as u8])
}

/// The node remembers where an accepted message came from, and the last other place.
#[kani::proof]
fn an_address() {
    let mut peer = quiet_peer();
    if kani::any() {
        (peer.seen, peer.other) = (None, None);
    }
    let (seen, other) = (peer.seen, peer.other);
    let from = kani::any();
    peer.accept_from(from);
    assert!(peer.seen == Some(from) && peer.address() == Some(from));
    let is_elsewhere = seen.is_some_and(|seen| seen != from);
    assert!(peer.other == if is_elsewhere { seen } else { other });
    kani::cover!(is_elsewhere);
}

/// A number that is stored for another key says nothing about the present one.
#[kani::proof]
fn a_stored_number() {
    let mut peer = quiet_peer();
    let (key, number) = (Key(kani::any()), kani::any());
    let before = (peer.stored, peer.storing);
    peer.stored(key, number);
    if key == Key(peer.key_count) {
        assert!(peer.context.last_stored == Some(number));
        assert!(peer.stored == before.0.max(number));
        assert!(peer.storing == before.1.filter(|&storing| storing > number));
        kani::cover!(before.1.is_some() && peer.storing.is_none());
    } else {
        assert!(peer.context.last_stored.is_none() && (peer.stored, peer.storing) == before);
        kani::cover!();
    }
}

/// A request waits for its answer, and there is a number for that. This is so from the
/// moment when it is accepted, because `nona-oscore` accepts none without.
fn peer_with_a_question() -> (Peer<u8>, Ticket) {
    let mut peer = quiet_peer();
    let ticket = Ticket(kani::any());
    let mut asked = any_asked(Stage::Open(kani::any(), kani::any()), false);
    asked.ticket = Some(ticket);
    peer.asked = Some(asked);
    kani::assume(peer.context.numbers >= 1);
    (peer, ticket)
}

/// If this node asks something in the meantime, it leaves that number.
#[kani::proof]
#[kani::stub(datagram, small_datagram)]
#[kani::stub(room, small_room)]
#[kani::stub(token_of, small_token)]
#[kani::unwind(9)]
fn a_question_leaves_a_number() {
    let (mut peer, _) = peer_with_a_question();
    peer.is_challenged = false;
    let numbers = peer.context.numbers;
    let asked = peer.ask(&Message::read(&[0x01]).expect("a message"));
    assert!(peer.context.numbers >= 1);
    match asked {
        Ok(()) => {
            assert!(numbers >= 2);
            kani::cover!();
        }
        Err(_) => {
            assert!(peer.asking.is_none());
            kani::cover!(numbers == 1);
        }
    }
}

/// So does news. It waits as long as its number is not stored.
#[kani::proof]
#[kani::stub(datagram, small_datagram)]
#[kani::stub(room, small_room)]
#[kani::unwind(9)]
fn news_leaves_a_number() {
    let (mut peer, _) = peer_with_a_question();
    let follower = any_follower();
    let topic = follower.topic;
    peer.followers.push(follower);
    let numbers = peer.context.numbers;
    let told = peer.tell(topic, &Message::read(&[0x45, 0x60]).expect("a message"));
    assert!(peer.context.numbers >= 1);
    match told {
        Ok(Told::Sent) => assert!(numbers >= 2 && peer.news.is_some()),
        Ok(Told::Later) => assert!(numbers == 1 && peer.followers[0].is_behind),
        Ok(Told::Nobody) => panic!("somebody follows"),
        Err(_) => assert!(peer.news.is_none()),
    }
    kani::cover!(told == Ok(Told::Sent));
    kani::cover!(told == Ok(Told::Later));
}

/// And so the answer is never refused because there is none.
#[kani::proof]
#[kani::stub(room, small_room)]
#[kani::unwind(9)]
fn a_question_gets_its_number() {
    let (mut peer, ticket) = peer_with_a_question();
    let content = [kani::any()];
    kani::assume(Message::read(&content).is_ok());
    let content = Message::read(&content).expect("a message");
    match peer.answer(ticket, kani::any(), &content) {
        Ok(()) => kani::cover!(peer.context.numbers == 0),
        Err(Refusal::Protection(refusal)) => {
            assert!(!matches!(
                refusal,
                Protection::StoreFirst | Protection::WornOut
            ));
        }
        Err(refusal) => panic!("{refusal:?} has nothing to do with it"),
    }
}

/// Stands in for [`token_of`], which [`a_token`] is about.
fn small_token(_: &[u8], _: u64) -> Option<Token> {
    Some(any_token())
}

/// An unproven request gets its challenge ten seconds after the one before, not earlier.
#[kani::proof]
#[kani::stub(datagram, small_datagram)]
#[kani::stub(room, small_room)]
#[kani::unwind(9)]
fn a_late_challenge() {
    let mut peer = quiet_peer();
    let last = peer.challenged_at;
    let at = last.map_or(0, |last: u64| last.saturating_add(10_000));
    peer.asked = Some(any_asked(Stage::Waiting(kani::any(), at), false));
    kani::assume(peer.context.numbers >= 1);
    let moment = any_moment();
    let due = peer.poll(moment);
    if matches!(due, Due::Send(..)) {
        // Nobody gets anything before, not even a copy.
        assert!(moment.now >= at);
        kani::cover!(last.is_some());
    } else if moment.now < at {
        assert!(due == Due::Wait(at));
    }
    let (made, is_time) = (peer.context.challenges, moment.now >= at);
    assert!(made == 0 || (made == 1 && is_time));
    assert!(peer.challenged_at == if is_time { Some(moment.now) } else { last });
    // If the library fails, it takes ten more seconds.
    let stage = &peer.asked.as_ref().expect("the last request").stage;
    let next = moment.now.saturating_add(10_000);
    match stage {
        Stage::Waiting(_, after) => assert!(*after == if is_time { next } else { at }),
        _ => assert!(made == 1),
    }
    kani::cover!(is_time && made == 0);
}

// The parts that it consists of

/// A message with one option. The value has up to seven bytes, or eight.
struct Written<const N: usize> {
    bytes: [u8; N],
    size: usize,
}

impl<const N: usize> Written<N> {
    /// `head` is how the option begins, before the size of its value.
    fn any(head: &[u8]) -> Self {
        let mut bytes: [u8; N] = kani::any();
        let size: usize = kani::any();
        let begin = 1 + head.len();
        kani::assume(size <= N - begin);
        bytes[1..begin].copy_from_slice(head);
        bytes[1] |= size as u8;
        Written {
            bytes,
            size: begin + size,
        }
    }

    fn message(&self) -> Message<'_> {
        Message::read(&self.bytes[..self.size]).expect("it is a message")
    }
}

/// The options Observe with the number 6, and Echo with the number 252.
const OBSERVE: &[u8] = &[0x60];
const ECHO: &[u8] = &[0xd0, 252 - 13];

/// The token is the ID, and then the number in its shortest form, in at least one byte. So
/// no two requests have the same, and none that goes to another node with an ID of this
/// size.
#[kani::proof]
#[kani::unwind(9)]
fn a_token() {
    let number: u64 = kani::any();
    // Longer ones do not exist (RFC 8613, section 7.2.1).
    kani::assume(number < 1 << 40);
    let id: [u8; 5] = kani::any();
    let id = kani::slice::any_slice_of_array(&id);
    // So long is one that nobody uses up in the life of a key.
    let Some(token) = token_of(id, number) else {
        assert!(number >= 1 << 24 && id.len() > 3);
        return;
    };
    let bytes = token.as_slice();
    assert!(bytes.starts_with(id));
    let bytes = &bytes[id.len()..];
    assert!((1..=5).contains(&bytes.len()));
    assert!(bytes.len() == 1 || bytes[0] != 0);
    let read = bytes
        .iter()
        .fold(0, |read, &byte| read << 8 | u64::from(byte));
    assert_eq!(read, number);
    kani::cover!(bytes.len() == 3 && id.len() == 5);
}

/// A request ends a follow if its Observe option is the integer 1 in up to three bytes.
#[kani::proof]
#[kani::unwind(6)]
fn the_end_of_a_follow() {
    let written = Written::<6>::any(OBSERVE);
    let value = &written.bytes[2..written.size];
    let integer = value
        .iter()
        .fold(0, |all, &byte| all << 8 | u32::from(byte));
    let is_end = value.len() <= 3 && integer == 1;
    assert_eq!(asks_to_stop(&written.message()), is_end);
    kani::cover!(value.len() == 3 && is_end);
}

/// A challenge is a 4.01 with one to seven bytes in its Echo option.
#[kani::proof]
#[kani::unwind(4)]
fn a_challenge() {
    let written = Written::<11>::any(ECHO);
    let is_one = written.bytes[0] == 0x81 && (4..=10).contains(&written.size);
    assert_eq!(is_challenge(&written.message()), is_one);
    kani::cover!(is_one);
}

/// Whatever the value of the Observe option, the class of the code decides.
#[kani::proof]
#[kani::unwind(4)]
fn news() {
    let written = Written::<6>::any(OBSERVE);
    let is_success = written.bytes[0] >> 5 == 2;
    match goes_on(&written.message()) {
        Ok(goes_on) => assert!(goes_on && is_success),
        Err(_) => assert!(!is_success),
    }
    let other = Written::<6>::any(&[0x50]);
    assert_eq!(goes_on(&other.message()), Ok(false));
    kani::cover!(is_success);
}
