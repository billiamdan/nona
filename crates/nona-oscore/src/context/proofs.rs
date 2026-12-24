// SPDX-License-Identifier: MIT OR Apache-2.0

//! Proofs for Kani. They continue the one in `state/proofs.rs`: here are the
//! events in which a node starts, or sends or receives a message. What is proved
//! is the code in `context.rs` as it is.
//!
//! It is proved in parts. Something stands in for each function that a proof does
//! not look into. It can do whatever the real one can do, and more:
//!
//! - [`any_seal`] and [`any_open`] for [`Context::seal`] and [`Context::open`].
//!   That the real ones do nothing else is proved in [`sealing`] and [`opening`].
//! - [`any_sealing`], [`any_opening`] and others for the cryptography, which is
//!   taken for granted.
//! - [`plain_nonce`] for [`nonce`]. That no two messages have the same one is
//!   proved in [`a_nonce_of_its_own`].
//! - [`plain_data`] for [`associated_data`]. That it says to which request a message
//!   belongs is proved in [`data_of_its_own`].
//! - [`simple_option`] and [`any_header`] for the readers of the two formats, which
//!   are proved where they are.
//!
//! The numbers can be any. The messages have up to two options, with values of up
//! to [`SHORT`] bytes or of eight. Where a message is sent or received, IDs have up
//! to two bytes.

use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

use nona_coap::{CoapOption, Unreadable};
use nona_crypto::{OpenError, WrongSize};

use super::*;
use crate::state::proofs::{Echo, NUMBERS, Numbers, SHORT, Sent, World};

// The messages

/// In a proof, an option takes up this many bytes: the size of its value, its
/// number, and room for the value.
const OPTION: usize = 1 + 2 + 8;
/// Where the marker of the payload is: after the code and two options.
const MARKER: usize = 1 + 2 * OPTION;
/// The size of a whole message.
const CONTENT: usize = MARKER + 2;
/// The size of one that has another one in it.
const PROTECTED: usize = MARKER + 1 + CONTENT + TAG;
const TAG: usize = 8;

/// Stands in for the function that reads an option. It promises the same, but it
/// finds everything at a fixed place.
fn simple_option(bytes: &[u8], before: u16) -> Result<(CoapOption<'_>, &[u8]), Unreadable> {
    let (option, rest) = bytes
        .split_at_checked(OPTION)
        .ok_or(Unreadable::Truncated)?;
    let size = usize::from(option[0]);
    let number = u16::from_be_bytes([option[1], option[2]]);
    if size > SHORT && size != 8 {
        return Err(Unreadable::Reserved);
    }
    if number < before {
        return Err(Unreadable::Number);
    }
    let value = &option[3..3 + size];
    Ok((CoapOption { number, value }, rest))
}

/// Any message.
fn any_message() -> [u8; CONTENT] {
    let mut bytes = kani::any::<[u8; CONTENT]>();
    bytes[MARKER] = 0xff;
    kani::assume(Message::read(&bytes).is_ok());
    bytes
}

/// Any message with another one in it, or with something that is none. It looks
/// as if encryption changed nothing.
fn any_protected() -> [u8; PROTECTED] {
    let mut bytes = kani::any::<[u8; PROTECTED]>();
    bytes[MARKER] = 0xff;
    bytes[MARKER + 1 + MARKER] = 0xff;
    kani::assume(Message::read(&bytes).is_ok());
    bytes
}

fn any_part(bytes: &[u8]) -> &[u8] {
    let (from, to) = (kani::any(), kani::any());
    kani::assume(from <= to && to <= bytes.len());
    &bytes[from..to]
}

fn any_header<'a: 'a>(value: &'a [u8]) -> Result<Header<'a>, Refusal> {
    if kani::any() {
        return Err(Refusal::Malformed);
    }
    let header = Header {
        number: kani::any(),
        id_context: kani::any::<bool>().then(|| any_part(value)),
        kid: kani::any::<bool>().then(|| any_part(value)),
    };
    kani::assume(header.number.is_none_or(|number| number < NUMBERS));
    STATED.store(header.number.unwrap_or(0), Relaxed);
    Ok(header)
}

// The context

fn any_few<const N: usize>() -> Few<N> {
    let bytes: [u8; 2] = kani::any();
    Few::join(&[kani::slice::any_slice_of_array(&bytes)]).unwrap()
}

fn any_context(state: State) -> Context {
    let context = Context {
        aead: Aead::AesCcm16_64_128,
        sealing: kani::any(),
        opening: kani::any(),
        common_iv: Zeroizing::new(kani::any()),
        sender_id: any_few(),
        recipient_id: any_few(),
        id_context: kani::any::<bool>().then(any_few),
        state,
    };
    kani::assume(context.sender_id.as_slice() != context.recipient_id.as_slice());
    context
}

/// Which of the two nodes has this ID.
fn is_mine(context: &Context, id: &Few<MAX_ID_SIZE>) -> bool {
    let mine = id.as_slice() == context.sender_id.as_slice();
    let others = id.as_slice() == context.recipient_id.as_slice();
    assert!(mine || others, "there are only two nodes");
    mine
}

// Starting

fn any_derivation(_: Hash, _: &[u8], _: &[u8]) -> Derivation {
    kani::any()
}

fn any_info<'b>(
    _: Aead,
    _: Option<&[u8]>,
    _: &[u8],
    _: &str,
    _: usize,
    buffer: &'b mut [u8; STRUCTURE_SIZE],
) -> Result<&'b [u8], Refusal> {
    if kani::any() {
        Ok(buffer)
    } else {
        Err(Refusal::Failed)
    }
}

fn any_sealing_key(_: &Derivation, _: Aead, _: &[u8]) -> Result<SealingKey, WrongSize> {
    kani::any::<bool>().then(kani::any).ok_or(WrongSize)
}

fn any_opening_key(_: &Derivation, _: Aead, _: &[u8]) -> Result<OpeningKey, WrongSize> {
    kani::any::<bool>().then(kani::any).ok_or(WrongSize)
}

fn any_bytes(_: &Derivation, _: &[u8], output: &mut [u8]) -> Result<(), WrongSize> {
    output.copy_from_slice(&kani::any::<Nonce>());
    kani::any::<bool>().then_some(()).ok_or(WrongSize)
}

/// The last step of wiping: it changes nothing, but no compiler can know that.
fn no_barrier<T: ?Sized>(_: &T) {}

/// Starts with anything in the parameters.
fn any_start(world: &World) -> Option<Context> {
    let aead = Aead::AesCcm16_64_128;
    kani::assume(world.limits == aead.limits());
    let master_secret: [u8; 17] = kani::any();
    let ids: [[u8; MAX_ID_SIZE + 1]; 3] = kani::any();
    let [id_context, sender_id, recipient_id] = ids.each_ref().map(kani::slice::any_slice_of_array);
    let parameters = Parameters {
        aead,
        hash: Hash::Sha256,
        master_secret: kani::slice::any_slice_of_array(&master_secret),
        master_salt: &[],
        id_context: kani::any::<bool>().then_some(id_context),
        sender_id,
        recipient_id,
    };
    let context = Context::start(&parameters, world.storage).ok()?;
    assert!(sender_id != recipient_id, "both nodes have the same ID");
    assert!(context.sender_id.as_slice() == sender_id);
    assert!(context.recipient_id.as_slice() == recipient_id);
    Some(context)
}

#[kani::proof]
#[kani::stub(info, any_info)]
#[kani::stub(Derivation::new, any_derivation)]
#[kani::stub(Derivation::sealing_key, any_sealing_key)]
#[kani::stub(Derivation::opening_key, any_opening_key)]
#[kani::stub(Derivation::bytes, any_bytes)]
#[kani::stub(zeroize::optimization_barrier, no_barrier)]
#[kani::unwind(14)]
fn a_first_start() {
    let world = World::new();
    if let Some(context) = any_start(&world) {
        world.go_on(&context.state);
        kani::cover!(true, "there is a new context");
        core::mem::forget(context);
    }
}

#[kani::proof]
#[kani::stub(info, any_info)]
#[kani::stub(Derivation::new, any_derivation)]
#[kani::stub(Derivation::sealing_key, any_sealing_key)]
#[kani::stub(Derivation::opening_key, any_opening_key)]
#[kani::stub(Derivation::bytes, any_bytes)]
#[kani::stub(zeroize::optimization_barrier, no_barrier)]
#[kani::unwind(14)]
fn a_restart() {
    let (mut world, _) = World::any();
    if let Some(context) = any_start(&world) {
        world.restarted();
        world.go_on(&context.state);
        kani::cover!(world.done > 0, "after something was done");
        core::mem::forget(context);
    }
}

// What a stand-in was asked to do. Statics are the only way to get it out of there.

type Asking = (u64, u64, u64, u64);

/// The number that a header has stated.
static STATED: AtomicU64 = AtomicU64::new(0);

static TIMES: AtomicU64 = AtomicU64::new(0);
static LAST: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

fn note(asking: Asking) {
    TIMES.fetch_add(1, Relaxed);
    let [a, b, c, d] = &LAST;
    a.store(asking.0, Relaxed);
    b.store(asking.1, Relaxed);
    c.store(asking.2, Relaxed);
    d.store(asking.3, Relaxed);
}

fn noted() -> Asking {
    let [a, b, c, d] = &LAST;
    (
        a.load(Relaxed),
        b.load(Relaxed),
        c.load(Relaxed),
        d.load(Relaxed),
    )
}

/// A message has been protected or opened.
fn note_message(message: Sent) {
    let (echo, asking) = match message {
        Sent::Request { number, echo } => (echo, (0, number, 0)),
        Sent::Answer { to, number, echo } => match number {
            Some(number) => (echo, (1, number, to)),
            None => (echo, (2, 0, to)),
        },
    };
    let echo = match echo {
        Echo::Other => 0,
        Echo::Short(value) => value,
    };
    note((asking.0, asking.1, asking.2, echo));
}

/// The message that has been protected or opened, if there is one.
fn noted_message() -> Option<Sent> {
    let times = TIMES.load(Relaxed);
    assert!(times <= 1, "one call is for one message");
    let (kind, number, to, echo) = noted();
    let echo = match echo {
        0 => Echo::Other,
        value => Echo::Short(value),
    };
    let message = match kind {
        0 => Sent::Request { number, echo },
        _ => Sent::Answer {
            to,
            number: (kind == 1).then_some(number),
            echo,
        },
    };
    (times == 1).then_some(message)
}

// Sending

fn any_seal<'o>(
    context: &mut Context,
    envelope: Envelope<'_>,
    number: u64,
    asked: Asked,
    message: &Message<'_>,
    out: &'o mut [u8],
) -> Result<Message<'o>, Refusal> {
    assert_eq!(context.state.next(), Ok(number), "it is not the next one");
    assert_eq!(envelope.header.number, Some(number), "it is not stated");
    if kani::any() {
        let needed = kani::any();
        return Err(Refusal::NoSpace { needed });
    }
    context.state.use_next();
    let echo = Echo::read(message.option(option::ECHO));
    note_message(if is_mine(context, &asked.by) {
        assert_eq!(asked.number, number, "a request belongs to itself");
        Sent::Request { number, echo }
    } else {
        Sent::Answer {
            to: asked.number,
            number: Some(number),
            echo,
        }
    });
    if kani::any() {
        return Err(Refusal::Failed);
    }
    Ok(Message::read(out).unwrap())
}

/// What is true after each call that sends something.
fn has_sent(mut world: World, before: Numbers, context: Context, refusal: Option<Refusal>) {
    let sent = noted_message();
    if let Some(message) = sent {
        world.sent(message);
    }
    match refusal {
        None => assert!(sent.is_some(), "something goes out unprotected"),
        Some(Refusal::NoSpace { .. }) => assert!(sent.is_none(), "it cannot be repeated"),
        Some(_) => {}
    }
    let next = before.next + u64::from(sent.is_some());
    assert!(Numbers::of(&context.state) == Numbers { next, ..before });
    world.go_on(&context.state);
    core::mem::forget(context);
}

#[kani::proof]
#[kani::stub(nona_coap::read::take, simple_option)]
#[kani::stub(Context::seal, any_seal)]
#[kani::unwind(4)]
fn a_request_is_sent() {
    let (world, state) = World::any();
    let mut context = any_context(state);
    let before = Numbers::of(&context.state);
    let (request, outer) = (any_message(), any_message());
    let request = Message::read(&request).unwrap();
    let outer = Message::read(&outer).unwrap().options();
    let mut out = [0];
    let refusal = match context.protect_request(&request, outer, &mut out) {
        Ok((_, exchange)) => {
            let Some(Sent::Request { number, echo }) = noted_message() else {
                panic!("it is not a request");
            };
            assert!(exchange.number == number && exchange.is_open());
            assert!(
                before.failures < world.limits.failures,
                "nobody would hear the answer"
            );
            kani::cover!(echo != Echo::Other, "it brings a value back");
            None
        }
        Err(refusal) => Some(refusal),
    };
    has_sent(world, before, context, refusal);
}

/// The number of an authentic request that this node has got.
fn any_origin(world: &World) -> u64 {
    let number = kani::any();
    kani::assume(number < world.other.unused);
    number
}

#[kani::proof]
#[kani::stub(nona_coap::read::take, simple_option)]
#[kani::stub(Context::seal, any_seal)]
#[kani::unwind(4)]
fn an_answer_is_sent() {
    let (world, state) = World::any();
    let mut context = any_context(state);
    let before = Numbers::of(&context.state);
    let origin = Origin {
        number: any_origin(&world),
        follows: kani::any(),
    };
    let response = any_message();
    let response = Message::read(&response).unwrap();
    let mut out = [0];
    let refusal = context.protect_response(&origin, &response, &mut out).err();
    if refusal.is_none() {
        let Some(Sent::Answer { to, echo, .. }) = noted_message() else {
            panic!("it is not an answer");
        };
        assert_eq!(to, origin.number);
        assert!(echo == Echo::Other, "an application can prove a start");
        kani::cover!(true, "it is sent");
    }
    has_sent(world, before, context, refusal);
}

#[kani::proof]
#[kani::stub(Context::seal, any_seal)]
#[kani::unwind(4)]
fn a_challenge_is_sent() {
    let (world, state) = World::any();
    let mut context = any_context(state);
    let before = Numbers::of(&context.state);
    let unproven = Unproven {
        number: any_origin(&world),
    };
    let mut out = [0];
    let refusal = context.challenge(&unproven, &mut out).err();
    if refusal.is_none() {
        let Some(Sent::Answer { to, echo, .. }) = noted_message() else {
            panic!("it is not an answer");
        };
        assert_eq!(to, unproven.number);
        assert!(world.me.start == 0 || echo == Echo::Short(world.me.start));
        kani::cover!(world.me.start > 0, "it is sent after a restart");
    }
    has_sent(world, before, context, refusal);
}

// Receiving

fn any_open<'o>(
    context: &mut Context,
    id: Few<MAX_ID_SIZE>,
    number: u64,
    asked: Asked,
    sealed: &[u8],
    out: &'o mut [u8],
) -> Result<&'o mut [u8], Refusal> {
    assert_eq!(context.state.may_open(), Ok(()));
    let needed = sealed.len().checked_sub(TAG).unwrap();
    let content = out.get_mut(..needed).ok_or(Refusal::NoSpace { needed })?;
    if kani::any() {
        return Err(Refusal::Failed);
    }
    if kani::any() {
        context.state.failed();
        return Err(Refusal::NotAuthentic);
    }
    content.copy_from_slice(&sealed[..needed]);
    let message = Message::read(content);
    let echo = Echo::read(message.map_or(None, |message| message.option(option::ECHO)));
    let numbered = !is_mine(context, &id);
    assert!(numbered || number == asked.number, "it has another nonce");
    note_message(if is_mine(context, &asked.by) {
        Sent::Answer {
            to: asked.number,
            number: numbered.then_some(number),
            echo,
        }
    } else {
        assert!(number == asked.number, "a request belongs to itself");
        Sent::Request { number, echo }
    });
    Ok(content)
}

/// What is true after each call that receives something.
fn has_received(
    world: World,
    before: Numbers,
    context: Context,
    refusal: Option<Refusal>,
    out: [u8; CONTENT],
) {
    let now = Numbers::of(&context.state);
    let failures = before.failures + u32::from(refusal == Some(Refusal::NotAuthentic));
    let same = Numbers {
        lowest: now.lowest,
        fresh_from: now.fresh_from,
        echo: now.echo,
        failures,
        ..before
    };
    assert!(now == same, "something else has changed");
    assert!(now.lowest >= before.lowest && now.fresh_from <= before.fresh_from);
    if refusal.is_some() {
        let place: usize = kani::any();
        kani::assume(place < CONTENT);
        assert_eq!(out[place], 0, "something is given out that was refused");
    }
    world.go_on(&context.state);
    core::mem::forget(context);
}

#[kani::proof]
#[kani::stub(nona_coap::read::take, simple_option)]
#[kani::stub(Header::read, any_header)]
#[kani::stub(Context::open, any_open)]
#[kani::unwind(4)]
fn a_request_arrives() {
    let (mut world, state) = World::any();
    let mut context = any_context(state);
    let before = Numbers::of(&context.state);
    let received = any_protected();
    let received = Message::read(&received).unwrap();
    let mut out = [0; CONTENT];
    let result = context.verify_request(&received, &mut out);
    let opened = noted_message().map(|message| {
        world.opened(message);
        let Sent::Request { number, .. } = message else {
            panic!("it is not a request");
        };
        number
    });
    let now = Numbers::of(&context.state);
    let refusal = match result {
        Ok(Received::Accepted(_, origin)) => {
            assert_eq!(Some(origin.number), opened);
            assert!(before.next < before.stored, "the answer has no number");
            world.carried_out(origin.number);
            kani::cover!(world.me.start > 0, "it is carried out after a restart");
            None
        }
        Ok(Received::Unproven(unproven)) => {
            assert_eq!(Some(unproven.number), opened);
            assert!(unproven.number < before.fresh_from);
            assert!(before.next < before.stored, "the challenge has no number");
            kani::cover!(true, "it is unproven");
            None
        }
        Err(refusal) => {
            assert!(refusal == Refusal::BadContent || now.lowest == before.lowest);
            // A copy is refused as one, also if there are no numbers.
            let is_new = STATED.load(Relaxed) >= before.lowest;
            assert!(is_new || !matches!(refusal, Refusal::StoreFirst | Refusal::WornOut));
            kani::cover!(!is_new && refusal == Refusal::NotNew);
            assert!(now.fresh_from == before.fresh_from && now.echo == before.echo);
            Some(refusal)
        }
    };
    has_received(world, before, context, refusal, out);
}

fn latest(kind: u8, number: u64) -> Latest {
    match kind {
        0 => Latest::None,
        1 => Latest::Unnumbered,
        2 => Latest::Number(number),
        _ => Latest::Done,
    }
}

#[kani::proof]
#[kani::stub(nona_coap::read::take, simple_option)]
#[kani::stub(Header::read, any_header)]
#[kani::stub(Context::open, any_open)]
#[kani::unwind(4)]
fn an_answer_arrives() {
    let (world, state) = World::any();
    let mut context = any_context(state);
    let before = Numbers::of(&context.state);
    let (asked, kind, number) = kani::any();
    kani::assume(asked < world.me.unused);
    let mut exchange = Exchange {
        number: asked,
        follows: kani::any(),
        latest: latest(kind, number),
    };
    let (was_open, latest) = (exchange.is_open(), latest(kind, number));
    let received = any_protected();
    let received = Message::read(&received).unwrap();
    let mut out = [0; CONTENT];
    let refusal = context
        .verify_response(&mut exchange, &received, &mut out)
        .err();
    let opened = noted_message();
    if let Some(message) = opened {
        world.opened(message);
    }
    let now = Numbers::of(&context.state);
    assert_eq!(exchange.number, asked);
    if refusal.is_none() {
        assert!(was_open, "nobody has waited for it");
        assert!(matches!(opened, Some(Sent::Answer { to, .. }) if to == asked));
        // If another one may follow, it has to be newer.
        assert!(!exchange.is_open() || (exchange.follows && exchange.latest > latest));
        kani::cover!(now.fresh_from < before.fresh_from, "it proves the start");
    } else {
        assert!(
            exchange.latest == latest,
            "what is refused changes something"
        );
        assert!(now.fresh_from == before.fresh_from && now.echo == before.echo);
    }
    assert!(now.lowest == before.lowest, "a request has become too old");
    has_received(world, before, context, refusal, out);
}

// The parts

/// All that has been accepted for a request is older than a message with a higher number,
/// and than one without a number.
#[kani::proof]
#[kani::unwind(8)]
fn what_is_older() {
    let (number, follows, kind, last) = kani::any();
    let exchange = Exchange {
        number,
        follows,
        latest: latest(kind, last),
    };
    // An answer with an option that has up to six bytes.
    let mut bytes: [u8; 8] = kani::any();
    let size: usize = kani::any();
    kani::assume(size <= 6);
    (bytes[0], bytes[1]) = (0x44, 0x90 | size as u8);
    let message = Message::read(&bytes[..2 + size]).unwrap();
    let stated = Header::read(&bytes[2..2 + size])
        .ok()
        .and_then(|h| h.number);
    let is_older = exchange.is_older_than(&message);
    match stated {
        Some(stated) => {
            assert_eq!(is_older, kind < 2 || (kind == 2 && last < stated));
            kani::cover!(is_older && kind == 2);
            kani::cover!(!is_older && kind == 2);
        }
        None => assert!(is_older),
    }
}

/// This holds for every ID, every number and every Common IV.
#[kani::proof]
#[kani::unwind(14)]
fn a_nonce_of_its_own() {
    let common_iv = kani::any();
    let bytes: [[u8; MAX_ID_SIZE]; 2] = kani::any();
    let ids = bytes.each_ref().map(kani::slice::any_slice_of_array);
    let numbers: [u64; 2] = kani::any();
    kani::assume(numbers[0] < NUMBERS && numbers[1] < NUMBERS);
    let nonces = [0, 1].map(|i| *nonce(Aead::AesCcm16_64_128, &common_iv, ids[i], numbers[i]));
    let same = ids[0] == ids[1] && numbers[0] == numbers[1];
    assert_eq!(nonces[0] == nonces[1], same);
    kani::cover!(same);
    kani::cover!(ids[0].len() != ids[1].len());
}

/// The ID and the number of the request can be read from what is authenticated. So
/// it is never the same for two requests. This holds for every ID and every number.
#[kani::proof]
#[kani::stub(nona_cbor::Item::read, nona_cbor::any_item)]
#[kani::unwind(22)]
fn data_of_its_own() {
    /// Where the ID begins if everything in front of it has its size.
    const ID: usize = 17;
    let bytes: [u8; MAX_ID_SIZE] = kani::any();
    let id = kani::slice::any_slice_of_array(&bytes);
    let number = kani::any();
    kani::assume(number < NUMBERS);
    let by = Few::join(&[id]).unwrap();
    let mut buffer = [0; STRUCTURE_SIZE];
    let Ok(data) = associated_data(Aead::AesCcm16_64_128, Asked { by, number }, &mut buffer) else {
        return;
    };
    assert_eq!(usize::from(data[ID - 1]), 0x40 + id.len());
    let place: usize = kani::any();
    kani::assume(place < id.len());
    assert_eq!(data[ID + place], id[place]);
    let behind = &data[ID + id.len()..];
    let size = usize::from(behind[0] - 0x40);
    assert_eq!(number_in(&behind[1..=size]), number);
    kani::cover!(id.len() == MAX_ID_SIZE && size == MAX_NUMBER_SIZE);
}

/// The ID and the number as they are.
fn plain_nonce(_: Aead, _: &Nonce, id: &[u8], number: u64) -> Zeroizing<Nonce> {
    let mut nonce = [0; 13];
    nonce[0] = u8::try_from(id.len()).unwrap();
    nonce[1..=id.len()].copy_from_slice(id);
    nonce[8..].copy_from_slice(&number.to_be_bytes()[3..]);
    Zeroizing::new(nonce)
}

fn plain(id: &[u8], number: u64) -> Nonce {
    *plain_nonce(Aead::AesCcm16_64_128, &[0; 13], id, number)
}

fn plain_data(_: Aead, asked: Asked, buffer: &mut [u8; STRUCTURE_SIZE]) -> Result<&[u8], Refusal> {
    buffer[..13].copy_from_slice(&plain(asked.by.as_slice(), asked.number));
    Ok(&buffer[..13])
}

fn number_in(bytes: &[u8]) -> u64 {
    let step = |number, &byte| number << 8 | u64::from(byte);
    bytes.iter().fold(0, step)
}

/// What the cipher was asked for.
fn asking(nonce: &[u8], associated: &[u8]) -> Asking {
    let ((a, b), (c, d)) = (nonce.split_at(8), associated.split_at(8));
    (number_in(a), number_in(b), number_in(c), number_in(d))
}

fn any_sealing(
    _: &SealingKey,
    nonce: &[u8],
    associated: &[u8],
    plaintext: &[u8],
    sealed: &mut [u8],
) -> Result<(), WrongSize> {
    assert_eq!(sealed.len(), plaintext.len() + TAG);
    note(asking(nonce, associated));
    sealed[..plaintext.len()].copy_from_slice(plaintext);
    if kani::any() { Ok(()) } else { Err(WrongSize) }
}

fn any_opening(
    _: &OpeningKey,
    nonce: &[u8],
    associated: &[u8],
    sealed: &[u8],
    plaintext: &mut [u8],
) -> Result<(), OpenError> {
    assert_eq!(sealed.len(), plaintext.len() + TAG);
    note(asking(nonce, associated));
    match kani::any() {
        0 => Err(OpenError::NotAuthentic),
        1_u8 => Err(OpenError::WrongSize),
        _ => {
            plaintext.copy_from_slice(&sealed[..plaintext.len()]);
            Ok(())
        }
    }
}

/// The options do not matter here. They come before the payload.
fn any_options<'a: 'a>(_: &Envelope<'a>, _: &mut Writer<'_>) -> Result<(), Refusal> {
    if kani::any() {
        Ok(())
    } else {
        Err(Refusal::Failed)
    }
}

fn any_asked() -> Asked {
    let (by, number) = (any_few(), kani::any());
    kani::assume(number < NUMBERS);
    Asked { by, number }
}

#[kani::proof]
#[kani::stub(nonce, plain_nonce)]
#[kani::stub(associated_data, plain_data)]
#[kani::stub(Envelope::write_options, any_options)]
#[kani::stub(nona_crypto::SealingKey::seal, any_sealing)]
#[kani::unwind(14)]
fn sealing() {
    let (_, state) = World::any();
    let mut context = any_context(state);
    let before = Numbers::of(&context.state);
    kani::assume(context.state.next().is_ok());
    let number = before.next;
    let asked = any_asked();
    let envelope = Envelope {
        code: Code::POST,
        observe: None,
        header: Header::default(),
        outer: Options::default(),
    };
    let content = [kani::any()];
    let message = Message::read(&content).unwrap();
    let mut out = [0; 12];
    let out = kani::slice::any_slice_of_array_mut(&mut out);
    let result = context.seal(envelope, number, asked, &message, out);
    let times = TIMES.load(Relaxed);
    match result {
        Ok(protected) => {
            assert_eq!(times, 1);
            assert_eq!(protected.payload().len(), content.len() + TAG);
            assert_eq!(protected.payload()[0], content[0]);
            kani::cover!(true, "it is protected");
        }
        Err(refusal) => {
            let no_space = matches!(refusal, Refusal::NoSpace { .. });
            assert!(times == 0 || (times == 1 && !no_space));
            kani::cover!(no_space, "there is no room");
        }
    }
    if times == 1 {
        let nonce = plain(context.sender_id.as_slice(), number);
        let associated = plain(asked.by.as_slice(), asked.number);
        assert!(noted() == asking(&nonce, &associated));
    }
    // The number is used up if the cipher was asked, and only then.
    let next = before.next + times;
    assert!(Numbers::of(&context.state) == Numbers { next, ..before });
}

#[kani::proof]
#[kani::stub(nonce, plain_nonce)]
#[kani::stub(associated_data, plain_data)]
#[kani::stub(nona_crypto::OpeningKey::open, any_opening)]
#[kani::unwind(14)]
fn opening() {
    let (_, state) = World::any();
    let mut context = any_context(state);
    let before = Numbers::of(&context.state);
    kani::assume(context.state.may_open().is_ok());
    let (id, number, asked) = (any_few(), kani::any(), any_asked());
    kani::assume(number < NUMBERS);
    let (sealed, mut out): ([u8; 12], [u8; 4]) = kani::any();
    let sealed = kani::slice::any_slice_of_array(&sealed);
    kani::assume(sealed.len() >= TAG);
    let out = kani::slice::any_slice_of_array_mut(&mut out);
    let room = out.len();
    let refusal = match context.open(id, number, asked, sealed, out) {
        Ok(content) => {
            assert!(*content == sealed[..sealed.len() - TAG]);
            kani::cover!(content.len() == 3, "it is opened");
            None
        }
        Err(refusal) => Some(refusal),
    };
    let times = TIMES.load(Relaxed);
    if let Some(Refusal::NoSpace { needed }) = refusal {
        assert!(times == 0 && needed == sealed.len() - TAG && needed > room);
        kani::cover!(true, "there is no room");
    } else {
        let nonce = plain(id.as_slice(), number);
        let associated = plain(asked.by.as_slice(), asked.number);
        assert!(times == 1 && noted() == asking(&nonce, &associated));
    }
    let failures = before.failures + u32::from(refusal == Some(Refusal::NotAuthentic));
    assert!(Numbers::of(&context.state) == Numbers { failures, ..before });
}
