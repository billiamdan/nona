// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a caller sees beyond the test vectors: sizes, limits, and what is left
//! behind.

use nona_coap::{Code, Message, Options, Writer};
use nona_oscore::{Aead, Context, Exchange, Hash, Parameters, Received, Refusal};

const SECRET: &[u8] = b"sixteen bytes!!!";

fn parameters<'a>(sender_id: &'a [u8], recipient_id: &'a [u8]) -> Parameters<'a> {
    Parameters {
        aead: Aead::AesCcm16_64_128,
        hash: Hash::Sha256,
        master_secret: SECRET,
        master_salt: b"a salt",
        id_context: None,
        sender_id,
        recipient_id,
    }
}

/// A node that has just started and has stored the number after next.
fn node(sender_id: &[u8], recipient_id: &[u8], stored: u64) -> Context {
    let mut node = Context::start(&parameters(sender_id, recipient_id), stored).unwrap();
    let number = node.reserve(10).unwrap();
    node.stored(number);
    node
}

fn read(encoded: &[u8]) -> Message<'_> {
    Message::read(encoded).unwrap()
}

fn ask(from: &mut Context, request: &[u8]) -> (Vec<u8>, Exchange) {
    let mut out = [0; 5000];
    let (message, exchange) = from
        .protect_request(&read(request), Options::default(), &mut out)
        .unwrap();
    (message.encoded().to_vec(), exchange)
}

/// Runs `call` with buffers of every size. It must fail until the size that it
/// names itself, and then give the same result as if it had never failed.
fn grow(
    mut call: impl FnMut(&mut [u8]) -> Result<Vec<u8>, Refusal>,
    expected_size: usize,
) -> Vec<u8> {
    for size in 0..expected_size {
        assert_eq!(
            call(&mut vec![0; size]),
            Err(Refusal::NoSpace {
                needed: expected_size
            })
        );
    }
    call(&mut vec![0; expected_size]).unwrap()
}

#[test]
fn a_buffer_that_is_too_small_changes_nothing() {
    let (mut a, mut b) = (node(b"\x01", b"\x02", 0), node(b"\x02", b"\x01", 5));
    let follow = b"\x01\x60\x51x";

    // The option in front takes 1 + 4 bytes, the one of OSCORE 1 + 3, and there
    // are the code, the marker, the content and the tag.
    let mut exchange = None;
    let request = grow(
        |out| {
            let outer = Options::read(b"\x34host").unwrap();
            let (message, new) = a.protect_request(&read(follow), outer, out)?;
            exchange = Some(new);
            Ok(message.encoded().to_vec())
        },
        1 + 5 + 1 + 4 + 1 + 4 + 8,
    );
    assert_eq!(
        request[1..],
        [b"\x34host\x30\x33\x09\x00\x01\xff", &request[12..]].concat()
    );

    let mut out = [0; 10];
    for size in 0..4 {
        let refused = b.verify_request(&read(&request), &mut out[..size]);
        assert_eq!(refused.unwrap_err(), Refusal::NoSpace { needed: 4 });
    }
    let Received::Unproven(unproven) = b.verify_request(&read(&request), &mut out[..4]).unwrap()
    else {
        panic!("b has been restarted");
    };
    let challenge = grow(
        |out| Ok(b.challenge(&unproven, out)?.encoded().to_vec()),
        1 + 3 + 1 + 4 + 8,
    );
    let mut exchange = exchange.unwrap();
    let content = grow(
        |out| {
            let message = a.verify_response(&mut exchange, &read(&challenge), out)?;
            Ok(message.encoded().to_vec())
        },
        4,
    );
    assert_eq!(content, b"\x81\xd1\xef\x05");
    assert!(!exchange.is_open());

    let (request, _) = ask(&mut a, b"\x01\x60\x51x\xd1\xe4\x05");
    let Received::Accepted(message, origin) = b.verify_request(&read(&request), &mut out).unwrap()
    else {
        panic!("it answers the challenge");
    };
    assert_eq!(message.code(), Code::GET);
    let notification = grow(
        |out| {
            let message = b.protect_response(&origin, &read(b"\x45\x60\xffhot"), out)?;
            Ok(message.encoded().to_vec())
        },
        1 + 2 + 3 + 1 + 6 + 8,
    );
    // Its number is 6: 5 was the challenge, and no failure took one.
    assert_eq!(notification[..6], *b"\x45\x61\x06\x32\x01\x06");
}

#[test]
fn the_largest_message() {
    let (mut a, mut b) = (node(b"\x01", b"\x02", 0), node(b"\x02", b"\x01", 0));
    let build = |size: usize| {
        let mut buffer = vec![0; size];
        let mut writer = Writer::new(&mut buffer, Code::PUT);
        writer.payload(&vec![7; size - 2]);
        writer.finish().unwrap().encoded().to_vec()
    };
    let mut largest = build(4096 - 8);
    let (protected, mut exchange) = ask(&mut a, &largest);
    let mut out = [0; 4088];
    let origin = match b.verify_request(&read(&protected), &mut out).unwrap() {
        Received::Accepted(message, origin) => {
            assert_eq!(message.encoded(), largest);
            origin
        }
        Received::Unproven(_) => panic!("b is new"),
    };
    largest[0] = 0x45;
    let mut answer = [0; 5000];
    let answer = b.protect_response(&origin, &read(&largest), &mut answer);
    let content = a.verify_response(&mut exchange, &answer.unwrap(), &mut out);
    assert_eq!(content.unwrap().encoded(), largest);
    let mut out = [0; 5000];
    let too_long = build(4089);
    let refused = a.protect_request(&read(&too_long), Options::default(), &mut out);
    assert_eq!(refused.unwrap_err(), Refusal::TooLong);
}

#[test]
fn forged_messages_wear_out_a_key_until_the_next_start() {
    let (mut a, mut b) = (node(b"\x01", b"\x02", 0), node(b"\x02", b"\x01", 0));
    let (old, mut exchange) = ask(&mut a, b"\x01");
    let (good, _) = ask(&mut a, b"\x01");
    let mut forged = good.clone();
    *forged.last_mut().unwrap() ^= 1;
    let mut out = [0; 100];
    let Received::Accepted(_, origin) = b.verify_request(&read(&old), &mut out).unwrap() else {
        panic!("b is new");
    };
    for count in 0..1 << 14 {
        assert_eq!(b.is_half_worn(), count >= 1 << 13);
        assert!(!b.is_worn_out());
        let refused = b.verify_request(&read(&forged), &mut out);
        assert_eq!(refused.unwrap_err(), Refusal::NotAuthentic);
    }
    assert!(b.is_half_worn() && b.is_worn_out());
    // Now not even a good one is opened, or an answer. What has been here before is still
    // known by its number.
    for (request, refusal) in [(&good, Refusal::WornOut), (&old, Refusal::NotNew)] {
        let refused = b.verify_request(&read(request), &mut out);
        assert_eq!(refused.unwrap_err(), refusal);
    }
    let refused = b.verify_response(&mut exchange, &read(b"\x44\x90\xffnine bytes"), &mut out);
    assert_eq!(refused.unwrap_err(), Refusal::WornOut);
    // Nothing is asked either, because nobody would hear the answer.
    let refused = b.protect_request(&read(b"\x01"), Options::default(), &mut out);
    assert_eq!(refused.unwrap_err(), Refusal::WornOut);
    // It can still answer and notify: the limit is about the key of the other node.
    let left = b.left();
    b.protect_response(&origin, &read(b"\x45"), &mut out)
        .unwrap();
    assert_eq!(b.left(), left - 1);

    let mut b = node(b"\x02", b"\x01", 10);
    let received = b.verify_request(&read(&good), &mut out).unwrap();
    assert!(matches!(received, Received::Unproven(_)));
}

/// The other limit: a key protects 2^20 messages, and after half of them it is time for another.
#[test]
fn a_key_without_numbers() {
    const ALL: u64 = 1 << 20;
    for limit in [ALL / 2, ALL] {
        let mut a = Context::start(&parameters(b"\x01", b"\x02"), limit - 1).unwrap();
        a.stored(ALL);
        assert!(a.is_half_worn() == (limit == ALL) && !a.is_worn_out());
        ask(&mut a, b"\x01");
        assert!(a.is_half_worn() && a.is_worn_out() == (limit == ALL));
    }
}

/// A caller that saved an exchange through a restart must not bring back what
/// the restart is there to forget.
#[test]
fn an_exchange_from_an_earlier_start_proves_nothing() {
    let (mut a, mut b) = (node(b"\x01", b"\x02", 0), node(b"\x02", b"\x01", 0));
    let mut out = [0; 100];

    // b asks, a answers, and then a sends a command, which b accepts.
    let (question, mut exchange) = ask(&mut b, b"\x01");
    let Received::Accepted(_, origin) = a.verify_request(&read(&question), &mut out).unwrap()
    else {
        panic!("a is new");
    };
    let mut answer = [0; 100];
    let answer = a
        .protect_response(&origin, &read(b"\x45"), &mut answer)
        .unwrap();
    let (command, _) = ask(&mut a, b"\x02");
    let received = b.verify_request(&read(&command), &mut out).unwrap();
    assert!(matches!(received, Received::Accepted(..)));

    // b is restarted. The answer comes late, and then the command once more.
    let mut b = node(b"\x02", b"\x01", 10);
    b.verify_response(&mut exchange, &answer, &mut out).unwrap();
    let received = b.verify_request(&read(&command), &mut out).unwrap();
    assert!(matches!(received, Received::Unproven(_)));
}

/// Every start has to cost numbers. Otherwise whoever can cut the power could
/// try out forged answers without end.
#[test]
fn nothing_is_opened_before_a_number_is_stored() {
    let (mut a, mut b) = (node(b"\x01", b"\x02", 0), node(b"\x02", b"\x01", 0));
    let mut out = [0; 100];
    let (question, mut exchange) = ask(&mut b, b"\x01");
    let Received::Accepted(_, origin) = a.verify_request(&read(&question), &mut out).unwrap()
    else {
        panic!("a is new");
    };
    let mut answer = [0; 100];
    let answer = a
        .protect_response(&origin, &read(b"\x45"), &mut answer)
        .unwrap()
        .encoded()
        .to_vec();
    let mut forged = answer.clone();
    *forged.last_mut().unwrap() ^= 1;

    // b is restarted, but its caller has saved the exchange.
    let mut b = Context::start(&parameters(b"\x02", b"\x01"), 10).unwrap();
    let mut check = |b: &mut Context, message: &[u8]| {
        b.verify_response(&mut exchange, &read(message), &mut out)
            .map(|message| message.code())
    };
    assert_eq!(check(&mut b, &forged), Err(Refusal::StoreFirst));
    assert_eq!(check(&mut b, &answer), Err(Refusal::StoreFirst));
    let number = b.reserve(1).unwrap();
    assert_eq!(check(&mut b, &answer), Err(Refusal::StoreFirst));
    b.stored(number);
    assert_eq!(check(&mut b, &forged), Err(Refusal::NotAuthentic));
    assert_eq!(check(&mut b, &answer), Ok(Code::CONTENT));
}

#[test]
fn a_context_needs_proper_parameters() {
    let good = parameters(b"\x01", b"\x02");
    let start = |parameters| Context::start(&parameters, 0).map(|_| ());
    let bad = Err(Refusal::BadParameter);
    let long = [0; 33];
    let short = &SECRET[..15];
    assert_eq!(start(good), Ok(()));
    assert_eq!(
        start(Parameters {
            master_secret: short,
            ..good
        }),
        bad
    );
    assert_eq!(
        start(Parameters {
            sender_id: b"\x02",
            ..good
        }),
        bad
    );
    assert_eq!(
        start(Parameters {
            sender_id: b"",
            recipient_id: b"",
            ..good
        }),
        bad
    );
    assert_eq!(
        start(Parameters {
            sender_id: &long[..8],
            ..good
        }),
        bad
    );
    assert_eq!(
        start(Parameters {
            recipient_id: &long[..8],
            ..good
        }),
        bad
    );
    assert_eq!(
        start(Parameters {
            sender_id: &long[..7],
            recipient_id: b"",
            ..good
        }),
        Ok(())
    );
    assert_eq!(
        start(Parameters {
            id_context: Some(&long),
            ..good
        }),
        bad
    );
    assert_eq!(
        start(Parameters {
            id_context: Some(&long[..32]),
            ..good
        }),
        Ok(())
    );
    assert_eq!(Context::start(&good, 1 << 20).map(|_| ()), Ok(()));
    assert_eq!(Context::start(&good, (1 << 20) + 1).map(|_| ()), bad);
}

#[test]
fn nothing_secret_is_printed() {
    let mut a = node(b"\x01", b"\x02", 0);
    let shown = format!("{:?} {a:?}", parameters(b"\x01", b"\x02"));
    let (_, exchange) = ask(&mut a, b"\x01");
    assert_eq!(
        format!("{shown} {exchange:?}"),
        "Parameters { aead: AesCcm16_64_128, hash: Sha256, id_context: None, \
         sender_id: [1], recipient_id: [2], .. } \
         Context { aead: AesCcm16_64_128, sender_id: [1], recipient_id: [2], \
         state: State { limits: Limits { messages: 1048576, failures: 16384, size: 4096 }, \
         start: 0, stored: 10, reserved: 10, next: 0, lowest: 0, fresh_from: Some(0), echo: [], \
         failures: 0 }, .. } \
         Exchange { number: 0, follows: false, latest: None }"
    );
}

#[test]
fn a_refusal_explains_itself() {
    assert_eq!(
        Refusal::StoreFirst.to_string(),
        "refused by OSCORE: store-first"
    );
}
