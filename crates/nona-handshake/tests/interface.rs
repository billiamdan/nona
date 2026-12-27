// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a program sees of the crate beyond the stories: what cannot be used, what debug output
//! shows, and the request for another handshake.

use nona_coap::{Code, Message, Writer, option};
use nona_edhoc::Refusal as Edhoc;
use nona_handshake::node::{Due, Node, Received, Settings};
use nona_handshake::{
    Addresses, Head, Key, Pair, Refusal, Session, WISH, asks_for_handshake, head,
};
use nona_peer::{Health, Moment};

const BAD: Refusal = Refusal::Handshake(Edhoc::BadParameter);
const NOW: Moment = Moment { now: 0, random: 0 };
const HEAD: u8 = 0x0a;
const NODE: u8 = 0x0b;
const STRANGER: u8 = 0x0c;

fn pair() -> Pair {
    Pair::new(b"\x61n", b"\x61h").unwrap()
}

fn key() -> Key {
    Key::new(b"\x07\x31", &[42; 32]).unwrap()
}

#[test]
fn a_key_has_16_to_64_bytes_and_a_short_name() {
    for (name, size, is_good) in [
        (0, 16, true),
        (8, 64, true),
        (9, 32, false),
        (2, 15, false),
        (2, 65, false),
        (2, 0, false),
    ] {
        let key = Key::new(&vec![7; name], &vec![42; size]);
        assert_eq!(key.is_some(), is_good, "{name} {size}");
        if let Some(key) = key {
            assert_eq!(
                (key.name(), key.secret()),
                (&[7; 8][..name], &[42; 64][..size])
            );
        }
    }
}

#[test]
fn what_cannot_be_used_is_refused_at_the_beginning() {
    assert_eq!(Pair::new(b"\x01", b"\x01").err(), Some(BAD));
    assert_eq!(Pair::new(b"\x01", b"\x01\x02").err(), Some(BAD));
    let mut head = Head::new(2);
    assert_eq!(
        head.add(7, pair(), None, key(), Addresses::default()),
        Ok(())
    );
    assert_eq!(
        head.add(7, pair(), None, key(), Addresses::default()),
        Err(BAD)
    );
    assert_eq!(
        head.add(8, pair(), None, key(), Addresses::given(1_u8)),
        Ok(())
    );
    head.remove(7);
    head.remove(9);
    assert_eq!(
        head.add(7, pair(), None, key(), Addresses::default()),
        Ok(())
    );
}

/// With one place, anybody could keep the only node out by asking all the time.
#[test]
fn a_head_has_two_places_at_least() {
    for places in 0..=2 {
        let mut head = Head::new(places);
        head.add(7, pair(), None, key(), Addresses::default())
            .unwrap();
        let mut node = Node::new(pair(), Addresses::given(HEAD), Settings::default());
        assert_eq!(node.poll(NOW, None), Due::Begin);
        node.begin(key(), b"\x0b", &mut [1; 44]).unwrap();
        let says = |head: &mut Head<u8>, from: u8, datagram: &[u8]| {
            let received = head.receive(0, from, datagram, &mut [from; 40]);
            let is_done = matches!(received, Ok(head::Received::Store(_)));
            match head.poll(0) {
                head::Due::Send(_, answer) => (is_done, answer.to_vec()),
                _ => (is_done, Vec::new()),
            }
        };
        let send = |node: &mut Node<u8>| match node.poll(NOW, None) {
            Due::Send(_, datagram) => datagram.to_vec(),
            _ => panic!("the node has something to send"),
        };
        let (_, answer) = says(&mut head, NODE, &send(&mut node));
        for number in 0..20 {
            let mut other = Node::new(pair(), Addresses::given(HEAD), Settings::default());
            assert_eq!(other.poll(NOW, None), Due::Begin);
            other.begin(key(), b"\x0c", &mut [number + 3; 44]).unwrap();
            says(&mut head, STRANGER, &send(&mut other));
        }
        assert!(node.receive(0, HEAD, &answer).is_ok());
        assert!(says(&mut head, NODE, &send(&mut node)).0, "{places}");
    }
}

/// As long as a Head doubts that a node has a session with it, it begins nothing new by itself. So
/// the program around this has to know that.
#[test]
fn a_head_says_whether_it_doubts() {
    let mut head = Head::new(2);
    head.add(7, pair(), None, key(), Addresses::given(NODE))
        .unwrap();
    let mut node = Node::new(pair(), Addresses::given(HEAD), Settings::default());
    assert_eq!(node.poll(NOW, None), Due::Begin);
    node.begin(key(), b"\x0b", &mut [1; 44]).unwrap();
    let mut ticket = None;
    for random in [2, 3] {
        let Due::Send(_, datagram) = node.poll(NOW, None) else {
            panic!("the node has something to send");
        };
        if let Ok(head::Received::Store(store)) = head.receive(0, NODE, datagram, &mut [random; 40])
        {
            ticket = Some(store.ticket);
            break;
        }
        while let head::Due::Send(_, datagram) = head.poll(0) {
            _ = node.receive(0, HEAD, datagram);
        }
    }
    let session = head.stored(0, 7, ticket.expect("a new key"), true);
    let session = session.expect("a session");
    let id = session.parameters().recipient_id.to_vec();
    // Nothing was accepted in this session yet.
    assert!(head.doubts(7) && !head.doubts(8));

    let health = |accepted, given_up, is_worn_out| Health {
        recipient_id: &id,
        accepted,
        given_up,
        is_half_worn: is_worn_out,
        is_worn_out,
        is_open: false,
        is_asking: false,
        is_promised: false,
        seen: Some(NODE),
        other: None,
    };
    head.look_at(1, 7, &health(1, 0, false));
    assert!(!head.doubts(7));
    head.look_at(2, 7, &health(1, 1, false));
    assert!(head.doubts(7));
    head.look_at(3, 7, &health(2, 1, false));
    assert!(!head.doubts(7));
    // Something protected comes from there, and belongs to no session.
    let stray = b"\x40\x02\x00\x01\x93\x09\x01\xaa\xff\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    assert!(head.receive(4, NODE, stray, &mut [4; 40]).is_err());
    assert!(head.doubts(7));
    head.look_at(5, 7, &health(3, 1, false));
    assert!(!head.doubts(7));
    // The key is used up, so whatever the node says does not help any more.
    head.look_at(6, 7, &health(4, 1, true));
    assert!(head.doubts(7));
    head.look_at(7, 7, &health(5, 1, true));
    assert!(head.doubts(7));
}

/// What is not set has a value that is good for most.
#[test]
fn a_node_does_what_the_specification_recommends() {
    let settings = Settings::default();
    assert_eq!(settings.longest_session, Some(24 * 60 * 60_000));
    assert_eq!(settings.longest_silence, Some(10 * 60_000));
}

/// 0 is no time, so it stands for never, as on the C side.
#[test]
fn a_time_of_0_is_none() {
    let settings = Settings {
        longest_session: Some(0),
        longest_silence: Some(0),
    };
    let mut node = Node::new(pair(), Addresses::given(HEAD), settings);
    let health = Health {
        recipient_id: b"\x0b",
        accepted: 1,
        given_up: 0,
        is_half_worn: false,
        is_worn_out: false,
        is_open: false,
        is_asking: true,
        is_promised: false,
        seen: Some(HEAD),
        other: None,
    };
    for now in [0, 1, u64::MAX] {
        assert_eq!(
            node.poll(Moment { now, random: 0 }, Some(&health)),
            Due::Idle
        );
    }
}

/// What a node has stored of its session is all that it needs to go on with it.
#[test]
fn a_session_comes_back_from_the_storage() {
    let (secret, salt) = ([7; 16], [8; 8]);
    let restore = |secret: &[u8], salt: &[u8], own_id: &[u8], other_id: &[u8]| {
        Session::restore([secret, salt], [own_id, other_id], HEAD)
    };
    let session = restore(&secret, &salt, b"\x0b", b"\x05\xdf").unwrap();
    let parameters = session.parameters();
    assert_eq!(parameters.master_secret, secret);
    assert_eq!(parameters.master_salt, salt);
    // Whoever gets a message finds there the ID that it has chosen itself.
    assert_eq!(parameters.sender_id, b"\x05\xdf");
    assert_eq!(parameters.recipient_id, b"\x0b");
    assert_eq!(session.address(), HEAD);
    assert!(nona_oscore::Context::start(&parameters, 0).is_ok());
    assert!(restore(&secret, &salt, b"1234567", b"7654321").is_some());
    for (secret, salt, own_id) in [
        (&secret[1..], &salt[..], &b"\x0b"[..]),
        (&secret, &salt[1..], b"\x0b"),
        (&[7; 17], &salt, b"\x0b"),
        (&secret, &salt, b"12345678"),
    ] {
        assert!(restore(secret, salt, own_id, b"\x05\xdf").is_none());
        assert!(own_id.len() < 8 || restore(secret, salt, b"\x0b", own_id).is_none());
    }
}

#[test]
fn a_wish_is_a_request_to_the_path_and_nothing_else() {
    assert!(asks_for_handshake(&Message::read(WISH).unwrap()));
    let path: [&[u8]; 3] = [b".well-known", b"edhoc", b"more"];
    let build = |code: Code, segments: usize, payload: &[u8]| {
        let mut buffer = [0; 64];
        let mut writer = Writer::new(&mut buffer, code);
        for segment in &path[..segments] {
            writer.option(option::URI_PATH, segment);
        }
        // The other node may add what can be skipped.
        writer.option(option::MAX_AGE, b"\x05").payload(payload);
        asks_for_handshake(&writer.finish().unwrap())
    };
    assert!(build(Code::POST, 2, b""));
    assert!(!build(Code::GET, 2, b""));
    assert!(!build(Code::POST, 1, b""));
    assert!(!build(Code::POST, 3, b""));
    assert!(!build(Code::POST, 2, b"\xf5"));
    // With an option that the node must understand and does not know, it has to refuse it.
    assert!(!asks_for_handshake(
        &Message::read(b"\x02\xbb.well-known\x05edhoc\x43now").unwrap()
    ));
}

#[test]
fn nothing_secret_is_printed() {
    let mut node = Node::new(pair(), Addresses::given("head"), Settings::default());
    let mut head = Head::new(2);
    head.add(7, pair(), None, key(), Addresses::given("node"))
        .unwrap();
    let mut shown = format!("{:?} {node:?} {head:?} {:?}", key(), pair());
    let mut secrets = vec![key().secret().to_vec()];
    assert_eq!(node.poll(NOW, None), Due::Begin);
    node.begin(key(), b"\x0b", &mut [1; 44]).unwrap();
    loop {
        shown += &format!("{node:?}");
        let Due::Send(_, datagram) = node.poll(NOW, None) else {
            panic!("the node has something to send");
        };
        let received = head.receive(0, "node", datagram, &mut [2; 40]).unwrap();
        shown += &format!("{received:?}");
        if let head::Received::Store(store) = received {
            let ticket = store.ticket;
            shown += &format!("{:?}", head.stored(0, 7, ticket, true));
        }
        shown += &format!("{head:?}");
        let head::Due::Send(_, datagram) = head.poll(0) else {
            panic!("the Head has an answer");
        };
        let received = node.receive(0, "head", datagram).unwrap();
        shown += &format!("{received:?}");
        if let Received::Finished(key, session) = received {
            let parameters = session.parameters();
            secrets.push(key.secret().to_vec());
            secrets.push(parameters.master_secret.to_vec());
            secrets.push(parameters.master_salt.to_vec());
            break;
        }
    }
    assert!(shown.contains("Key { name: [7, 49], .. }"));
    // A secret would show up as a list of numbers.
    for secret in secrets {
        let beginning = format!("{:?}", &secret[..4]);
        let beginning = beginning.trim_matches(['[', ']']);
        assert!(!shown.contains(beginning), "{beginning} in {shown}");
    }
}
