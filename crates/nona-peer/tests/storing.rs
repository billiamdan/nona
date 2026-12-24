// SPDX-License-Identifier: MIT OR Apache-2.0

//! A long conversation never runs out of numbers: with fewer than 20 left, a new one
//! is stored that is good for another hundred.

use nona_coap::{Code, Datagram, Message};
use nona_oscore::{Aead, Context, Hash, Parameters};
use nona_peer::{Due, Moment, Peer, Received, Tokens};

const NOW: Moment = Moment { now: 0, random: 0 };
const GET: &[u8] = b"\x01\xb4temp";
const CONTENT: &[u8] = b"\x45\xff\x18\xd7";

fn peer(sender_id: &[u8], recipient_id: &[u8], address: u8) -> Peer<u8> {
    let parameters = Parameters {
        aead: Aead::AesCcm16_64_128,
        hash: Hash::Sha256,
        master_secret: b"sixteen bytes!!!",
        master_salt: &[],
        id_context: None,
        sender_id,
        recipient_id,
    };
    let context = Context::start(&parameters, 0).expect("these are parameters");
    Peer::new(context, Some(address), 0, 1, Tokens::Known)
}

/// The next datagram. Numbers are stored at once, and `stored` becomes the last one.
fn sent(peer: &mut Peer<u8>, stored: &mut u64) -> Vec<u8> {
    loop {
        match peer.poll(NOW) {
            Due::Store(key, number) => {
                *stored = number;
                peer.stored(key, number);
            }
            Due::Send(_, datagram) => return datagram.to_vec(),
            due => panic!("{due:?} instead of something to send"),
        }
    }
}

#[test]
fn a_long_conversation() {
    let (request, answer) = (Message::read(GET), Message::read(CONTENT));
    let (request, answer) = (request.expect("a request"), answer.expect("an answer"));
    let (mut head, mut node) = (peer(&[2], &[1], 1), peer(&[1], &[2], 2));
    let (mut stored, mut nodes) = (0, 0);
    for peer in [&mut head, &mut node] {
        let Due::Store(key, 100) = peer.poll(NOW) else {
            panic!("the first number is stored before anything else");
        };
        peer.stored(key, 100);
        assert_eq!(peer.poll(NOW), Due::Idle);
    }

    let mut expected = 100;
    for used in 1..=1_000 {
        head.ask(&request).expect("there is a number for it");
        let datagram = sent(&mut head, &mut stored);
        let mut out = [0; Datagram::MAX_SIZE];
        let received = node.receive(NOW, 2, &datagram, &mut out);
        let Ok(Received::Request(ticket, _)) = received else {
            panic!("{received:?} instead of a request");
        };
        node.answer(ticket, 0, &answer).expect("the same for it");
        let datagram = sent(&mut node, &mut nodes);
        let received = head.receive(NOW, 1, &datagram, &mut out);
        assert!(matches!(received, Ok(Received::Answer(a)) if a.code() == Code::CONTENT));

        if expected - used < 20 {
            expected = used + 100;
            assert_eq!((stored, nodes), (expected, expected));
        }
    }
    assert_eq!((stored, nodes), (expected, expected));
}
