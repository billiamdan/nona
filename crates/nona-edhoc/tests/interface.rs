// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a program sees of the crate beyond the test vectors: small buffers, wrong
//! parameters, limits, and what debug output shows.

use nona_edhoc::{Credentials, Finished, Got1, Refusal, Sent1, Sent2, Sent3, SharedKey, Suite};

const SUITE: Suite = Suite::Suite2;
const SHARED: SharedKey<'static> = SharedKey {
    name: b"\x07\x31",
    secret: &[42; 32],
};

fn credentials() -> Credentials<'static> {
    Credentials::new(b"\xa1\x02\x61n", b"\xa1\x02\x61h").unwrap()
}

/// Calls `make` with every buffer that is too small, and then with one that is just large
/// enough. Nothing that was refused may have an effect.
fn in_every_buffer<T>(
    mut make: impl FnMut(&mut [u8]) -> Result<(T, Vec<u8>), Refusal>,
) -> (T, Vec<u8>) {
    let Err(Refusal::NoSpace { needed }) = make(&mut []) else {
        panic!("a message needs some space");
    };
    for size in 1..needed {
        let refusal = make(&mut vec![0; size]).err();
        assert_eq!(refusal, Some(Refusal::NoSpace { needed }), "{size} bytes");
    }
    let (done, message) = make(&mut vec![0; needed]).unwrap();
    assert_eq!(message.len(), needed);
    (done, message)
}

fn owned<T>((node, message): (T, &[u8])) -> (T, Vec<u8>) {
    (node, message.to_vec())
}

/// Both nodes up to message 3, which has arrived but has not been accepted.
fn up_to_message_3() -> (Sent3, Sent2, Vec<u8>) {
    let (mut node, message) =
        in_every_buffer(|out| Sent1::new(SUITE, b"\x0a", &[1; 32], out).map(owned));
    let (head, message) = in_every_buffer(|out| {
        let head = Got1::new(SUITE, &message)?;
        head.answer(b"\x0b\x0c", &[2; 32], out).map(owned)
    });
    let (node, message) = in_every_buffer(|out| {
        let node = node.receive(&message)?;
        node.answer(&SHARED, &credentials(), out).map(owned)
    });
    (node, head, message)
}

fn finished() -> (Finished, Finished) {
    let (mut node, mut head, message) = up_to_message_3();
    let message = head.read(&message).unwrap();
    let (head, message) = in_every_buffer(|out| {
        let head = head.accept(&message, &SHARED, &credentials())?;
        head.answer(out).map(owned)
    });
    (node.receive(&message).unwrap(), head)
}

#[test]
fn a_buffer_that_is_too_small_changes_nothing() {
    let (node, head) = finished();
    let [mut one, mut other] = [[0; 100]; 2];
    node.export(0, b"context", &mut one).unwrap();
    head.export(0, b"context", &mut other).unwrap();
    assert_eq!(one, other);
    assert_ne!(one, [0; 100]);
}

/// The key and the nonce of message 3 come from message 2 and the shared key. With other
/// credentials there would be a second message under the same two.
#[test]
fn a_handshake_has_one_message_3() {
    let [mut first, mut second, mut third, mut out] = [[0; Suite::MAX_MESSAGE_SIZE]; 4];
    let (mut node, message_1) = Sent1::new(SUITE, b"\x0a", &[1; 32], &mut first).unwrap();
    let answer = |random, out| {
        let head = Got1::new(SUITE, message_1).unwrap();
        head.answer(b"\x0b\x0c", random, out).unwrap()
    };
    let (mut head, right) = answer(&[2; 32], &mut second);
    let (_, of_a_stranger) = answer(&[3; 32], &mut third);

    // As long as there is none, the node can try everything again.
    let others = Credentials::new(b"\x01", b"\x02").unwrap();
    let weak = SharedKey {
        secret: &[42; 15],
        ..SHARED
    };
    for message in [of_a_stranger, right] {
        let got = node.receive(message).unwrap();
        let refusal = got.answer(&weak, &others, &mut out).err();
        assert_eq!(refusal, Some(Refusal::BadParameter));
        let got = node.receive(message).unwrap();
        let refusal = got.answer(&SHARED, &others, &mut out[..12]).err();
        assert_eq!(refusal, Some(Refusal::NoSpace { needed: 13 }));
    }
    let got = node.receive(right).unwrap();
    let (_, message) = got.answer(&SHARED, &credentials(), &mut out).unwrap();
    let message = head.read(message).unwrap();
    assert!(head.accept(&message, &SHARED, &credentials()).is_ok());

    for message in [right, of_a_stranger, b""] {
        assert_eq!(node.receive(message).err(), Some(Refusal::Failed));
    }
}

/// If the answer could not go out, message 3 can be accepted once more. The next answer is
/// the same, so its key still protects one message.
#[test]
fn message_4_is_the_same_every_time() {
    let (mut node, mut head, message) = up_to_message_3();
    let message = head.read(&message).unwrap();
    let mut answer = || {
        let got = head.accept(&message, &SHARED, &credentials()).unwrap();
        got.answer(&mut [0; 9]).map(owned).unwrap()
    };
    let [(_, one), (_, other)] = [answer(), answer()];
    assert_eq!(one, other);
    assert!(node.receive(&one).is_ok());
}

#[test]
fn forged_messages_wear_out_a_handshake_and_not_the_shared_key() {
    let (mut node, mut head, message_3) = up_to_message_3();
    let mut forged = message_3.clone();
    *forged.last_mut().unwrap() ^= 1;
    let (good, bad) = (head.read(&message_3).unwrap(), head.read(&forged).unwrap());
    let other_key = SharedKey {
        name: b"another",
        ..SHARED
    };
    for _ in 0..1 << 14 {
        let refusal = head.accept(&bad, &SHARED, &credentials()).err();
        assert_eq!(refusal, Some(Refusal::NotAuthentic));
        assert_eq!(
            node.receive(&[0x48, 1, 2, 3, 4, 5, 6, 7, 8]).err(),
            Some(Refusal::NotAuthentic)
        );
    }
    // Now not even the right message is accepted. What needs no key is still checked first.
    let refusal = head.accept(&good, &SHARED, &credentials()).err();
    assert_eq!(refusal, Some(Refusal::WornOut));
    let refusal = head.accept(&good, &other_key, &credentials()).err();
    assert_eq!(refusal, Some(Refusal::UnknownKey));
    let refusal = node.receive(&[0x48, 1, 2, 3, 4, 5, 6, 7, 8]).err();
    assert_eq!(refusal, Some(Refusal::WornOut));
    assert_eq!(node.receive(b"\x01").err(), Some(Refusal::Malformed));
    // The next handshake with the same shared key is not affected.
    finished();
}

#[test]
fn random_bytes_have_to_make_a_key() {
    let mut out = [0; Suite::MAX_MESSAGE_SIZE];
    let (_, message) = Sent1::new(SUITE, b"\x0a", &[1; 32], &mut out).unwrap();
    let answer = |random| {
        let head = Got1::new(SUITE, message).unwrap();
        head.answer(b"\x0b", random, &mut [0; 160]).err()
    };
    // Too few, too many, zero, and a number above the order of the curve.
    for random in [&[1; 31][..], &[1; 33], &[], &[0; 32], &[0xff; 32]] {
        let mut out = [0; Suite::MAX_MESSAGE_SIZE];
        let refusal = Sent1::new(SUITE, b"\x0a", random, &mut out).err();
        assert_eq!(refusal, Some(Refusal::Failed), "{random:?}");
        assert_eq!(answer(random), Some(Refusal::Failed), "{random:?}");
    }
    assert_eq!(answer(&[1; 32]), None);
}

#[test]
fn credentials_and_keys_have_to_be_usable() {
    let largest = [&b"\x58\x7e"[..], &[7; 126]].concat();
    let too_large = [&b"\x58\x7f"[..], &[7; 127]].concat();
    assert!(Credentials::new(&largest, b"\x01").is_ok());
    for (one, other) in [
        (&largest[..], &largest[..]), // the same
        (&too_large, b"\x01"),        // too long
        (b"\x01", b""),               // no item
        (b"\x01\x02", b"\x03"),       // two
        (b"\x18\x01", b"\x03"),       // not in the strict form
    ] {
        for (one, other) in [(one, other), (other, one)] {
            let refusal = Credentials::new(one, other).err();
            assert_eq!(
                refusal,
                Some(Refusal::BadParameter),
                "{one:02x?} {other:02x?}"
            );
        }
    }

    let (_, mut head, message) = up_to_message_3();
    let message = head.read(&message).unwrap();
    for (name, secret) in [(2, 15), (116, 16)] {
        let shared = SharedKey {
            name: &vec![7; name],
            secret: &vec![42; secret],
        };
        let refusal = head.accept(&message, &shared, &credentials()).err();
        assert_eq!(refusal, Some(Refusal::BadParameter));
    }
    assert!(head.accept(&message, &SHARED, &credentials()).is_ok());
}

#[test]
fn the_longest_name_and_the_longest_credentials_fit() {
    let shared = SharedKey {
        name: &[7; 115],
        secret: &[42; 16],
    };
    let one = [&b"\x58\x7e"[..], &[7; 126]].concat();
    let other = [&b"\x58\x7e"[..], &[8; 126]].concat();
    let credentials = Credentials::new(&one, &other).unwrap();
    let [mut first, mut second, mut third] = [[0; Suite::MAX_MESSAGE_SIZE]; 3];
    let (mut node, message) = Sent1::new(SUITE, &[1; 7], &[1; 32], &mut first).unwrap();
    let head = Got1::new(SUITE, message).unwrap();
    let (mut head, message) = head.answer(&[2; 7], &[2; 32], &mut second).unwrap();
    let node = node.receive(message).unwrap();
    let (mut node, message) = node.answer(&shared, &credentials, &mut third).unwrap();
    assert_eq!(message.len(), 128);
    let message = head.read(message).unwrap();
    let head = head.accept(&message, &shared, &credentials).unwrap();
    let (head, message) = head.answer(&mut first).unwrap();
    let node = node.receive(message).unwrap();
    assert_eq!((node.own_id(), node.other_id()), (&[1; 7][..], &[2; 7][..]));
    assert_eq!((head.own_id(), head.other_id()), (&[2; 7][..], &[1; 7][..]));
}

#[test]
fn a_context_or_an_output_can_be_too_long() {
    let (node, _) = finished();
    let mut output = [9; 32];
    let refusal = node.export(0, &[0; 33], &mut output).err();
    assert_eq!(refusal, Some(Refusal::BadParameter));
    assert_eq!(output, [9; 32]);
    node.export(0, &[0; 32], &mut output).unwrap();
    // HKDF ends after 255 digests.
    node.export(0, b"", &mut vec![0; 255 * 32]).unwrap();
    let refusal = node.export(0, b"", &mut vec![0; 255 * 32 + 1]).err();
    assert_eq!(refusal, Some(Refusal::BadParameter));
}

#[test]
fn nothing_secret_is_printed() {
    let mut out = [0; Suite::MAX_MESSAGE_SIZE];
    let (mut begun, message) = Sent1::new(SUITE, b"\x0a", &[1; 32], &mut out).unwrap();
    let asked = Got1::new(SUITE, message).unwrap();
    let before = [
        format!("{SHARED:?}"),
        format!("{begun:?}"),
        format!("{asked:?}"),
    ];
    let mut out = [0; Suite::MAX_MESSAGE_SIZE];
    let (_, message) = asked.answer(b"\x0b\x0c", &[2; 32], &mut out).unwrap();
    let answered = begun.receive(message).unwrap();
    let (sent, mut head, message) = up_to_message_3();
    let read = head.read(&message).unwrap();
    let got = head.accept(&read, &SHARED, &credentials()).unwrap();
    let after = [
        format!("{answered:?}"),
        format!("{head:?}"),
        format!("{read:?}"),
        format!("{sent:?}"),
        format!("{got:?}"),
        format!("{:?}", finished().0),
    ];
    let shown = [&before[..], &after].concat();
    let ids = "own_id: [10], other_id: [11, 12]";
    let of_head = "own_id: [11, 12], other_id: [10]";
    assert_eq!(
        shown,
        [
            "SharedKey { name: [7, 49], .. }".into(),
            "Sent1 { suite: Suite2, own_id: [10], .. }".into(),
            "Got1 { suite: Suite2, other_id: [10], .. }".into(),
            format!("Got2 {{ suite: Suite2, {ids}, .. }}"),
            format!("Sent2 {{ suite: Suite2, {of_head}, failures: 0, .. }}"),
            "Message3 { name: [7, 49], .. }".into(),
            format!("Sent3 {{ suite: Suite2, {ids}, failures: 0, .. }}"),
            format!("Got3 {{ suite: Suite2, {of_head}, .. }}"),
            format!("Finished {{ {ids}, .. }}"),
        ]
    );
}
