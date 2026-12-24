// SPDX-License-Identifier: MIT OR Apache-2.0

//! Messages with their transport header: the test vectors, what must hold for any
//! datagram, and the comparison with the C side.

use std::collections::HashMap;

use nona_coap::{Code, Datagram, Kind, Message, Token, Unreadable, WriteError};
use nona_testkit::{Random, compare_with_c, hex, setting, unhex, vector_lines};

const VECTORS: &str = include_str!("../../../spec/vectors/02-datagrams.txt");
const KINDS: [(Kind, &str); 4] = [
    (Kind::Confirmable, "con"),
    (Kind::NotConfirmable, "non"),
    (Kind::Acknowledgement, "ack"),
    (Kind::Reset, "rst"),
];

/// What a datagram holds, in the notation of `spec/vectors/README.md`. Every
/// readable one is also written again from what it holds, which must give the same
/// bytes.
fn describe(encoded: &[u8]) -> Result<String, Unreadable> {
    let datagram = Datagram::read(encoded)?;
    let (_, kind) = KINDS
        .iter()
        .find(|(kind, _)| *kind == datagram.kind)
        .unwrap();
    let mut text = format!(
        "is {kind} {:04x} {} {}",
        datagram.id,
        hex(datagram.token.as_slice()),
        datagram.code
    );
    for option in datagram.options() {
        text += &format!(" {}:{}", option.number, hex(option.value));
    }
    if !datagram.payload().is_empty() {
        text += &format!(" payload {}", hex(datagram.payload()));
    }

    // One byte more is out of bounds, and one byte less is not enough.
    let mut buffer = vec![0; encoded.len() - 3 - datagram.token.as_slice().len()];
    let message = datagram.message(&mut buffer).unwrap();
    assert_eq!(message.code(), datagram.code);
    assert!(message.options().eq(datagram.options()));
    assert_eq!(message.payload(), datagram.payload());
    let write = |buffer: &mut [u8]| {
        let Datagram {
            kind, id, token, ..
        } = datagram;
        Datagram::write(kind, id, token, &message, buffer).map(<[u8]>::to_vec)
    };
    assert_eq!(write(&mut vec![0; encoded.len()]), Ok(encoded.to_vec()));
    let needed = encoded.len();
    assert_eq!(
        write(&mut vec![0; needed - 1]),
        Err(WriteError::NoSpace { needed })
    );
    if datagram.code == Code::EMPTY {
        assert_eq!(Datagram::empty(datagram.kind, datagram.id), encoded);
    }
    Ok(text)
}

fn answer(encoded: &[u8]) -> String {
    describe(encoded).unwrap_or_else(|refusal| format!("unreadable {}", refusal.name()))
}

#[test]
fn every_vector_has_the_stated_result() {
    for line in vector_lines(VECTORS, |_| true) {
        let (question, expected) = line.split_once(" = ").expect("a case has a result");
        let encoded = question.strip_prefix("datagram ").expect("a datagram");
        assert_eq!(answer(&unhex(encoded)), expected, "{line}");
    }
}

/// Datagrams that are nearly right.
fn random_datagram(random: &mut Random) -> Vec<u8> {
    let kind = random.below(4) as u8;
    let size = match random.below(20) {
        0 => 9 + random.below(7),
        size => size % 9,
    };
    let code = *random.choose(&[
        0x00, 0x01, 0x02, 0x05, 0x1f, 0x41, 0x45, 0x84, 0xa0, 0x20, 0xe1,
    ]);
    let version = match random.below(20) {
        0 => random.below(4) as u8,
        _ => 1,
    };
    let mut datagram = vec![version << 6 | kind << 4 | size as u8, code];
    let id_and_token = 2 + size;
    datagram.extend(random.bytes(id_and_token));
    if code != 0 || random.one_in(4) {
        for _ in 0..random.below(4) {
            let (difference, size) = (random.below(13) as u8, random.below(6));
            datagram.push(difference << 4 | size as u8);
            datagram.extend(random.bytes(size));
        }
        if random.one_in(2) {
            datagram.push(0xff);
            let size = match random.below(30) {
                0 => 1100 + random.below(100),
                _ => random.below(20),
            };
            datagram.extend(random.bytes(size));
        }
    }
    if random.one_in(3) {
        random.damage(&mut datagram);
    }
    datagram
}

#[test]
fn any_datagram_is_read_and_written_alike() {
    let mut results: HashMap<&str, u32> = HashMap::new();
    let mut random = Random::new(1);
    for _ in 0..100_000 {
        let encoded = random_datagram(&mut random);
        let result = describe(&encoded).map_or_else(Unreadable::name, |_| "read");
        *results.entry(result).or_default() += 1;
    }
    // A source that no longer reaches some rule would test nothing there. The
    // number of an option is too high so seldom that messages.rs has to do.
    for expected in [
        "read",
        "too-long",
        "truncated",
        "version",
        "token-size",
        "type",
        "not-empty",
        "reserved",
        "empty-payload",
    ] {
        let count = results.get(expected).copied().unwrap_or(0);
        assert!(count >= 200, "{expected}: {results:?}");
    }
}

/// Every first byte with every code, and random datagrams. See messages.rs.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn rust_and_c_agree() {
    let mut random = Random::new(setting("NONA_SEED", 2));
    let short = (0..=u16::MAX).map(|bytes| [&bytes.to_be_bytes()[..], &[0x12, 0x34]].concat());
    let long =
        (0..=u16::MAX).map(|bytes| [&bytes.to_be_bytes()[..], &[0x12; 14], &[0xb1]].concat());
    let random = (0..setting("NONA_QUESTIONS", 100_000)).map(move |_| random_datagram(&mut random));
    let questions = short.chain(long).chain(random).map(|encoded| {
        let question = format!("datagram {}", hex(&encoded));
        vec![(question, answer(&encoded))]
    });
    assert!(compare_with_c("session_judge", questions) > 131_072);
}

#[test]
fn what_is_no_datagram_is_not_written() {
    let token = Token::new(&[1]).unwrap();
    let write = |kind, token, message: &[u8]| {
        let mut buffer = [0; 2000];
        let message = Message::read(message).unwrap();
        Datagram::write(kind, 7, token, &message, &mut buffer).map(<[u8]>::len)
    };
    let none = Token::default();
    let impossible = Err(WriteError::Impossible);
    assert_eq!(write(Kind::Confirmable, token, &[0x00]), impossible);
    assert_eq!(write(Kind::Confirmable, none, &[0x00, 0x10]), impossible);
    assert_eq!(write(Kind::Acknowledgement, token, &[0x01]), impossible);
    assert_eq!(write(Kind::Reset, token, &[0x45]), impossible);
    assert_eq!(write(Kind::Confirmable, none, &[0x00]), Ok(4));
    let largest = [&[0x45, 0xff], &[1; Datagram::MAX_MESSAGE_SIZE - 2][..]].concat();
    let longest_token = Token::new(&[1; 8]).unwrap();
    assert_eq!(write(Kind::Confirmable, longest_token, &largest), Ok(1152));
    let too_large = [&largest[..], &[1]].concat();
    assert_eq!(
        write(Kind::Confirmable, longest_token, &too_large),
        impossible
    );
    assert_eq!(write(Kind::Confirmable, none, &too_large), Ok(1145));
}

#[test]
fn tokens() {
    assert_eq!(Token::default(), Token::new(&[]).unwrap());
    assert_ne!(Token::new(&[0]), Token::new(&[]));
    assert_ne!(Token::new(&[0]), Token::new(&[0, 0]));
    assert_eq!(Token::new(&[0; 9]), None);
    assert_eq!(
        format!("{:?}", Token::new(&[0x0a, 0xff]).unwrap()),
        "Token(0aff)"
    );
}

#[test]
fn unknown_critical_options() {
    let encoded = unhex("0110505000c0d018");
    let message = Message::read(&encoded).unwrap();
    let numbers: Vec<u16> = message.options().map(|option| option.number).collect();
    assert_eq!(numbers, [1, 6, 11, 11, 23, 60]);
    let unknown = |known: &[u16]| message.options().unknown_critical(known);
    assert_eq!(unknown(&[]), Some(1));
    assert_eq!(unknown(&[1]), Some(11));
    assert_eq!(unknown(&[1, 11]), Some(23));
    assert_eq!(unknown(&[23, 1, 11]), None);
}

#[test]
fn content_is_not_printed() {
    let encoded = unhex("41451234aaff0102");
    let datagram = Datagram::read(&encoded).unwrap();
    assert_eq!(
        format!("{datagram:?}"),
        "Datagram(Confirmable, 2.05, 1234, Token(aa), 3 more bytes)"
    );
}
