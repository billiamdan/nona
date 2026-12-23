// SPDX-License-Identifier: MIT OR Apache-2.0

//! The test vectors of the specification, what must hold for any message, and the
//! comparison with the C side.

use std::collections::HashMap;

use nona_coap::{Code, Message, Options, Unreadable, WriteError, Writer};
use nona_testkit::{Random, compare_with_c, hex, setting, unhex, vector_lines};

const VECTORS: &str = include_str!("../../../spec/vectors/02-coap.txt");

/// What a message holds, in the notation of `spec/vectors/README.md`. Every
/// readable message is also written again from what it holds, which must give
/// the same bytes.
fn describe(encoded: &[u8]) -> Result<String, Unreadable> {
    let message = Message::read(encoded)?;
    assert_eq!(message.encoded(), encoded);
    let mut text = format!("is {}", message.code());
    let mut buffer = vec![0; encoded.len()];
    let mut writer = Writer::new(&mut buffer, message.code());
    for option in message.options() {
        text += &format!(" {}:{}", option.number, hex(option.value));
        writer.option(option.number, option.value);
    }
    if !message.payload().is_empty() {
        text += &format!(" payload {}", hex(message.payload()));
    }
    writer.payload(message.payload());
    let written = writer.finish().map(|message| message.encoded());
    assert_eq!(written, Ok(encoded), "the writer reproduces the message");
    Ok(text)
}

#[test]
fn every_vector_has_the_stated_result() {
    for line in vector_lines(VECTORS, |_| true) {
        let (question, expected) = line.split_once(" = ").expect("a case has a result");
        let encoded = question.strip_prefix("message ").expect("a message");
        assert_eq!(answer(&unhex(encoded)), expected, "{line}");
    }
}

fn answer(encoded: &[u8]) -> String {
    describe(encoded).unwrap_or_else(|refusal| format!("unreadable {}", refusal.name()))
}

/// Every message of up to three bytes, and random ones that are nearly right.
/// `describe` checks that the writer reproduces what the reader accepts, and
/// any panic fails the test.
#[test]
fn any_message_is_read_and_written_alike() {
    let mut results: HashMap<&str, u32> = HashMap::new();
    let mut count = |encoded: &[u8]| {
        let result = describe(encoded).map_or_else(Unreadable::name, |_| "read");
        *results.entry(result).or_default() += 1;
    };
    count(&[]);
    for a in 0..=255 {
        count(&[a]);
        for b in 0..=255 {
            count(&[a, b]);
            count(&[1, a, b]);
        }
    }
    let mut random = Random::new(1);
    for _ in 0..60_000 {
        let mut encoded = random_message(&mut random);
        if random.one_in(2) {
            random.damage(&mut encoded);
        }
        count(&encoded);
    }
    // A source that no longer reaches some rule would test nothing there.
    assert_eq!(results.len(), 5, "{results:?}");
    assert!(results.values().all(|&count| count >= 200), "{results:?}");
}

/// Both sides read the same messages and must say the same about each, in every
/// detail.
///
/// ```text
/// cmake -S firmware/core -B build/firmware-core && cmake --build build/firmware-core
/// cargo test --workspace -- --ignored
/// ```
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn rust_and_c_agree() {
    let mut random = Random::new(setting("NONA_SEED", 2));
    let short = (0..=u16::MAX).map(|bytes| vec![1, (bytes >> 8) as u8, bytes as u8]);
    let random = (0..setting("NONA_QUESTIONS", 100_000)).map(move |_| {
        let mut encoded = random_message(&mut random);
        if random.one_in(2) {
            random.damage(&mut encoded);
        }
        encoded
    });
    let questions = short.chain(random).map(|encoded| {
        let question = format!("message {}", hex(&encoded));
        vec![(question, answer(&encoded))]
    });
    assert!(compare_with_c("session_judge", questions) > 65_536);
}

/// The bytes are put together here, without the library's writer.
fn random_message(random: &mut Random) -> Vec<u8> {
    let mut message = random.bytes(1);
    for _ in 0..random.below(6) {
        let mut halves = [0, 0];
        let mut more = Vec::new();
        for half in &mut halves {
            *half = match random.below(40) {
                0..=30 => random.below(13),
                31..=35 => 13,
                36..=38 => 14,
                _ => 15,
            } as u8;
            let extension = [random.below(3) as u8 * 100, random.number() as u8];
            match *half {
                13 => more.push(extension[1]),
                14 => more.extend(extension),
                _ => {}
            }
        }
        let size = match (halves[1], &more[..]) {
            (13, [.., low]) => 13 + usize::from(*low),
            (14, [.., high, low]) => 269 + usize::from(u16::from_be_bytes([*high, *low])),
            (size, _) => usize::from(size),
        };
        message.push(halves[0] << 4 | halves[1]);
        message.extend(more);
        message.extend(random.bytes(size.min(2_000)));
    }
    if random.one_in(2) {
        message.push(0xff);
        let size = random.below(20);
        message.extend(random.bytes(size));
    }
    message
}

#[test]
fn options_can_stand_alone() {
    let encoded = unhex("3161b3747631");
    let options = Options::read(&encoded).unwrap();
    let numbers: Vec<u16> = options.map(|option| option.number).collect();
    assert_eq!(numbers, [3, 14]);
    assert_eq!(Options::read(b"").unwrap().count(), 0);
    // There is no payload here, so its marker is only a wrong option.
    for (encoded, refusal) in [
        ("ff", Unreadable::Reserved),
        ("3161ff00", Unreadable::Reserved),
        ("31", Unreadable::Truncated),
        ("e0ffff", Unreadable::Number),
    ] {
        assert_eq!(Options::read(&unhex(encoded)), Err(refusal), "{encoded}");
    }
}

#[test]
fn a_writer_says_how_much_space_it_needs() {
    let build = |buffer: &mut [u8]| {
        let mut writer = Writer::new(buffer, Code::GET);
        writer.option(11, b"temp").option(300, b"").payload(b"abc");
        writer.finish().map(|message| message.encoded().len())
    };
    for size in 0..13 {
        assert_eq!(
            build(&mut vec![0; size]),
            Err(WriteError::NoSpace { needed: 13 })
        );
    }
    assert_eq!(build(&mut [0; 13]), Ok(13));
    assert_eq!(build(&mut [0; 99]), Ok(13));
}

#[test]
fn a_writer_refuses_what_is_no_message() {
    let build = |steps: fn(&mut Writer<'_>)| {
        let mut buffer = vec![0; 70_000];
        let mut writer = Writer::new(&mut buffer, Code::GET);
        steps(&mut writer);
        writer.finish().map(|message| message.encoded().len())
    };
    let impossible = Err(WriteError::Impossible);
    assert_eq!(build(|w| _ = w.option(11, b"").option(6, b"")), impossible);
    assert_eq!(build(|w| _ = w.payload(b"a").option(6, b"")), impossible);
    assert_eq!(build(|w| _ = w.payload(b"a").payload(b"b")), impossible);
    assert_eq!(build(|w| _ = w.payload(b"").payload(b"b")), impossible);
    assert_eq!(build(|w| _ = w.option(1, &[0; 65_805])), impossible);
    assert_eq!(build(|w| _ = w.option(1, &[0; 65_804])), Ok(65_808));
    assert_eq!(build(|_| ()), Ok(1));
}

#[test]
fn codes() {
    assert_eq!(Code(0x45).to_string(), "2.05");
    assert_eq!(format!("{:?}", Code(0xff)), "7.31");
    let codes = |test: fn(Code) -> bool| (0..=255).filter(|&code| test(Code(code))).count();
    assert_eq!(codes(Code::is_request), 31);
    assert_eq!(codes(Code::is_response), 96);
    assert!(!Code(0x00).is_request() && !Code(0x00).is_response());
}

#[test]
fn content_is_not_printed() {
    let encoded = unhex("03b36c6564fff5");
    let message = Message::read(&encoded).unwrap();
    assert_eq!(
        format!("{message:?} {:?}", message.options()),
        "Message(0.03, 4 bytes of options, 1 bytes of payload) [option 11 (3 bytes)]"
    );
}
