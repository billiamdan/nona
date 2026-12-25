// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a program sees of the library beyond the verdicts.

use nona_cbor::{Item, Items, MAX_LEVELS, Refusal, Value, WriteError, Writer};

#[test]
fn a_message_can_be_taken_apart() {
    // [1, [10], h'00', h'14', h''], a structure of OSCORE (RFC 8613, C.5).
    let message = b"\x85\x01\x81\x0a\x41\x00\x41\x14\x40";
    let Value::Array(mut fields) = Item::read(message).unwrap().value() else {
        panic!("an array");
    };
    assert!(matches!(fields.next().unwrap().value(), Value::Int(1)));
    let algorithms = fields.next().unwrap();
    assert_eq!(algorithms.encoded(), b"\x81\x0a");
    let Value::Array(mut algorithms) = algorithms.value() else {
        panic!("an array inside");
    };
    assert!(matches!(algorithms.next().unwrap().value(), Value::Int(10)));
    assert!(algorithms.is_empty() && algorithms.next().is_none());
    for expected in [&b"\x00"[..], b"\x14", b""] {
        assert!(!fields.is_empty());
        let Value::Bytes(content) = fields.next().unwrap().value() else {
            panic!("a byte string");
        };
        assert_eq!(content, expected);
    }
    assert!(fields.is_empty() && fields.next().is_none());
}

#[test]
fn a_long_string_has_a_four_byte_length() {
    let content = vec![7; 65_536];
    let mut buffer = vec![0; 65_541];
    let mut writer = Writer::new(&mut buffer);
    writer.bytes(&content);
    let item = writer.finish().unwrap();
    assert_eq!(item.encoded()[..5], [0x5a, 0x00, 0x01, 0x00, 0x00]);
    assert!(matches!(item.value(), Value::Bytes(read) if read == content));
}

#[test]
fn a_writer_says_how_much_space_it_needs() {
    let build = |buffer: &mut [u8]| {
        let mut writer = Writer::new(buffer);
        writer.array(3).text("Encrypt0").bytes(b"").int(-65_537);
        writer.finish().map(|item| item.encoded().len())
    };
    assert_eq!(build(&mut []), Err(WriteError::NoSpace { needed: 16 }));
    assert_eq!(build(&mut [0; 15]), Err(WriteError::NoSpace { needed: 16 }));
    assert_eq!(build(&mut [0; 16]), Ok(16));
}

#[test]
fn a_small_item_does_not_slip_in_after_one_that_did_not_fit() {
    let mut buffer = [0; 4];
    let mut writer = Writer::new(&mut buffer);
    writer.int(1).text("too long").int(2);
    assert_eq!(
        writer.finish_sequence().unwrap_err(),
        WriteError::NoSpace { needed: 11 }
    );
    assert_eq!(buffer, [1, 0x68, 0, 0]);
}

#[test]
fn an_item_can_go_into_another_message_as_it_is() {
    // {1: [2, h'07']}, and behind it an integer.
    let message = b"\xa1\x01\x82\x02\x41\x07\x18\x2a";
    let mut items = Items::read(message).unwrap();
    assert_eq!(items.encoded(), message);
    let map = items.next().unwrap();
    assert_eq!(items.encoded(), b"\x18\x2a");

    let mut buffer = [0; 9];
    let mut writer = Writer::new(&mut buffer);
    writer.array(2).item(&map).null();
    assert_eq!(
        writer.finish().unwrap().encoded(),
        b"\x82\xa1\x01\x82\x02\x41\x07\xf6"
    );
    let mut writer = Writer::new(&mut buffer[..7]);
    writer.array(2).item(&map).null();
    assert_eq!(
        writer.finish().unwrap_err(),
        WriteError::NoSpace { needed: 8 }
    );
    items.next();
    assert_eq!(items.encoded(), b"");
}

#[test]
fn a_writer_refuses_what_a_reader_would() {
    let build = |steps: fn(&mut Writer<'_>)| {
        let mut buffer = [0; 64];
        let mut writer = Writer::new(&mut buffer);
        steps(&mut writer);
        writer.finish().map(|_| ()).unwrap_err()
    };
    let refused = WriteError::Refused;
    assert_eq!(build(|_| ()), refused(Refusal::Truncated));
    assert_eq!(
        build(|w| _ = w.array(2).null()),
        refused(Refusal::Truncated)
    );
    assert_eq!(build(|w| _ = w.null().null()), refused(Refusal::Trailing));
    assert_eq!(
        build(|w| _ = w.map(2).int(2).null().int(1).null()),
        refused(Refusal::KeyOrder)
    );
    assert_eq!(
        build(|w| _ = w.map(1).bool(true).null()),
        refused(Refusal::KeyType)
    );
    assert_eq!(
        build(|w| {
            (0..=MAX_LEVELS).for_each(|_| _ = w.array(1));
            w.null();
        }),
        refused(Refusal::TooDeep)
    );
}

#[test]
fn debug_output_never_shows_content() {
    // {1: "secret", 2: h'736563726574', 3: 1234567}
    let message = b"\xa3\x01\x66secret\x02\x46secret\x03\x1a\x00\x12\xd6\x87";
    let item = Item::read(message).unwrap();
    let mut shown = format!("{item:?} {:?}", Items::read(message).unwrap());
    let Value::Map(entries) = item.value() else {
        panic!("a map");
    };
    shown += &format!("{entries:?}");
    for (key, value) in entries {
        shown += &format!("{key:?} {value:?} {:?}", value.value());
    }
    let mut buffer = message.to_vec();
    shown += &format!("{:?}", Writer::new(&mut buffer));
    for content in ["secret", "115", "0x73", "1234567", "163"] {
        assert!(!shown.contains(content), "{content} in {shown}");
    }
}
