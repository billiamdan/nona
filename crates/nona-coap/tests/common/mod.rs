// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a message and a datagram hold, in the notation of `spec/vectors/README.md`.

// Each test file uses its own part of this module.
#![allow(dead_code)]

use nona_coap::{Code, Datagram, Kind, Message, Unreadable, WriteError, Writer};
use nona_testkit::hex;

const KINDS: [(Kind, &str); 4] = [
    (Kind::Confirmable, "con"),
    (Kind::NotConfirmable, "non"),
    (Kind::Acknowledgement, "ack"),
    (Kind::Reset, "rst"),
];

/// What a message holds, in the notation of `spec/vectors/README.md`. Every
/// readable message is also written again from what it holds, which must give
/// the same bytes.
pub fn describe_message(encoded: &[u8]) -> Result<String, Unreadable> {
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

pub fn answer_to_message(encoded: &[u8]) -> String {
    describe_message(encoded).unwrap_or_else(|refusal| format!("unreadable {}", refusal.name()))
}

/// What a datagram holds, in the notation of `spec/vectors/README.md`. Every
/// readable one is also written again from what it holds, which must give the same
/// bytes.
pub fn describe_datagram(encoded: &[u8]) -> Result<String, Unreadable> {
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

pub fn answer_to_datagram(encoded: &[u8]) -> String {
    describe_datagram(encoded).unwrap_or_else(|refusal| format!("unreadable {}", refusal.name()))
}
