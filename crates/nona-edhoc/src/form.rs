// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the messages look like: `spec/02-session.cddl`, for section 3.

#[cfg(kani)]
pub(crate) mod proofs;

use core::fmt;

use nona_cbor::{Item, Items, Value, Writer};

use crate::{Refusal, Suite};

/// The number of the method with a pre-shared key. The draft suggests it.
const METHOD: i64 = 4;

/// Apart from a public key, a message has at most so many bytes.
pub(crate) const MOST_BESIDES_KEY: usize = 128;

/// A name that a node wants to have after the handshake. RFC 9528 calls it a connection
/// identifier.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Id {
    bytes: [u8; Self::MAX_SIZE],
    size: usize,
}

impl Id {
    /// The longest one that OSCORE can use.
    pub(crate) const MAX_SIZE: usize = 7;

    pub(crate) fn new(id: &[u8]) -> Option<Self> {
        let mut bytes = [0; Self::MAX_SIZE];
        bytes.get_mut(..id.len())?.copy_from_slice(id);
        Some(Id {
            bytes,
            size: id.len(),
        })
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        self.bytes.get(..self.size).unwrap_or(&[])
    }
}

impl fmt::Debug for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_slice().fmt(f)
    }
}

/// The integer that a byte string stands as, if it is one byte that is the encoding of
/// one (RFC 9528, section 3.3.2).
fn as_small_integer(bytes: &[u8]) -> Option<i64> {
    match *bytes {
        [byte @ 0..0x18] => Some(byte.into()),
        [byte @ 0x20..0x38] => Some(!i64::from(byte ^ 0x20)),
        _ => None,
    }
}

/// Writes an ID or the name of a key in its short form (RFC 9528, section 3.3.2). The ID
/// stands like this in front of message 3, too, when that travels over CoAP (Appendix A.2.1).
pub fn put_short(writer: &mut Writer<'_>, bytes: &[u8]) {
    match as_small_integer(bytes) {
        Some(integer) => writer.int(integer),
        None => writer.bytes(bytes),
    };
}

/// Reads an ID or the name of a key. `None` if it is something else, or if it is not in its
/// short form.
pub fn get_short<'m>(item: &Item<'m>) -> Option<&'m [u8]> {
    match item.value() {
        Value::Int(-24..=23) => Some(item.encoded()),
        Value::Bytes(bytes) if as_small_integer(bytes).is_none() => Some(bytes),
        _ => None,
    }
}

/// Whether some external authorization data is critical. Nothing here knows any, so what is
/// critical cannot be accepted, and the rest is skipped. `None` if it is not in the right
/// form (RFC 9528, section 3.8).
fn has_critical(data: Items<'_>) -> Option<bool> {
    let (mut is_critical, mut is_behind_label) = (false, false);
    for item in data {
        // Each label can have a value behind it.
        is_behind_label = match item.value() {
            Value::Int(label) => {
                is_critical |= label < 0;
                true
            }
            Value::Bytes(_) if is_behind_label => false,
            _ => return None,
        };
    }
    Some(is_critical)
}

fn refuse_critical(is_critical: bool) -> Result<(), Refusal> {
    match is_critical {
        true => Err(Refusal::Critical),
        false => Ok(()),
    }
}

/// Whether the other node has chosen this suite. It names all that it would have preferred,
/// and the chosen one last. If this one stands there before that, somebody has tampered with
/// the list. `None` if it is no list of suites.
fn chooses(suites: &Item<'_>, wanted: Suite) -> Option<bool> {
    let several = match suites.value() {
        Value::Int(only) => return Some(only == wanted.number()),
        Value::Array(several) => several,
        _ => return None,
    };
    let (mut count, mut first) = (0_usize, None);
    for suite in several {
        let Value::Int(number) = suite.value() else {
            return None;
        };
        count = count.saturating_add(1);
        if number == wanted.number() && first.is_none() {
            first = Some(count);
        }
    }
    // A single one stands without an array.
    (count >= 2).then_some(first == Some(count))
}

pub(crate) struct Message1<'m> {
    pub(crate) public: &'m [u8],
    pub(crate) id: &'m [u8],
    is_critical: bool,
}

impl<'m> Message1<'m> {
    pub(crate) fn write<'o>(
        suite: Suite,
        public: &[u8],
        id: &Id,
        out: &'o mut [u8],
    ) -> Result<&'o [u8], Refusal> {
        let mut writer = Writer::new(out);
        writer.int(METHOD).int(suite.number()).bytes(public);
        put_short(&mut writer, id.as_slice());
        written(writer)
    }

    /// Checks everything but the public key and what comes after that.
    pub(crate) fn read(suite: Suite, message: &'m [u8]) -> Result<Self, Refusal> {
        if message.len() > suite.kem().public_size().saturating_add(MOST_BESIDES_KEY) {
            return Err(Refusal::TooLong);
        }
        let mut items = Items::read(message).map_err(|_| Refusal::Malformed)?;
        let mut next = || items.next().ok_or(Refusal::Malformed);
        let (method, suites, public, id) = (next()?, next()?, next()?, next()?);
        let (
            Value::Int(method),
            Some(is_chosen),
            Value::Bytes(public),
            Some(id),
            Some(is_critical),
        ) = (
            method.value(),
            chooses(&suites, suite),
            public.value(),
            get_short(&id),
            has_critical(items),
        )
        else {
            return Err(Refusal::Malformed);
        };
        if method != METHOD {
            return Err(Refusal::Method);
        }
        if !is_chosen {
            return Err(Refusal::Suite);
        }
        Ok(Message1 {
            public,
            id,
            is_critical,
        })
    }

    /// The last check.
    pub(crate) fn is_acceptable(&self) -> Result<(), Refusal> {
        refuse_critical(self.is_critical)
    }
}

/// Messages 2, 3 and 4 are one byte string.
pub(crate) fn read_string(message: &[u8], most: usize) -> Result<&[u8], Refusal> {
    if message.len() > most {
        return Err(Refusal::TooLong);
    }
    match Item::read(message).map(|item| item.value()) {
        Ok(Value::Bytes(content)) => Ok(content),
        _ => Err(Refusal::Malformed),
    }
}

/// Writes a message that is one byte string.
pub(crate) fn write_string<'o>(content: &[u8], out: &'o mut [u8]) -> Result<&'o [u8], Refusal> {
    let mut writer = Writer::new(out);
    writer.bytes(content);
    written(writer)
}

/// What stands encrypted in message 2.
pub(crate) struct Plaintext2<'m> {
    pub(crate) id: &'m [u8],
    is_critical: bool,
}

impl<'m> Plaintext2<'m> {
    pub(crate) fn read(plaintext: &'m [u8]) -> Result<Self, Refusal> {
        let mut items = Items::read(plaintext).map_err(|_| Refusal::BadContent)?;
        let id = items.next().and_then(|id| get_short(&id));
        match (id, has_critical(items)) {
            (Some(id), Some(is_critical)) => Ok(Plaintext2 { id, is_critical }),
            _ => Err(Refusal::BadContent),
        }
    }

    pub(crate) fn is_acceptable(&self) -> Result<(), Refusal> {
        refuse_critical(self.is_critical)
    }
}

/// What stands encrypted in message 3: the name of the shared key, and a ciphertext once
/// more.
pub(crate) fn read_plaintext_3(plaintext: &[u8]) -> Result<(&[u8], &[u8]), Refusal> {
    let mut items = Items::read(plaintext).map_err(|_| Refusal::BadContent)?;
    let name = items.next().and_then(|name| get_short(&name));
    let sealed = match items.next().map(|sealed| sealed.value()) {
        Some(Value::Bytes(sealed)) => Some(sealed),
        _ => None,
    };
    match (name, sealed, items.next()) {
        (Some(name), Some(sealed), None) => Ok((name, sealed)),
        _ => Err(Refusal::BadContent),
    }
}

/// What stands protected in messages 3 and 4: external authorization data or nothing.
pub(crate) fn check_rest(plaintext: &[u8]) -> Result<(), Refusal> {
    let items = Items::read(plaintext).map_err(|_| Refusal::BadContent)?;
    refuse_critical(has_critical(items).ok_or(Refusal::BadContent)?)
}

/// Ends a message of any number of items.
pub(crate) fn written(writer: Writer<'_>) -> Result<&[u8], Refusal> {
    Ok(writer.finish_sequence()?.encoded())
}
