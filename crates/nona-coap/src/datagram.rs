// SPDX-License-Identifier: MIT OR Apache-2.0

//! Messages with their transport header, as they travel over UDP.

#[cfg(kani)]
mod proofs;

use core::fmt;

use crate::read::{Options, split};
use crate::{Code, Message, Unreadable, WriteError};

const VERSION: u8 = 1;
/// Version, type, size of the token, code and message ID.
const HEADER_SIZE: usize = 4;

/// The type of a message: whether its sender wants to hear that it has arrived,
/// or whether it says so about another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// CON: it is repeated until it is acknowledged.
    Confirmable,
    /// NON: it is sent once.
    NotConfirmable,
    /// ACK: a confirmable message has arrived.
    Acknowledgement,
    /// RST: nobody here can use that message.
    Reset,
}

impl Kind {
    const fn from_bits(bits: u8) -> Self {
        match bits & 3 {
            0 => Kind::Confirmable,
            1 => Kind::NotConfirmable,
            2 => Kind::Acknowledgement,
            _ => Kind::Reset,
        }
    }

    const fn bits(self) -> u8 {
        match self {
            Kind::Confirmable => 0,
            Kind::NotConfirmable => 1,
            Kind::Acknowledgement => 2,
            Kind::Reset => 3,
        }
    }

    /// Whether a message of this type can have this code (`spec/02-session.md`,
    /// section 2.1).
    fn goes_with(self, code: Code) -> bool {
        match self {
            Kind::Confirmable => code == Code::EMPTY || code.is_request() || code.is_response(),
            Kind::NotConfirmable => code.is_request() || code.is_response(),
            Kind::Acknowledgement => code == Code::EMPTY || code.is_response(),
            Kind::Reset => code == Code::EMPTY,
        }
    }
}

/// The name that a request has for its sender. Its answers bring it back.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Token {
    bytes: [u8; Token::MAX_SIZE],
    size: usize,
}

impl Token {
    /// The size of the longest one.
    pub const MAX_SIZE: usize = 8;

    /// `None` if these are more than eight bytes.
    pub fn new(token: &[u8]) -> Option<Self> {
        let mut bytes = [0; Token::MAX_SIZE];
        for (to, from) in bytes.get_mut(..token.len())?.iter_mut().zip(token) {
            *to = *from;
        }
        Some(Token {
            bytes,
            size: token.len(),
        })
    }

    /// Its bytes.
    pub fn as_slice(&self) -> &[u8] {
        self.bytes.get(..self.size).unwrap_or(&[])
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(")?;
        for byte in self.as_slice() {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(")")
    }
}

/// A datagram that has passed the check.
///
/// ```
/// use nona_coap::{Code, Datagram, Kind, Message, Token};
///
/// let request = Message::read(b"\x01\xb4temp")?;
/// let mut buffer = [0; 32];
/// let token = Token::new(&[7]).expect("it is short");
/// let sent = Datagram::write(Kind::Confirmable, 0x1234, token, &request, &mut buffer)?;
/// assert_eq!(sent, b"\x41\x01\x12\x34\x07\xb4temp");
///
/// let read = Datagram::read(sent)?;
/// assert_eq!((read.kind, read.id, read.token), (Kind::Confirmable, 0x1234, token));
/// let mut buffer = [0; 32];
/// assert_eq!(read.message(&mut buffer)?, request);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Datagram<'a> {
    /// The type.
    pub kind: Kind,
    /// The message ID.
    pub id: u16,
    /// The token. An empty message has none.
    pub token: Token,
    /// The code. An empty message has [`Code::EMPTY`].
    pub code: Code,
    /// The options, and the payload behind its marker.
    rest: &'a [u8],
    options: Options<'a>,
    payload: &'a [u8],
}

impl<'a> Datagram<'a> {
    /// The size of the longest datagram (RFC 7252, section 4.6).
    pub const MAX_SIZE: usize = 1152;
    /// The size of the longest message in one, its code included, whatever the
    /// token.
    pub const MAX_MESSAGE_SIZE: usize = Self::MAX_SIZE - HEADER_SIZE - Token::MAX_SIZE + 1;

    /// Checks a whole datagram.
    pub fn read(datagram: &'a [u8]) -> Result<Self, Unreadable> {
        if datagram.len() > Self::MAX_SIZE {
            return Err(Unreadable::TooLong);
        }
        let &[first, code, high, low, ref rest @ ..] = datagram else {
            return Err(Unreadable::Truncated);
        };
        if first >> 6 != VERSION {
            return Err(Unreadable::Version);
        }
        let size = usize::from(first & 0x0f);
        if size > Token::MAX_SIZE {
            return Err(Unreadable::TokenSize);
        }
        let (token, rest) = rest.split_at_checked(size).ok_or(Unreadable::Truncated)?;
        let (kind, code) = (Kind::from_bits(first >> 4), Code(code));
        if !kind.goes_with(code) {
            return Err(Unreadable::Type);
        }
        if code == Code::EMPTY && datagram.len() > HEADER_SIZE {
            return Err(Unreadable::NotEmpty);
        }
        let (options, payload) = split(rest)?;
        Ok(Datagram {
            kind,
            id: u16::from_be_bytes([high, low]),
            token: Token::new(token).ok_or(Unreadable::TokenSize)?,
            code,
            rest,
            options,
            payload,
        })
    }

    /// The options, in ascending order of their numbers.
    pub fn options(&self) -> Options<'a> {
        self.options
    }

    /// The payload. It is empty if there is none.
    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// The message without its header, which has to be put together in a buffer
    /// because its code stands elsewhere in a datagram.
    pub fn message<'b>(&self, buffer: &'b mut [u8]) -> Result<Message<'b>, WriteError> {
        let message = join(&[&[self.code.0], self.rest], buffer)?;
        Ok(Message::read(message)?)
    }

    /// Puts a header in front of a message.
    pub fn write<'b>(
        kind: Kind,
        id: u16,
        token: Token,
        message: &Message<'_>,
        buffer: &'b mut [u8],
    ) -> Result<&'b [u8], WriteError> {
        let Some((_, rest)) = message.encoded().split_first() else {
            return Err(WriteError::Impossible);
        };
        let size = u8::try_from(token.size).map_err(|_| WriteError::Impossible)?;
        let header = header(kind, size, message.code(), id);
        let datagram = join(&[&header, token.as_slice(), rest], buffer)?;
        // An empty message with something in it, for example, is not a datagram.
        Datagram::read(datagram).map_err(|_| WriteError::Impossible)?;
        Ok(datagram)
    }

    /// A message without anything in it: an acknowledgement, a reset or a ping.
    pub fn empty(kind: Kind, id: u16) -> [u8; HEADER_SIZE] {
        header(kind, 0, Code::EMPTY, id)
    }
}

/// Shows no more than the header: the rest may be confidential.
impl fmt::Debug for Datagram<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Datagram({:?}, {}, {:04x}, {:?}, {} more bytes)",
            self.kind,
            self.code,
            self.id,
            self.token,
            self.rest.len()
        )
    }
}

fn header(kind: Kind, token_size: u8, code: Code, id: u16) -> [u8; HEADER_SIZE] {
    let [high, low] = id.to_be_bytes();
    let first = VERSION << 6 | kind.bits() << 4 | token_size;
    [first, code.0, high, low]
}

/// Writes these parts one after the other, and returns what was written.
fn join<'b>(parts: &[&[u8]], buffer: &'b mut [u8]) -> Result<&'b [u8], WriteError> {
    let needed = parts
        .iter()
        .fold(0_usize, |size, part| size.saturating_add(part.len()));
    let place = buffer
        .get_mut(..needed)
        .ok_or(WriteError::NoSpace { needed })?;
    let mut begin = 0_usize;
    for part in parts {
        let space = place.get_mut(begin..).unwrap_or(&mut []);
        for (to, from) in space.iter_mut().zip(*part) {
            *to = *from;
        }
        begin = begin.saturating_add(part.len());
    }
    Ok(place)
}
