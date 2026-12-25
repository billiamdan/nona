// SPDX-License-Identifier: MIT OR Apache-2.0

//! CoAP messages (RFC 7252), read and written.
//!
//! - A [`Message`] has no transport header, that is, no version, type, message ID
//!   and token. What remains is the code in one byte, the options, and a marker
//!   with the payload if there is one. OSCORE encrypts a message in this form and
//!   gives one back in the same form (`spec/02-session.md`, section 1.2).
//! - A [`Datagram`] is a message with that header, as it travels over UDP (section
//!   2.1). What a node does with it is up to the crate `nona-peer`.
//! - A [`Block`] is a part of a body that is too large for one message (RFC 7959;
//!   section 2.8).
//!
//! ```
//! use nona_coap::{Code, Message, Unreadable, Writer, option};
//!
//! let mut buffer = [0; 32];
//! let mut writer = Writer::new(&mut buffer, Code::PUT);
//! writer.option(option::URI_PATH, b"led").payload(b"\xf5");
//! let written = writer.finish()?;
//! assert_eq!(written.encoded(), b"\x03\xb3led\xff\xf5");
//!
//! let read = Message::read(written.encoded())?;
//! assert_eq!(read.code(), Code::PUT);
//! let path = read.options().next().expect("it has an option");
//! assert_eq!((path.number, path.value), (option::URI_PATH, &b"led"[..]));
//! assert_eq!(read.payload(), b"\xf5");
//!
//! // The marker announces a payload, and there is none.
//! assert_eq!(Message::read(b"\x01\xff").unwrap_err(), Unreadable::EmptyPayload);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! The crate allocates nothing, depends on nothing and contains no `unsafe`
//! code. No input makes it panic: the lints below keep out every operation
//! that could.

#![no_std]
#![deny(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unreachable,
    clippy::unwrap_used
)]

mod block;
mod datagram;
mod read;
mod write;

use core::fmt;

pub use block::{BadBlock, Block, BlockSize, BlockValue, Body, Part};
pub use datagram::{Datagram, Kind, Token};
pub use read::{CoapOption, Message, Options, Unreadable};
pub use write::{WriteError, Writer};

/// What a message asks for or what a response says: a class from 0 to 7 and a
/// detail from 0 to 31, written as `2.05`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Code(pub u8);

impl Code {
    /// 0.00, no message but an acknowledgement, a reset or a ping.
    pub const EMPTY: Code = Code(0);
    /// 0.01, a request to read.
    pub const GET: Code = Code(0x01);
    /// 0.02, a request to process the payload.
    pub const POST: Code = Code(0x02);
    /// 0.03, a request to set.
    pub const PUT: Code = Code(0x03);
    /// 0.04, a request to remove.
    pub const DELETE: Code = Code(0x04);
    /// 0.05, a request to read with parameters in the payload (RFC 8132).
    pub const FETCH: Code = Code(0x05);
    /// 0.07, a request to change a part so that the result is the same if it comes
    /// twice (RFC 8132).
    pub const IPATCH: Code = Code(0x07);
    /// 2.04, the answer to a request that changed something.
    pub const CHANGED: Code = Code(0x44);
    /// 2.05, the answer that carries what was asked for.
    pub const CONTENT: Code = Code(0x45);
    /// 2.31, the answer to a block of a body when more are to follow (RFC 7959).
    pub const CONTINUE: Code = Code(0x5f);
    /// 4.00, the answer to a request that makes no sense.
    pub const BAD_REQUEST: Code = Code(0x80);
    /// 4.01, the answer to a request that lacks a proof.
    pub const UNAUTHORIZED: Code = Code(0x81);
    /// 4.02, the answer to a request with an option that has to be understood and
    /// is not.
    pub const BAD_OPTION: Code = Code(0x82);
    /// 4.04, the answer to a request for something that is not there.
    pub const NOT_FOUND: Code = Code(0x84);
    /// 4.05, the answer to a request for something that does not work this way.
    pub const NOT_ALLOWED: Code = Code(0x85);
    /// 4.08, the answer to a block when others are missing (RFC 7959).
    pub const INCOMPLETE: Code = Code(0x88);
    /// 4.13, the answer to a body that is too large.
    pub const TOO_LARGE: Code = Code(0x8d);

    /// The digit before the point.
    pub const fn class(self) -> u8 {
        self.0 >> 5
    }

    /// The number after the point.
    pub const fn detail(self) -> u8 {
        self.0 & 0x1f
    }

    /// True for 0.01 to 0.31, also for methods that nobody has defined yet.
    pub const fn is_request(self) -> bool {
        self.class() == 0 && self.detail() != 0
    }

    /// True for the classes 2 (success), 4 (client error) and 5 (server error).
    pub const fn is_response(self) -> bool {
        matches!(self.class(), 2 | 4 | 5)
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{:02}", self.class(), self.detail())
    }
}

impl fmt::Debug for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// The numbers of the options that Nona's own code has to know.
pub mod option {
    /// The name of the server, for proxies.
    pub const URI_HOST: u16 = 3;
    /// Which version of a content this is.
    pub const ETAG: u16 = 4;
    /// Follow a resource, or stop (RFC 7641).
    pub const OBSERVE: u16 = 6;
    /// The port of the server, for proxies.
    pub const URI_PORT: u16 = 7;
    /// The message is protected (RFC 8613).
    pub const OSCORE: u16 = 9;
    /// One segment of the path of a resource.
    pub const URI_PATH: u16 = 11;
    /// What the payload is, as a number from a registry.
    pub const CONTENT_FORMAT: u16 = 12;
    /// For how many seconds an answer holds.
    pub const MAX_AGE: u16 = 14;
    /// The part of an answer that a message has or asks for (RFC 7959).
    pub const BLOCK2: u16 = 23;
    /// The part of a request that a message has or confirms (RFC 7959).
    pub const BLOCK1: u16 = 27;
    /// The whole address of a resource, for proxies.
    pub const PROXY_URI: u16 = 35;
    /// The scheme of an address, for proxies.
    pub const PROXY_SCHEME: u16 = 39;
    /// A value to be sent back as a proof that a request is fresh (RFC 9175).
    pub const ECHO: u16 = 252;
    /// Which blocks of requests belong together (RFC 9175).
    pub const REQUEST_TAG: u16 = 292;
}
