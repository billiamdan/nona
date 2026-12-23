// SPDX-License-Identifier: MIT OR Apache-2.0

//! CoAP messages (RFC 7252), read and written.
//!
//! So far this covers a message without its transport header, that is, without
//! version, type, message ID and token. What remains is the code in one byte,
//! the options, and a marker with the payload if there is one. OSCORE encrypts
//! a message in this form and gives one back in the same form
//! (`spec/02-session.md`, section 1.2).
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

mod read;
mod write;

use core::fmt;

pub use read::{CoapOption, Message, Options, Unreadable};
pub use write::{WriteError, Writer};

/// What a message asks for or what a response says: a class from 0 to 7 and a
/// detail from 0 to 31, written as `2.05`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Code(pub u8);

impl Code {
    /// 0.01, a request to read.
    pub const GET: Code = Code(0x01);
    /// 0.02, a request to process the payload.
    pub const POST: Code = Code(0x02);
    /// 0.03, a request to set.
    pub const PUT: Code = Code(0x03);
    /// 0.05, a request to read with parameters in the payload (RFC 8132).
    pub const FETCH: Code = Code(0x05);
    /// 2.04, the answer to a request that changed something.
    pub const CHANGED: Code = Code(0x44);
    /// 2.05, the answer that carries what was asked for.
    pub const CONTENT: Code = Code(0x45);
    /// 4.01, the answer to a request that lacks a proof.
    pub const UNAUTHORIZED: Code = Code(0x81);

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
    /// Follow a resource, or stop (RFC 7641).
    pub const OBSERVE: u16 = 6;
    /// The port of the server, for proxies.
    pub const URI_PORT: u16 = 7;
    /// The message is protected (RFC 8613).
    pub const OSCORE: u16 = 9;
    /// One segment of the path of a resource.
    pub const URI_PATH: u16 = 11;
    /// The whole address of a resource, for proxies.
    pub const PROXY_URI: u16 = 35;
    /// The scheme of an address, for proxies.
    pub const PROXY_SCHEME: u16 = 39;
    /// A value to be sent back as a proof that a request is fresh (RFC 9175).
    pub const ECHO: u16 = 252;
}
