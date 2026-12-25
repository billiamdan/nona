// SPDX-License-Identifier: MIT OR Apache-2.0

//! The conversation with one other node: CoAP over datagrams, protected with OSCORE.
//!
//! The rules are in `spec/02-session.md`, section 2. In short: one request at a
//! time, the same bytes when something is repeated, and nothing that is not
//! protected proves anything.
//!
//! A [`Peer`] does no input or output and has no clock. The caller tells it what
//! arrives and what time it is, and after every call asks it what is due, until
//! there is nothing more:
//!
//! ```
//! use nona_coap::{Message, Writer, Code, option};
//! use nona_oscore::{Aead, Context, Hash, Parameters};
//! use nona_peer::{Due, Moment, Peer, Received, Tokens};
//!
//! /// Does what is due, and returns the datagrams that have to go out.
//! fn poll(peer: &mut Peer<&str>, moment: Moment) -> Vec<Vec<u8>> {
//!     let mut datagrams = Vec::new();
//!     loop {
//!         match peer.poll(moment) {
//!             Due::Send(_address, datagram) => datagrams.push(datagram.into()),
//!             // It goes into storage that survives a loss of power. This comes only once, so if
//!             // the write fails, the caller has to try the same number again.
//!             Due::Store(key, number) => peer.stored(key, number),
//!             Due::Wait(_) | Due::Idle => return datagrams,
//!             other => panic!("nothing else happens here: {other:?}"),
//!         }
//!     }
//! }
//!
//! let head = Parameters {
//!     aead: Aead::AesCcm16_64_128,
//!     hash: Hash::Sha256,
//!     master_secret: b"sixteen bytes!!!",
//!     master_salt: b"",
//!     id_context: None,
//!     sender_id: b"\x02",
//!     recipient_id: b"\x01",
//! };
//! let node = Parameters { sender_id: b"\x01", recipient_id: b"\x02", ..head };
//! // 1000 and 2000 should be random numbers.
//! let mut head = Peer::new(Context::start(&head, 0)?, Some("node"), 1000, 8, Tokens::Known);
//! let mut node = Peer::new(Context::start(&node, 0)?, Some("head"), 2000, 8, Tokens::Known);
//! let moment = Moment { now: 0, random: 4711 };
//! assert!(poll(&mut head, moment).is_empty() && poll(&mut node, moment).is_empty());
//!
//! // The head asks for a temperature.
//! head.ask(&Message::read(b"\x01\xb4temp")?)?;
//! let request = poll(&mut head, moment).remove(0);
//!
//! // The node hears it and answers.
//! let mut content = [0; 1152];
//! let Received::Request(ticket, message) =
//!     node.receive(moment, "head", &request, &mut content)?
//! else {
//!     panic!("it is a request");
//! };
//! assert_eq!(message.option(option::URI_PATH), Some(&b"temp"[..]));
//! node.answer(ticket, 0, &Message::read(b"\x45\xff\x18\xd7")?)?;
//! let answer = poll(&mut node, moment).remove(0);
//!
//! // The head hears the answer.
//! let Received::Answer(message) = head.receive(moment, "node", &answer, &mut content)? else {
//!     panic!("it is the answer");
//! };
//! assert_eq!((message.code(), message.payload()), (Code::CONTENT, &b"\x18\xd7"[..]));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! A node that was asleep takes in what has arrived first, and only then asks what is
//! due. Otherwise it would give up a request whose answer is there already.
//!
//! What it has to send again it keeps in memory from the heap, never more than
//! five messages of 1,152 bytes. It contains no `unsafe` code. No input makes it
//! panic: the lints below keep out every operation that could.

#![no_std]
#![deny(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unreachable,
    clippy::unwrap_used
)]

extern crate alloc;

#[cfg(test)]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::unwrap_used
)]
mod every_order;
mod peer;
mod refusal;
mod timing;

pub use peer::{Due, Follow, Health, Key, Peer, Received, Ticket, Tokens, Told};
pub use refusal::Refusal;
pub use timing::{Moment, PATIENCE, Repetition, Step};
