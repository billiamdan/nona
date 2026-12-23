// SPDX-License-Identifier: MIT OR Apache-2.0

//! OSCORE (RFC 8613): protection of CoAP messages from end to end.
//!
//! The rules are in `spec/02-session.md`, section 1. In short: every message
//! takes a number of its own, a node accepts rising numbers only, and after a
//! restart nothing is accepted without a proof that it is new.
//!
//! Protection turns one message into another, in a separate buffer. The crate
//! does no input or output. It says which number to store, and the caller says
//! when it is stored.
//!
//! ```
//! use nona_coap::{Code, Message, Options, Writer, option};
//! use nona_oscore::{Context, Hash, Aead, Parameters, Received};
//!
//! # let mut storage = [0_u64; 2];
//! // Both ends share the secret and have each other's ID.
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
//! let mut head = Context::start(&head, 0)?;
//! let mut node = Context::start(&node, 0)?;
//!
//! // Before anything else, a number goes into storage that survives a restart.
//! for (place, context) in storage.iter_mut().zip([&mut head, &mut node]) {
//!     *place = context.reserve(100)?;
//!     context.stored(*place);
//! }
//!
//! // The head asks.
//! let request = Message::read(b"\x03\xb3led\xff\xf5")?;
//! let mut wire = [0; 64];
//! let (protected, mut exchange) =
//!     head.protect_request(&request, Options::default(), &mut wire)?;
//!
//! // The node reads the request and answers.
//! let mut inside = [0; 64];
//! let Received::Accepted(message, origin) = node.verify_request(&protected, &mut inside)? else {
//!     panic!("nothing has been restarted");
//! };
//! assert_eq!(message, request);
//! let changed = Message::read(b"\x44")?;
//! let answer = node.protect_response(&origin, &changed, &mut wire)?;
//!
//! // The head reads the answer.
//! assert_eq!(head.verify_response(&mut exchange, &answer, &mut inside)?, changed);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! The crate allocates nothing and contains no `unsafe` code. No input makes it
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

mod bytes;
mod context;
#[cfg(test)]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::unwrap_used
)]
mod every_order;
mod header;
mod refusal;
mod state;

pub use context::{Context, Exchange, Origin, Parameters, Received, Unproven};
pub use nona_crypto::{Aead, Hash};
pub use refusal::Refusal;
