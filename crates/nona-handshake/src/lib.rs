// SPDX-License-Identifier: MIT OR Apache-2.0

//! How two nodes come to the key of their conversation, and when they need another one.
//!
//! The rules are in `spec/02-session.md`, sections 3.4 to 3.12. One of the two always begins,
//! and the other one answers. Here the first one is called the [`Node`] and the second one the
//! [`Head`], as in the specification. The handshake itself is in the crate `nona-edhoc`, and
//! the conversation after it in `nona-peer`.
//!
//! Every handshake replaces the shared key of the two. A loss of power must never leave them
//! with different keys, so the order in which things are stored matters: the Head stores the
//! next key next to the old one before it answers message 3, the node replaces its key and
//! its session at once when message 4 has arrived, and the Head erases the old key when it has
//! heard the node under the new session. The caller owns the storage. Both sides tell it what
//! to write, and wait until it says what has come of that.
//!
//! Neither side does any input or output or has a clock. The caller says what arrives and what
//! time it is, and after every call asks what is due, until there is nothing more:
//!
//! ```
//! use nona_handshake::node::{self, Node, Settings};
//! use nona_handshake::{Addresses, Head, Key, Pair, head};
//! use nona_peer::Moment;
//!
//! // The two have got the same key, and the same two credentials.
//! let pair = Pair::new(b"\xa1\x02\x64lamp", b"\xa1\x02\x64head")?;
//! let key = Key::new(b"\x07\x31", &[42; 32]).ok_or("not a key")?;
//! let its_head = Addresses::given("head");
//! let mut node = Node::new(pair.clone(), its_head, Settings::default());
//! let mut head = Head::new(2);
//! head.add(7, pair, None, key.clone(), Addresses::default())?;
//!
//! // The node has no session, so it is time to begin. These bytes have to be random. The private
//! // key is among them, so nobody else may have them, and they are wiped here.
//! let moment = Moment { now: 0, random: 4711 };
//! assert_eq!(node.poll(moment, None), node::Due::Begin);
//! node.begin(key, b"\x0b", &mut [1; node::RANDOM_SIZE])?;
//!
//! // Whatever one of them sends arrives at the other one.
//! let (mut at_node, mut at_head) = (None, None);
//! while at_node.is_none() {
//!     let node::Due::Send(_, datagram) = node.poll(moment, None) else {
//!         panic!("the node has something to send");
//!     };
//!     let mut random = [2; head::RANDOM_SIZE];
//!     if let head::Received::Store(store) = head.receive(0, "node", datagram, &mut random)? {
//!         // Now both keys go into the storage: store.older and store.newer.
//!         let (number, ticket) = (store.node, store.ticket);
//!         at_head = head.stored(0, number, ticket, true);
//!     }
//!     let head::Due::Send(_, datagram) = head.poll(0) else {
//!         panic!("the Head has an answer");
//!     };
//!     if let node::Received::Finished(next_key, session) = node.receive(0, "head", datagram)? {
//!         // Now both go into the storage of the node, in the place of the old ones.
//!         at_node = Some((next_key, session));
//!         node.stored(0, true);
//!     }
//! }
//!
//! // Both have a session now. It begins with the number 0.
//! let (Some((_, at_node)), Some(at_head)) = (at_node, at_head) else {
//!     panic!("both have finished");
//! };
//! let (one, other) = (at_node.parameters(), at_head.parameters());
//! assert_eq!(one.master_secret, other.master_secret);
//! assert_eq!((one.sender_id, one.recipient_id), (other.recipient_id, other.sender_id));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! What it has to send again it keeps in memory from the heap, a few hundred bytes for each
//! handshake. It contains no `unsafe` code. No input makes it panic: the lints below keep out
//! every operation that could.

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
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]
mod every_order;
#[cfg(test)]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]
mod every_place;
pub mod head;
mod key;
mod message;
pub mod node;
mod refusal;

pub use head::Head;
pub use key::{Addresses, Key, Pair, Session};
pub use message::{WISH, asks_for_handshake};
pub use node::Node;
pub use refusal::Refusal;
