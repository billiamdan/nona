// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a node offers, and how a Head asks for it.
//!
//! A node says in its *descriptor* which *capabilities* it has: properties, actions and events
//! (`spec/04-descriptor.md`). A Head has stored that of each of its nodes, turns every request into
//! a message with it, and the answer back into values (`spec/03-node-interface.md`). The other side,
//! which a node needs, is `nona/descriptor.h` and `nona/node.h` in `firmware/core`.
//!
//! ```
//! use nona_capability::{
//!     Action, Board, Capability, Data, Descriptor, Facts, Few, Heard, Kind, Links, Property,
//!     Refusal, Report, Request, SemanticType, Tier, Value,
//! };
//! use nona_coap::Message;
//!
//! // Usually this comes from the node. It has a relay, and an action that toggles it.
//! let relay = Capability {
//!     what: SemanticType::SWITCH,
//!     kind: Kind::Property(Property {
//!         values: Few::new(&[Data::Truth]).expect("up to four"),
//!         is_readable: true,
//!         written: Some(Tier::Routine),
//!         followed: Some(Report { pause: 100, holds: 60, step: None }),
//!     }),
//! };
//! let toggle = Capability {
//!     what: SemanticType::TOGGLE,
//!     kind: Kind::Action(Action {
//!         arguments: Few::EMPTY,
//!         results: Few::new(&[Data::Truth]).expect("up to four"),
//!         tier: Tier::Routine,
//!         is_repeatable: false,
//!         about: Some(1),
//!     }),
//! };
//! let facts = Facts {
//!     board: Board::SIMULATED,
//!     firmware: [0; 32],
//!     links: Links(1),
//!     sleep: 0,
//! };
//! let mut space = [0; Descriptor::MAX_SIZE];
//! let node = Descriptor::write(&facts, &[(1, relay), (2, toggle)], &mut space)?;
//!
//! // Somebody wants to switch it on.
//! let on = [Value::Truth(true)];
//! let request = Request::Write(1, &on);
//! let mut buffer = [0; 1088];
//! let message = node.ask(&request, None, &mut buffer)?;
//! assert_eq!(message.payload(), b"\x81\xf5");
//!
//! // The node says that it has done that: 2.04.
//! assert_eq!(node.hear(&request, &Message::read(b"\x44")?)?, Heard::Done(Few::EMPTY));
//!
//! // What the descriptor does not allow is not sent.
//! let wrong = [Value::Number(2)];
//! assert_eq!(node.check(&Request::Write(1, &wrong)), Err(Refusal::Type));
//! assert_eq!(node.check(&Request::Invoke(1, &[])), Err(Refusal::Method));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! Whoever uses it also has to read the descriptor again and follow everything anew at the right
//! moments (section 1.3 of chapter 3). `tests/anew.rs` has a model of these rules, and shows what
//! goes wrong without each of them.
//!
//! The crate does no input or output, asks no clock, stores nothing, allocates nothing and
//! contains no `unsafe` code. Nothing that a node sends makes it panic: the lints below keep out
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

mod ask;
mod capability;
mod data;
mod descriptor;
mod fetch;
mod few;
mod form;
mod hear;
mod news;
mod refusal;
mod registry;

pub use ask::{Proof, Request};
pub use capability::{Action, Capability, Event, Kind, Property, Report, Tier};
pub use data::{Choices, Data, Integer, Value};
pub use descriptor::{Descriptor, Difference, Facts, ShortHash};
pub use fetch::{Fetch, Fetched};
pub use few::{Few, MOST_VALUES};
pub use hear::{Heard, NodeRefuses};
pub use news::LastEvent;
pub use refusal::Refusal;
pub use registry::{Board, Links, SemanticType, Unit};
