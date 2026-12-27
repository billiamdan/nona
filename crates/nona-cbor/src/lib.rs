// SPDX-License-Identifier: MIT OR Apache-2.0

//! One strict form of CBOR: a reader that refuses everything else, and a
//! writer that cannot hand out anything else.
//!
//! The form is defined in `spec/00-conventions.md`, section 1. It is the
//! deterministic encoding of RFC 8949, section 4.2.1, for integers, strings,
//! arrays, maps, booleans and null. In it, a value has exactly one encoding.
//!
//! [`Item::read`] and [`Items::read`] check a whole message before they give
//! access to any part of it. [`Writer`] puts its result through the same check.
//!
//! ```
//! use nona_cbor::{Item, Refusal, Value, Writer};
//!
//! let mut buffer = [0; 16];
//! let mut writer = Writer::new(&mut buffer);
//! writer.map(2).int(1).text("on").int(2).int(-40);
//! let written = writer.finish()?;
//! assert_eq!(written.encoded(), b"\xa2\x01\x62on\x02\x38\x27");
//!
//! let Value::Map(mut entries) = Item::read(written.encoded())?.value() else {
//!     panic!("a map was written");
//! };
//! let (key, value) = entries.next().expect("it has two entries");
//! assert!(matches!(key.value(), Value::Int(1)));
//! assert!(matches!(value.value(), Value::Text("on")));
//!
//! // 23 has a shorter form, so this is not a way to write it.
//! assert_eq!(Item::read(b"\x18\x17").unwrap_err(), Refusal::NotShortest);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! The crate allocates nothing, depends on nothing and contains no `unsafe`
//! code. No input makes it panic: the lints below keep out every operation
//! that could. It knows nothing about Nona.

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

#[cfg(kani)]
pub use read::proofs::{
    any_item, any_next, any_sequence, entries_of, item_of, items_of, next_byte,
};
pub use read::{Entries, Item, Items, MAX_LEVELS, Refusal, Value};
pub use write::{WriteError, Writer};
