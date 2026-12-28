// SPDX-License-Identifier: MIT OR Apache-2.0

//! Signed records, and the credentials that say what a node is in a realm.
//!
//! The rules are in `spec/01-credentials.md`. The root of a realm signs the credentials of its
//! Heads, and a Head signs those of the Extensions and Clients that it admits. Whoever has stored
//! the root can judge all of them, without asking anybody:
//!
//! ```
//! use nona_credential::{Draft, DraftHolder, Id, Key, Refusal, Root, Signer, Trust, MAX_SIZE};
//! use nona_crypto::{Signature, SigningKey};
//!
//! // Every key pair is made on the device that uses it. These bytes would be random.
//! let pair = |random: u8| {
//!     let mut public = [0; 65];
//!     let private = SigningKey::from_random(Signature::Esp256, &[random; 32], &mut public)?;
//!     Ok::<_, nona_crypto::KeyError>((private, public))
//! };
//! let (root_key, root_public) = pair(1)?;
//! let (head_key, head_public) = pair(2)?; // for the records that the Head signs
//! let (_, session_public) = pair(3)?; // for its sessions
//! let (_, node_public) = pair(4)?;
//!
//! // The public keys as they stand in records.
//! let mut space = [[0; Key::MAX_SIZE]; 4];
//! let [a, b, c, d] = &mut space;
//! let root_public = Key::write(Signature::Esp256, &root_public, a)?;
//! let head_public = Key::write(Signature::Esp256, &head_public, b)?;
//! let session_public = Key::write(Signature::Esp256, &session_public, c)?;
//! let node_public = Key::write(Signature::Esp256, &node_public, d)?;
//!
//! // The owner makes a realm and its first Head.
//! let mut space = [0; Root::MAX_SIZE];
//! let root = Root::write(&[root_public], &mut space)?;
//! let mut head = [0; MAX_SIZE];
//! let head = Draft {
//!     realm: root.realm(),
//!     key: &session_public,
//!     tags: &[],
//!     holder: DraftHolder::Head { epoch: 1, keys: &[head_public] },
//! }
//! .sign(&[Signer { key: &root_key, random: &[5; 32] }], &mut head)?;
//!
//! // The Head admits a node.
//! let mut node = [0; MAX_SIZE];
//! let node = Draft {
//!     realm: root.realm(),
//!     key: &node_public,
//!     tags: &["kitchen"],
//!     holder: DraftHolder::Extension { signer: session_public.id() },
//! }
//! .sign(&[Signer { key: &head_key, random: &[6; 32] }], &mut node)?;
//!
//! // Whoever knows the root can judge both.
//! let mut trust = Trust { root, epoch: 0, withdrawn: &[], time: None };
//! assert_eq!(trust.check_head(head)?.id(), session_public.id());
//! let checked = trust.check_admitted(head, node)?;
//! assert_eq!(checked.id(), node_public.id());
//! assert!(checked.has_tag("kitchen"));
//!
//! // A Head remembers which nodes are withdrawn, and everybody the highest epoch.
//! let withdrawn = [node_public.id()];
//! trust.withdrawn = &withdrawn;
//! assert_eq!(trust.check_admitted(head, node).unwrap_err(), Refusal::Withdrawn);
//! trust.epoch = 2;
//! assert_eq!(trust.check_head(head).unwrap_err(), Refusal::OldEpoch);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! The crate does no input or output, asks no clock, stores nothing, allocates nothing and
//! contains no `unsafe` code. No record makes it panic: the lints below keep out every operation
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

mod claims;
mod form;
mod key;
mod make;
mod record;
mod refusal;
mod session;
mod trust;

pub use claims::{Holder, MAX_SIZE, MOST_TAGS, Tags, is_tag};
pub use key::{Id, Key, Keys, Root};
pub use make::{Draft, DraftHolder};
pub use record::{Record, Signer};
pub use refusal::Refusal;
pub use session::{SESSION_CREDENTIAL_SIZE, session_credential};
pub use trust::{Credential, Trust};
