// SPDX-License-Identifier: MIT OR Apache-2.0

//! EDHOC (RFC 9528) with a pre-shared key (draft-ietf-lake-edhoc-psk-11): two nodes that
//! share a key make a new one from it, which nobody who listens can compute, not even
//! somebody who gets hold of the shared key later.
//!
//! The rules are in `spec/02-session.md`, section 3. The handshake has four messages. The
//! node that begins is called the *initiator*, the other one the *responder*:
//!
//! | The initiator has | | The responder has |
//! |---|---|---|
//! | [`Sent1`] | message 1 → | [`Got1`] |
//! | [`Got2`] | ← message 2 | [`Sent2`] |
//! | [`Sent3`] | message 3 → | [`Got3`] |
//! | [`Finished`] | ← message 4 | [`Finished`] |
//!
//! Each type can do what comes next and nothing else. A message that is refused changes
//! nothing, so whoever waits can go on waiting for the right one. An answer uses up the state
//! from which it is made, because its keys are for this one message. If it cannot be made, for
//! example because the buffer is too small, the message before it can be taken once more.
//!
//! The random bytes for [`Sent1::new`] and [`Got1::answer`] are the two private keys of the
//! handshake. Whoever owns them has to wipe them right after the call.
//!
//! ```
//! use nona_crypto::wipe;
//! use nona_edhoc::{Credentials, Got1, Sent1, SharedKey, Suite};
//!
//! // Both have the same key, and agree on who they are. Each credential is an item in the
//! // strict form of CBOR.
//! let shared = SharedKey { name: b"\x07\x31", secret: &[42; 32] };
//! let credentials = Credentials::new(b"\xa1\x02\x64node", b"\xa1\x02\x64head")?;
//! // These have to be random, and never the same again.
//! let (mut random_of_node, mut random_of_head) = ([1; 32], [2; 32]);
//! let mut wire = [0; 160];
//!
//! // The node begins, and wants to be called 0a after the handshake.
//! let (mut node, message) = Sent1::new(Suite::Suite2, b"\x0a", &random_of_node, &mut wire)?;
//! wipe(&mut random_of_node);
//! let head = Got1::new(Suite::Suite2, message)?;
//! let (mut head, message) = head.answer(b"\x0b\x0c", &random_of_head, &mut wire)?;
//! wipe(&mut random_of_head);
//! let node = node.receive(message)?;
//! let (mut node, message) = node.answer(&shared, &credentials, &mut wire)?;
//!
//! // Message 3 says which key it is. If there are several of this name, try each.
//! let message = head.read(message)?;
//! assert_eq!(message.name(), shared.name);
//! let head = head.accept(&message, &shared, &credentials)?;
//! let (head, message) = head.answer(&mut wire)?;
//! let node = node.receive(message)?;
//!
//! // Now both can take any number of keys out of it.
//! let [mut one, mut other] = [[0; 16]; 2];
//! node.export(0, b"", &mut one)?;
//! head.export(0, b"", &mut other)?;
//! assert_eq!(one, other);
//! assert_eq!((node.own_id(), node.other_id()), (head.other_id(), head.own_id()));
//! # Ok::<(), nona_edhoc::Refusal>(())
//! ```
//!
//! The crate does no input or output, allocates nothing and contains no `unsafe` code. No
//! message makes it panic: the lints below keep out every operation that could.

#![no_std]
#![deny(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unreachable,
    clippy::unwrap_used
)]

mod finished;
mod form;
mod initiator;
mod refusal;
mod responder;
mod schedule;

use core::fmt;

use nona_cbor::Item;
use nona_crypto::{Aead, Hash, Kem};

pub use finished::Finished;
pub use form::{get_short, put_short};
pub use initiator::{Got2, Sent1, Sent3};
pub use refusal::Refusal;
pub use responder::{Got1, Got3, Message3, Sent2};

/// The algorithms of a handshake. All sizes follow from them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Suite {
    /// AES-CCM-16-64-128, SHA-256 and P-256: number 2 in the registry.
    Suite2,
}

impl Suite {
    /// The number of the suite.
    pub const fn number(self) -> i64 {
        match self {
            Suite::Suite2 => 2,
        }
    }

    /// What protects messages, in the handshake and after it.
    pub const fn aead(self) -> Aead {
        match self {
            Suite::Suite2 => Aead::AesCcm16_64_128,
        }
    }

    /// The hash function, in the handshake and after it.
    pub const fn hash(self) -> Hash {
        match self {
            Suite::Suite2 => Hash::Sha256,
        }
    }

    /// The key exchange.
    pub const fn kem(self) -> Kem {
        match self {
            Suite::Suite2 => Kem::P256,
        }
    }

    /// No message is longer. A buffer of this size is always large enough.
    pub const MAX_MESSAGE_SIZE: usize = MAX_KEY_SIZE + form::MOST_BESIDES_KEY;
}

/// The size of the longest public key or ciphertext, digest and tag of any suite.
const MAX_KEY_SIZE: usize = 32;
const MAX_DIGEST_SIZE: usize = 32;
const MAX_TAG_SIZE: usize = 8;

/// The key that the two nodes share.
#[derive(Clone, Copy)]
pub struct SharedKey<'a> {
    /// What the two call it, in at most 115 bytes. Several keys can have the same name.
    pub name: &'a [u8],
    /// At least 16 bytes that nobody else knows and nobody can guess.
    pub secret: &'a [u8],
}

impl SharedKey<'_> {
    const MIN_SIZE: usize = 16;
    /// The rest of message 3 is the tag, and the sizes of these two and of the whole.
    const MAX_NAME_SIZE: usize = form::MOST_BESIDES_KEY - MAX_TAG_SIZE - 5;

    fn is_usable(&self) -> Result<(), Refusal> {
        match self.secret.len() >= Self::MIN_SIZE && self.name.len() <= Self::MAX_NAME_SIZE {
            true => Ok(()),
            false => Err(Refusal::BadParameter),
        }
    }
}

/// Without the secret.
impl fmt::Debug for SharedKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedKey")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// Who the two nodes are. A handshake succeeds only if both have the same two, byte for
/// byte. They are never sent.
#[derive(Clone, Debug)]
pub struct Credentials<'a> {
    initiator: Item<'a>,
    responder: Item<'a>,
}

impl<'a> Credentials<'a> {
    /// The longest credential.
    pub const MAX_SIZE: usize = 128;

    /// Each has to be one item in the strict form of CBOR, and the two must not be the same.
    /// Otherwise a node could take its own messages for those of the other one.
    pub fn new(initiator: &'a [u8], responder: &'a [u8]) -> Result<Self, Refusal> {
        let is_short = |credential: &[u8]| credential.len() <= Self::MAX_SIZE;
        if initiator == responder || !is_short(initiator) || !is_short(responder) {
            return Err(Refusal::BadParameter);
        }
        let read = |credential| Item::read(credential).map_err(|_| Refusal::BadParameter);
        Ok(Credentials {
            initiator: read(initiator)?,
            responder: read(responder)?,
        })
    }

    fn initiator(&self) -> &Item<'a> {
        &self.initiator
    }

    fn responder(&self) -> &Item<'a> {
        &self.responder
    }
}
