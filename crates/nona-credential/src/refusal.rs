// SPDX-License-Identifier: MIT OR Apache-2.0

//! Why something was not accepted, or not made.

use core::fmt;

use nona_cbor::WriteError;
use nona_crypto::{KeyError, NotAuthentic, SignError};

/// Why a record was not accepted, or why none was made.
///
/// The names are those of `spec/01-credentials.md`, section 4. A refused record changes nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// It is longer than any record of this kind.
    TooLong,
    /// It is not a signed record, or not a root.
    Malformed,
    /// It is a record of another kind.
    Kind,
    /// What it says does not have the right form.
    BadContent,
    /// It belongs to another realm.
    OtherRealm,
    /// It is the credential of a Head where another one is expected, or the other way round.
    Role,
    /// Another Head has signed it.
    OtherSigner,
    /// It does not have exactly one signature for each key of its signer.
    Signatures,
    /// One of the signatures is wrong.
    NotAuthentic,
    /// One of the public keys is none.
    BadKey,
    /// The epoch of this Head is over. It has been withdrawn, or it has a newer credential.
    OldEpoch,
    /// The Extension or the Client has been withdrawn.
    Withdrawn,
    /// It ends at some time, and nobody knows what time it is.
    NoClock,
    /// It has ended.
    Expired,
    /// The buffer for the result is too small.
    NoSpace {
        /// The size that would have been enough.
        needed: usize,
    },
    /// The library failed where it never should, or the random bytes for a signature have the
    /// wrong size.
    Failed,
}

impl Refusal {
    /// The name in the specification. Only `no-space` is about this library alone.
    pub const fn name(self) -> &'static str {
        match self {
            Refusal::TooLong => "too-long",
            Refusal::Malformed => "malformed",
            Refusal::Kind => "kind",
            Refusal::BadContent => "bad-content",
            Refusal::OtherRealm => "other-realm",
            Refusal::Role => "role",
            Refusal::OtherSigner => "other-signer",
            Refusal::Signatures => "signatures",
            Refusal::NotAuthentic => "not-authentic",
            Refusal::BadKey => "bad-key",
            Refusal::OldEpoch => "old-epoch",
            Refusal::Withdrawn => "withdrawn",
            Refusal::NoClock => "no-clock",
            Refusal::Expired => "expired",
            Refusal::NoSpace { .. } => "no-space",
            Refusal::Failed => "failed",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "refused as a signed record: {}", self.name())
    }
}

impl core::error::Error for Refusal {}

/// Only the size of a buffer can be wrong. Whatever is written here is in the strict form if
/// the caller has given the right things, and the caller learns that it has not.
impl From<WriteError> for Refusal {
    fn from(error: WriteError) -> Self {
        match error {
            WriteError::NoSpace { needed } => Refusal::NoSpace { needed },
            WriteError::Refused(_) => Refusal::BadContent,
        }
    }
}

impl Refusal {
    /// The same for something that can have at most so many bytes. If it needs more, no buffer is
    /// large enough.
    pub(crate) fn limited(error: WriteError, most: usize) -> Self {
        match error {
            WriteError::NoSpace { needed } if needed > most => Refusal::TooLong,
            other => other.into(),
        }
    }
}

impl From<KeyError> for Refusal {
    fn from(error: KeyError) -> Self {
        match error {
            KeyError::NotAKey => Refusal::BadKey,
            KeyError::WrongSize => Refusal::Failed,
        }
    }
}

impl From<NotAuthentic> for Refusal {
    fn from(_: NotAuthentic) -> Self {
        Refusal::NotAuthentic
    }
}

impl From<SignError> for Refusal {
    fn from(_: SignError) -> Self {
        Refusal::Failed
    }
}
