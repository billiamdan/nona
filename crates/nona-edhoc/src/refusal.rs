// SPDX-License-Identifier: MIT OR Apache-2.0

//! Why something was not done.

use core::fmt;

use nona_cbor::WriteError;

/// Why a message was not accepted, or why none was made.
///
/// The names are those of `spec/02-session.md`, section 3.12. Whatever was refused, the
/// handshake can go on with the right message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// The message is longer than any that this method needs.
    TooLong,
    /// It does not have the form of this message.
    Malformed,
    /// The other node wants another method.
    Method,
    /// The other node has chosen a suite that this one does not want.
    Suite,
    /// The public key is none.
    BadKey,
    /// What was encrypted does not have the right form. So the other node has another
    /// secret, or somebody has changed the message.
    BadContent,
    /// The other node has chosen the ID of this one, or one that is too long.
    BadId,
    /// The other node has used a key of another name.
    UnknownKey,
    /// Too many messages were not authentic.
    WornOut,
    /// The other node does not have this shared key, or it takes one of the two for somebody
    /// else.
    NotAuthentic,
    /// The message contains something that this node has to understand, and does not.
    Critical,
    /// An ID, a credential or a shared key cannot be used here.
    BadParameter,
    /// The buffer for the result is too small.
    NoSpace {
        /// The size that would have been enough.
        needed: usize,
    },
    /// The library failed where it never should, or the random bytes were the one in four
    /// billion that make no key. Another try can succeed. Or the handshake has its message 3
    /// already, and then there is no other one.
    Failed,
}

impl Refusal {
    /// The name in the specification. The last three are only about this library and are not
    /// in it.
    pub const fn name(self) -> &'static str {
        match self {
            Refusal::TooLong => "too-long",
            Refusal::Malformed => "malformed",
            Refusal::Method => "method",
            Refusal::Suite => "suite",
            Refusal::BadKey => "bad-key",
            Refusal::BadContent => "bad-content",
            Refusal::BadId => "bad-id",
            Refusal::UnknownKey => "unknown-key",
            Refusal::WornOut => "worn-out",
            Refusal::NotAuthentic => "not-authentic",
            Refusal::Critical => "critical",
            Refusal::BadParameter => "bad-parameter",
            Refusal::NoSpace { .. } => "no-space",
            Refusal::Failed => "failed",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "refused by EDHOC: {}", self.name())
    }
}

impl core::error::Error for Refusal {}

impl From<WriteError> for Refusal {
    fn from(error: WriteError) -> Self {
        match error {
            WriteError::NoSpace { needed } => Refusal::NoSpace { needed },
            WriteError::Refused(_) => Refusal::Failed,
        }
    }
}
