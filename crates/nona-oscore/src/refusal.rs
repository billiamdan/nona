// SPDX-License-Identifier: MIT OR Apache-2.0

//! Why something was not done.

use core::fmt;

use nona_coap::WriteError;

/// Why a message was not protected or not accepted.
///
/// The names are those of `spec/02-session.md`, section 1.8. A refused message
/// gets no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// The message has no OSCORE option.
    NotProtected,
    /// The OSCORE option or the ciphertext cannot have this form.
    Malformed,
    /// The message comes from another node or belongs to another context.
    UnknownContext,
    /// The message is longer than the algorithm allows.
    TooLong,
    /// The key has reached one of its limits. The two nodes need a new one.
    WornOut,
    /// A new number has to be stored before this is possible. See
    /// [`Context::reserve`](crate::Context::reserve).
    StoreFirst,
    /// The message is not newer than the last one that was accepted.
    NotNew,
    /// The message is not what the other node protected.
    NotAuthentic,
    /// The content is not a message that may be protected this way.
    BadContent,
    /// These parameters do not make a context.
    BadParameter,
    /// The buffer for the result is too small. Nothing has changed, so the call
    /// can be repeated with a larger one.
    NoSpace {
        /// The size that would have been enough.
        needed: usize,
    },
    /// The library failed where it never should. Nothing was given out.
    Failed,
}

impl Refusal {
    /// The name in the specification. The last two are only about this
    /// library and are not in it.
    pub const fn name(self) -> &'static str {
        match self {
            Refusal::NotProtected => "not-protected",
            Refusal::Malformed => "malformed",
            Refusal::UnknownContext => "unknown-context",
            Refusal::TooLong => "too-long",
            Refusal::WornOut => "worn-out",
            Refusal::StoreFirst => "store-first",
            Refusal::NotNew => "not-new",
            Refusal::NotAuthentic => "not-authentic",
            Refusal::BadContent => "bad-content",
            Refusal::BadParameter => "bad-parameter",
            Refusal::NoSpace { .. } => "no-space",
            Refusal::Failed => "failed",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "refused by OSCORE: {}", self.name())
    }
}

impl core::error::Error for Refusal {}

impl From<WriteError> for Refusal {
    fn from(error: WriteError) -> Self {
        match error {
            WriteError::NoSpace { needed } => Refusal::NoSpace { needed },
            WriteError::Impossible => Refusal::Failed,
        }
    }
}
