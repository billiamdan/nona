// SPDX-License-Identifier: MIT OR Apache-2.0

//! Why something was not done.

use core::fmt;

use nona_coap::Unreadable;

/// Why a datagram was not accepted, or why a handshake did not begin. Nothing has changed
/// then, apart from what `spec/02-session.md`, section 3.12, says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// The bytes are not a datagram with a message in it.
    Unreadable(Unreadable),
    /// The datagram has nothing to do with a handshake, or nobody waits for it.
    Unexpected,
    /// The other one has sent an error, or somebody else has.
    Error,
    /// No handshake with this ID waits for message 3.
    UnknownHandshake,
    /// The node has begun another handshake after this one, and that has been accepted.
    TooOld,
    /// EDHOC has refused the message, or a parameter.
    Handshake(nona_edhoc::Refusal),
    /// A handshake is under way.
    Busy,
}

impl Refusal {
    /// The name in the specification.
    pub const fn name(self) -> &'static str {
        match self {
            Refusal::Unreadable(unreadable) => unreadable.name(),
            Refusal::Unexpected => "unexpected",
            Refusal::Error => "error",
            Refusal::UnknownHandshake => "unknown-handshake",
            Refusal::TooOld => "too-old",
            Refusal::Handshake(refusal) => refusal.name(),
            Refusal::Busy => "busy",
        }
    }
}

impl From<Unreadable> for Refusal {
    fn from(unreadable: Unreadable) -> Self {
        Refusal::Unreadable(unreadable)
    }
}

impl From<nona_edhoc::Refusal> for Refusal {
    fn from(refusal: nona_edhoc::Refusal) -> Self {
        Refusal::Handshake(refusal)
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "refused: {}", self.name())
    }
}

impl core::error::Error for Refusal {}
