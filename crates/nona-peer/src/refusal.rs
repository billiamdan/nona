// SPDX-License-Identifier: MIT OR Apache-2.0

//! Why something was not done.

use core::fmt;

use nona_coap::Unreadable;
use nona_oscore::Refusal as Protection;

/// Why a datagram was not accepted, or why a message was not sent. Nothing has
/// changed then, apart from what `spec/02-session.md`, section 2.11, says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// The bytes are not a datagram with a message in it.
    Unreadable(Unreadable),
    /// The protection has refused it, or the content must not be protected.
    Protection(Protection),
    /// Nobody waits for this answer, acknowledgement or reset.
    Unexpected,
    /// Another request is still open. The next one can go when that is over.
    Busy,
    /// Nobody has said yet where the other node is.
    NoAddress,
    /// This is not the last request any more, or it has been answered.
    Gone,
    /// There is no place for one more follow.
    NoRoom,
}

impl Refusal {
    /// The name in the specification.
    pub const fn name(self) -> &'static str {
        match self {
            Refusal::Unreadable(unreadable) => unreadable.name(),
            Refusal::Protection(refusal) => refusal.name(),
            Refusal::Unexpected => "unexpected",
            Refusal::Busy => "busy",
            Refusal::NoAddress => "no-address",
            Refusal::Gone => "gone",
            Refusal::NoRoom => "no-room",
        }
    }
}

impl From<Unreadable> for Refusal {
    fn from(unreadable: Unreadable) -> Self {
        Refusal::Unreadable(unreadable)
    }
}

impl From<Protection> for Refusal {
    fn from(refusal: Protection) -> Self {
        Refusal::Protection(refusal)
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "refused: {}", self.name())
    }
}

impl core::error::Error for Refusal {}
