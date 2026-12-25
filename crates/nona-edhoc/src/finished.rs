// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a handshake leaves.

use core::fmt;

use nona_crypto::Derivation;

use crate::Refusal;
use crate::form::Id;
use crate::schedule::expand;

/// A finished handshake. Keys for everything else come out of it, and nothing leads from one
/// of them to another.
pub struct Finished {
    /// PRK_exporter.
    secret: Derivation,
    own_id: Id,
    other_id: Id,
}

impl Finished {
    pub(crate) fn new(secret: Derivation, own_id: Id, other_id: Id) -> Self {
        Finished {
            secret,
            own_id,
            other_id,
        }
    }

    /// Fills `output` with secret bytes for one purpose: the exporter of RFC 9528, section
    /// 4.2.1. Each label has a meaning of its own there. To wipe the bytes is up to the caller.
    ///
    /// The same label, context and size give the same bytes every time. So a key that is taken
    /// out twice is still one key, and has to be used as one.
    ///
    /// The context has at most 32 bytes.
    pub fn export(&self, label: u16, context: &[u8], output: &mut [u8]) -> Result<(), Refusal> {
        if context.len() > 32 {
            return Err(Refusal::BadParameter);
        }
        expand(&self.secret, label.into(), context, output)
    }

    /// The ID of this node, by which the other one names it.
    pub fn own_id(&self) -> &[u8] {
        self.own_id.as_slice()
    }

    /// The ID of the other node.
    pub fn other_id(&self) -> &[u8] {
        self.other_id.as_slice()
    }
}

impl fmt::Debug for Finished {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Finished")
            .field("own_id", &self.own_id)
            .field("other_id", &self.other_id)
            .finish_non_exhaustive()
    }
}
