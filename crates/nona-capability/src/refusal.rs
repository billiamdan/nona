// SPDX-License-Identifier: MIT OR Apache-2.0

//! Why something is not used, or not sent.

use core::fmt;

use nona_cbor::WriteError;
use nona_coap::BadBlock;

/// Why a descriptor or an answer is not used, or why a request is not sent. The names are those of
/// the specification: `spec/04-descriptor.md`, section 4, and `spec/03-node-interface.md`, sections
/// 5.2 and 5.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// The descriptor is longer than any.
    TooLong,
    /// It is not in the strict form, or a payload does not have the right form.
    Malformed,
    /// The node speaks another version of the protocol.
    Version,
    /// The descriptor does not have the right form.
    BadContent,
    /// It uses a semantic type in another way than the registry says.
    Registry,
    /// The node has no capability with this number.
    NoCapability,
    /// This cannot be done with it.
    Method,
    /// There are too many values, or too few.
    Count,
    /// A value has the wrong type.
    Type,
    /// A value has the right type, and is not allowed.
    OutOfRange,
    /// The answer has an option that must not be ignored, and that nobody expects.
    BadOption,
    /// The answer has a code that does not go with the request.
    Code,
    /// A block of the descriptor cannot be used.
    Block(BadBlock),
    /// The buffer is too small.
    NoSpace {
        /// The size that would have been enough.
        needed: usize,
    },
}

impl Refusal {
    /// The name in the specification. Only `no-space` is about this library alone.
    pub const fn name(self) -> &'static str {
        match self {
            Refusal::TooLong => "too-long",
            Refusal::Malformed => "malformed",
            Refusal::Version => "version",
            Refusal::BadContent => "bad-content",
            Refusal::Registry => "registry",
            Refusal::NoCapability => "no-capability",
            Refusal::Method => "method",
            Refusal::Count => "count",
            Refusal::Type => "type",
            Refusal::OutOfRange => "out-of-range",
            Refusal::BadOption => "bad-option",
            Refusal::Code => "code",
            Refusal::Block(block) => block.name(),
            Refusal::NoSpace { .. } => "no-space",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "refused: {}", self.name())
    }
}

impl core::error::Error for Refusal {}

impl From<BadBlock> for Refusal {
    fn from(block: BadBlock) -> Self {
        Refusal::Block(block)
    }
}

/// Only the size of a buffer can be wrong, or what the caller has given for a descriptor.
impl From<WriteError> for Refusal {
    fn from(error: WriteError) -> Self {
        match error {
            WriteError::NoSpace { needed } => Refusal::NoSpace { needed },
            WriteError::Refused(_) => Refusal::BadContent,
        }
    }
}

impl From<nona_coap::WriteError> for Refusal {
    fn from(error: nona_coap::WriteError) -> Self {
        match error {
            nona_coap::WriteError::NoSpace { needed } => Refusal::NoSpace { needed },
            // The options are written in their order, so this never happens.
            nona_coap::WriteError::Impossible => Refusal::BadContent,
        }
    }
}
