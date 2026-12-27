// SPDX-License-Identifier: MIT OR Apache-2.0

//! Protocol types and assigned numbers for Nona, as defined in `spec/`.
//!
//! This crate is the Rust half of the contract between the Head (Rust) and
//! the Extension firmware (C, in `firmware/core`). The specification is the
//! source of truth, and both implementations are checked against the same
//! test vectors in `spec/vectors/` (ADR-0015).
//!
//! Nothing here is stable: the protocol version is 0.

/// Version of the Nona protocol this crate implements.
///
/// Version 0 means pre-release: anything may change between commits.
/// The firmware defines the same number as `NONA_PROTOCOL_VERSION` in
/// `firmware/core/include/nona/nona.h`, and a test below keeps the two equal.
pub const PROTOCOL_VERSION: u8 = 0;

/// What a holder of a realm credential is (ADR-0003).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// An always-on computer that holds context and policy, manages
    /// Extension nodes and is the only way in or out of the perimeter.
    Head,
    /// A microcontroller node that operates sensors, motors, actuators and
    /// radio channels, and talks only to its home Head.
    Extension,
    /// A person's device or program, such as a phone or the command line.
    Client,
}

impl Role {
    /// The number that stands for it in a credential (`spec/01-credentials.md`, section 3.1).
    pub const fn number(self) -> i64 {
        match self {
            Role::Head => 1,
            Role::Extension => 2,
            Role::Client => 3,
        }
    }

    /// The role with this number, if there is one.
    pub const fn from_number(number: i64) -> Option<Self> {
        match number {
            1 => Some(Role::Head),
            2 => Some(Role::Extension),
            3 => Some(Role::Client),
            _ => None,
        }
    }

    /// Its name in the test vectors and in logs.
    pub const fn name(self) -> &'static str {
        match self {
            Role::Head => "head",
            Role::Extension => "extension",
            Role::Client => "client",
        }
    }
}

/// Why a node does not do what it was asked (`spec/00-conventions.md`, section 2). Its answer has
/// the code and the number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    /// The request has an option that the node may not ignore and does not know.
    BadOption,
    /// There is nothing at this path.
    NoResource,
    /// The request was made for another descriptor than the one that the node has.
    OtherDescriptor,
    /// The node has no capability with this number.
    NoCapability,
    /// This cannot be done with it.
    Method,
    /// The payload does not have the right form.
    Malformed,
    /// It has too many values, or too few.
    Count,
    /// A value has the wrong type.
    Type,
    /// A value has the right type, and is not allowed.
    OutOfRange,
    /// The command has to prove that it is new.
    Stale,
    /// The node cannot do this now, and has not begun.
    Unavailable,
    /// The node has begun, and it did not work.
    Failed,
    /// The value of a Block option has more than three bytes.
    BlockLength,
    /// It states a size that does not exist.
    BlockSize,
    /// The payload does not have the size that the option states.
    BlockPayload,
    /// A block before this one is missing, or belongs to another body.
    Incomplete,
    /// The body becomes larger than it may be.
    TooLarge,
    /// The body ends before this block.
    NoSuchBlock,
}

impl Reason {
    /// All of them, in the order of their numbers.
    pub const ALL: [Reason; 18] = [
        Reason::BadOption,
        Reason::NoResource,
        Reason::OtherDescriptor,
        Reason::NoCapability,
        Reason::Method,
        Reason::Malformed,
        Reason::Count,
        Reason::Type,
        Reason::OutOfRange,
        Reason::Stale,
        Reason::Unavailable,
        Reason::Failed,
        Reason::BlockLength,
        Reason::BlockSize,
        Reason::BlockPayload,
        Reason::Incomplete,
        Reason::TooLarge,
        Reason::NoSuchBlock,
    ];

    /// The number that stands for it in an answer.
    pub const fn number(self) -> u16 {
        // The first one has the number 1.
        self as u16 + 1
    }

    /// The reason with this number. There can be more of them in a later version.
    pub fn from_number(number: u16) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|reason| reason.number() == number)
    }

    /// The code of the answer in one byte, as CoAP has it: three bits for the class and five for
    /// the detail.
    pub const fn code(self) -> u8 {
        match self {
            Reason::Malformed
            | Reason::Count
            | Reason::Type
            | Reason::OutOfRange
            | Reason::BlockSize
            | Reason::BlockPayload
            | Reason::NoSuchBlock => 0x80,
            Reason::Stale => 0x81,
            Reason::BadOption | Reason::BlockLength => 0x82,
            Reason::NoResource | Reason::OtherDescriptor | Reason::NoCapability => 0x84,
            Reason::Method => 0x85,
            Reason::Incomplete => 0x88,
            Reason::TooLarge => 0x8d,
            Reason::Failed => 0xa0,
            Reason::Unavailable => 0xa3,
        }
    }

    /// Its name in the specification.
    pub const fn name(self) -> &'static str {
        match self {
            Reason::BadOption => "bad-option",
            Reason::NoResource => "no-resource",
            Reason::OtherDescriptor => "other-descriptor",
            Reason::NoCapability => "no-capability",
            Reason::Method => "method",
            Reason::Malformed => "malformed",
            Reason::Count => "count",
            Reason::Type => "type",
            Reason::OutOfRange => "out-of-range",
            Reason::Stale => "stale",
            Reason::Unavailable => "unavailable",
            Reason::Failed => "failed",
            Reason::BlockLength => "block-length",
            Reason::BlockSize => "block-size",
            Reason::BlockPayload => "block-payload",
            Reason::Incomplete => "incomplete",
            Reason::TooLarge => "too-large",
            Reason::NoSuchBlock => "no-such-block",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{PROTOCOL_VERSION, Reason, Role};

    /// The C header is the firmware's copy of the protocol version.
    const FIRMWARE_HEADER: &str = include_str!("../../../firmware/core/include/nona/nona.h");

    #[test]
    fn firmware_header_declares_the_same_protocol_version() {
        let declared = FIRMWARE_HEADER
            .lines()
            .find_map(|line| line.strip_prefix("#define NONA_PROTOCOL_VERSION "))
            .expect("nona.h defines NONA_PROTOCOL_VERSION")
            .trim()
            .parse::<u8>()
            .expect("NONA_PROTOCOL_VERSION is a small integer");
        assert_eq!(declared, PROTOCOL_VERSION);
    }

    #[test]
    fn every_reason_has_a_number_of_its_own() {
        for (number, reason) in (1..).zip(Reason::ALL) {
            assert_eq!(reason.number(), number);
            assert!(matches!(reason.code() >> 5, 4 | 5));
        }
        for number in 0..=u16::MAX {
            let reason = Reason::from_number(number);
            assert_eq!(reason.is_some(), (1..=18).contains(&number));
            assert!(reason.is_none_or(|reason| reason.number() == number));
        }
    }

    /// The table in the specification has the same numbers, names and codes.
    #[test]
    fn every_reason_is_as_the_specification_says() {
        const CHAPTER: &str = include_str!("../../../spec/00-conventions.md");
        let row = |line: &'static str| {
            let mut cells = line.split('|').map(str::trim).skip(1);
            let number: u16 = cells.next()?.parse().ok()?;
            let name = cells.next()?.strip_prefix('`')?.strip_suffix('`')?;
            let (class, detail) = cells.next()?.split_once('.')?;
            let code = class.parse::<u8>().ok()? << 5 | detail.parse::<u8>().ok()?;
            Some((number, name, code))
        };
        // The table of section 1.3 has numbers in front, too, but no codes.
        let stated: Vec<_> = CHAPTER.lines().filter_map(row).collect();
        let here = Reason::ALL.map(|reason| (reason.number(), reason.name(), reason.code()));
        assert_eq!(stated, here);
    }

    #[test]
    fn every_role_has_a_number_of_its_own() {
        for number in -300..300 {
            let role = Role::from_number(number);
            assert_eq!(role.is_some(), (1..=3).contains(&number));
            assert!(role.is_none_or(|role| role.number() == number));
        }
    }
}
