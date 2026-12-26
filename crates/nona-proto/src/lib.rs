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

#[cfg(test)]
mod tests {
    use super::{PROTOCOL_VERSION, Role};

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
    fn every_role_has_a_number_of_its_own() {
        for number in -300..300 {
            let role = Role::from_number(number);
            assert_eq!(role.is_some(), (1..=3).contains(&number));
            assert!(role.is_none_or(|role| role.number() == number));
        }
    }
}
