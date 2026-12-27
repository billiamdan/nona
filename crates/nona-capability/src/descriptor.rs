// SPDX-License-Identifier: MIT OR Apache-2.0

//! The whole descriptor (`spec/04-descriptor.md`). The numbers in the comments are the rows of the
//! table in section 4 there.

#[cfg(kani)]
pub(crate) mod proofs;

use core::fmt;

use nona_cbor::{Entries, Item, Writer};
use nona_crypto::Hash;
use nona_proto::PROTOCOL_VERSION;

use crate::form::{bytes, entries, get, int, number};
use crate::{Board, Capability, Kind, Links, Refusal, registry};

const VERSION: i64 = 0;
const FACTS: i64 = 1;
const CAPABILITIES: i64 = 2;

const BOARD: i64 = 1;
const FIRMWARE: i64 = 2;
const LINKS: i64 = 3;
const SLEEP: i64 = 4;

/// What a node says about itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Facts {
    /// Which hardware it is.
    pub board: Board,
    /// The SHA-256 digest of the firmware that it runs. **It only claims that.**
    pub firmware: [u8; 32],
    /// The links that it can use, one at least.
    pub links: Links,
    /// For how many seconds it may not listen, at most.
    pub sleep: u32,
}

impl Facts {
    /// What the CDDL demands of them, and the types leave open.
    fn is_right(&self) -> bool {
        self.board.0 > 0 && self.links.0 > 0
    }

    fn read(item: &Item<'_>) -> Option<Self> {
        let facts = Facts {
            board: Board(number(&get(item, BOARD)?)?),
            firmware: bytes(&get(item, FIRMWARE)?)?.try_into().ok()?,
            links: Links(number(&get(item, LINKS)?)?),
            sleep: number(&get(item, SLEEP)?)?,
        };
        // No key can be there twice, so there is nothing else if there are no more than these.
        (entries(item)?.count() == 4 && facts.is_right()).then_some(facts)
    }

    fn put(&self, writer: &mut Writer<'_>) {
        writer.map(4).int(BOARD).int(self.board.0.into());
        writer.int(FIRMWARE).bytes(&self.firmware);
        writer.int(LINKS).int(self.links.0.into());
        writer.int(SLEEP).int(self.sleep.into());
    }
}

/// The first characters of the hash of a descriptor, which stand in the path of every request.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ShortHash([u8; 4]);

impl ShortHash {
    /// Section 5: three bytes in base64url (RFC 4648), which are four characters.
    pub(crate) fn of([first, second, third]: [u8; 3]) -> Self {
        let bits = u32::from_be_bytes([0, first, second, third]);
        ShortHash(
            [18, 12, 6, 0].map(|place| match (bits >> place) as u8 & 63 {
                number @ 0..=25 => b'A'.wrapping_add(number),
                number @ 26..=51 => b'a'.wrapping_add(number.wrapping_sub(26)),
                number @ 52..=61 => b'0'.wrapping_add(number.wrapping_sub(52)),
                62 => b'-',
                _ => b'_',
            }),
        )
    }

    /// Its characters.
    pub fn as_str(&self) -> &str {
        // They are all letters, digits, hyphens and underscores.
        core::str::from_utf8(&self.0).unwrap_or_default()
    }
}

impl fmt::Display for ShortHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for ShortHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What is different in a descriptor that a node shows now (section 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Difference {
    /// Nothing.
    None,
    /// Only the digest of the firmware. The Head notes that, and goes on with the new descriptor.
    Firmware,
    /// More than that. **The node is set aside until the owner has approved the new one,** or until
    /// it shows the old one again.
    Offer,
}

/// A descriptor that has passed every check.
#[derive(Clone)]
pub struct Descriptor<'a> {
    encoded: &'a [u8],
    facts: Facts,
    capabilities: Entries<'a>,
    hash: [u8; 32],
}

impl<'a> Descriptor<'a> {
    /// No descriptor is longer.
    pub const MAX_SIZE: usize = 4096;

    /// Reads one that has arrived, or that was stored.
    pub fn read(encoded: &'a [u8]) -> Result<Self, Refusal> {
        // 1
        if encoded.len() > Self::MAX_SIZE {
            return Err(Refusal::TooLong);
        }
        // 2
        let record = Item::read(encoded).map_err(|_| Refusal::Malformed)?;
        let version = get(&record, VERSION).and_then(|version| int(&version));
        // 3
        if version.ok_or(Refusal::Malformed)? != PROTOCOL_VERSION.into() {
            return Err(Refusal::Version);
        }
        // 4
        let descriptor = Self::find(encoded, &record).ok_or(Refusal::BadContent)?;
        // 5
        let is_allowed = |(_, capability): (u8, Capability)| {
            let about = capability.about().and_then(|it| descriptor.capability(it));
            registry::allows(&capability, about.map(|it| it.what))
        };
        if !descriptor.capabilities().all(is_allowed) {
            return Err(Refusal::Registry);
        }
        Ok(descriptor)
    }

    /// Reads one that has passed [`Descriptor::read`] before, without its rules. With many
    /// capabilities these take most of the time, and a Head needs the descriptor of a node for
    /// every message of that node.
    ///
    /// `None` if there is no such record at all. **If it has not passed before, whatever comes out
    /// of it can be against the rules.**
    pub fn read_again(encoded: &'a [u8]) -> Option<Self> {
        Self::parts(encoded, &Item::read(encoded).ok()?)
    }

    fn parts(encoded: &'a [u8], record: &Item<'a>) -> Option<Self> {
        Some(Descriptor {
            encoded,
            facts: Facts::read(&get(record, FACTS)?)?,
            capabilities: entries(&get(record, CAPABILITIES)?)?,
            hash: Hash::Sha256.of(&[encoded]).as_slice().try_into().ok()?,
        })
    }

    fn find(encoded: &'a [u8], record: &Item<'a>) -> Option<Self> {
        let descriptor = Self::parts(encoded, record)?;
        // As with the facts, nothing else can be there.
        if entries(record)?.count() != 3
            || !descriptor.capabilities.clone().all(|(key, value)| {
                number::<u8>(&key).is_some_and(|number| number > 0)
                    && Capability::read(&value).is_some()
            })
        {
            return None;
        }
        let can_be_read = |number| {
            let found = descriptor.capability(number);
            found.is_some_and(|it| it.is_readable() && matches!(it.kind, Kind::Property(_)))
        };
        let is_right = descriptor
            .capabilities()
            .all(|(_, capability)| capability.about().is_none_or(can_be_read));
        is_right.then_some(descriptor)
    }

    /// Writes one. The capabilities stand in the order of their numbers. What a reader would refuse
    /// is refused here, too.
    pub fn write(
        facts: &Facts,
        capabilities: &[(u8, Capability)],
        buffer: &'a mut [u8],
    ) -> Result<Self, Refusal> {
        let mut writer = Writer::new(buffer);
        writer.map(3).int(VERSION).int(PROTOCOL_VERSION.into());
        writer.int(FACTS);
        facts.put(&mut writer);
        writer.int(CAPABILITIES).map(capabilities.len());
        for (number, capability) in capabilities {
            writer.int((*number).into());
            capability.put(&mut writer);
        }
        Self::read(writer.finish()?.encoded())
    }

    /// Its bytes, to be stored together with the node.
    pub fn encoded(&self) -> &'a [u8] {
        self.encoded
    }

    /// What the node says about itself.
    pub fn facts(&self) -> &Facts {
        &self.facts
    }

    /// The SHA-256 digest of its bytes.
    pub fn hash(&self) -> &[u8; 32] {
        &self.hash
    }

    /// The beginning of the hash, as it stands in the path of every request.
    pub fn short_hash(&self) -> ShortHash {
        let [first, second, third, ..] = self.hash;
        ShortHash::of([first, second, third])
    }

    /// All capabilities with their numbers, the lowest one first.
    pub fn capabilities(&self) -> impl Iterator<Item = (u8, Capability)> + Clone + '_ {
        // All of them have been read before, so none is left out.
        self.capabilities
            .clone()
            .filter_map(|(key, value)| Some((number(&key)?, Capability::read(&value)?)))
    }

    /// The capability with this number, if there is one.
    pub fn capability(&self, number: u8) -> Option<Capability> {
        let is_this = |(key, _): &(Item<'_>, Item<'_>)| crate::form::number(key) == Some(number);
        let (_, value) = self.capabilities.clone().find(is_this)?;
        Capability::read(&value)
    }

    /// What is different in another descriptor of the same node. This one is the one that the owner
    /// has approved.
    pub fn compare(&self, new: &Descriptor<'_>) -> Difference {
        if self.encoded == new.encoded {
            return Difference::None;
        }
        let same_facts = Facts {
            firmware: self.facts.firmware,
            ..new.facts
        };
        // One value has one encoding, so the bytes say it.
        let (old, new) = (self.capabilities.clone(), new.capabilities.clone());
        let is_same = same_facts == self.facts
            && old.clone().count() == new.clone().count()
            && old
                .zip(new)
                .all(|((a, b), (c, d))| a.encoded() == c.encoded() && b.encoded() == d.encoded());
        if is_same {
            Difference::Firmware
        } else {
            Difference::Offer
        }
    }

    /// Whether this number has the same meaning in another descriptor of the same node (section 5).
    /// **Whatever a Head has stored about any other number, such as a name, a policy or a rule,
    /// ends when that descriptor takes the place of this one.**
    pub fn keeps_its_meaning(&self, new: &Descriptor<'_>, number: u8) -> bool {
        let is_same = |number| match (self.capability(number), new.capability(number)) {
            (Some(before), Some(after)) => before.means_the_same_as(&after),
            _ => false,
        };
        // What an action is about is a property, and that is about nothing.
        let about = self.capability(number).and_then(|it| it.about());
        is_same(number) && about.is_none_or(is_same)
    }
}

impl fmt::Debug for Descriptor<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Descriptor({}, {} bytes)",
            self.short_hash(),
            self.encoded.len()
        )
    }
}
