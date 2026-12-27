// SPDX-License-Identifier: MIT OR Apache-2.0

//! One capability of a node (`spec/04-descriptor.md`, section 2).

#[cfg(kani)]
pub(crate) mod proofs;

use nona_cbor::{Item, Writer};

use crate::form::{array, boolean, get, int, number};
use crate::{Data, Few, Refusal, SemanticType};

const KIND: i64 = 1;
const WHAT: i64 = 2;
const ACCESS: i64 = 3;
const VALUES: i64 = 4;
const TIER: i64 = 5;
const REPORT: i64 = 6;
const ARGUMENTS: i64 = 7;
const RESULTS: i64 = 8;
const REPEATABLE: i64 = 9;
const ABOUT: i64 = 10;

const PROPERTY: i64 = 1;
const ACTION: i64 = 2;
const EVENT: i64 = 3;

const READ: i64 = 1;
const WRITE: i64 = 2;
const FOLLOW: i64 = 4;

/// One thing that a node offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capability {
    /// What it is.
    pub what: SemanticType,
    /// Its kind, and everything else about it.
    pub kind: Kind,
}

/// The three kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Something that has a value.
    Property(Property),
    /// Something that the node can do.
    Action(Action),
    /// Something that happens.
    Event(Event),
}

/// Something that has a value, or several that belong together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Property {
    /// One at least.
    pub values: Few<Data>,
    /// Whether it can be read.
    pub is_readable: bool,
    /// Whether it can be written, and how much harm that can do.
    pub written: Option<Tier>,
    /// Whether it can be followed, and how often it is reported then. What can be followed can also
    /// be read.
    pub followed: Option<Report>,
}

/// Something that the node can do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Action {
    /// What it has to be told.
    pub arguments: Few<Data>,
    /// What it says when it is done, or has begun.
    pub results: Few<Data>,
    /// How much harm it can do.
    pub tier: Tier,
    /// Whether doing it twice is the same as doing it once. **Any other action must not be invoked
    /// again by a program if its outcome is unknown** (`spec/03-node-interface.md`, section 4.3).
    pub is_repeatable: bool,
    /// The number of the property that it changes, or in which its progress shows.
    pub about: Option<u8>,
}

/// Something that happens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Event {
    /// What each of them has to say.
    pub values: Few<Data>,
    /// How often it is reported to whoever follows it.
    pub report: Report,
}

/// How much harm a command can do. To read is always harmless and has no tier here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    /// It can be taken back, and does no harm.
    Routine,
    /// It costs money, comfort or privacy, or is hard to undo.
    Consequential,
    /// It is about safety or security.
    Critical,
}

impl Tier {
    /// The number that stands for it in a descriptor.
    pub const fn number(self) -> u8 {
        match self {
            Tier::Routine => 1,
            Tier::Consequential => 2,
            Tier::Critical => 3,
        }
    }

    fn from_number(number: i64) -> Option<Self> {
        match number {
            1 => Some(Tier::Routine),
            2 => Some(Tier::Consequential),
            3 => Some(Tier::Critical),
            _ => None,
        }
    }

    /// Whether the node demands a proof that such a command is new (`spec/03-node-interface.md`,
    /// section 4.2). Then it takes one more way there and back.
    pub const fn needs_proof(self) -> bool {
        !matches!(self, Tier::Routine)
    }
}

/// How often a node reports something that is followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    /// So many milliseconds pass between two reports at least, from 100 to 3,600,000.
    pub pause: u32,
    /// So many seconds pass between two reports at most, from 10 to 3,600. It is not shorter than
    /// the pause.
    pub holds: u32,
    /// An integer that has changed by less is not reported for that. It is there if one of the
    /// values is an integer, and otherwise not.
    pub step: Option<i64>,
}

impl Report {
    fn is_right_for(&self, values: &Few<Data>, may_have_step: bool) -> bool {
        let has_integer = values.iter().any(|data| matches!(data, Data::Integer(_)));
        (100..=3_600_000).contains(&self.pause)
            && (10..=3_600).contains(&self.holds)
            && u64::from(self.pause) <= u64::from(self.holds).saturating_mul(1000)
            && self.step.is_some() == (has_integer && may_have_step)
            && self.step.is_none_or(|step| step >= 1)
            && values.iter().all(|data| data.is_number())
    }

    fn find(item: &Item<'_>) -> Option<Self> {
        let mut parts = array(item)?;
        Some(Report {
            pause: number(&parts.next()?)?,
            holds: number(&parts.next()?)?,
            step: match parts.next() {
                Some(step) => Some(int(&step)?),
                None => None,
            },
        })
    }

    fn put(&self, writer: &mut Writer<'_>) {
        writer.array(if self.step.is_some() { 3 } else { 2 });
        writer.int(self.pause.into()).int(self.holds.into());
        if let Some(step) = self.step {
            writer.int(step);
        }
    }
}

impl Property {
    fn access(&self) -> i64 {
        // They are different bits, so this is their sum.
        (if self.is_readable { READ } else { 0 })
            | (if self.written.is_some() { WRITE } else { 0 })
            | (if self.followed.is_some() { FOLLOW } else { 0 })
    }
}

impl Capability {
    /// No capability has more bytes in a descriptor: eight integers with nine bytes for each limit,
    /// and what stands around them.
    pub(crate) const MAX_SIZE: usize = 256;

    /// Whether it can be read, and so has a value to show.
    pub fn is_readable(&self) -> bool {
        match &self.kind {
            Kind::Property(property) => property.is_readable,
            Kind::Action(_) => false,
            Kind::Event(_) => true,
        }
    }

    /// How much harm a command to it can do, if there is any command.
    pub fn tier(&self) -> Option<Tier> {
        match &self.kind {
            Kind::Property(property) => property.written,
            Kind::Action(action) => Some(action.tier),
            Kind::Event(_) => None,
        }
    }

    /// How it is reported, if it can be followed.
    pub fn report(&self) -> Option<Report> {
        match &self.kind {
            Kind::Property(property) => property.followed,
            Kind::Action(_) => None,
            Kind::Event(event) => Some(event.report),
        }
    }

    /// The property that it is about, if it is an action that has one.
    pub fn about(&self) -> Option<u8> {
        match &self.kind {
            Kind::Action(action) => action.about,
            Kind::Property(_) | Kind::Event(_) => None,
        }
    }

    /// Whether whatever refers to this one can also refer to that: the kind, the semantic type, the
    /// tier, what it is about, and what every number counts.
    pub(crate) fn means_the_same_as(&self, other: &Capability) -> bool {
        let is_same = |ours: &Few<Data>, theirs: &Few<Data>| {
            let mut both = ours.iter().zip(theirs.iter());
            ours.len() == theirs.len() && both.all(|(our, their)| our.counts_the_same_as(&their))
        };
        self.what == other.what
            && self.tier() == other.tier()
            && self.about() == other.about()
            && match (&self.kind, &other.kind) {
                (Kind::Property(ours), Kind::Property(theirs)) => {
                    is_same(&ours.values, &theirs.values)
                }
                (Kind::Action(ours), Kind::Action(theirs)) => {
                    is_same(&ours.arguments, &theirs.arguments)
                        && is_same(&ours.results, &theirs.results)
                }
                (Kind::Event(ours), Kind::Event(theirs)) => is_same(&ours.values, &theirs.values),
                _ => false,
            }
    }

    /// The rules that the types leave open. Whether the property is there that an action is about
    /// is up to the whole descriptor.
    pub(crate) fn is_right(&self) -> bool {
        let is_right = |values: &Few<Data>| values.iter().all(|data| data.is_right());
        self.what.0 > 0
            && match &self.kind {
                Kind::Property(property) => {
                    let report = property.followed.as_ref();
                    !property.values.is_empty()
                        && is_right(&property.values)
                        && (property.is_readable || property.written.is_some())
                        && (property.is_readable || report.is_none())
                        && report.is_none_or(|report| report.is_right_for(&property.values, true))
                }
                Kind::Action(action) => {
                    is_right(&action.arguments)
                        && is_right(&action.results)
                        && action.about != Some(0)
                }
                Kind::Event(event) => {
                    is_right(&event.values) && event.report.is_right_for(&event.values, false)
                }
            }
    }

    /// Reads one. It takes out what each kind needs, wherever that stands, and writes it again. So
    /// nothing else can be in there.
    pub(crate) fn read(item: &Item<'_>) -> Option<Self> {
        let capability = Self::find(item).filter(Self::is_right)?;
        let mut again = [0; Self::MAX_SIZE];
        let mut writer = Writer::new(&mut again);
        capability.put(&mut writer);
        let written = writer.finish().ok()?;
        (written.encoded() == item.encoded()).then_some(capability)
    }

    fn find(item: &Item<'_>) -> Option<Self> {
        let list = |label| -> Option<Few<Data>> {
            let mut few = Few::EMPTY;
            for data in array(&get(item, label)?)? {
                few.push(Data::find(&data)?)?;
            }
            Some(few)
        };
        let tier = || Tier::from_number(int(&get(item, TIER)?)?);
        let report = || Report::find(&get(item, REPORT)?);
        let kind = match int(&get(item, KIND)?)? {
            PROPERTY => {
                let access = int(&get(item, ACCESS)?)?;
                Kind::Property(Property {
                    values: list(VALUES)?,
                    is_readable: access & READ != 0,
                    written: match access & WRITE {
                        0 => None,
                        _ => Some(tier()?),
                    },
                    followed: match access & FOLLOW {
                        0 => None,
                        _ => Some(report()?),
                    },
                })
            }
            ACTION => Kind::Action(Action {
                arguments: list(ARGUMENTS)?,
                results: list(RESULTS)?,
                tier: tier()?,
                is_repeatable: boolean(&get(item, REPEATABLE)?)?,
                about: match get(item, ABOUT) {
                    Some(about) => Some(number(&about)?),
                    None => None,
                },
            }),
            EVENT => Kind::Event(Event {
                values: list(VALUES)?,
                report: report()?,
            }),
            _ => return None,
        };
        Some(Capability {
            what: SemanticType(number(&get(item, WHAT)?)?),
            kind,
        })
    }

    /// Writes it as it is. Whether it is right is up to whoever reads it.
    pub(crate) fn put(&self, writer: &mut Writer<'_>) {
        let list = |writer: &mut Writer<'_>, label, few: &Few<Data>| {
            writer.int(label).array(few.len());
            few.iter().for_each(|data| data.put(writer));
        };
        let what = i64::from(self.what.0);
        match &self.kind {
            Kind::Property(property) => {
                let entries = 4usize
                    .saturating_add(property.written.is_some().into())
                    .saturating_add(property.followed.is_some().into());
                writer.map(entries).int(KIND).int(PROPERTY);
                writer.int(WHAT).int(what);
                writer.int(ACCESS).int(property.access());
                list(writer, VALUES, &property.values);
                if let Some(tier) = property.written {
                    writer.int(TIER).int(tier.number().into());
                }
                if let Some(report) = &property.followed {
                    writer.int(REPORT);
                    report.put(writer);
                }
            }
            Kind::Action(action) => {
                writer.map(if action.about.is_some() { 7 } else { 6 });
                writer.int(KIND).int(ACTION).int(WHAT).int(what);
                writer.int(TIER).int(action.tier.number().into());
                list(writer, ARGUMENTS, &action.arguments);
                list(writer, RESULTS, &action.results);
                writer.int(REPEATABLE).bool(action.is_repeatable);
                if let Some(about) = action.about {
                    writer.int(ABOUT).int(about.into());
                }
            }
            Kind::Event(event) => {
                writer.map(4).int(KIND).int(EVENT).int(WHAT).int(what);
                list(writer, VALUES, &event.values);
                writer.int(REPORT);
                event.report.put(writer);
            }
        }
    }

    /// The values that a command to it has to bring, if it can be used like that.
    pub(crate) fn wanted_by_command(&self, is_write: bool) -> Result<&Few<Data>, Refusal> {
        match &self.kind {
            Kind::Property(property) if is_write && property.written.is_some() => {
                Ok(&property.values)
            }
            Kind::Action(action) if !is_write => Ok(&action.arguments),
            _ => Err(Refusal::Method),
        }
    }
}
