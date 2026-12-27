// SPDX-License-Identifier: MIT OR Apache-2.0

//! Descriptions of data (`spec/04-descriptor.md`, section 2.2), and the values themselves
//! (`spec/03-node-interface.md`, section 2.2).

#[cfg(kani)]
pub(crate) mod proofs;

use core::fmt;

use nona_cbor::{Item, Value as Cbor, Writer};

use crate::form::{array, int, number};
use crate::{Few, Refusal, Unit};

const TRUTH: i64 = 1;
const INTEGER: i64 = 2;
const CHOICE: i64 = 3;
const TEXT: i64 = 4;
const BYTES: i64 = 5;

const MOST_DECIMALS: u8 = 9;

/// What a value can be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Data {
    /// `true` or `false`.
    Truth,
    /// A whole number that counts decimal parts of a unit.
    Integer(Integer),
    /// One of up to 32 possibilities.
    Choice(Choices),
    /// Text of at most so many bytes in UTF-8, one at least.
    Text {
        /// So many.
        longest: u8,
    },
    /// At most so many bytes, one at least.
    Bytes {
        /// So many.
        longest: u8,
    },
}

/// Which whole numbers a value can be, and what they count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Integer {
    /// The unit.
    pub unit: Unit,
    /// How many digits stand behind the decimal point, from 0 to 9. With one, 215 is 21.5.
    pub decimals: u8,
    /// The lowest value, counted in the same way.
    pub lowest: i64,
    /// The highest value. It is not below the lowest.
    pub highest: i64,
}

/// Which possibilities there are to choose from: numbers from 0 to 31.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Choices(u32);

impl Choices {
    /// These numbers. `None` if there is none among them, or one above 31.
    pub fn new(numbers: &[u8]) -> Option<Self> {
        numbers
            .iter()
            .try_fold(0, |set, &number| {
                Some(set | 1u32.checked_shl(number.into())?)
            })
            .and_then(Self::from_set)
    }

    /// The set of the numbers n for which 2^n is a part of this sum. `None` if it is empty.
    pub const fn from_set(set: u32) -> Option<Self> {
        match set {
            0 => None,
            _ => Some(Choices(set)),
        }
    }

    /// The same sum.
    pub const fn set(self) -> u32 {
        self.0
    }

    /// Whether this number is one of them.
    pub fn has(self, number: i64) -> bool {
        u32::try_from(number)
            .ok()
            .and_then(|number| 1u32.checked_shl(number))
            .is_some_and(|bit| self.0 & bit != 0)
    }
}

impl Data {
    /// Whether it can be in a report. A node has to remember what it has reported last, and does
    /// not do so for text and bytes.
    pub(crate) fn is_number(&self) -> bool {
        matches!(self, Data::Truth | Data::Integer(_) | Data::Choice(_))
    }

    /// Whether a value of one is a value of the other, apart from the limits.
    pub(crate) fn counts_the_same_as(&self, other: &Data) -> bool {
        match (*self, *other) {
            (Data::Integer(one), Data::Integer(other)) => {
                one.unit == other.unit && one.decimals == other.decimals
            }
            _ => core::mem::discriminant(self) == core::mem::discriminant(other),
        }
    }

    /// The rules that the type leaves open.
    pub(crate) fn is_right(&self) -> bool {
        match *self {
            Data::Truth => true,
            Data::Integer(integer) => {
                integer.decimals <= MOST_DECIMALS && integer.lowest <= integer.highest
            }
            Data::Choice(choices) => choices.0 != 0,
            Data::Text { longest } | Data::Bytes { longest } => longest > 0,
        }
    }

    /// Takes out what is needed. Whoever calls this writes it again and compares.
    pub(crate) fn find(item: &Item<'_>) -> Option<Self> {
        let mut parts = array(item)?;
        Some(match int(&parts.next()?)? {
            TRUTH => Data::Truth,
            INTEGER => Data::Integer(Integer {
                unit: Unit(number(&parts.next()?)?),
                decimals: number(&parts.next()?)?,
                lowest: int(&parts.next()?)?,
                highest: int(&parts.next()?)?,
            }),
            CHOICE => Data::Choice(Choices(number(&parts.next()?)?)),
            TEXT => Data::Text {
                longest: number(&parts.next()?)?,
            },
            BYTES => Data::Bytes {
                longest: number(&parts.next()?)?,
            },
            _ => return None,
        })
    }

    pub(crate) fn put(&self, writer: &mut Writer<'_>) {
        match *self {
            Data::Truth => writer.array(1).int(TRUTH),
            Data::Integer(integer) => writer
                .array(5)
                .int(INTEGER)
                .int(integer.unit.0.into())
                .int(integer.decimals.into())
                .int(integer.lowest)
                .int(integer.highest),
            Data::Choice(choices) => writer.array(2).int(CHOICE).int(choices.0.into()),
            Data::Text { longest } => writer.array(2).int(TEXT).int(longest.into()),
            Data::Bytes { longest } => writer.array(2).int(BYTES).int(longest.into()),
        };
    }

    /// Whether this value fits: first its type, and then whether it is one that is allowed. No
    /// value at all has the wrong type.
    pub fn check(&self, value: &Value<'_>) -> Result<(), Refusal> {
        let is_allowed = match (*self, *value) {
            (Data::Truth, Value::Truth(_)) => true,
            (Data::Integer(integer), Value::Number(number)) => {
                (integer.lowest..=integer.highest).contains(&number)
            }
            (Data::Choice(choices), Value::Number(number)) => choices.has(number),
            (Data::Text { longest }, Value::Text(text)) => text.len() <= longest.into(),
            (Data::Bytes { longest }, Value::Bytes(bytes)) => bytes.len() <= longest.into(),
            _ => return Err(Refusal::Type),
        };
        is_allowed.then_some(()).ok_or(Refusal::OutOfRange)
    }
}

impl Integer {
    /// A number that is counted like this, for people: with its decimal point, and with its unit. If
    /// that is not known here, its number stands there.
    ///
    /// ```
    /// use nona_capability::{Integer, Unit};
    ///
    /// let tenths = Integer { unit: Unit::CELSIUS, decimals: 1, lowest: -400, highest: 1250 };
    /// assert_eq!(tenths.show(215).to_string(), "21.5 °C");
    /// assert_eq!(tenths.show(-5).to_string(), "-0.5 °C");
    /// ```
    pub fn show(self, number: i64) -> impl fmt::Display {
        Shown {
            number,
            decimals: self.decimals,
            unit: self.unit,
        }
    }
}

struct Shown {
    number: i64,
    decimals: u8,
    unit: Unit,
}

impl fmt::Display for Shown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let parts = 10u64.checked_pow(self.decimals.into()).unwrap_or(u64::MAX);
        let number = self.number.unsigned_abs();
        let sign = if self.number < 0 { "-" } else { "" };
        let whole = number.checked_div(parts).unwrap_or(0);
        write!(f, "{sign}{whole}")?;
        if self.decimals > 0 {
            let rest = number.checked_rem(parts).unwrap_or(0);
            write!(f, ".{rest:0digits$}", digits = self.decimals.into())?;
        }
        match self.unit.symbol() {
            Some("") => Ok(()),
            Some(symbol) => write!(f, " {symbol}"),
            None => write!(f, " (unit {})", self.unit.0),
        }
    }
}

/// A single value, as it stands in a request or in an answer. What a number means is up to the
/// descriptor: it can be an integer or a choice.
///
/// **Text and bytes that come from a node must not get to a model.** Whoever has stolen a node can
/// write anything there.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Value<'a> {
    /// The node has no value here at the moment. This can only stand in an answer.
    Nothing,
    /// `true` or `false`.
    Truth(bool),
    /// An integer, or the number of a choice.
    Number(i64),
    /// Text.
    Text(&'a str),
    /// Bytes.
    Bytes(&'a [u8]),
}

/// Shows no more than the size of text and bytes: they may be confidential.
impl fmt::Debug for Value<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Nothing => f.write_str("Nothing"),
            Value::Truth(value) => write!(f, "Truth({value})"),
            Value::Number(value) => write!(f, "Number({value})"),
            Value::Text(content) => write!(f, "Text({} bytes)", content.len()),
            Value::Bytes(content) => write!(f, "Bytes({} bytes)", content.len()),
        }
    }
}

impl<'a> Value<'a> {
    /// `None` for an array or a map, which no value is.
    pub(crate) fn find(item: &Item<'a>) -> Option<Self> {
        match item.value() {
            Cbor::Null => Some(Value::Nothing),
            Cbor::Bool(value) => Some(Value::Truth(value)),
            Cbor::Int(value) => Some(Value::Number(value)),
            Cbor::Text(content) => Some(Value::Text(content)),
            Cbor::Bytes(content) => Some(Value::Bytes(content)),
            Cbor::Array(_) | Cbor::Map(_) => None,
        }
    }

    pub(crate) fn put(&self, writer: &mut Writer<'_>) {
        match *self {
            Value::Nothing => writer.null(),
            Value::Truth(value) => writer.bool(value),
            Value::Number(value) => writer.int(value),
            Value::Text(content) => writer.text(content),
            Value::Bytes(content) => writer.bytes(content),
        };
    }
}

/// Checks the values of a request, one after the other. The first one that is wrong decides.
pub(crate) fn check_all(wanted: &Few<Data>, values: &[Value<'_>]) -> Result<(), Refusal> {
    if values.len() != wanted.len() {
        return Err(Refusal::Count);
    }
    wanted
        .iter()
        .zip(values)
        .try_for_each(|(data, value)| data.check(value))
}
