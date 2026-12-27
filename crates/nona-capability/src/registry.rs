// SPDX-License-Identifier: MIT OR Apache-2.0

//! The numbers that stand for something: semantic types, units, boards and links
//! (`spec/04-descriptor.md`, section 3). A test compares all of this with the tables there.
//!
//! A node can be newer than its Head. So there can be numbers that nobody knows here, and that is no
//! fault.

use crate::capability::Kind;
use crate::{Capability, Data, Few};

/// What a capability is: a temperature, a switch, a button.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SemanticType(pub u32);

/// The unit that an integer counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Unit(pub u32);

/// Which hardware a node is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Board(pub u32);

/// The links that a node can use, as a set of numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Links(pub u32);

/// What the registry says about a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wanted {
    Truth,
    Integer(Unit),
    Choice,
    Text,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    Property,
    Action,
    /// An action that has to be about a property of this semantic type.
    ActionAbout(SemanticType),
    Event,
}

/// A row of the table: the name, the kind, its values or arguments, and its results.
struct Row(
    SemanticType,
    &'static str,
    Way,
    &'static [Wanted],
    &'static [Wanted],
);

const PLAIN: Wanted = Wanted::Integer(Unit::NONE);
const CODE: &[Wanted] = &[Wanted::Choice, PLAIN, PLAIN];
const METRES: Wanted = Wanted::Integer(Unit::METRES_PER_SECOND_SQUARED);
const DEGREES: Wanted = Wanted::Integer(Unit::DEGREES_PER_SECOND);

const ROWS: &[Row] = &[
    Row(
        SemanticType::TEMPERATURE,
        "temperature",
        Way::Property,
        &[Wanted::Integer(Unit::CELSIUS)],
        &[],
    ),
    Row(
        SemanticType::SWITCH,
        "switch",
        Way::Property,
        &[Wanted::Truth],
        &[],
    ),
    Row(
        SemanticType::TOGGLE,
        "toggle",
        Way::ActionAbout(SemanticType::SWITCH),
        &[],
        &[Wanted::Truth],
    ),
    Row(
        SemanticType::BUTTON,
        "button",
        Way::Event,
        &[Wanted::Choice],
        &[],
    ),
    Row(
        SemanticType::DISPLAY_TEXT,
        "display-text",
        Way::Property,
        &[Wanted::Text],
        &[],
    ),
    Row(
        SemanticType::BRIGHTNESS,
        "brightness",
        Way::Property,
        &[Wanted::Integer(Unit::PER_CENT)],
        &[],
    ),
    Row(
        SemanticType::ACCELERATION,
        "acceleration",
        Way::Property,
        &[METRES, METRES, METRES],
        &[],
    ),
    Row(
        SemanticType::ROTATION,
        "rotation",
        Way::Property,
        &[DEGREES, DEGREES, DEGREES],
        &[],
    ),
    Row(
        SemanticType::INFRARED_SEND,
        "infrared-send",
        Way::Action,
        CODE,
        &[],
    ),
    Row(
        SemanticType::INFRARED_RECEIVED,
        "infrared-received",
        Way::Event,
        CODE,
        &[],
    ),
    Row(
        SemanticType::BATTERY_LEVEL,
        "battery-level",
        Way::Property,
        &[Wanted::Integer(Unit::PER_CENT_OF_BATTERY)],
        &[],
    ),
    Row(
        SemanticType::CHARGING,
        "charging",
        Way::Property,
        &[Wanted::Truth],
        &[],
    ),
];

impl SemanticType {
    /// How warm it is at the sensor.
    pub const TEMPERATURE: Self = Self(1);
    /// Whether something is on, or a contact closed.
    pub const SWITCH: Self = Self(2);
    /// Switches a switch to its other state, and says which one that is.
    pub const TOGGLE: Self = Self(3);
    /// Somebody has pressed a button: 1 for a short press, 2 for a long one.
    pub const BUTTON: Self = Self(4);
    /// What a display shows.
    pub const DISPLAY_TEXT: Self = Self(5);
    /// How bright a display or a lamp is.
    pub const BRIGHTNESS: Self = Self(6);
    /// Along the three axes of the device, gravity included.
    pub const ACCELERATION: Self = Self(7);
    /// Around the three axes of the device.
    pub const ROTATION: Self = Self(8);
    /// Sends an infrared code: the protocol, the address and the command.
    pub const INFRARED_SEND: Self = Self(9);
    /// Such a code has arrived.
    pub const INFRARED_RECEIVED: Self = Self(10);
    /// How much is left in the battery.
    pub const BATTERY_LEVEL: Self = Self(11);
    /// Whether the battery is being charged.
    pub const CHARGING: Self = Self(12);

    fn row(self) -> Option<&'static Row> {
        ROWS.iter().find(|row| row.0 == self)
    }

    /// Its name, if it is known here. **A capability without one must not be offered to a model.**
    pub fn name(self) -> Option<&'static str> {
        self.row().map(|row| row.1)
    }
}

impl Unit {
    /// The number counts something, or is only a number.
    pub const NONE: Self = Self(0);
    /// Degrees Celsius.
    pub const CELSIUS: Self = Self(1);
    /// Per cent of a full battery.
    pub const PER_CENT_OF_BATTERY: Self = Self(2);
    /// Per cent.
    pub const PER_CENT: Self = Self(3);
    /// Metres per second squared.
    pub const METRES_PER_SECOND_SQUARED: Self = Self(4);
    /// Degrees of an angle per second.
    pub const DEGREES_PER_SECOND: Self = Self(5);

    /// What people write behind a number, and nothing for [`Unit::NONE`]. `None` if this unit is not
    /// known here.
    pub const fn symbol(self) -> Option<&'static str> {
        Some(match self {
            Self::NONE => "",
            Self::CELSIUS => "°C",
            Self::PER_CENT_OF_BATTERY | Self::PER_CENT => "%",
            Self::METRES_PER_SECOND_SQUARED => "m/s²",
            Self::DEGREES_PER_SECOND => "°/s",
            _ => return None,
        })
    }

    /// Its name in the registries of SenML (RFC 8428 and RFC 8798), if it has one.
    pub const fn senml(self) -> Option<&'static str> {
        Some(match self {
            Self::CELSIUS => "Cel",
            Self::PER_CENT_OF_BATTERY => "%EL",
            Self::PER_CENT => "/100",
            Self::METRES_PER_SECOND_SQUARED => "m/s2",
            _ => return None,
        })
    }
}

impl Board {
    /// A program on a computer.
    pub const SIMULATED: Self = Self(1);
    /// The M5Stack StickS3.
    pub const M5STACK_STICKS3: Self = Self(2);
    /// The M5Stack Cardputer-Adv.
    pub const M5STACK_CARDPUTER_ADV: Self = Self(3);

    /// Its name for people, if it is known here.
    pub const fn name(self) -> Option<&'static str> {
        Some(match self {
            Self::SIMULATED => "simulated node",
            Self::M5STACK_STICKS3 => "M5Stack StickS3",
            Self::M5STACK_CARDPUTER_ADV => "M5Stack Cardputer-Adv",
            _ => return None,
        })
    }
}

impl Links {
    /// The links by their numbers, from 0 on.
    pub const NAMES: [&'static str; 7] = [
        "UDP",
        "USB serial",
        "ESP-NOW",
        "LoRa",
        "RS-485",
        "CAN",
        "Bluetooth LE",
    ];

    /// The numbers in the set, the lowest one first. The higher ones may have no name here.
    pub fn numbers(self) -> impl Iterator<Item = usize> {
        (0..32usize).filter(move |&number| self.0 >> number & 1 == 1)
    }
}

fn fits(wanted: &[Wanted], values: &Few<Data>) -> bool {
    let is_the_same = |(wanted, data): (&Wanted, Data)| match data {
        Data::Truth => *wanted == Wanted::Truth,
        Data::Integer(integer) => *wanted == Wanted::Integer(integer.unit),
        Data::Choice(_) => *wanted == Wanted::Choice,
        Data::Text { .. } => *wanted == Wanted::Text,
        // The registry has no value like this so far.
        Data::Bytes { .. } => false,
    };
    wanted.len() == values.len() && wanted.iter().zip(values.iter()).all(is_the_same)
}

/// Whether the capability is used as the registry says, if that knows its semantic type. If it is an
/// action that is about something, `about` is the semantic type of that.
pub(crate) fn allows(capability: &Capability, about: Option<SemanticType>) -> bool {
    let Some(Row(_, _, way, values, results)) = capability.what.row() else {
        return true;
    };
    match &capability.kind {
        Kind::Property(property) => *way == Way::Property && fits(values, &property.values),
        Kind::Event(event) => *way == Way::Event && fits(values, &event.values),
        Kind::Action(action) => {
            let is_right_way = match way {
                Way::Action => true,
                Way::ActionAbout(what) => about == Some(*what),
                Way::Property | Way::Event => false,
            };
            is_right_way && fits(values, &action.arguments) && fits(results, &action.results)
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::unwrap_used
)]
mod tests {
    extern crate std;

    use std::string::{String, ToString as _};
    use std::vec::Vec;
    use std::{format, vec};

    use super::{Board, Links, ROWS, Row, SemanticType, Unit, Wanted, Way};

    const CHAPTER: &str = include_str!("../../../spec/04-descriptor.md");

    /// The cells of the table behind this heading, without its first two lines.
    fn table(heading: &str) -> Vec<Vec<&'static str>> {
        let begin = CHAPTER.find(heading).expect("there is such a section");
        CHAPTER[begin..]
            .lines()
            .skip_while(|line| !line.starts_with('|'))
            .take_while(|line| line.starts_with('|'))
            .skip(2)
            .map(|line| line.trim_matches('|').split('|').map(str::trim).collect())
            .collect()
    }

    /// The words of the chapter for these values.
    fn in_words(values: &[Wanted]) -> String {
        match values {
            [Wanted::Truth] => "A truth value".into(),
            [Wanted::Choice] => "A choice".into(),
            [Wanted::Text] => "A text".into(),
            [Wanted::Integer(unit)] => format!("An integer in {}", unit.senml().unwrap()),
            [Wanted::Integer(unit), b, c] if b == &values[0] && c == &values[0] => {
                format!("Three integers in {}", unit.senml().unwrap_or("deg/s"))
            }
            [Wanted::Choice, _, _] => "A choice and two integers without a unit".into(),
            _ => format!("no row has these: {values:?}"),
        }
    }

    #[test]
    fn the_semantic_types_are_those_of_the_specification() {
        let mut last = String::new();
        let stated = table("### 3.1 Semantic types");
        assert_eq!(stated.len(), ROWS.len());
        for (cells, Row(what, name, way, values, results)) in stated.iter().zip(ROWS) {
            assert_eq!(cells[0], what.0.to_string());
            assert_eq!(cells[1], format!("`{name}`"));
            let kind = match way {
                Way::ActionAbout(what) => format!("Action about a `{}`", what.name().unwrap()),
                _ => format!("{way:?}"),
            };
            assert_eq!(cells[2], kind);
            let words = match way {
                Way::Property | Way::Event => in_words(values),
                Way::ActionAbout(_) => {
                    assert!(values.is_empty());
                    assert_eq!(results, &[Wanted::Truth]);
                    "No arguments. Its result is a truth value".into()
                }
                Way::Action => {
                    assert!(results.is_empty());
                    format!("{}. No results", in_words(values))
                }
            };
            let expected = if cells[3] == "The same" {
                &last
            } else {
                &words
            };
            assert!(cells[3] == "The same" || cells[3] == words, "{cells:?}");
            assert!(expected.starts_with(&words), "{cells:?}: {words}");
            last = expected.clone();
            assert_eq!(what.name(), Some(*name));
        }
        assert_eq!(SemanticType(0).name(), None);
        assert_eq!(SemanticType(13).name(), None);
    }

    #[test]
    fn the_units_are_those_of_the_specification() {
        let stated = table("### 3.2 Units");
        for (number, cells) in (0..).zip(&stated) {
            assert_eq!(cells[0], number.to_string());
            let names: Vec<String> = Unit(number)
                .senml()
                .map(|name| vec![format!("`{name}`")])
                .unwrap_or_default();
            assert!(names.is_empty() || names == [cells[2]], "{cells:?}");
            assert_eq!(names.is_empty(), number == 0 || number == 5);
            assert!(Unit(number).symbol().is_some());
        }
        let next = u32::try_from(stated.len()).unwrap();
        assert!(Unit(next).symbol().is_none() && Unit(next).senml().is_none());
    }

    #[test]
    fn the_boards_and_links_are_those_of_the_specification() {
        let stated = table("### 3.3 Boards");
        for (number, cells) in (1..).zip(&stated) {
            assert_eq!(cells[0], number.to_string());
            let name = Board(number).name().expect("it is known");
            assert!(cells[1].contains(name), "{cells:?}");
        }
        assert_eq!(Board(4).name(), None);
        let stated = table("### 3.4 Links");
        assert_eq!(stated.len(), Links::NAMES.len());
        for ((number, cells), name) in stated.iter().enumerate().zip(Links::NAMES) {
            assert_eq!(cells[0], number.to_string());
            assert!(cells[1].starts_with(name), "{cells:?}");
        }
        assert_eq!(Links(0b1000_0011).numbers().collect::<Vec<_>>(), [0, 1, 7]);
        assert_eq!(Links(1 << 31).numbers().collect::<Vec<_>>(), [31]);
    }
}
