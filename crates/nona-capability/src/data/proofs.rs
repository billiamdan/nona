// SPDX-License-Identifier: MIT OR Apache-2.0

//! The proofs for Kani about single values: which ones a description allows, for every description
//! and every value. That a description is written and read in the same way is up to the tests.

use super::*;

/// The longest text and the most bytes here. The descriptions allow 0 to 255, so a value can be
/// longer than that, or not.
const LONGEST: usize = 3;

pub(crate) fn any_data() -> Data {
    match kani::any() {
        1u8 => Data::Truth,
        2 => Data::Integer(Integer {
            unit: Unit(kani::any()),
            decimals: kani::any(),
            lowest: kani::any(),
            highest: kani::any(),
        }),
        3 => Data::Choice(Choices(kani::any())),
        4 => Data::Text {
            longest: kani::any(),
        },
        _ => Data::Bytes {
            longest: kani::any(),
        },
    }
}

pub(crate) fn any_value() -> Value<'static> {
    let size: usize = kani::any();
    kani::assume(size <= LONGEST);
    match kani::any() {
        0u8 => Value::Nothing,
        1 => Value::Truth(kani::any()),
        2 => Value::Number(kani::any()),
        3 => Value::Text(&"abc"[..size]),
        _ => Value::Bytes(&[1, 2, 3][..size]),
    }
}

/// Section 2.2 in other words: `None` if the value has another type.
pub(crate) fn is_allowed(data: &Data, value: &Value<'_>) -> Option<bool> {
    match (*data, *value) {
        (Data::Truth, Value::Truth(_)) => Some(true),
        (
            Data::Integer(Integer {
                lowest, highest, ..
            }),
            Value::Number(number),
        ) => Some(lowest <= number && number <= highest),
        (Data::Choice(Choices(set)), Value::Number(number)) => {
            Some((0..32).contains(&number) && set / 2u32.pow(number as u32) % 2 == 1)
        }
        (Data::Text { longest }, Value::Text(text)) => Some(text.len() <= longest as usize),
        (Data::Bytes { longest }, Value::Bytes(bytes)) => Some(bytes.len() <= longest as usize),
        _ => None,
    }
}

#[kani::proof]
#[kani::unwind(7)]
fn a_value() {
    let (data, value) = (any_data(), any_value());
    let expected = match is_allowed(&data, &value) {
        Some(true) => Ok(()),
        Some(false) => Err(Refusal::OutOfRange),
        None => Err(Refusal::Type),
    };
    assert_eq!(data.check(&value), expected);
    assert!(value != Value::Nothing || expected == Err(Refusal::Type));
    kani::cover!(matches!(data, Data::Choice(_)) && expected.is_ok());
    kani::cover!(matches!(data, Data::Text { .. }) && expected == Err(Refusal::OutOfRange));
}

#[kani::proof]
#[kani::unwind(4)]
fn choices() {
    let numbers: [u8; 2] = kani::any();
    match Choices::new(&numbers) {
        Some(choices) => {
            assert!(numbers.iter().all(|&number| choices.has(number.into())));
            let other: i64 = kani::any();
            assert_eq!(
                choices.has(other),
                numbers.iter().any(|&number| other == number.into())
            );
            assert_eq!(Choices::from_set(choices.set()), Some(choices));
            kani::cover!(numbers == [0, 31]);
        }
        None => assert!(numbers.iter().any(|&number| number > 31)),
    }
    assert!(Choices::new(&[]).is_none() && Choices::from_set(0).is_none());
}

/// As many as are wanted, and each of them is allowed.
#[kani::proof]
#[kani::unwind(7)]
fn all_values() {
    let wanted = crate::few::proofs::any_few(any_data);
    let values = [
        any_value(),
        any_value(),
        any_value(),
        any_value(),
        any_value(),
    ];
    let values = kani::slice::any_slice_of_array(&values);
    let place: usize = kani::any();
    match check_all(&wanted, values) {
        Ok(()) => {
            assert_eq!(values.len(), wanted.len());
            if let (Some(data), Some(value)) = (wanted.get(place), values.get(place)) {
                assert_eq!(is_allowed(&data, value), Some(true));
            }
            kani::cover!(values.len() == 4);
        }
        Err(Refusal::Count) => assert_ne!(values.len(), wanted.len()),
        Err(refusal) => {
            assert_eq!(values.len(), wanted.len());
            assert!(matches!(refusal, Refusal::Type | Refusal::OutOfRange));
            let is_wrong = |place: usize| match (wanted.get(place), values.get(place)) {
                (Some(data), Some(value)) => is_allowed(&data, value) != Some(true),
                _ => false,
            };
            assert!(is_wrong(0) || is_wrong(1) || is_wrong(2) || is_wrong(3));
        }
    }
}
