// SPDX-License-Identifier: MIT OR Apache-2.0

//! The proofs for Kani about requests: nothing passes the check that the descriptor does not allow,
//! whatever it lists and whatever is asked.

use super::*;
use crate::capability::proofs::any_capability;
use crate::data::proofs::{any_value, is_allowed};
use crate::descriptor::proofs::some_descriptor;
use crate::{Few, Kind};

/// Stands in for [`Descriptor::capability`]. There is one capability, with the number 7.
pub(crate) fn seven<'a: 'a>(_: &Descriptor<'a>, number: u8) -> Option<Capability> {
    (number == 7).then(|| any_capability())
}

/// Whether these are the values that are wanted.
fn fit(wanted: &Few<crate::Data>, values: &[Value<'_>]) -> bool {
    values.len() == wanted.len()
        && [0, 1, 2, 3]
            .iter()
            .all(|&place| match (wanted.get(place), values.get(place)) {
                (Some(data), Some(value)) => is_allowed(&data, value) == Some(true),
                _ => true,
            })
}

#[kani::proof]
#[kani::stub(Descriptor::capability, seven)]
#[kani::unwind(7)]
fn what_passes_the_check() {
    // That longer lists are checked as well is shown in data/proofs.rs.
    let values = [any_value(), any_value()];
    let values = kani::slice::any_slice_of_array(&values);
    let number = kani::any();
    let request = match kani::any() {
        0u8 => Request::Read(number),
        1 => Request::Follow(number),
        2 => Request::Write(number, values),
        _ => Request::Invoke(number, values),
    };
    match some_descriptor().check(&request) {
        Ok(found) => {
            assert_eq!(number, 7);
            assert!(match (&found.kind, &request) {
                (Kind::Property(property), Request::Read(_)) => property.is_readable,
                (Kind::Property(property), Request::Follow(_)) => property.followed.is_some(),
                (Kind::Property(property), Request::Write(..)) => {
                    property.written.is_some() && fit(&property.values, values)
                }
                (Kind::Action(action), Request::Invoke(..)) => fit(&action.arguments, values),
                (Kind::Event(_), Request::Read(_) | Request::Follow(_)) => true,
                _ => false,
            });
            assert!(!request.is_command() || found.tier().is_some());
            kani::cover!(matches!(request, Request::Write(..)));
            kani::cover!(matches!(request, Request::Invoke(..)));
            kani::cover!(matches!(request, Request::Follow(_)));
        }
        Err(refusal) => {
            assert_eq!(refusal == Refusal::NoCapability, number != 7);
        }
    }
}

/// Every number from 0 to 255, as anybody writes it.
#[kani::proof]
#[kani::unwind(5)]
fn digits() {
    let number: u8 = kani::any();
    let digits = Digits::of(number);
    let digits = digits.as_slice();
    let read = digits.iter().try_fold(0u32, |sum, &digit| {
        digit
            .is_ascii_digit()
            .then(|| sum * 10 + u32::from(digit - b'0'))
    });
    assert_eq!(read, Some(number.into()));
    assert!(digits.len() == 1 || digits[0] != b'0');
    kani::cover!(digits.len() == 3);
}

#[kani::proof]
#[kani::unwind(43)]
fn a_proof() {
    let bytes: [u8; 41] = kani::any();
    let value = kani::slice::any_slice_of_array(&bytes);
    match Proof::new(value) {
        Some(proof) => {
            assert!((8..=40).contains(&value.len()) && proof.as_slice().len() == value.len());
            let at: usize = kani::any();
            assert_eq!(proof.as_slice().get(at), value.get(at));
            kani::cover!(value.len() == 40);
        }
        None => assert!(value.len() < 8 || value.len() > 40),
    }
}
