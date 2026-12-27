// SPDX-License-Identifier: MIT OR Apache-2.0

//! The proofs for Kani that a Head takes nothing out of an answer that the descriptor does not
//! allow, whatever the node sends and whatever its descriptor says. The items of a payload are any
//! here: that they are read in the right way is up to nona-cbor and to the tests.

use nona_cbor::next_byte;

use super::*;
use crate::ask::proofs::seven;
use crate::capability::proofs::any_capability;
use crate::data::proofs::is_allowed;
use crate::descriptor::proofs::some_descriptor;

/// The longest answer here, and one item more than there can be.
const LONGEST: usize = 6;
const MOST_ITEMS: usize = 7;

/// Stands in for [`said_by`], which is the second proof.
fn anything_done<'a>(
    _: &Capability,
    _: &Request<'_>,
    _: Option<Items<'a>>,
) -> Result<Heard<'a>, Refusal> {
    match kani::any() {
        true => Ok(Heard::Done(Few::EMPTY)),
        false => Err(Refusal::Count),
    }
}

/// The code decides what an answer is.
#[kani::proof]
#[kani::stub(Descriptor::capability, seven)]
#[kani::stub(nona_cbor::Item::read, nona_cbor::any_item)]
#[kani::stub(said_by, anything_done)]
#[kani::unwind(8)]
fn what_a_head_hears() {
    let bytes: [u8; LONGEST] = kani::any();
    let encoded = kani::slice::any_slice_of_array(&bytes);
    let Ok(answer) = Message::read(encoded) else {
        return;
    };
    let request = match kani::any() {
        0u8 => Request::Read(7),
        1 => Request::Follow(7),
        2 => Request::Write(7, &[]),
        _ => Request::Invoke(7, &[]),
    };
    match some_descriptor().hear(&request, &answer) {
        Ok(Heard::Refused(refused)) => {
            assert!(refused.code == answer.code() && matches!(refused.code.class(), 4 | 5));
            kani::cover!();
        }
        // An option of eight bytes does not fit in here.
        Ok(Heard::Again(_)) => panic!("there is no proof"),
        Ok(_) => {
            let is_done = answer.code() == Code::CHANGED;
            assert!(is_done || answer.code() == Code::CONTENT);
            assert_eq!(request.is_command(), is_done);
            kani::cover!(is_done);
            kani::cover!(!is_done);
        }
        Err(_) => {}
    }
}

fn fit(wanted: &Few<Data>, values: &Few<Value<'_>>) -> bool {
    values.len() == wanted.len()
        && [0, 1, 2, 3]
            .iter()
            .all(|&place| match (wanted.get(place), values.get(place)) {
                (Some(_), Some(Value::Nothing)) => true,
                (Some(data), Some(value)) => is_allowed(&data, &value) == Some(true),
                _ => true,
            })
}

/// What is taken out of the payload fits the descriptor.
#[kani::proof]
#[kani::stub(<nona_cbor::Items as core::iter::Iterator>::next, next_byte)]
#[kani::unwind(9)]
fn what_an_answer_says() {
    let capability = any_capability();
    let bytes: [u8; MOST_ITEMS] = kani::any();
    let items = nona_cbor::items_of(kani::slice::any_slice_of_array(&bytes));
    let items = kani::any::<bool>().then_some(items);
    let is_command = kani::any();
    let request = if is_command {
        Request::Write(7, &[])
    } else {
        Request::Read(7)
    };
    match (said_by(&capability, &request, items), &capability.kind) {
        (Ok(Heard::Values(values)), Kind::Property(property)) => {
            assert!(!is_command && fit(&property.values, &values));
            kani::cover!(values.len() == 4);
        }
        (Ok(heard @ Heard::Event { .. }), Kind::Event(event)) => {
            let Heard::Event {
                count,
                seconds,
                values,
            } = heard
            else {
                return;
            };
            assert!(match count {
                0 => seconds == 0 && values.is_empty(),
                _ => fit(&event.values, &values),
            });
            kani::cover!(count > 0 && values.len() == 4);
        }
        (Ok(Heard::Done(values)), Kind::Action(action)) => {
            assert!(is_command && fit(&action.results, &values));
            kani::cover!(!values.is_empty());
        }
        (Ok(Heard::Done(values)), Kind::Property(_)) => assert!(is_command && values.is_empty()),
        (Ok(_), _) => panic!("this capability does not say such a thing"),
        (Err(_), _) => {}
    }
}
