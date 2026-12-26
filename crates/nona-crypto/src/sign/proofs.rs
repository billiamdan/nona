// SPDX-License-Identifier: MIT OR Apache-2.0

//! Proofs for Kani: whatever the borrowed library does, a wrong size never gets through, and no
//! signature is given out that has not passed the check.

use core::sync::atomic::Ordering;

use super::*;
use crate::proofs::signer::{ANSWERS, IS_SIGNED};

const LONGEST: usize = 70;

/// For the proofs of those who use this crate.
impl kani::Arbitrary for VerifyingKey {
    fn any() -> Self {
        VerifyingKey(Public::Esp256(curve::Point))
    }
}

#[kani::proof]
#[kani::unwind(71)]
fn a_key_pair_for_signatures() {
    let [random, mut public]: [[u8; LONGEST]; 2] = kani::any();
    let random = kani::slice::any_slice_of_array(&random);
    let public = kani::slice::any_slice_of_array_mut(&mut public);
    match SigningKey::from_random(Signature::Esp256, random, public) {
        Ok(_) => assert!(random.len() == 32 && public.len() == 65),
        Err(KeyError::WrongSize) => assert!(random.len() == 32 && public.len() != 65),
        Err(KeyError::NotAKey) => {}
    }
    let checked = VerifyingKey::check(Signature::Esp256, public);
    assert!(checked.is_err() || public.len() == 65);
    kani::cover!(checked.is_ok());
}

#[kani::proof]
#[kani::unwind(71)]
fn a_signature_is_checked_before_it_is_given_out() {
    let key = SigningKey(Private::Esp256(curve::Secret));
    let random: [u8; LONGEST] = kani::any();
    let random = kani::slice::any_slice_of_array(&random);
    let mut buffer = [0xa5; LONGEST];
    let signature = kani::slice::any_slice_of_array_mut(&mut buffer);
    let signed = key.sign(&[b"some", b"thing"], random, signature);
    let is_right = IS_SIGNED.load(Ordering::Relaxed) && ANSWERS.load(Ordering::Relaxed) == 1;
    match signed {
        Ok(()) => assert!(is_right && random.len() == 32 && signature.len() == 64),
        Err(error) => {
            assert!(signature.iter().all(|&byte| byte == 0xa5));
            assert!(error == SignError::Failed || random.len() != 32 || signature.len() != 64);
        }
    }
    kani::cover!(signed.is_ok());
    kani::cover!(signed == Err(SignError::Failed));
}

#[kani::proof]
#[kani::unwind(71)]
fn only_a_right_signature_passes() {
    let key = VerifyingKey(Public::Esp256(curve::Point));
    let signature: [u8; LONGEST] = kani::any();
    let signature = kani::slice::any_slice_of_array(&signature);
    let result = key.verify(&[b"something"], signature);
    assert!(result.is_ok() == IS_SIGNED.load(Ordering::Relaxed));
    assert!(ANSWERS.load(Ordering::Relaxed) == 1);
    kani::cover!(result.is_ok());
    kani::cover!(result.is_err());
}
