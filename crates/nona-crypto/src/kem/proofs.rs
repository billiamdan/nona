// SPDX-License-Identifier: MIT OR Apache-2.0

//! Proofs for Kani: whatever the curve does, a wrong size never gets through, and nothing is
//! written into a buffer that does not have exactly the right one.

use super::*;

const LONGEST: usize = 40;

impl kani::Arbitrary for PrivateKey {
    fn any() -> Self {
        PrivateKey(Private::P256(curve::Secret))
    }
}

impl kani::Arbitrary for PublicKey {
    fn any() -> Self {
        PublicKey(Public::P256(curve::Point))
    }
}

/// The result of a call that takes these random bytes and writes into this buffer.
fn is_right<T>(result: &Result<T, KeyError>, random: &[u8], output: &[u8]) -> bool {
    match result {
        Ok(_) => random.len() == 32 && output.len() == 32,
        Err(KeyError::WrongSize) => random.len() == 32 && output.len() != 32,
        Err(KeyError::NotAKey) => true,
    }
}

#[kani::proof]
#[kani::unwind(41)]
fn a_key_pair() {
    let [random, mut public]: [[u8; LONGEST]; 2] = kani::any();
    let random = kani::slice::any_slice_of_array(&random);
    let public = kani::slice::any_slice_of_array_mut(&mut public);
    let pair = PrivateKey::from_random(Kem::P256, random, public);
    assert!(is_right(&pair, random, public));
    kani::cover!(pair.is_ok());
    kani::cover!(matches!(pair, Err(KeyError::WrongSize)));
}

#[kani::proof]
#[kani::unwind(41)]
fn an_answer_to_a_public_key() {
    let [encoded, random, mut ciphertext]: [[u8; LONGEST]; 3] = kani::any();
    let encoded = kani::slice::any_slice_of_array(&encoded);
    let random = kani::slice::any_slice_of_array(&random);
    let ciphertext = kani::slice::any_slice_of_array_mut(&mut ciphertext);
    if let Ok(public) = PublicKey::check(Kem::P256, encoded) {
        assert_eq!(encoded.len(), 32);
        let shared = public.encapsulate(random, ciphertext);
        assert!(is_right(&shared, random, ciphertext));
        kani::cover!(shared.is_ok());
    }
}

#[kani::proof]
#[kani::unwind(41)]
fn the_secret_that_belongs_to_it() {
    let private: PrivateKey = kani::any();
    let ciphertext: [u8; LONGEST] = kani::any();
    let ciphertext = kani::slice::any_slice_of_array(&ciphertext);
    let shared = private.decapsulate(ciphertext);
    assert!(shared.is_err() || ciphertext.len() == 32);
    kani::cover!(shared.is_ok());
    kani::cover!(shared.is_err());
}
