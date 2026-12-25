// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a program sees of the crate beyond the test vectors, which are run in
//! `src/vectors.rs`.

use nona_crypto::{Aead, Derivation, Hash, Kem, KeyError, OpenError, WrongSize};
use nona_crypto::{PrivateKey, PublicKey, wipe};

const AEAD: Aead = Aead::AesCcm16_64_128;

fn keys() -> Derivation {
    Derivation::new(Hash::Sha256, b"salt", b"secret")
}

#[test]
fn a_message_that_is_not_authentic_leaves_nothing_behind() {
    let sealing = keys().sealing_key(AEAD, b"info").unwrap();
    let opening = keys().opening_key(AEAD, b"info").unwrap();
    let mut sealed = [0; 28];
    sealing.seal(&[7; 13], b"", &[1; 20], &mut sealed).unwrap();
    sealed[27] ^= 1;
    let mut plaintext = [9; 20];
    assert_eq!(
        opening.open(&[7; 13], b"", &sealed, &mut plaintext),
        Err(OpenError::NotAuthentic)
    );
    assert_eq!(plaintext, [0; 20]);
}

#[test]
fn a_message_too_long_for_the_algorithm_leaves_nothing_behind() {
    let opening = keys().opening_key(AEAD, b"info").unwrap();
    // One byte more than the algorithm can count, and a tag.
    let mut plaintext = vec![9; 65_536];
    assert_eq!(
        opening.open(&[7; 13], b"", &vec![1; 65_544], &mut plaintext),
        Err(OpenError::NotAuthentic)
    );
    assert!(plaintext.iter().all(|&byte| byte == 0));
}

#[test]
fn sizes_have_to_fit() {
    let sealing = keys().sealing_key(AEAD, b"info").unwrap();
    let opening = keys().opening_key(AEAD, b"info").unwrap();
    for nonce in [0, 12, 14] {
        let nonce = vec![0; nonce];
        assert_eq!(sealing.seal(&nonce, b"", b"", &mut [0; 8]), Err(WrongSize));
        assert_eq!(
            opening.open(&nonce, b"", &[0; 8], &mut []),
            Err(OpenError::WrongSize)
        );
    }
    let nonce = [0; 13];
    for size in [0, 4, 11, 13] {
        assert_eq!(
            sealing.seal(&nonce, b"", b"four", &mut vec![0; size]),
            Err(WrongSize)
        );
    }
    let mut sealed = [0; 12];
    sealing.seal(&nonce, b"", b"four", &mut sealed).unwrap();
    for size in [0, 3, 5, 12] {
        assert_eq!(
            opening.open(&nonce, b"", &sealed, &mut vec![0; size]),
            Err(OpenError::WrongSize)
        );
    }
    // The algorithm counts the bytes of a message in 16 bits.
    let long = vec![0; 65_536];
    assert_eq!(
        sealing.seal(&nonce, b"", &long, &mut vec![0; 65_544]),
        Err(WrongSize)
    );
    assert_eq!(
        keys().bytes(b"", &mut vec![0; 255 * 32 + 1]),
        Err(WrongSize)
    );
    assert_eq!(keys().bytes(b"", &mut vec![0; 255 * 32]), Ok(()));
}

#[test]
fn a_key_exchange_says_what_was_wrong() {
    let mut public = [0; 32];
    let private = PrivateKey::from_random(Kem::P256, &[1; 32], &mut public).unwrap();
    // Zero, a number above the order of the curve, and wrong sizes.
    for random in [&[0; 32][..], &[0xff; 32], &[1; 31], &[1; 33], &[]] {
        let refusal = PrivateKey::from_random(Kem::P256, random, &mut [0; 32]).err();
        assert_eq!(refusal, Some(KeyError::NotAKey));
        let checked = PublicKey::check(Kem::P256, &public).unwrap();
        let refusal = checked.encapsulate(random, &mut [0; 32]).err();
        assert_eq!(refusal, Some(KeyError::NotAKey));
    }
    // Not below the prime of the curve, not on the curve, and wrong sizes.
    let mut not_on_the_curve = [0; 32];
    not_on_the_curve[31] = 1;
    for encoded in [&[0xff; 32][..], &not_on_the_curve, &[5; 31], &[5; 33], &[]] {
        let refusal = PublicKey::check(Kem::P256, encoded).err();
        assert_eq!(refusal, Some(KeyError::NotAKey), "{encoded:?}");
        let refusal = private.decapsulate(encoded).err();
        assert_eq!(refusal, Some(KeyError::NotAKey), "{encoded:?}");
    }
    // The buffer for the result has to have exactly the right size.
    for size in [0, 31, 33] {
        let refusal = PrivateKey::from_random(Kem::P256, &[1; 32], &mut vec![0; size]).err();
        assert_eq!(refusal, Some(KeyError::WrongSize));
        let checked = PublicKey::check(Kem::P256, &public).unwrap();
        let refusal = checked.encapsulate(&[1; 32], &mut vec![0; size]).err();
        assert_eq!(refusal, Some(KeyError::WrongSize));
    }
}

#[test]
fn wiping_leaves_zeros_and_goes_no_further() {
    for size in [0, 1, 15, 16, 17, 32, 44, 1000] {
        let mut bytes = vec![7; size + 2];
        wipe(&mut bytes[1..=size]);
        assert_eq!(bytes, [&[7][..], &vec![0; size], &[7]].concat());
    }
}

#[test]
fn nothing_secret_is_printed() {
    let shown = format!(
        "{:?} {:?} {:?}",
        keys(),
        keys().sealing_key(AEAD, b"").unwrap(),
        keys().opening_key(AEAD, b"").unwrap()
    );
    assert_eq!(
        shown,
        "Derivation(Sha256) SealingKey(AesCcm16_64_128) OpeningKey(AesCcm16_64_128)"
    );
    let mut public = [0; 32];
    let private = PrivateKey::from_random(Kem::P256, &[1; 32], &mut public).unwrap();
    let public = PublicKey::check(Kem::P256, &public).unwrap();
    let shared = public.encapsulate(&[2; 32], &mut [0; 32]).unwrap();
    assert_eq!(
        format!("{private:?} {public:?} {shared:?}"),
        "PrivateKey(P256) PublicKey(P256) SharedSecret(P256)"
    );
}
