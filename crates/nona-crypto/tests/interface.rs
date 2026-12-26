// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a program sees of the crate beyond the test vectors, which are run in
//! `src/vectors.rs`.

use nona_crypto::{Aead, Derivation, Hash, Kem, KeyError, OpenError, WrongSize};
use nona_crypto::{NotAuthentic, SignError, Signature, SigningKey, VerifyingKey};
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

fn signing_key() -> (SigningKey, [u8; 65]) {
    let mut public = [0; 65];
    let key = SigningKey::from_random(Signature::Esp256, &[1; 32], &mut public).unwrap();
    (key, public)
}

#[test]
fn a_signature_belongs_to_one_key_and_one_message() {
    let (key, public) = signing_key();
    let mut signature = [0; 64];
    key.sign(&[b"some", b"thing"], &[9; 32], &mut signature)
        .unwrap();
    let verifying = VerifyingKey::check(Signature::Esp256, &public).unwrap();
    // How the message is cut into parts makes no difference.
    for parts in [&[&b"something"[..]][..], &[b"", b"somethin", b"g", b""]] {
        assert_eq!(verifying.verify(parts, &signature), Ok(()));
    }
    assert_eq!(verifying.verify(&[], &signature), Err(NotAuthentic));
    assert_eq!(
        verifying.verify(&[b"something else"], &signature),
        Err(NotAuthentic)
    );
    let mut public = [0; 65];
    SigningKey::from_random(Signature::Esp256, &[2; 32], &mut public).unwrap();
    let other = VerifyingKey::check(Signature::Esp256, &public).unwrap();
    assert_eq!(other.verify(&[b"something"], &signature), Err(NotAuthentic));
}

#[test]
fn the_numbers_of_the_algorithm_are_those_of_the_registry() {
    let algorithm = Signature::Esp256;
    assert_eq!(algorithm.cose_number(), -9);
    assert_eq!((algorithm.public_size(), algorithm.size()), (65, 64));
    assert_eq!(algorithm.pair_random_size(), 32);
    assert_eq!(algorithm.random_size(), 32);
}

#[test]
fn the_random_bytes_change_a_signature_and_so_does_the_message() {
    let (key, _) = signing_key();
    let sign = |message: &[u8], random: [u8; 32]| {
        let mut signature = [0; 64];
        key.sign(&[message], &random, &mut signature).unwrap();
        signature
    };
    assert_eq!(sign(b"a", [1; 32]), sign(b"a", [1; 32]));
    // The first half comes from the number that nobody may guess, and never the same one twice.
    assert_ne!(sign(b"a", [1; 32])[..32], sign(b"a", [2; 32])[..32]);
    assert_ne!(sign(b"a", [0; 32])[..32], sign(b"b", [0; 32])[..32]);
}

#[test]
fn a_private_key_knows_its_public_key() {
    let (key, public) = signing_key();
    let mut again = [0; 65];
    assert_eq!(key.write_public(&mut again), Ok(()));
    assert_eq!(again, public);
    for size in [0, 64, 66] {
        let refusal = key.write_public(&mut vec![0; size]);
        assert_eq!(refusal, Err(KeyError::WrongSize), "{size}");
    }
}

#[test]
fn signing_says_what_was_wrong() {
    let (key, public) = signing_key();
    for size in [0, 31, 33, 64] {
        assert_eq!(
            key.sign(&[b"x"], &vec![1; size], &mut [0; 64]),
            Err(SignError::WrongSize)
        );
        let refusal = SigningKey::from_random(Signature::Esp256, &vec![1; size], &mut [0; 65]);
        assert_eq!(refusal.err(), Some(KeyError::NotAKey));
    }
    for size in [0, 63, 65] {
        let mut signature = vec![7; size];
        assert_eq!(
            key.sign(&[b"x"], &[1; 32], &mut signature),
            Err(SignError::WrongSize)
        );
        assert_eq!(signature, vec![7; size], "nothing is given out");
    }
    for size in [0, 64, 66] {
        let refusal = SigningKey::from_random(Signature::Esp256, &[1; 32], &mut vec![0; size]);
        assert_eq!(refusal.err(), Some(KeyError::WrongSize));
    }
    for encoded in [&public[..64], &public[1..], &[0; 65], &[4; 65], &[]] {
        let refusal = VerifyingKey::check(Signature::Esp256, encoded).err();
        assert_eq!(refusal, Some(KeyError::NotAKey), "{encoded:?}");
    }
    // The short form of the same point is no key here.
    let mut short = public[..33].to_vec();
    short[0] = 2 + (public[64] & 1);
    assert!(VerifyingKey::check(Signature::Esp256, &short).is_err());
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
    let (signing, public) = signing_key();
    let verifying = VerifyingKey::check(Signature::Esp256, &public).unwrap();
    assert_eq!(
        format!("{signing:?} {verifying:?}"),
        "SigningKey(Esp256) VerifyingKey(Esp256)"
    );
}
