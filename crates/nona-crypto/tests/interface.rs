// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a program sees of the crate beyond the test vectors, which are run in
//! `src/vectors.rs`.

use nona_crypto::{Aead, Derivation, Hash, OpenError, WrongSize};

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
}
