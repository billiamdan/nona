// SPDX-License-Identifier: MIT OR Apache-2.0

//! The test vectors of the specification for the borrowed algorithms. They
//! check the wrapper as much as the library: a tag in the wrong place or two
//! arguments swapped would show here.
//!
//! The vectors state keys as bytes. The crate has no public way to put a key
//! in, because all keys are derived, so this test is a part of the crate.

extern crate std;

use std::format;
use std::string::String;
use std::vec;
use std::vec::Vec;

use ccm::KeyInit as _;
use nona_testkit::{Random, compare_with_c, hex, setting, unhex, vector_lines};

use crate::{Aead, Cipher, Derivation, Hash, Kem, KeyError, OpeningKey, SealingKey};
use crate::{PrivateKey, PublicKey, SharedSecret, Signature, SigningKey, VerifyingKey};

const VECTORS: &str = include_str!("../../../spec/vectors/02-cryptography.txt");
const SIGNATURES: &str = include_str!("../../../spec/vectors/01-signatures.txt");
/// The other lines in it are about credentials.
const MAKING: &str = include_str!("../../../spec/vectors/01-making.txt");

fn cipher(key: &str) -> Cipher {
    Cipher::AesCcm16_64_128(ccm::Ccm::new_from_slice(&unhex(key)).unwrap())
}

fn answer(question: &str) -> String {
    let tag = Aead::AesCcm16_64_128.tag_size();
    match question.split(' ').collect::<Vec<_>>()[..] {
        ["hkdf", salt, secret, info, size] => {
            let mut output = vec![0; size.parse().unwrap()];
            Derivation::new(Hash::Sha256, &unhex(salt), &unhex(secret))
                .bytes(&unhex(info), &mut output)
                .unwrap();
            hex(&output)
        }
        ["seal", key, nonce, associated, plaintext] => {
            let plaintext = unhex(plaintext);
            let mut sealed = vec![0; plaintext.len() + tag];
            SealingKey(cipher(key))
                .seal(&unhex(nonce), &unhex(associated), &plaintext, &mut sealed)
                .unwrap();
            hex(&sealed)
        }
        ["unseal", key, nonce, associated, sealed] => {
            let sealed = unhex(sealed);
            let mut plaintext = vec![0; sealed.len().saturating_sub(tag)];
            let opened = OpeningKey(cipher(key)).open(
                &unhex(nonce),
                &unhex(associated),
                &sealed,
                &mut plaintext,
            );
            match opened {
                Ok(()) => format!("is {}", hex(&plaintext)),
                Err(crate::OpenError::NotAuthentic) => "refused not-authentic".into(),
                Err(crate::OpenError::WrongSize) => "wrong size".into(),
            }
        }
        ["digest", bytes] => {
            let bytes = unhex(bytes);
            let (one, other) = bytes.split_at(bytes.len() / 3);
            hex(Hash::Sha256.of(&[one, other]).as_slice())
        }
        ["chain", salt, secret, first, second, size] => {
            let mut output = vec![0; size.parse().unwrap()];
            Derivation::new(Hash::Sha256, &unhex(salt), &unhex(secret))
                .next(&unhex(first))
                .and_then(|next| next.bytes(&unhex(second), &mut output))
                .unwrap();
            hex(&output)
        }
        ["pair", random] => {
            let mut public = [0; 32];
            let pair = PrivateKey::from_random(Kem::P256, &unhex(random), &mut public);
            shown(pair.map(|_| hex(&public)))
        }
        ["encapsulate", public, random] => {
            let mut ciphertext = [0; 32];
            let answered = PublicKey::check(Kem::P256, &unhex(public))
                .and_then(|public| public.encapsulate(&unhex(random), &mut ciphertext));
            shown(answered.map(|shared| format!("{} {}", hex(&ciphertext), derived(&shared))))
        }
        ["decapsulate", random, ciphertext] => {
            let pair = PrivateKey::from_random(Kem::P256, &unhex(random), &mut [0; 32]);
            let shared = pair.and_then(|pair| pair.decapsulate(&unhex(ciphertext)));
            shown(shared.map(|shared| derived(&shared)))
        }
        ["signing-key", random] => {
            let mut public = [0; 65];
            let made = SigningKey::from_random(Signature::Esp256, &unhex(random), &mut public);
            shown(made.map(|_| hex(&public)))
        }
        ["sign", key, random, message] => {
            let key = SigningKey::from_random(Signature::Esp256, &unhex(key), &mut [0; 65]);
            shown(key.map(|key| {
                let message = unhex(message);
                let (one, other) = message.split_at(message.len() / 3);
                let mut signature = [0; 64];
                key.sign_with(&[one, other], &unhex(random), &mut signature)
                    .unwrap();
                hex(&signature)
            }))
        }
        ["verify", public, message, signature] => {
            let Ok(public) = VerifyingKey::check(Signature::Esp256, &unhex(public)) else {
                return "refused bad-key".into();
            };
            let message = unhex(message);
            let (one, other) = message.split_at(message.len() / 3);
            match public.verify(&[one, other], &unhex(signature)) {
                Ok(()) => "ok".into(),
                Err(crate::NotAuthentic) => "refused not-authentic".into(),
            }
        }
        _ => panic!("not a case: {question}"),
    }
}

/// What can be derived from a shared secret, because it does not come out itself.
fn derived(shared: &SharedSecret) -> String {
    let mut bytes = [0; 32];
    let derivation = shared.derivation(Hash::Sha256, b"");
    derivation.bytes(b"", &mut bytes).unwrap();
    hex(&bytes)
}

fn shown(result: Result<String, KeyError>) -> String {
    result.unwrap_or_else(|error| match error {
        KeyError::NotAKey => "refused not-a-key".into(),
        KeyError::WrongSize => "wrong size".into(),
    })
}

#[test]
fn every_vector_has_the_stated_result() {
    let about_signing = vector_lines(MAKING, |_| true).into_iter();
    let about_signing = about_signing.filter(|line| line.starts_with("sign "));
    let mut cases = 0;
    for line in vector_lines(VECTORS, |_| true)
        .into_iter()
        .chain(vector_lines(SIGNATURES, |_| true))
        .chain(about_signing)
    {
        let (question, expected) = line.split_once(" = ").expect("a case has a result");
        assert_eq!(answer(question), expected, "{line}");
        cases += usize::from(question.starts_with("sign "));
    }
    assert!(cases > 10, "there are cases about signing");
}

/// Random questions to two libraries by different people: RustCrypto here, and
/// TF-PSA-Crypto on the C side.
///
/// ```text
/// cmake -S firmware/core -B build/firmware-core && cmake --build build/firmware-core
/// cargo test --workspace -- --ignored
/// ```
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn rust_and_c_agree() {
    let mut random = Random::new(setting("NONA_SEED", 1));
    let questions = (0..setting("NONA_QUESTIONS", 30_000)).map(move |_| {
        let question = random_question(&mut random);
        let answer = answer(&question);
        vec![(question, answer)]
    });
    let compared = compare_with_c("session_judge", questions);
    assert!(compared > 0);
}

/// Every tenth is about public keys, which take longer. The keys are mostly good ones, and
/// some that are changed, too short or no key at all.
fn random_question(random: &mut Random) -> String {
    if !random.one_in(10) {
        return random_symmetric_question(random);
    }
    let key = |random: &mut Random| {
        let mut key = random.bytes(32);
        match random.below(12) {
            0 => random.damage(&mut key),
            1 => key[..16].fill(0xff),
            2 => key[..28].fill(0),
            _ => {}
        }
        hex(&key)
    };
    let (one, other) = (key(random), key(random));
    if random.one_in(2) {
        return random_signature_question(random, &one);
    }
    let public = match answer(&format!("pair {other}")) {
        public if public.starts_with("refused") || random.one_in(4) => other,
        public => public,
    };
    match random.below(3) {
        0 => format!("pair {one}"),
        1 => format!("encapsulate {public} {one}"),
        _ => format!("decapsulate {one} {public}"),
    }
}

/// A signature that is right, or one of which something was changed.
fn random_signature_question(random: &mut Random, key: &str) -> String {
    let public = answer(&format!("signing-key {key}"));
    if public.starts_with("refused") || random.one_in(4) {
        return format!("signing-key {key}");
    }
    let size = random.below(200);
    let message = hex(&random.bytes(size));
    let extra = hex(&random.bytes(32));
    let signature = answer(&format!("sign {key} {extra} {message}"));
    let mut words = [public, message, signature].map(|word| unhex(&word));
    match random.below(8) {
        0 => random.damage(&mut words[0]),
        1 => random.damage(&mut words[1]),
        2 => random.damage(&mut words[2]),
        // One number is out of range.
        3 => words[2][32 * random.below(2)..][..32].fill([0, 0xff][random.below(2)]),
        _ => {}
    }
    format!("verify {}", words.map(|word| hex(&word)).join(" "))
}

/// Most are short, and some as long as OSCORE allows or as blocks are.
fn random_symmetric_question(random: &mut Random) -> String {
    let mut some = |usual: usize| {
        let size = match random.below(10) {
            0 => 0,
            1 => 16 * random.below(5),
            2 => random.below(300),
            _ => random.below(usual),
        };
        hex(&random.bytes(size))
    };
    let (salt, info, plaintext) = (some(20), some(40), some(80));
    let secret = 1 + random.below(100);
    let secret = hex(&random.bytes(secret));
    if random.one_in(4) {
        let size = 1 + random.below(200);
        return match random.below(4) {
            0 => format!("digest {plaintext}"),
            1 => format!("chain {salt} {secret} {info} {plaintext} {size}"),
            _ => format!("hkdf {salt} {secret} {info} {size}"),
        };
    }
    let plaintext = match random.below(100) {
        0 => hex(&random.bytes(4088)),
        _ => plaintext,
    };
    let (key, nonce) = (hex(&random.bytes(16)), hex(&random.bytes(13)));
    let question = format!("seal {key} {nonce} {info} {plaintext}");
    if random.one_in(2) {
        return question;
    }
    let mut sealed = unhex(&answer(&question));
    if random.one_in(2) {
        random.damage(&mut sealed);
    }
    format!("unseal {key} {nonce} {info} {}", hex(&sealed))
}
