// SPDX-License-Identifier: MIT OR Apache-2.0

//! Proofs for Kani: whatever the borrowed cryptography does, what this crate does
//! around it is right. They hold for inputs of up to [`LONGEST`] bytes.
//!
//! The cryptography itself is taken for granted, also in the proofs of those who
//! use this crate. [`AnyCipher`], [`AnyHash`], [`AnyHkdf`], [`curve`] and [`signer`] stand in for
//! it.

use ccm::KeySizeUser;
use ccm::aead::{Error, Key, KeyInit, Nonce, Result as AeadResult, Tag, TagPosition};
use ccm::consts::{U8, U13, U16, U32};
use sha2::digest::{FixedOutput, HashMarker, Output, OutputSizeUser, Update};

use super::*;

const LONGEST: usize = 16;

/// A cipher of which nobody knows what it does. It has the sizes of AES-CCM.
pub(crate) struct AnyCipher;

impl KeySizeUser for AnyCipher {
    type KeySize = U16;
}

impl KeyInit for AnyCipher {
    fn new(_: &Key<Self>) -> Self {
        AnyCipher
    }
}

impl AeadCore for AnyCipher {
    type NonceSize = U13;
    type TagSize = U8;
    const TAG_POSITION: TagPosition = TagPosition::Postfix;
}

impl AeadInOut for AnyCipher {
    fn encrypt_inout_detached(
        &self,
        _: &Nonce<Self>,
        _: &[u8],
        mut text: InOutBuf<'_, '_, u8>,
    ) -> AeadResult<Tag<Self>> {
        text.get_out().fill_with(kani::any);
        if kani::any() {
            Ok(Array(kani::any()))
        } else {
            Err(Error)
        }
    }

    fn decrypt_inout_detached(
        &self,
        _: &Nonce<Self>,
        _: &[u8],
        mut text: InOutBuf<'_, '_, u8>,
        _: &Tag<Self>,
    ) -> AeadResult<()> {
        text.get_out().fill_with(kani::any);
        if kani::any() { Ok(()) } else { Err(Error) }
    }
}

/// A hash function of which nobody knows what it does. It has the size of SHA-256.
#[derive(Default)]
pub(crate) struct AnyHash;

impl HashMarker for AnyHash {}

impl OutputSizeUser for AnyHash {
    type OutputSize = U32;
}

impl Update for AnyHash {
    fn update(&mut self, _: &[u8]) {}
}

impl FixedOutput for AnyHash {
    fn finalize_into(self, output: &mut Output<Self>) {
        *output = Array(kani::any());
    }
}

/// A key derivation of which nobody knows what it does.
pub(crate) struct AnyHkdf;

impl AnyHkdf {
    pub(crate) fn extract(_: Option<&[u8]>, _: &[u8]) -> ([u8; 32], Self) {
        (kani::any(), AnyHkdf)
    }

    pub(crate) fn from_prk(_: &[u8]) -> Result<Self, WrongSize> {
        if kani::any() {
            Ok(AnyHkdf)
        } else {
            Err(WrongSize)
        }
    }

    pub(crate) fn expand(&self, _: &[u8], output: &mut [u8]) -> Result<(), WrongSize> {
        output.fill_with(kani::any);
        if kani::any() { Ok(()) } else { Err(WrongSize) }
    }
}

/// A curve of which nobody knows which points it has. A key and an x-coordinate have 32 bytes.
pub(crate) mod curve {
    const SIZE: usize = 32;

    pub(crate) struct Secret;
    pub(crate) struct Point;
    pub(crate) struct Shared([u8; SIZE]);

    pub(crate) fn secret(bytes: &[u8]) -> Option<Secret> {
        (bytes.len() == SIZE && kani::any()).then_some(Secret)
    }

    pub(crate) fn x_of(_: &Secret) -> [u8; SIZE] {
        kani::any()
    }

    pub(crate) fn point(x: &[u8]) -> Option<Point> {
        (x.len() == SIZE && kani::any()).then_some(Point)
    }

    pub(crate) fn agree(_: &Secret, _: &Point) -> Shared {
        Shared(kani::any())
    }

    pub(crate) fn bytes_of(shared: &Shared) -> &[u8] {
        &shared.0
    }
}

/// Signatures of which nobody knows whether they are right. The sizes are those of ECDSA on P-256.
pub(crate) mod signer {
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    const PUBLIC_SIZE: usize = 65;
    const SIZE: usize = 64;

    /// What the last answer was, and how many there have been.
    pub(crate) static IS_SIGNED: AtomicBool = AtomicBool::new(false);
    pub(crate) static ANSWERS: AtomicU32 = AtomicU32::new(0);

    pub(crate) struct Secret;
    pub(crate) struct Point;

    pub(crate) fn secret(bytes: &[u8]) -> Option<Secret> {
        (bytes.len() == 32 && kani::any()).then_some(Secret)
    }

    pub(crate) fn point_of(_: &Secret) -> Point {
        Point
    }

    pub(crate) fn public_of(_: &Secret) -> [u8; PUBLIC_SIZE] {
        kani::any()
    }

    pub(crate) fn point(encoded: &[u8]) -> Option<Point> {
        (encoded.len() == PUBLIC_SIZE && kani::any()).then_some(Point)
    }

    pub(crate) fn sign(_: &Secret, _: &[u8], _: &[u8]) -> [u8; SIZE] {
        kani::any()
    }

    pub(crate) fn is_signed(_: &Point, _: &[u8], signature: &[u8]) -> bool {
        let is_signed = signature.len() == SIZE && kani::any();
        IS_SIGNED.store(is_signed, Ordering::Relaxed);
        _ = ANSWERS.fetch_add(1, Ordering::Relaxed);
        is_signed
    }
}

impl kani::Arbitrary for Derivation {
    fn any() -> Self {
        Derivation(Extracted::Sha256(AnyHkdf))
    }
}

impl kani::Arbitrary for SealingKey {
    fn any() -> Self {
        SealingKey(Cipher::AesCcm16_64_128(AnyCipher))
    }
}

impl kani::Arbitrary for OpeningKey {
    fn any() -> Self {
        OpeningKey(Cipher::AesCcm16_64_128(AnyCipher))
    }
}

/// The last step of wiping: it changes nothing, but no compiler can know that.
fn no_barrier<T: ?Sized>(_: &T) {}

#[kani::proof]
#[kani::stub(zeroize::optimization_barrier, no_barrier)]
#[kani::unwind(33)]
fn deriving_another_secret() {
    let first: Derivation = kani::any();
    if let Ok(next) = first.next(&[]) {
        assert_eq!(
            Hash::Sha256.of(&[&[], &[]]).as_slice().len(),
            Hash::Sha256.size()
        );
        kani::cover!(next.bytes(&[], &mut [0; 4]).is_ok());
    }
}

/// Whether the sizes are what the algorithm needs.
fn fits(nonce: &[u8], plaintext: &[u8], sealed: &[u8]) -> bool {
    nonce.len() == 13 && sealed.len() == plaintext.len() + 8
}

#[kani::proof]
#[kani::stub(zeroize::optimization_barrier, no_barrier)]
#[kani::unwind(33)]
fn deriving() {
    let derivation = Derivation::new(Hash::Sha256, &[], &[]);
    let mut output: [u8; LONGEST] = kani::any();
    let output = kani::slice::any_slice_of_array_mut(&mut output);
    let bytes = derivation.bytes(&[], output);
    let sealing = derivation.sealing_key(Aead::AesCcm16_64_128, &[]);
    let opening = derivation.opening_key(Aead::AesCcm16_64_128, &[]);
    kani::cover!(bytes.is_ok() && sealing.is_ok() && opening.is_ok());
}

#[kani::proof]
#[kani::unwind(17)]
fn sealing() {
    let key: SealingKey = kani::any();
    let [nonce, plaintext, mut sealed]: [[u8; LONGEST]; 3] = kani::any();
    let nonce = kani::slice::any_slice_of_array(&nonce);
    let plaintext = kani::slice::any_slice_of_array(&plaintext);
    let sealed = kani::slice::any_slice_of_array_mut(&mut sealed);
    let result = key.seal(nonce, &[], plaintext, sealed);
    assert!(result.is_err() || fits(nonce, plaintext, sealed));
    kani::cover!(result.is_ok() && !plaintext.is_empty());
}

#[kani::proof]
#[kani::stub(zeroize::optimization_barrier, no_barrier)]
#[kani::unwind(17)]
fn opening() {
    let key: OpeningKey = kani::any();
    let [nonce, sealed, mut plaintext]: [[u8; LONGEST]; 3] = kani::any();
    let nonce = kani::slice::any_slice_of_array(&nonce);
    let sealed = kani::slice::any_slice_of_array(&sealed);
    let plaintext = kani::slice::any_slice_of_array_mut(&mut plaintext);
    let result = key.open(nonce, &[], sealed, plaintext);
    match result {
        Ok(()) => assert!(fits(nonce, plaintext, sealed)),
        Err(error) => {
            assert!(plaintext.iter().all(|&byte| byte == 0));
            assert!(error == OpenError::NotAuthentic || !fits(nonce, plaintext, sealed));
        }
    }
    kani::cover!(result.is_ok() && !plaintext.is_empty());
    kani::cover!(result.is_err() && fits(nonce, plaintext, sealed));
}
