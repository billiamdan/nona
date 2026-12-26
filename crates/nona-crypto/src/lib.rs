// SPDX-License-Identifier: MIT OR Apache-2.0

//! The cryptography that Nona borrows, behind one small interface.
//!
//! Nona never writes a cipher, a hash or a key derivation of its own. They
//! come from the RustCrypto project, and this is the only crate that names it
//! (ADR-0030, ADR-0035, ADR-0038).
//!
//! - A key can be used but not read, and it can do one thing: protect messages
//!   ([`SealingKey`]), open them ([`OpeningKey`]), take part in one key exchange
//!   ([`PrivateKey`]), or sign ([`SigningKey`]).
//! - A key is wiped from memory when it is dropped, and debug output shows
//!   nothing of it.
//! - A public key that has arrived has to pass a check before anything can be computed
//!   with it ([`PublicKey`], [`VerifyingKey`]).
//! - Sizes and limits are asked of the algorithm ([`Aead`], [`enum@Hash`], [`Kem`],
//!   [`Signature`]).
//! - Random numbers come from the caller. Those that make a key pair are the private key, so
//!   the caller has to wipe them right after the call ([`wipe`]).
//! - Input and output are separate buffers. Nothing is encrypted in place.
//!
//! ```
//! use nona_crypto::{Aead, Derivation, Hash, OpenError};
//!
//! let shared = Derivation::new(Hash::Sha256, b"salt", b"a secret of both ends");
//! let sealing = shared.sealing_key(Aead::AesCcm16_64_128, b"from a to b")?;
//! let opening = shared.opening_key(Aead::AesCcm16_64_128, b"from a to b")?;
//!
//! let nonce = [0; 13]; // never the same one again under this key
//! let mut sealed = [0; 5 + 8];
//! sealing.seal(&nonce, b"header", b"hello", &mut sealed)?;
//!
//! let mut plaintext = [0; 5];
//! opening.open(&nonce, b"header", &sealed, &mut plaintext)?;
//! assert_eq!(&plaintext, b"hello");
//!
//! let other = opening.open(&nonce, b"another header", &sealed, &mut plaintext);
//! assert_eq!(other, Err(OpenError::NotAuthentic));
//! assert_eq!(plaintext, [0; 5]);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! Where two nodes do not share a secret yet, or want one that is new:
//!
//! ```
//! use nona_crypto::{Hash, Kem, PrivateKey, PublicKey, wipe};
//!
//! // These would be random, and never the same again.
//! let (mut random_of_a, mut random_of_b) = ([7; 32], [8; 32]);
//!
//! let mut public = [0; 32];
//! let private = PrivateKey::from_random(Kem::P256, &random_of_a, &mut public)?;
//! wipe(&mut random_of_a); // they are the private key
//!
//! // The other node gets the public key and answers.
//! let mut ciphertext = [0; 32];
//! let of_b = PublicKey::check(Kem::P256, &public)?.encapsulate(&random_of_b, &mut ciphertext)?;
//! wipe(&mut random_of_b);
//!
//! let of_a = private.decapsulate(&ciphertext)?;
//! let [mut a, mut b] = [[0; 32]; 2];
//! of_a.derivation(Hash::Sha256, b"").bytes(b"a key", &mut a)?;
//! of_b.derivation(Hash::Sha256, b"").bytes(b"a key", &mut b)?;
//! assert_eq!(a, b);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! What others have to believe later, without asking, is signed:
//!
//! ```
//! use nona_crypto::{NotAuthentic, Signature, SigningKey, VerifyingKey};
//!
//! // These would be random. The first ones are the private key.
//! let (random_for_key, random_for_signature) = ([7; 32], [8; 32]);
//!
//! let mut public = [0; 65];
//! let private = SigningKey::from_random(Signature::Esp256, &random_for_key, &mut public)?;
//! let mut signature = [0; 64];
//! private.sign(&[b"a ", b"record"], &random_for_signature, &mut signature)?;
//!
//! let public = VerifyingKey::check(Signature::Esp256, &public)?;
//! assert_eq!(public.verify(&[b"a record"], &signature), Ok(()));
//! assert_eq!(public.verify(&[b"another"], &signature), Err(NotAuthentic));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![no_std]
#![deny(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unreachable,
    clippy::unwrap_used
)]

#[cfg(test)]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]
mod vectors;

#[cfg(kani)]
mod proofs;

mod kem;
mod sign;

use core::fmt;

use ccm::aead::array::{Array, typenum::Unsigned as _};
use ccm::aead::inout::InOutBuf;
use ccm::{AeadCore, AeadInOut, KeyInit as _};
use zeroize::Zeroize as _;

pub use kem::{Kem, KeyError, PrivateKey, PublicKey, SharedSecret};
pub use sign::{NotAuthentic, SignError, Signature, SigningKey, VerifyingKey};
/// Holds bytes that are as secret as a key, and wipes them when it is dropped.
pub use zeroize::Zeroizing;
#[cfg(kani)]
pub use zeroize::optimization_barrier;

#[cfg(not(kani))]
type AesCcm = ccm::Ccm<aes::Aes128, ccm::consts::U8, ccm::consts::U13>;
#[cfg(not(kani))]
type HkdfSha256 = hkdf::Hkdf<Sha256>;
#[cfg(not(kani))]
use sha2::Sha256;
// Proofs take the cryptography for granted. Nothing but Kani can build this.
#[cfg(kani)]
use proofs::{AnyCipher as AesCcm, AnyHash as Sha256, AnyHkdf as HkdfSha256};

/// An algorithm that encrypts a message and makes any change to it noticeable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Aead {
    /// AES-CCM with a key of 128 bits, a nonce of 13 bytes and a tag of 64
    /// bits. Every implementation of OSCORE has to support it.
    AesCcm16_64_128,
}

impl Aead {
    /// The longest nonce that any of the algorithms has.
    pub const MAX_NONCE_SIZE: usize = 13;

    /// The number of the algorithm in the COSE registry.
    pub const fn cose_number(self) -> i64 {
        match self {
            Aead::AesCcm16_64_128 => 10,
        }
    }

    /// The size of a key in bytes.
    pub const fn key_size(self) -> usize {
        match self {
            Aead::AesCcm16_64_128 => 16,
        }
    }

    /// The size of a nonce in bytes.
    pub const fn nonce_size(self) -> usize {
        match self {
            Aead::AesCcm16_64_128 => 13,
        }
    }

    /// By how many bytes a message grows when it is protected.
    pub const fn tag_size(self) -> usize {
        match self {
            Aead::AesCcm16_64_128 => 8,
        }
    }

    /// How much one key may be used.
    pub const fn limits(self) -> Limits {
        match self {
            Aead::AesCcm16_64_128 => Limits {
                messages: 1 << 20,
                failures: 1 << 14,
                size: 4096,
            },
        }
    }
}

/// How much one key may be used before it has to be replaced.
///
/// The values are those of draft-ietf-core-oscore-key-limits, version 08. An
/// attacker who sees or tries more than that has a chance to break the
/// protection that is no longer negligible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Limits {
    /// How many messages may be protected with it.
    pub messages: u64,
    /// How many messages may turn out not to be authentic.
    pub failures: u32,
    /// How many bytes a protected message may have, its tag included.
    pub size: usize,
}

/// A hash function, also as the one that a key derivation is built on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Hash {
    /// SHA-256.
    Sha256,
}

impl Hash {
    /// The size of a digest in bytes, and of a secret that is made to derive others from.
    pub const fn size(self) -> usize {
        match self {
            Hash::Sha256 => 32,
        }
    }

    /// The digest of these parts, one after the other.
    pub fn of(self, parts: &[&[u8]]) -> Digest {
        match self {
            Hash::Sha256 => {
                let mut hasher = <Sha256 as sha2::Digest>::new();
                for part in parts {
                    sha2::Digest::update(&mut hasher, part);
                }
                Digest::Sha256(sha2::Digest::finalize(hasher).into())
            }
        }
    }
}

/// What a hash function gives. It is no secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Digest {
    /// A digest of [`Hash::Sha256`].
    Sha256([u8; 32]),
}

impl Digest {
    /// Its bytes.
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Digest::Sha256(bytes) => bytes,
        }
    }
}

/// Keys and other secrets, all derived from one secret with HKDF (RFC 5869).
///
/// To make one is the first half of HKDF, which RFC 5869 calls *extract*. To take something
/// out of it is the second half, *expand*.
pub struct Derivation(Extracted);

enum Extracted {
    Sha256(HkdfSha256),
}

impl Derivation {
    /// Begins with a secret that both ends share, and a salt, which may be
    /// empty.
    pub fn new(hash: Hash, salt: &[u8], secret: &[u8]) -> Self {
        match hash {
            Hash::Sha256 => {
                let (mut copy, extracted) = HkdfSha256::extract(Some(salt), secret);
                wipe(copy.as_mut_slice());
                Derivation(Extracted::Sha256(extracted))
            }
        }
    }

    /// The key for this purpose, for protecting messages.
    pub fn sealing_key(&self, aead: Aead, info: &[u8]) -> Result<SealingKey, WrongSize> {
        Ok(SealingKey(self.cipher(aead, info)?))
    }

    /// The key for this purpose, for opening messages.
    pub fn opening_key(&self, aead: Aead, info: &[u8]) -> Result<OpeningKey, WrongSize> {
        Ok(OpeningKey(self.cipher(aead, info)?))
    }

    /// Fills `output` with bytes for this purpose. They are as secret as a
    /// key, and to wipe them is up to the caller.
    pub fn bytes(&self, info: &[u8], output: &mut [u8]) -> Result<(), WrongSize> {
        match &self.0 {
            Extracted::Sha256(extracted) => extracted.expand(info, output).map_err(|_| WrongSize),
        }
    }

    /// Another secret for this purpose, from which more can be derived. It has the size of
    /// a digest.
    pub fn next(&self, info: &[u8]) -> Result<Derivation, WrongSize> {
        match &self.0 {
            Extracted::Sha256(_) => {
                let mut secret = Zeroizing::new([0; Hash::Sha256.size()]);
                self.bytes(info, secret.as_mut_slice())?;
                let extracted = HkdfSha256::from_prk(secret.as_slice()).map_err(|_| WrongSize)?;
                Ok(Derivation(Extracted::Sha256(extracted)))
            }
        }
    }

    fn cipher(&self, aead: Aead, info: &[u8]) -> Result<Cipher, WrongSize> {
        match aead {
            Aead::AesCcm16_64_128 => {
                let mut key = Zeroizing::new([0; 16]);
                self.bytes(info, key.as_mut_slice())?;
                Ok(Cipher::AesCcm16_64_128(AesCcm::new((&*key).into())))
            }
        }
    }
}

impl fmt::Debug for Derivation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Extracted::Sha256(_) => f.write_str("Derivation(Sha256)"),
        }
    }
}

enum Cipher {
    AesCcm16_64_128(AesCcm),
}

impl Cipher {
    fn aead(&self) -> Aead {
        match self {
            Cipher::AesCcm16_64_128(_) => Aead::AesCcm16_64_128,
        }
    }
}

/// A key that protects messages.
pub struct SealingKey(Cipher);

impl SealingKey {
    /// Encrypts `plaintext` into `sealed`, and authenticates it together with
    /// `associated`, which is not encrypted.
    ///
    /// `sealed` must have exactly the size of the plaintext and a tag. **A
    /// nonce must never be used for two messages under one key.**
    pub fn seal(
        &self,
        nonce: &[u8],
        associated: &[u8],
        plaintext: &[u8],
        sealed: &mut [u8],
    ) -> Result<(), WrongSize> {
        match &self.0 {
            Cipher::AesCcm16_64_128(cipher) => seal(cipher, nonce, associated, plaintext, sealed),
        }
    }
}

impl fmt::Debug for SealingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SealingKey({:?})", self.0.aead())
    }
}

/// A key that opens protected messages.
pub struct OpeningKey(Cipher);

impl OpeningKey {
    /// Decrypts `sealed` into `plaintext`, if it and `associated` are exactly
    /// what was protected with this key and this nonce.
    ///
    /// `plaintext` must have exactly the size of the sealed message without
    /// its tag. If this fails, it is filled with zeros.
    pub fn open(
        &self,
        nonce: &[u8],
        associated: &[u8],
        sealed: &[u8],
        plaintext: &mut [u8],
    ) -> Result<(), OpenError> {
        let opened = match &self.0 {
            Cipher::AesCcm16_64_128(cipher) => open(cipher, nonce, associated, sealed, plaintext),
        };
        if opened.is_err() {
            // Whatever the reason was, the caller must not find anything in there.
            wipe(plaintext);
        }
        opened
    }
}

impl fmt::Debug for OpeningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OpeningKey({:?})", self.0.aead())
    }
}

fn seal<C: AeadInOut>(
    cipher: &C,
    nonce: &[u8],
    associated: &[u8],
    plaintext: &[u8],
    sealed: &mut [u8],
) -> Result<(), WrongSize> {
    let nonce: &Array<u8, C::NonceSize> = nonce.try_into().map_err(|_| WrongSize)?;
    let (body, tag) = sealed
        .split_at_mut_checked(plaintext.len())
        .ok_or(WrongSize)?;
    let tag: &mut Array<u8, C::TagSize> = tag.try_into().map_err(|_| WrongSize)?;
    let body = InOutBuf::new(plaintext, body).map_err(|_| WrongSize)?;
    *tag = cipher
        .encrypt_inout_detached(nonce, associated, body)
        .map_err(|_| WrongSize)?;
    Ok(())
}

fn open<C: AeadInOut>(
    cipher: &C,
    nonce: &[u8],
    associated: &[u8],
    sealed: &[u8],
    plaintext: &mut [u8],
) -> Result<(), OpenError> {
    let nonce: &Array<u8, C::NonceSize> = nonce.try_into().map_err(|_| OpenError::WrongSize)?;
    let (body, tag) = sealed
        .len()
        .checked_sub(<C as AeadCore>::TagSize::USIZE)
        .and_then(|size| sealed.split_at_checked(size))
        .ok_or(OpenError::NotAuthentic)?;
    let tag: &Array<u8, C::TagSize> = tag.try_into().map_err(|_| OpenError::WrongSize)?;
    let body = InOutBuf::new(body, plaintext).map_err(|_| OpenError::WrongSize)?;
    cipher
        .decrypt_inout_detached(nonce, associated, body, tag)
        .map_err(|_| OpenError::NotAuthentic)
}

/// Overwrites bytes with zeros, even where a compiler thinks it is in vain.
///
/// This is for a secret that is not in a [`Zeroizing`], such as the random bytes for a key
/// exchange. It wipes what is here, and no copy of it.
pub fn wipe(bytes: &mut [u8]) {
    bytes.zeroize();
}

/// A nonce, a buffer or a message has a size that does not fit the algorithm.
/// This is always a mistake in the calling code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrongSize;

impl fmt::Display for WrongSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a size does not fit the algorithm")
    }
}

impl core::error::Error for WrongSize {}

/// Why a message was not opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    /// It is not what was protected with this key and this nonce.
    NotAuthentic,
    /// See [`WrongSize`].
    WrongSize,
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenError::NotAuthentic => f.write_str("the message is not authentic"),
            OpenError::WrongSize => WrongSize.fmt(f),
        }
    }
}

impl core::error::Error for OpenError {}
