// SPDX-License-Identifier: MIT OR Apache-2.0

//! Key exchange: two nodes that have nothing but an open channel come to a secret
//! that nobody who only listens can compute.
//!
//! It has the shape of a key encapsulation mechanism. One node makes a key pair and
//! sends the public key. The other one answers with a ciphertext and has the secret
//! ([`PublicKey::encapsulate`]). The first one gets the same secret out of the
//! ciphertext ([`PrivateKey::decapsulate`]). A Diffie-Hellman exchange fits into this,
//! and so do ML-KEM and a combination of both.
//!
//! It does not say who the other node is. That is up to the protocol around it.

#[cfg(kani)]
mod proofs;

use core::fmt;

#[cfg(kani)]
use crate::proofs::curve;
use crate::{Derivation, Hash};

/// An algorithm for the exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kem {
    /// Diffie-Hellman on the curve P-256, with new keys on both sides. A public key and a
    /// ciphertext are the x-coordinate of a point (RFC 9528, Appendix B).
    P256,
}

impl Kem {
    /// The size of a public key in bytes.
    pub const fn public_size(self) -> usize {
        match self {
            Kem::P256 => 32,
        }
    }

    /// The size of a ciphertext in bytes.
    pub const fn ciphertext_size(self) -> usize {
        match self {
            Kem::P256 => 32,
        }
    }

    /// How many random bytes make a key pair.
    pub const fn pair_random_size(self) -> usize {
        match self {
            Kem::P256 => 32,
        }
    }

    /// How many random bytes it takes to answer a public key.
    pub const fn answer_random_size(self) -> usize {
        match self {
            Kem::P256 => 32,
        }
    }
}

/// The part of a key pair that never leaves this node. It is wiped when it is dropped.
///
/// It is for one exchange only.
pub struct PrivateKey(Private);

enum Private {
    P256(curve::Secret),
}

impl PrivateKey {
    /// Makes a key pair from random bytes, and writes the public key into `public`, which
    /// must have exactly its size.
    ///
    /// The bytes have to come from a cryptographic random number generator, and nobody may
    /// use them again. **One time in four billion they do not make a key.** Then others
    /// will.
    ///
    /// **These bytes are the private key.** What is in here is wiped when it is dropped, but
    /// whoever owns the bytes has to [`wipe`](crate::wipe) them right after this call.
    pub fn from_random(kem: Kem, random: &[u8], public: &mut [u8]) -> Result<Self, KeyError> {
        match kem {
            Kem::P256 => {
                let secret = curve::secret(random).ok_or(KeyError::NotAKey)?;
                write(&curve::x_of(&secret), public)?;
                Ok(PrivateKey(Private::P256(secret)))
            }
        }
    }

    /// The secret that belongs to this answer to the public key.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<SharedSecret, KeyError> {
        match &self.0 {
            Private::P256(secret) => {
                let point = curve::point(ciphertext).ok_or(KeyError::NotAKey)?;
                Ok(SharedSecret(Shared::P256(curve::agree(secret, &point))))
            }
        }
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Private::P256(_) => f.write_str("PrivateKey(P256)"),
        }
    }
}

/// The public key of another node. It has passed the check, or it would not be one of
/// these.
pub struct PublicKey(Public);

enum Public {
    P256(curve::Point),
}

impl PublicKey {
    /// Checks a public key that has arrived. Half of all possible values are none, and
    /// computing with one of those can give away a secret.
    pub fn check(kem: Kem, encoded: &[u8]) -> Result<Self, KeyError> {
        match kem {
            Kem::P256 => curve::point(encoded)
                .map(|point| PublicKey(Public::P256(point)))
                .ok_or(KeyError::NotAKey),
        }
    }

    /// Answers this public key. The ciphertext goes to the other node, and `ciphertext` must
    /// have exactly its size.
    ///
    /// The random bytes are the private key of this node. What is said about them at
    /// [`PrivateKey::from_random`] holds here, too.
    pub fn encapsulate(
        &self,
        random: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<SharedSecret, KeyError> {
        match &self.0 {
            Public::P256(point) => {
                let secret = curve::secret(random).ok_or(KeyError::NotAKey)?;
                write(&curve::x_of(&secret), ciphertext)?;
                Ok(SharedSecret(Shared::P256(curve::agree(&secret, point))))
            }
        }
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Public::P256(_) => f.write_str("PublicKey(P256)"),
        }
    }
}

/// What both nodes have after the exchange. It is wiped when it is dropped, and all that
/// can be done with it is to derive something from it.
pub struct SharedSecret(Shared);

enum Shared {
    P256(curve::Shared),
}

impl SharedSecret {
    /// Begins a key derivation with this secret.
    pub fn derivation(&self, hash: Hash, salt: &[u8]) -> Derivation {
        match &self.0 {
            Shared::P256(shared) => Derivation::new(hash, salt, curve::bytes_of(shared)),
        }
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Shared::P256(_) => f.write_str("SharedSecret(P256)"),
        }
    }
}

pub(crate) fn write(from: &[u8], to: &mut [u8]) -> Result<(), KeyError> {
    if from.len() != to.len() {
        return Err(KeyError::WrongSize);
    }
    to.copy_from_slice(from);
    Ok(())
}

/// Every call into the borrowed library. Proofs put something else in its place.
#[cfg(not(kani))]
mod curve {
    use p256::elliptic_curve::point::AffineCoordinates as _;

    pub(super) type Secret = p256::SecretKey;
    pub(super) type Point = p256::PublicKey;
    pub(super) type Shared = p256::ecdh::SharedSecret;

    const SIZE: usize = 32;

    /// `None` if this is not a number from 1 to the order of the curve minus 1.
    pub(super) fn secret(bytes: &[u8]) -> Option<Secret> {
        let bytes: &[u8; SIZE] = bytes.try_into().ok()?;
        Secret::from_bytes(bytes.into()).ok()
    }

    /// The x-coordinate of the public key.
    pub(super) fn x_of(secret: &Secret) -> [u8; SIZE] {
        secret.public_key().as_affine().x().into()
    }

    /// `None` if there is no point with this x-coordinate. There are two if there is one,
    /// and it makes no difference which one is taken.
    pub(super) fn point(x: &[u8]) -> Option<Point> {
        let x: &[u8; SIZE] = x.try_into().ok()?;
        let mut compressed = [2; 1 + SIZE];
        compressed.get_mut(1..)?.copy_from_slice(x);
        Point::from_sec1_bytes(&compressed).ok()
    }

    pub(super) fn agree(secret: &Secret, point: &Point) -> Shared {
        p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), point.as_affine())
    }

    pub(super) fn bytes_of(shared: &Shared) -> &[u8] {
        shared.raw_secret_bytes()
    }
}

/// Why there is no key or no secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    /// These bytes are not a key of this algorithm.
    NotAKey,
    /// The buffer for the result has another size. This is always a mistake in the calling
    /// code.
    WrongSize,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            KeyError::NotAKey => "the bytes are not a key",
            KeyError::WrongSize => "a size does not fit the algorithm",
        })
    }
}

impl core::error::Error for KeyError {}
