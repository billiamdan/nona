// SPDX-License-Identifier: MIT OR Apache-2.0

//! Signatures: one node signs something, and everybody who has its public key can check later
//! that it was this node and that nothing was changed.
//!
//! What is signed is given in parts, one after the other, so that nobody has to put them
//! together in memory first.

#[cfg(kani)]
mod proofs;

use core::fmt;

use crate::kem::write;
#[cfg(kani)]
use crate::proofs::signer as curve;
use crate::{Hash, KeyError};

/// An algorithm for signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Signature {
    /// ECDSA on the curve P-256 with SHA-256. Its name in the COSE registry is ESP256 (RFC
    /// 9864). ES256 is the same computation under an older number.
    ///
    /// A public key is a point: 04, then x and y with 32 bytes each (SEC 1, section 2.3.3). A
    /// signature is r and s, also with 32 bytes each.
    Esp256,
}

impl Signature {
    /// The number of the algorithm in the COSE registry.
    pub const fn cose_number(self) -> i64 {
        match self {
            Signature::Esp256 => -9,
        }
    }

    /// The size of a public key in bytes.
    pub const fn public_size(self) -> usize {
        match self {
            Signature::Esp256 => 65,
        }
    }

    /// The size of a signature in bytes.
    pub const fn size(self) -> usize {
        match self {
            Signature::Esp256 => 64,
        }
    }

    /// How many random bytes make a key pair.
    pub const fn pair_random_size(self) -> usize {
        match self {
            Signature::Esp256 => 32,
        }
    }

    /// How many random bytes go into each signature.
    pub const fn random_size(self) -> usize {
        match self {
            Signature::Esp256 => 32,
        }
    }
}

/// A private key that signs. It is wiped where it lies when it is dropped.
///
/// **Copies of it can stay on the stack, which nobody wipes.** Making one leaves some, and so can
/// every move. So a program that needs a key which lasts for years, such as that of a root, should
/// end as soon as it has signed.
pub struct SigningKey(Private);

enum Private {
    Esp256(curve::Secret),
}

impl SigningKey {
    /// Makes a key pair from random bytes, and writes the public key into `public`, which must
    /// have exactly its size. The same bytes make the same key pair.
    ///
    /// The bytes have to come from a cryptographic random number generator. **One time in four
    /// billion they do not make a key.** Then others will.
    ///
    /// **These bytes are the private key.** Whoever wants to use it again after a restart stores
    /// them where nobody else can read them. What is in here is wiped when it is dropped, except
    /// for copies on the stack. But whoever owns the bytes has to [`wipe`](crate::wipe) them right
    /// after this call.
    pub fn from_random(
        algorithm: Signature,
        random: &[u8],
        public: &mut [u8],
    ) -> Result<Self, KeyError> {
        match algorithm {
            Signature::Esp256 => {
                let secret = curve::secret(random).ok_or(KeyError::NotAKey)?;
                let key = SigningKey(Private::Esp256(secret));
                key.write_public(public)?;
                Ok(key)
            }
        }
    }

    /// The algorithm of this key.
    pub fn algorithm(&self) -> Signature {
        match self.0 {
            Private::Esp256(_) => Signature::Esp256,
        }
    }

    /// Writes the public key that belongs to it into `public`, which must have exactly its size.
    pub fn write_public(&self, public: &mut [u8]) -> Result<(), KeyError> {
        match &self.0 {
            Private::Esp256(secret) => write(&curve::public_of(secret), public),
        }
    }

    /// Signs these parts, one after the other. `signature` must have exactly its size.
    ///
    /// ECDSA needs a number for each signature that nobody can guess. It is derived from the
    /// private key and from what is signed (RFC 6979), and these random bytes go into it as
    /// well (section 3.6). So bad ones do no harm. They keep somebody who can watch or disturb
    /// this computer from seeing the same computation twice.
    ///
    /// The signature is checked before it is given out, because one that was computed wrongly
    /// can give away the private key.
    pub fn sign(
        &self,
        parts: &[&[u8]],
        random: &[u8],
        signature: &mut [u8],
    ) -> Result<(), SignError> {
        let algorithm = self.algorithm();
        if random.len() != algorithm.random_size() || signature.len() != algorithm.size() {
            return Err(SignError::WrongSize);
        }
        self.sign_with(parts, random, signature)
    }

    /// The same for random bytes of any size. The examples of RFC 6979 have none.
    pub(crate) fn sign_with(
        &self,
        parts: &[&[u8]],
        random: &[u8],
        signature: &mut [u8],
    ) -> Result<(), SignError> {
        match &self.0 {
            Private::Esp256(secret) => {
                let digest = Hash::Sha256.of(parts);
                let made = curve::sign(secret, digest.as_slice(), random);
                if !curve::is_signed(&curve::point_of(secret), digest.as_slice(), &made) {
                    return Err(SignError::Failed);
                }
                write(&made, signature).map_err(|_| SignError::WrongSize)
            }
        }
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SigningKey({:?})", self.algorithm())
    }
}

/// A public key that checks signatures. It has passed the check itself, or it would not be one
/// of these.
pub struct VerifyingKey(Public);

enum Public {
    Esp256(curve::Point),
}

impl VerifyingKey {
    /// Checks a public key that has arrived.
    pub fn check(algorithm: Signature, encoded: &[u8]) -> Result<Self, KeyError> {
        match algorithm {
            Signature::Esp256 => curve::point(encoded)
                .map(|point| VerifyingKey(Public::Esp256(point)))
                .ok_or(KeyError::NotAKey),
        }
    }

    /// Whether the owner of this key has signed exactly these parts, one after the other.
    ///
    /// Anybody can make a second valid signature out of a valid one. So the bytes of a
    /// signature say nothing more than that.
    pub fn verify(&self, parts: &[&[u8]], signature: &[u8]) -> Result<(), NotAuthentic> {
        let is_signed = match &self.0 {
            Public::Esp256(point) => {
                curve::is_signed(point, Hash::Sha256.of(parts).as_slice(), signature)
            }
        };
        if is_signed { Ok(()) } else { Err(NotAuthentic) }
    }
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Public::Esp256(_) => f.write_str("VerifyingKey(Esp256)"),
        }
    }
}

/// Every call into the borrowed library. Proofs put something else in its place.
#[cfg(not(kani))]
mod curve {
    use ecdsa::hazmat;
    use p256::{NistP256, ProjectivePoint, ecdsa::Signature};

    pub(super) type Secret = p256::ecdsa::SigningKey;
    pub(super) type Point = p256::ecdsa::VerifyingKey;

    const PUBLIC_SIZE: usize = 65;
    const SIZE: usize = 64;
    /// What stands in front of a point that is not compressed.
    const UNCOMPRESSED: u8 = 4;

    /// `None` if this is not a number from 1 to the order of the curve minus 1.
    pub(super) fn secret(bytes: &[u8]) -> Option<Secret> {
        let bytes: &[u8; 32] = bytes.try_into().ok()?;
        Secret::from_bytes(bytes.into()).ok()
    }

    pub(super) fn point_of(secret: &Secret) -> Point {
        *secret.verifying_key()
    }

    pub(super) fn public_of(secret: &Secret) -> [u8; PUBLIC_SIZE] {
        let point = point_of(secret).to_sec1_point(false);
        let mut encoded = [0; PUBLIC_SIZE];
        for (to, from) in encoded.iter_mut().zip(point.as_bytes()) {
            *to = *from;
        }
        encoded
    }

    /// The library also knows the short form of a point, which has no place here.
    pub(super) fn point(encoded: &[u8]) -> Option<Point> {
        let is_whole = encoded.len() == PUBLIC_SIZE && encoded.first() == Some(&UNCOMPRESSED);
        is_whole.then(|| Point::from_sec1_bytes(encoded).ok())?
    }

    pub(super) fn sign(secret: &Secret, digest: &[u8], random: &[u8]) -> [u8; SIZE] {
        let scalar = secret.as_nonzero_scalar();
        let (signature, _) =
            hazmat::sign_prehashed_rfc6979::<NistP256, sha2::Sha256>(scalar, digest, random);
        signature.to_bytes().into()
    }

    pub(super) fn is_signed(point: &Point, digest: &[u8], signature: &[u8]) -> bool {
        // It takes r and s only if both are from 1 to the order of the curve minus 1.
        let Ok(signature) = Signature::from_slice(signature) else {
            return false;
        };
        let point = ProjectivePoint::from(*point.as_affine());
        hazmat::verify_prehashed(&point, digest, &signature).is_ok()
    }
}

/// Somebody else has signed this, or something else was signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotAuthentic;

impl fmt::Display for NotAuthentic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the signature is wrong")
    }
}

impl core::error::Error for NotAuthentic {}

/// Why nothing was signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignError {
    /// The random bytes or the buffer for the signature have another size. This is always a
    /// mistake in the calling code.
    WrongSize,
    /// The signature was wrong when it was checked. The computer has made a mistake.
    Failed,
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SignError::WrongSize => "a size does not fit the algorithm",
            SignError::Failed => "the signature was computed wrongly",
        })
    }
}

impl core::error::Error for SignError {}
