// SPDX-License-Identifier: MIT OR Apache-2.0

//! How credentials are made. Only a Head and the program of the owner do that.

use core::iter::successors;

use nona_cbor::Writer;
use nona_crypto::Signature;

use crate::claims::{About, Claims, KIND, MOST_TAGS, write};
use crate::record::{self, Signer, byte_string};
use crate::{Id, Key, MAX_SIZE, Refusal, Root};

/// What a new credential is to say.
#[derive(Clone, Copy, Debug)]
pub struct Draft<'a> {
    /// The realm to which the node will belong.
    pub realm: Id,
    /// The public key of the node for its sessions. It says which node this is.
    pub key: &'a Key<'a>,
    /// The groups to which it will belong, in any order, and each of them once.
    pub tags: &'a [&'a str],
    /// Its role, and what belongs to that.
    pub holder: DraftHolder<'a>,
}

/// The role of a node that gets a credential, and what belongs to that.
#[derive(Clone, Copy, Debug)]
pub enum DraftHolder<'a> {
    /// It will be a Head.
    Head {
        /// If this Head is new in the realm: the present epoch.
        ///
        /// For every change in the credential of a Head that is there already, such as other tags
        /// or other keys for records, and to withdraw another Head: one that is higher and was
        /// never used before. How to find such a number is in `spec/01-credentials.md`, section
        /// 5.3. Then every Head that stays gets a new credential with it (section 5.2). With the
        /// same epoch the credential before stays as good as this one.
        epoch: u32,
        /// The keys with which it will sign records, in their order.
        keys: &'a [Key<'a>],
    },
    /// It will be an Extension.
    Extension {
        /// The Head that signs this.
        signer: Id,
    },
    /// It will be a Client.
    Client {
        /// The Head that signs this.
        signer: Id,
        /// When the credential ends, in seconds since 1 January 1970, 00:00 UTC.
        until: u64,
    },
}

/// Room for a payload as a byte string, which has up to three bytes in front.
const PAYLOAD_SIZE: usize = MAX_SIZE + 3;

impl Draft<'_> {
    /// Signs this, and writes the credential into `buffer`. [`MAX_SIZE`] bytes are always enough.
    ///
    /// The signers have to be all the keys of the root for a Head, and otherwise all the keys
    /// for records of the Head that signs, in their order. For a Head this is checked, because the
    /// name of the realm covers its keys. **For the others nothing here can tell.**
    ///
    /// Nobody can take back a signature. So check the result like any other credential, with
    /// everything that you know, before you give it away (`spec/01-credentials.md`, section 3.3).
    ///
    /// **That check does not notice a key with two purposes, or one that belongs to another node.**
    /// So compare the key with your registry first. It must be neither a root key nor a key for
    /// records. If it is known already, this has to be the same node, in the same role, and not
    /// withdrawn. So no Head becomes an Extension, not even the one that signs.
    pub fn sign<'b>(
        &self,
        signers: &[Signer<'_>],
        buffer: &'b mut [u8],
    ) -> Result<&'b [u8], Refusal> {
        let mut claims = [0; MAX_SIZE];
        let mut writer = Writer::new(&mut claims);
        let about = match &self.holder {
            DraftHolder::Head { epoch, keys } => About::Head(*epoch, keys.iter().cloned()),
            DraftHolder::Extension { signer } => About::Extension(signer),
            DraftHolder::Client { signer, until } => About::Client(signer, *until),
        };
        let tags = in_order(self.tags);
        if self.tags.len() > MOST_TAGS || tags.clone().count() != self.tags.len() {
            return Err(Refusal::BadContent);
        }
        write(&mut writer, &self.realm, self.key, tags, about)?;
        let claims = writer.finish().map_err(limited)?;
        // Nothing may go out that a reader refuses.
        Claims::read(claims.encoded())?;
        if matches!(self.holder, DraftHolder::Head { .. }) && realm_of(signers)? != self.realm {
            return Err(Refusal::OtherRealm);
        }

        let mut payload = [0; PAYLOAD_SIZE];
        let payload = byte_string(claims.encoded(), &mut payload)?;
        match record::write(KIND, &payload, signers, buffer) {
            Ok(signed) if signed.len() > MAX_SIZE => Err(Refusal::TooLong),
            Err(Refusal::NoSpace { needed }) if needed > MAX_SIZE => Err(Refusal::TooLong),
            other => other,
        }
    }
}

fn limited(error: nona_cbor::WriteError) -> Refusal {
    Refusal::limited(error, MAX_SIZE)
}

/// These tags in the order of the strict form: shorter ones first, and those of the same length by
/// the alphabet. If one is there twice, it comes once.
fn in_order<'a>(tags: &[&'a str]) -> impl Iterator<Item = &'a str> + Clone {
    let place = |tag: &'a str| (tag.len(), tag);
    let next = move |last: Option<&'a str>| {
        let rest = tags.iter().copied();
        rest.filter(|tag| last.is_none_or(|last| place(last) < place(tag)))
            .min_by_key(|tag| place(tag))
    };
    successors(next(None), move |last| next(Some(last)))
}

/// The name of the realm that has these keys for its root, in this order.
fn realm_of(signers: &[Signer<'_>]) -> Result<Id, Refusal> {
    let mut root = [0; Root::MAX_SIZE];
    let mut writer = Writer::new(&mut root);
    writer.array(signers.len());
    for signer in signers {
        match signer.key.algorithm() {
            algorithm @ Signature::Esp256 => {
                let mut public = [0; Signature::Esp256.public_size()];
                signer.key.write_public(&mut public)?;
                Key::write(algorithm, &public, &mut [0; Key::MAX_SIZE])?.put(&mut writer);
            }
        }
    }
    let root = writer.finish();
    let root = root.map_err(|error| Refusal::limited(error, Root::MAX_SIZE))?;
    Ok(Id::of(root.encoded()))
}
