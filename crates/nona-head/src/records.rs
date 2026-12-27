// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a Head keeps in its files (ADR-0046). Each of these is one file, and is replaced as a
//! whole.
//!
//! None of them crosses a wire, so their form is up to this program alone. The registry that the
//! Heads of a realm share will be another one (chapter 10 of the specification).

use std::net::{IpAddr, SocketAddr};

use nona_cbor::{Value, Writer};
use nona_credential::{Id, Key as PublicKey, Refusal};
use nona_crypto::{KeyError, Signature, SigningKey};
use nona_handshake::{Addresses, Key};
use nona_local::Secret;
use nona_local::form::{self, Parts};
use nona_local::talk::Standing;

/// The number at the beginning of each file. It goes up when the form changes.
const FORM: i64 = 1;

/// The name of the file for a node in this folder.
pub(crate) fn file_of(folder: &str, id: &Id) -> String {
    format!("{folder}/{id}")
}

fn begin<'w, 'b>(writer: &'w mut Writer<'b>, count: usize) -> &'w mut Writer<'b> {
    writer.array(1 + count).int(FORM)
}

fn parts_of(content: &[u8]) -> Option<Parts<'_>> {
    let mut parts = Parts::read(content)?;
    (parts.int::<i64>()? == FORM).then_some(parts)
}

/// The two key pairs of the Head: one for its sessions, and one for the records that it signs. They
/// are made on this computer and never leave it.
pub(crate) struct Identity {
    /// The random bytes of which each is made. They are the private keys.
    session: Secret,
    records: Secret,
    /// The public keys, as they stand in a record.
    pub session_key: Vec<u8>,
    pub record_key: Vec<u8>,
}

/// The public key that belongs to these random bytes.
fn public_of(random: &[u8]) -> Result<Vec<u8>, KeyError> {
    let mut public = [0; Signature::Esp256.public_size()];
    SigningKey::from_random(Signature::Esp256, random, &mut public)?;
    let mut space = [0; PublicKey::MAX_SIZE];
    let key = PublicKey::write(Signature::Esp256, &public, &mut space);
    Ok(key.map_err(|_| KeyError::NotAKey)?.encoded().to_vec())
}

impl Identity {
    pub const FILE: &str = "identity";

    /// Makes new ones.
    pub fn make(mut fill: impl FnMut(&mut [u8])) -> Self {
        loop {
            let [mut session, mut records] = [Secret::new(32), Secret::new(32)];
            fill(&mut session);
            fill(&mut records);
            // One time in four billion they are none.
            if let Some(identity) = Self::of(session, records) {
                return identity;
            }
        }
    }

    fn of(session: Secret, records: Secret) -> Option<Self> {
        Some(Identity {
            session_key: public_of(&session).ok()?,
            record_key: public_of(&records).ok()?,
            session,
            records,
        })
    }

    pub fn write(&self) -> Secret {
        form::write(|writer| _ = begin(writer, 2).bytes(&self.session).bytes(&self.records))
    }

    pub fn read(content: &[u8]) -> Option<Self> {
        let mut parts = parts_of(content)?;
        let mut key = || parts.exact::<32>().map(|key| Secret::from(&key[..]));
        let (session, records) = (key()?, key()?);
        parts.end()?;
        Self::of(session, records)
    }

    /// The name of the Head.
    pub fn id(&self) -> Id {
        let key = PublicKey::read(&self.session_key);
        key.expect("it was written like this").id()
    }

    /// The key with which the Head signs. It is made for one record and wiped after that.
    pub fn signing(&self) -> Result<SigningKey, Refusal> {
        let mut public = [0; Signature::Esp256.public_size()];
        Ok(SigningKey::from_random(
            Signature::Esp256,
            &self.records,
            &mut public,
        )?)
    }
}

/// To which realm the Head belongs. The credential also says which epoch is the highest that the
/// Head has seen, because there is no other Head yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Membership {
    pub root: Vec<u8>,
    pub credential: Vec<u8>,
}

impl Membership {
    pub const FILE: &str = "realm";

    pub fn write(&self) -> Secret {
        form::write(|writer| _ = begin(writer, 2).bytes(&self.root).bytes(&self.credential))
    }

    pub fn read(content: &[u8]) -> Option<Self> {
        let mut parts = parts_of(content)?;
        let membership = Membership {
            root: parts.bytes()?.into(),
            credential: parts.bytes()?.into(),
        };
        parts.end()?;
        Some(membership)
    }
}

/// The IDs of all withdrawn nodes. There are only ever more of them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Withdrawn(pub Vec<Id>);

impl Withdrawn {
    pub const FILE: &str = "withdrawn";

    pub fn write(&self) -> Secret {
        form::write(|writer| {
            begin(writer, 1).array(self.0.len());
            self.0.iter().for_each(|id| _ = writer.bytes(id.as_bytes()));
        })
    }

    pub fn read(content: &[u8]) -> Option<Self> {
        let mut parts = parts_of(content)?;
        let all = parts.list(|parts| parts.exact().map(|id| Id::from_bytes(*id)))?;
        parts.end()?;
        Some(Withdrawn(all))
    }
}

/// An entry in the registry: what the owner has admitted and approved.
///
/// Whatever is stored about a single capability one day, such as a name, a policy or a rule,
/// belongs in here as well. When another descriptor takes the place of the approved one, it ends
/// for every number that means something else then, and both have to happen in one write
/// (`spec/04-descriptor.md`, section 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Registered {
    pub name: String,
    pub tags: Vec<String>,
    pub credential: Vec<u8>,
    /// The approved one.
    pub descriptor: Vec<u8>,
    /// The other files say whether it is withdrawn, or whether the Head has no keys for it.
    pub standing: Standing,
}

impl Registered {
    pub const FOLDER: &str = "nodes";

    pub fn write(&self) -> Secret {
        form::write(|writer| {
            begin(writer, 5).text(&self.name).array(self.tags.len());
            self.tags.iter().for_each(|tag| _ = writer.text(tag));
            writer.bytes(&self.credential).bytes(&self.descriptor);
            match &self.standing {
                Standing::SetAside(shown) => writer.array(1).bytes(shown),
                Standing::Unusable(name) => writer.array(1).text(name),
                Standing::Approved => writer.array(0),
                Standing::InUse
                | Standing::WithoutKeys
                | Standing::Withdrawn
                | Standing::OutForNow => writer.null(),
            };
        })
    }

    pub fn read(content: &[u8]) -> Option<Self> {
        let mut parts = parts_of(content)?;
        let registered = Registered {
            name: parts.text()?.into(),
            tags: parts.list(|parts| parts.text().map(String::from))?,
            credential: parts.bytes()?.into(),
            descriptor: parts.bytes()?.into(),
            standing: parts
                .maybe(|mut it| {
                    let standing = match it.item().map(|item| item.value()) {
                        Some(Value::Bytes(shown)) => Standing::SetAside(shown.into()),
                        Some(Value::Text(name)) => Standing::Unusable(name.into()),
                        Some(_) => return None,
                        None => Standing::Approved,
                    };
                    it.end().map(|()| standing)
                })?
                .unwrap_or(Standing::InUse),
        };
        parts.end()?;
        Some(registered)
    }
}

/// What the Head shares with a node, and where that was last. **It is not a part of the registry,**
/// because nobody but the two may know these keys (`spec/01-credentials.md`, section 6).
#[derive(Debug, Clone)]
pub(crate) struct Shared {
    /// The name of the first key that the two have shared. It stands in the small credentials of
    /// their handshakes for good.
    pub first_name: [u8; 2],
    /// The newer one is still that first key, because there was no handshake yet.
    pub is_first: bool,
    /// It is there as long as the node may not have the newer one.
    pub older: Option<Key>,
    pub newer: Key,
    /// Where the last message of the node came from, and the other address that the Head has
    /// learned. Nobody has stated one.
    pub known: Addresses<SocketAddr>,
}

fn put_key(writer: &mut Writer<'_>, key: &Key) {
    writer.array(2).bytes(key.name()).bytes(key.secret());
}

fn read_key(mut parts: Parts<'_>) -> Option<Key> {
    let key = Key::new(parts.bytes()?, parts.bytes()?)?;
    parts.end()?;
    Some(key)
}

fn put_address(writer: &mut Writer<'_>, address: Option<SocketAddr>) {
    let Some(address) = address else {
        writer.null();
        return;
    };
    writer.array(2);
    match address.ip() {
        IpAddr::V4(ip) => writer.bytes(&ip.octets()),
        IpAddr::V6(ip) => writer.bytes(&ip.octets()),
    };
    writer.int(address.port().into());
}

fn read_address(mut parts: Parts<'_>) -> Option<SocketAddr> {
    let bytes = parts.bytes()?;
    let four = <[u8; 4]>::try_from(bytes).map(IpAddr::from);
    let ip = four.or_else(|_| <[u8; 16]>::try_from(bytes).map(IpAddr::from));
    let address = SocketAddr::new(ip.ok()?, parts.int()?);
    parts.end()?;
    Some(address)
}

impl Shared {
    pub const FOLDER: &str = "keys";

    /// The first key of the two.
    pub fn make(random: &mut dyn FnMut(&mut [u8])) -> Self {
        let mut first_name = [0; 2];
        let mut secret = Secret::new(32);
        random(&mut first_name);
        random(&mut secret);
        let newer = Key::new(&first_name, &secret);
        Shared {
            first_name,
            is_first: true,
            older: None,
            newer: newer.expect("it has the size of a key"),
            known: Addresses::default(),
        }
    }

    pub fn write(&self) -> Secret {
        form::write(|writer| {
            begin(writer, 6).bytes(&self.first_name).bool(self.is_first);
            match &self.older {
                Some(key) => put_key(writer, key),
                None => _ = writer.null(),
            }
            put_key(writer, &self.newer);
            put_address(writer, self.known.seen);
            put_address(writer, self.known.other);
        })
    }

    pub fn read(content: &[u8]) -> Option<Self> {
        let mut parts = parts_of(content)?;
        let shared = Shared {
            first_name: *parts.exact()?,
            is_first: parts.truth()?,
            older: parts.maybe(read_key)?,
            newer: read_key(parts.parts()?)?,
            known: Addresses {
                given: None,
                seen: parts.maybe(read_address)?,
                other: parts.maybe(read_address)?,
            },
        };
        parts.end()?;
        Some(shared)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    use nona_credential::Id;
    use nona_handshake::{Addresses, Key};
    use nona_local::talk::Standing;

    use super::{Identity, Membership, Registered, Shared, Withdrawn};

    /// Bytes that are the same in every run.
    fn count(bytes: &mut [u8]) {
        bytes
            .iter_mut()
            .zip(1..)
            .for_each(|(byte, number)| *byte = number);
    }

    fn is_cut<T>(content: &[u8], read: impl Fn(&[u8]) -> Option<T>) {
        for size in 0..content.len() {
            assert!(read(&content[..size]).is_none(), "{size}");
        }
        assert!(read(&[content, &[0]].concat()).is_none());
    }

    #[test]
    fn a_head_is_the_same_after_a_start() {
        let mut calls = 0;
        let identity = Identity::make(|bytes| {
            count(bytes);
            calls += 1;
            bytes[0] = calls;
        });
        assert_ne!(identity.session_key, identity.record_key);
        let content = identity.write();
        let again = Identity::read(&content).unwrap();
        assert_eq!(again.id(), identity.id());
        assert_eq!(again.record_key, identity.record_key);
        is_cut(&content, Identity::read);
    }

    #[test]
    fn every_record_can_be_read_again() {
        let membership = Membership {
            root: vec![1],
            credential: vec![2; 300],
        };
        let content = membership.write();
        assert_eq!(Membership::read(&content).as_ref(), Some(&membership));
        is_cut(&content, Membership::read);

        for count in [0, 1, 30] {
            let withdrawn = Withdrawn((0..count).map(|it| Id::from_bytes([it; 32])).collect());
            let content = withdrawn.write();
            assert_eq!(Withdrawn::read(&content).as_ref(), Some(&withdrawn));
            is_cut(&content, Withdrawn::read);
        }

        for standing in [
            Standing::InUse,
            Standing::SetAside(vec![5; 114]),
            Standing::Approved,
            Standing::Unusable("version".into()),
        ] {
            let registered = Registered {
                name: "лампа".into(),
                tags: vec!["kitchen".into()],
                credential: vec![3; 273],
                descriptor: vec![4; 114],
                standing,
            };
            let content = registered.write();
            assert_eq!(Registered::read(&content).as_ref(), Some(&registered));
            is_cut(&content, Registered::read);
        }
    }

    #[test]
    fn the_shared_keys_come_back_with_the_addresses() {
        let mut shared = Shared::make(&mut count);
        assert!(shared.is_first && shared.newer.name() == shared.first_name);
        let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, 5683));
        let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 40_000));
        for (older, seen, other) in [
            (None, None, None),
            (Key::new(&[7; 2], &[8; 32]), Some(v4), Some(v6)),
        ] {
            shared.older = older;
            shared.known = Addresses {
                given: None,
                seen,
                other,
            };
            let content = shared.write();
            let again = Shared::read(&content).unwrap();
            assert_eq!(again.write(), content);
            assert_eq!(again.known, shared.known);
            let secret = |key: &Option<Key>| key.as_ref().map(|key| key.secret().to_vec());
            assert_eq!(secret(&again.older), secret(&shared.older));
            is_cut(&content, Shared::read);
        }
    }
}
