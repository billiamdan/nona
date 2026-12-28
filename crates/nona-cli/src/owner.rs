// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the owner's program keeps by itself: the root key of the realm, and the Heads for which it
//! has signed (`spec/01-credentials.md`, section 5.2). Neither is taken from a Head.
//!
//! **The root key lies in a file here.** Whoever can read that file owns the realm. That is good
//! enough to try things out, and for no realm that is to last: where the key lives for good is the
//! first open question of the project.

use nona_credential::{Draft, DraftHolder, Id, Key, MAX_SIZE, Refusal, Root, Signer, Trust};
use nona_crypto::{Signature, SigningKey};
use nona_local::files::Folder;
use nona_local::form::{self, Parts};
use nona_local::random::Random;
use nona_local::{Place, Secret};

/// The only file.
const FILE: &str = "realm";
const FORM: i64 = 1;
/// The first epoch of a realm. It rises when a Head is withdrawn or changed, which this program
/// cannot do yet.
const FIRST_EPOCH: u32 = 1;

/// A Head for which this program has signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownHead {
    pub id: Id,
    pub name: String,
    /// The last credential that it got.
    pub credential: Vec<u8>,
}

/// The realm, as its owner has it.
pub struct Realm {
    /// The random bytes of which the root key is made. They are the root key.
    secret: Secret,
    /// The root of the realm, as a record.
    pub root: Vec<u8>,
    epoch: u32,
    pub heads: Vec<KnownHead>,
}

/// The folder of the owner's program, which one of them has at a time.
pub struct Owner(Folder);

impl Owner {
    pub fn open(place: &Place) -> Result<Self, String> {
        Folder::open(&place.owner(), &[]).map(Owner)
    }

    /// Where the root key lies.
    pub fn file(&self) -> std::path::PathBuf {
        self.0.path().join(FILE)
    }

    /// The realm, if there is one here.
    pub fn read(&self) -> Result<Option<Realm>, String> {
        let content = self.0.read(FILE).map_err(|error| error.to_string())?;
        let realm = content.map(|content| Realm::read(&content));
        match realm {
            None => Ok(None),
            Some(Some(realm)) => Ok(Some(realm)),
            Some(None) => Err(format!("{} is damaged", self.file().display())),
        }
    }

    /// Returns when it is on the disk.
    pub fn store(&self, realm: &Realm) -> Result<(), String> {
        let stored = self.0.replace(FILE, &realm.write());
        stored.map_err(|trouble| trouble.to_string())
    }
}

impl Realm {
    /// Makes a new one, without any Head.
    pub fn make(random: &mut Random) -> Result<Self, Refusal> {
        loop {
            let mut secret = Secret::new(32);
            random.fill(&mut secret);
            let mut public = [0; Signature::Esp256.public_size()];
            // One time in four billion these bytes are no key.
            if SigningKey::from_random(Signature::Esp256, &secret, &mut public).is_err() {
                continue;
            }
            let (mut key, mut root) = ([0; Key::MAX_SIZE], [0; Root::MAX_SIZE]);
            let key = Key::write(Signature::Esp256, &public, &mut key)?;
            let root = Root::write(&[key], &mut root)?;
            return Ok(Realm {
                secret,
                root: root.encoded().to_vec(),
                epoch: FIRST_EPOCH,
                heads: Vec::new(),
            });
        }
    }

    /// The name of the realm.
    pub fn id(&self) -> Result<Id, Refusal> {
        Ok(Root::read(&self.root)?.realm())
    }

    /// Signs a credential for a new Head with these two public keys, and adds the Head. **It must
    /// be stored before anybody gets the credential.**
    ///
    /// The root key is in the memory for as long as this takes. Copies of it can stay on the stack,
    /// so the program should end soon after that (ADR-0038).
    pub fn adds(
        &mut self,
        name: &str,
        [session, records]: [&[u8]; 2],
        random: &mut Random,
    ) -> Result<&KnownHead, Refusal> {
        let (session, records) = (Key::read(session)?, Key::read(records)?);
        let root = Root::read(&self.root)?;
        if root.keys().any(|key| key == session || key == records) {
            return Err(Refusal::BadKey);
        }
        let draft = Draft {
            realm: root.realm(),
            key: &session,
            tags: &[],
            holder: DraftHolder::Head {
                epoch: self.epoch,
                keys: &[records],
            },
        };
        let mut public = [0; Signature::Esp256.public_size()];
        let key = SigningKey::from_random(Signature::Esp256, &self.secret, &mut public)?;
        let mut bytes = [0; 32];
        random.fill(&mut bytes);
        let signer = Signer {
            key: &key,
            random: &bytes,
        };
        let mut space = [0; MAX_SIZE];
        let credential = draft.sign(&[signer], &mut space)?;
        drop(key);
        // Like any reader, before it goes out.
        let trust = Trust {
            root,
            epoch: self.epoch,
            withdrawn: &[],
            time: None,
        };
        let id = trust.check_head(credential)?.id();
        if id != session.id() {
            return Err(Refusal::Failed);
        }
        self.heads.push(KnownHead {
            id,
            name: name.into(),
            credential: credential.to_vec(),
        });
        self.heads.last().ok_or(Refusal::Failed)
    }

    fn write(&self) -> Secret {
        form::write(|writer| {
            writer
                .array(5)
                .int(FORM)
                .bytes(&self.secret)
                .bytes(&self.root);
            writer.int(self.epoch.into()).array(self.heads.len());
            for head in &self.heads {
                writer.array(3).bytes(head.id.as_bytes()).text(&head.name);
                writer.bytes(&head.credential);
            }
        })
    }

    fn read(content: &[u8]) -> Option<Self> {
        let mut parts = Parts::read(content)?;
        if parts.int::<i64>()? != FORM {
            return None;
        }
        let realm = Realm {
            secret: Secret::from(&parts.exact::<32>()?[..]),
            root: parts.bytes()?.into(),
            epoch: parts.int()?,
            heads: parts.list(|parts| {
                let mut parts = parts.parts()?;
                let head = KnownHead {
                    id: Id::from_bytes(*parts.exact()?),
                    name: parts.text()?.into(),
                    credential: parts.bytes()?.into(),
                };
                parts.end()?;
                Some(head)
            })?,
        };
        parts.end()?;
        Some(realm)
    }
}

#[cfg(test)]
mod tests {
    use nona_credential::{Refusal, Root, Trust};
    use nona_local::random::Random;

    use super::Realm;

    #[test]
    fn a_realm_signs_for_its_first_head_and_is_the_same_later() {
        let mut random = Random::open().unwrap();
        let mut realm = Realm::make(&mut random).unwrap();
        // Two keys as a Head would show them. Any keys will do, and other realms have some.
        let key = || {
            let root = Realm::make(&mut Random::open().unwrap()).unwrap().root;
            let read = Root::read(&root).unwrap();
            read.keys().next().unwrap().encoded().to_vec()
        };
        let (session, records) = (key(), key());
        let own = Root::read(&realm.root).unwrap().keys().next().unwrap();
        let own = own.encoded().to_vec();
        let refused = realm.adds("head", [&own, &records], &mut random);
        assert_eq!(refused.unwrap_err(), Refusal::BadKey);

        realm
            .adds("head", [&session, &records], &mut random)
            .unwrap();
        let again = Realm::read(&realm.write()).unwrap();
        assert_eq!((&again.root, &again.heads), (&realm.root, &realm.heads));
        assert_eq!(again.write(), realm.write());
        let trust = Trust {
            root: Root::read(&again.root).unwrap(),
            epoch: 0,
            withdrawn: &[],
            time: None,
        };
        let head = trust.check_head(&again.heads[0].credential).unwrap();
        assert_eq!((head.id(), head.epoch()), (again.heads[0].id, 1));
    }
}
