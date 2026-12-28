// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a credential says (`spec/01-credentials.md`, section 3).
//!
//! The reader looks for what each role needs, wherever it stands. Then it writes the claims
//! again from what it has found, and compares every byte. So nothing else can be in there, and
//! whatever this crate writes it can also read. The C reader in `firmware/core/src/credential.c`
//! goes through the claims from the first to the last instead. The two are meant to differ
//! (ADR-0029).

#[cfg(kani)]
pub(crate) mod proofs;

use nona_cbor::{Entries, Item, Value, Writer};
use nona_proto::Role;

use crate::form::{entries, get, int, text};
use crate::{Id, Key, Keys, Refusal};

/// The kind of record that a credential is.
pub(crate) const KIND: &str = "application/x.nona.credential";

/// No credential is longer.
pub const MAX_SIZE: usize = 1024;

const EXP: i64 = 4;
const CNF: i64 = 8;
const COSE_KEY: i64 = 1;
const NONA: i64 = -65537;

const REALM: i64 = 1;
const ROLE: i64 = 2;
const TAGS: i64 = 3;
const EPOCH: i64 = 4;
const KEYS: i64 = 5;
const SIGNER: i64 = 6;

/// How many tags a credential can have.
pub const MOST_TAGS: usize = 8;
/// How long each of them can be.
const LONGEST_TAG: usize = 32;

/// What a credential says about the role of its node.
#[derive(Clone, Debug)]
pub enum Holder<'a> {
    /// The node is a Head.
    Head {
        /// The epoch of the realm when the root signed this.
        epoch: u32,
        /// The keys with which it signs records. For the credential of a node it uses all of
        /// them.
        keys: Keys<'a>,
    },
    /// The node is an Extension.
    Extension {
        /// The Head that has signed this. Another one can have admitted the node.
        signer: Id,
    },
    /// The node is a Client.
    Client {
        /// The Head that has signed this. Another one can have admitted the node.
        signer: Id,
        /// From this second on the credential is not valid any more. The seconds count from
        /// 1 January 1970, 00:00 UTC.
        until: u64,
    },
}

impl Holder<'_> {
    /// The role alone.
    pub fn role(&self) -> Role {
        match self {
            Holder::Head { .. } => Role::Head,
            Holder::Extension { .. } => Role::Extension,
            Holder::Client { .. } => Role::Client,
        }
    }
}

/// The groups to which a node belongs, in the order of the strict form: shorter ones first.
#[derive(Clone, Debug)]
pub struct Tags<'a>(Entries<'a>);

impl<'a> Tags<'a> {
    fn find(item: &Item<'a>) -> Option<Self> {
        let entries = entries(item)?;
        let are_tags = entries.clone().count() <= MOST_TAGS
            && entries
                .clone()
                .all(|(tag, _)| text(&tag).is_some_and(|tag| is_tag(tag.as_bytes())));
        are_tags.then_some(Tags(entries))
    }
}

impl<'a> Iterator for Tags<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        match self.0.next()?.0.value() {
            Value::Text(tag) => Some(tag),
            _ => None,
        }
    }
}

/// Whether this can be a tag: 1 to 32 characters from `a` to `z`, `0` to `9` and `-`, and no `-` in
/// front. A credential has [`MOST_TAGS`] at most, each of them once.
pub fn is_tag(text: &[u8]) -> bool {
    (1..=LONGEST_TAG).contains(&text.len())
        // On a command line it would look like an option.
        && text.first() != Some(&b'-')
        && text
            .iter()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

/// All that a credential says. Whether it is true is another question.
#[derive(Clone)]
pub(crate) struct Claims<'a> {
    pub(crate) realm: Id,
    pub(crate) key: Key<'a>,
    pub(crate) tags: Tags<'a>,
    pub(crate) holder: Holder<'a>,
}

impl<'a> Claims<'a> {
    pub(crate) fn read(payload: &'a [u8]) -> Result<Self, Refusal> {
        let claims = Self::find(payload).ok_or(Refusal::BadContent)?;
        let mut again = [0; MAX_SIZE];
        let mut writer = Writer::new(&mut again);
        let about = match &claims.holder {
            Holder::Head { epoch, keys } => About::Head(*epoch, keys.clone()),
            Holder::Extension { signer } => About::Extension(signer),
            Holder::Client { signer, until } => About::Client(signer, *until),
        };
        write(
            &mut writer,
            &claims.realm,
            &claims.key,
            claims.tags.clone(),
            about,
        )?;
        match writer.finish() {
            Ok(written) if written.encoded() == payload => Ok(claims),
            _ => Err(Refusal::BadContent),
        }
    }

    /// Takes out what is needed. Everything that is not needed remains unnoticed here.
    fn find(payload: &'a [u8]) -> Option<Self> {
        let claims = Item::read(payload).ok()?;
        let key = Key::find(&get(&get(&claims, CNF)?, COSE_KEY)?)?;
        let about = get(&claims, NONA)?;
        let signer = || Id::read(&get(&about, SIGNER)?);
        let holder = match Role::from_number(int(&get(&about, ROLE)?)?)? {
            Role::Head => Holder::Head {
                epoch: int(&get(&about, EPOCH)?)?.try_into().ok()?,
                keys: Keys::find(&get(&about, KEYS)?)
                    // A key serves one purpose.
                    .filter(|keys| keys.clone().all(|other| other != key))?,
            },
            Role::Extension => Holder::Extension { signer: signer()? },
            Role::Client => Holder::Client {
                signer: signer()?,
                until: int(&get(&claims, EXP)?)?.try_into().ok()?,
            },
        };
        Some(Claims {
            realm: Id::read(&get(&about, REALM)?)?,
            key,
            tags: Tags::find(&get(&about, TAGS)?)?,
            holder,
        })
    }
}

/// What the claims contain besides realm, key and tags. This is [`Holder`] for the writer, which
/// has the keys of a Head from somewhere else.
pub(crate) enum About<'i, K> {
    Head(u32, K),
    Extension(&'i Id),
    Client(&'i Id, u64),
}

/// Writes the claims. The tags have to be in the order of the strict form, and nothing checks
/// here whether they are tags.
pub(crate) fn write<'t, 'k>(
    writer: &mut Writer<'_>,
    realm: &Id,
    key: &Key<'_>,
    tags: impl Iterator<Item = &'t str> + Clone,
    about: About<'_, impl Iterator<Item = Key<'k>> + Clone>,
) -> Result<(), Refusal> {
    let role = match about {
        About::Head(..) => Role::Head,
        About::Extension(_) => Role::Extension,
        About::Client(..) => Role::Client,
    };
    if let About::Client(_, until) = about {
        let until = until.try_into().map_err(|_| Refusal::BadContent)?;
        writer.map(3).int(EXP).int(until);
    } else {
        writer.map(2);
    }
    writer.int(CNF).map(1).int(COSE_KEY);
    key.put(writer);

    writer.int(NONA);
    writer.map(if role == Role::Head { 5 } else { 4 });
    writer.int(REALM).bytes(realm.as_bytes());
    writer.int(ROLE).int(role.number());
    writer.int(TAGS).map(tags.clone().count());
    tags.for_each(|tag| _ = writer.text(tag).bool(true));
    match about {
        About::Head(epoch, keys) => {
            writer.int(EPOCH).int(epoch.into());
            writer.int(KEYS).array(keys.clone().count());
            keys.for_each(|key| key.put(writer));
        }
        About::Extension(signer) | About::Client(signer, _) => {
            writer.int(SIGNER).bytes(signer.as_bytes());
        }
    }
    Ok(())
}
