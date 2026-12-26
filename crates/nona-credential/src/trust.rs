// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a reader checks, in the order of `spec/01-credentials.md`, section 4.2. The numbers in
//! the comments are the rows of the table there.

#[cfg(kani)]
mod proofs;

use nona_proto::Role;

use crate::claims::{Claims, KIND};
use crate::record::Record;
use crate::{Holder, Id, Key, Keys, MAX_SIZE, Refusal, Root, Tags};

/// What a reader knows, and by which it judges credentials.
///
/// An Extension has only the first two. It leaves the others empty, and checks no Client.
#[derive(Clone, Debug)]
pub struct Trust<'a> {
    /// The root of its realm.
    pub root: Root<'a>,
    /// The highest epoch that it has seen in the credential of a Head which it has accepted, and 0
    /// before the first one.
    ///
    /// After a start this is the highest one of all: those in the credentials of Heads that it has
    /// stored, and the number that it has stored by itself. It needs that number if it has ever
    /// accepted the credential of a Head that it did not store, or has removed one. Check the
    /// stored credentials with that number here at first, or with 0 if there is none, and then once
    /// more with the highest. What was read has to be written once more before anybody relies on it
    /// (`spec/01-credentials.md`, section 4.3).
    ///
    /// A Head that judges a node whose credential it has signed itself puts the epoch in its own
    /// credential here (section 6). Otherwise its whole site stands still when it hears of a new
    /// epoch before it gets its own new credential. **It must not do so for any other node,** not
    /// even for one that it has admitted: it would accept what a withdrawn Head has signed since.
    pub epoch: u32,
    /// The Extensions and Clients that are withdrawn, in any order. The ID of a Head has no effect
    /// here, because only the epoch withdraws a Head.
    pub withdrawn: &'a [Id],
    /// The time in seconds since 1 January 1970, 00:00 UTC. `None` if the clock was not set
    /// since the last loss of power. Then no Client is accepted.
    pub time: Option<u64>,
}

/// A credential that has passed every check.
///
/// It passed them at one moment. When something in [`Trust`] changes, everything that rests on
/// it has to be checked again.
///
/// **It says what a node is, and not who has shown it.** So compare [`Credential::id`] with the
/// node that you mean.
#[derive(Clone, Debug)]
pub struct Credential<'a> {
    id: Id,
    epoch: u32,
    key: Key<'a>,
    tags: Tags<'a>,
    holder: Holder<'a>,
}

impl<'a> Credential<'a> {
    /// The name of the node. It follows from its key.
    pub fn id(&self) -> Id {
        self.id
    }

    /// The epoch of the Head behind it: its own if it is that of a Head, and otherwise that of the
    /// Head which has signed it.
    ///
    /// **If it is higher than [`Trust::epoch`], store it before you rely on anything in the
    /// credential.** Otherwise a loss of power brings a withdrawn Head back.
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// The public key of the node for its sessions.
    pub fn key(&self) -> &Key<'a> {
        &self.key
    }

    /// The groups to which it belongs.
    pub fn tags(&self) -> Tags<'a> {
        self.tags.clone()
    }

    /// Whether it belongs to this group.
    pub fn has_tag(&self, tag: &str) -> bool {
        self.tags().any(|other| other == tag)
    }

    /// Its role, and what belongs to that.
    pub fn holder(&self) -> &Holder<'a> {
        &self.holder
    }

    /// Its role alone.
    pub fn role(&self) -> Role {
        self.holder.role()
    }
}

/// Who has to have signed a credential.
enum Signer<'s> {
    Root,
    Head(Id, u32, Keys<'s>),
}

impl Trust<'_> {
    /// Checks the credential of a Head.
    ///
    /// **[`Credential::epoch`] can be a new one, which has to be stored.** Whoever stores this
    /// credential in the place of the one before has stored the epoch with it. It takes that place
    /// only if its epoch is higher (`spec/01-credentials.md`, section 4.3). With the same epoch it
    /// says the same, and otherwise anybody could make a node write as often as they like.
    ///
    /// A Head that checks its own credential must also have the private key for each of the keys in
    /// it.
    pub fn check_head<'c>(&self, encoded: &'c [u8]) -> Result<Credential<'c>, Refusal> {
        self.check(encoded, &Signer::Root)
    }

    /// Checks the credential of an Extension or a Client, and at first that of the Head that has
    /// signed it. If the credential of the Head is refused, this gives the reason for that. To
    /// know which of the two it was, check that of the Head by itself.
    ///
    /// **Here, too, [`Credential::epoch`] can be a new one, which has to be stored.** If only the
    /// second one is refused, nobody learns of a new epoch here.
    pub fn check_admitted<'c>(
        &self,
        head: &[u8],
        encoded: &'c [u8],
    ) -> Result<Credential<'c>, Refusal> {
        let head = self.check_head(head)?;
        match head.holder {
            Holder::Head { epoch, keys } => {
                self.check(encoded, &Signer::Head(head.id, epoch, keys))
            }
            // Row 6 has seen to that already.
            _ => Err(Refusal::Role),
        }
    }

    fn check<'c>(&self, encoded: &'c [u8], by: &Signer<'_>) -> Result<Credential<'c>, Refusal> {
        // 1, 2 and 3
        let record = Record::read(encoded, KIND, MAX_SIZE)?;
        // 4
        let claims = Claims::read(record.payload())?;
        // 5
        if claims.realm != self.root.realm() {
            return Err(Refusal::OtherRealm);
        }
        // 6 and 7
        let (epoch, keys) = match (by, &claims.holder) {
            (Signer::Root, Holder::Head { epoch, .. }) => (*epoch, self.root.keys()),
            (
                Signer::Head(head, epoch, keys),
                Holder::Extension { signer } | Holder::Client { signer, .. },
            ) => {
                if signer != head {
                    return Err(Refusal::OtherSigner);
                }
                (*epoch, keys.clone())
            }
            _ => return Err(Refusal::Role),
        };
        // 8 and 9
        record.verify(keys)?;
        // 10
        claims.key.verifying()?;
        let id = claims.key.id();
        if let Holder::Head { keys, .. } = &claims.holder {
            keys.check()?;
            // 11
            if epoch < self.epoch {
                return Err(Refusal::OldEpoch);
            }
        } else if self.withdrawn.contains(&id) {
            // 12
            return Err(Refusal::Withdrawn);
        }
        if let Holder::Client { until, .. } = claims.holder {
            // 13
            let time = self.time.ok_or(Refusal::NoClock)?;
            // 14
            if time >= until {
                return Err(Refusal::Expired);
            }
        }
        Ok(Credential {
            id,
            epoch,
            key: claims.key,
            tags: claims.tags,
            holder: claims.holder,
        })
    }
}
