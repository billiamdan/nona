// SPDX-License-Identifier: MIT OR Apache-2.0

//! What two nodes share before a handshake, where they look for each other, and what they have
//! after it.

use alloc::boxed::Box;
use core::fmt;

use nona_crypto::Zeroizing;
use nona_edhoc::{Credentials, Finished, SharedKey, Suite};
use nona_oscore::Parameters;

use crate::Refusal;

/// The algorithms of the profile `nona-0`.
pub(crate) const SUITE: Suite = Suite::Suite2;

/// What comes out of a handshake: the labels and the sizes of `spec/02-session.md`, section
/// 3.5.
const MASTER_SECRET: (u16, usize) = (0, 16);
const MASTER_SALT: (u16, usize) = (1, 8);
const NEXT_KEY: (u16, usize) = (2, 32);
const NEXT_NAME: (u16, usize) = (3, 2);
/// The longest ID in a session.
const MAX_ID_SIZE: usize = 7;

/// A secret has a place of its own, and only the pointer to it moves. Otherwise every move could
/// leave a copy behind that nobody wipes.
type Secret<const SIZE: usize> = Box<Zeroizing<[u8; SIZE]>>;

fn empty<const SIZE: usize>() -> Secret<SIZE> {
    Box::new(Zeroizing::new([0; SIZE]))
}

/// A key that two nodes share, and what they call it. It is wiped when it is dropped.
#[derive(Clone)]
pub struct Key {
    name: Box<[u8]>,
    secret: Secret<{ Self::MAX_SIZE }>,
    size: usize,
}

impl Key {
    /// The longest name.
    pub const MAX_NAME_SIZE: usize = 8;
    /// The sizes that a key can have.
    pub const MIN_SIZE: usize = 16;
    /// The sizes that a key can have.
    pub const MAX_SIZE: usize = 64;

    /// `None` if the name or the secret is too long, or the secret too short.
    pub fn new(name: &[u8], secret: &[u8]) -> Option<Self> {
        let mut bytes = empty();
        bytes.get_mut(..secret.len())?.copy_from_slice(secret);
        (name.len() <= Self::MAX_NAME_SIZE && secret.len() >= Self::MIN_SIZE).then(|| Key {
            name: name.into(),
            secret: bytes,
            size: secret.len(),
        })
    }

    /// What the two nodes call it.
    pub fn name(&self) -> &[u8] {
        &self.name
    }

    /// The key itself. It goes into the storage and nowhere else.
    pub fn secret(&self) -> &[u8] {
        self.secret.get(..self.size).unwrap_or(&[])
    }

    pub(crate) fn shared(&self) -> SharedKey<'_> {
        SharedKey {
            name: self.name(),
            secret: self.secret(),
        }
    }

    /// The one that takes the place of the shared key after this handshake.
    pub(crate) fn next(finished: &Finished) -> Result<Self, Refusal> {
        let mut secret = empty::<{ NEXT_KEY.1 }>();
        let mut name = [0; NEXT_NAME.1];
        finished.export(NEXT_KEY.0, b"", secret.as_mut_slice())?;
        finished.export(NEXT_NAME.0, b"", &mut name)?;
        Key::new(&name, secret.as_slice()).ok_or(FAILED)
    }
}

const FAILED: Refusal = Refusal::Handshake(nona_edhoc::Refusal::Failed);

/// Without the secret.
impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// Who the two nodes are: a credential for each of them. Both have the same two. They got them
/// together with their first shared key, and never send them.
#[derive(Clone, Debug)]
pub struct Pair {
    node: Box<[u8]>,
    head: Box<[u8]>,
}

impl Pair {
    /// Each has to be one item in the strict form of CBOR with at most 128 bytes, and the two
    /// must not be the same.
    pub fn new(node: &[u8], head: &[u8]) -> Result<Self, Refusal> {
        Credentials::new(node, head)?;
        Ok(Pair {
            node: node.into(),
            head: head.into(),
        })
    }

    pub(crate) fn credentials(&self) -> Result<Credentials<'_>, Refusal> {
        Ok(Credentials::new(&self.node, &self.head)?)
    }
}

/// Where another node may be (sections 2.2 and 3.10).
///
/// The storage should keep all three: the two that were learned in one record, and never in the
/// place of the stated one, because somebody can have passed on the messages that came from there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Addresses<A> {
    /// What somebody has stated.
    pub given: Option<A>,
    /// Where its last message came from, as [`Session::address`] and
    /// [`Health::seen`](nona_peer::Health::seen) say.
    pub seen: Option<A>,
    /// The other one that the conversation has learned:
    /// [`Health::other`](nona_peer::Health::other).
    pub other: Option<A>,
}

impl<A> Addresses<A> {
    /// Nothing else is known but what somebody has stated.
    pub fn given(address: A) -> Self {
        Addresses {
            given: Some(address),
            ..Addresses::default()
        }
    }
}

/// None is known.
impl<A> Default for Addresses<A> {
    fn default() -> Self {
        Addresses {
            given: None,
            seen: None,
            other: None,
        }
    }
}

/// What the messages after a handshake are protected with. It is wiped when it is dropped.
pub struct Session<A> {
    secret: Secret<{ MASTER_SECRET.1 }>,
    salt: Secret<{ MASTER_SALT.1 }>,
    own_id: Box<[u8]>,
    other_id: Box<[u8]>,
    address: A,
}

impl<A: Copy> Session<A> {
    pub(crate) fn new(finished: &Finished, address: A) -> Result<Self, Refusal> {
        let mut secret: Secret<{ MASTER_SECRET.1 }> = empty();
        let mut salt: Secret<{ MASTER_SALT.1 }> = empty();
        finished.export(MASTER_SECRET.0, b"", secret.as_mut_slice())?;
        finished.export(MASTER_SALT.0, b"", salt.as_mut_slice())?;
        Ok(Session {
            secret,
            salt,
            own_id: finished.own_id().into(),
            other_id: finished.other_id().into(),
            address,
        })
    }

    /// The session of a node that has been started again, from what the storage holds: its secret
    /// and its salt, the ID of this node and that of the Head, and the address from which the last
    /// message of the Head came. All of these are what [`parameters`](Self::parameters) and
    /// [`address`](Self::address) have said. `None` if one of them does not have the right size.
    pub fn restore(
        [secret, salt]: [&[u8]; 2],
        [own_id, other_id]: [&[u8]; 2],
        address: A,
    ) -> Option<Self> {
        let has_parts = secret.len() == MASTER_SECRET.1 && salt.len() == MASTER_SALT.1;
        if !has_parts || own_id.len().max(other_id.len()) > MAX_ID_SIZE {
            return None;
        }
        let mut session = Session {
            secret: empty(),
            salt: empty(),
            own_id: own_id.into(),
            other_id: other_id.into(),
            address,
        };
        session.secret.copy_from_slice(secret);
        session.salt.copy_from_slice(salt);
        Some(session)
    }

    /// For a new [`Context`](nona_oscore::Context). Right after the handshake no number has been
    /// used under this key, so it starts with 0. A session from the storage goes on with the number
    /// that was stored for it. If that cannot be read, nobody may use the session any more, and
    /// then there is none.
    pub fn parameters(&self) -> Parameters<'_> {
        Parameters {
            aead: SUITE.aead(),
            hash: SUITE.hash(),
            master_secret: self.secret.as_slice(),
            master_salt: self.salt.as_slice(),
            id_context: None,
            sender_id: &self.other_id,
            recipient_id: &self.own_id,
        }
    }

    /// Where the last message of the handshake came from, for
    /// [`Peer::came_from`](nona_peer::Peer::came_from). The other node has made that message,
    /// but somebody else can have passed it on.
    pub fn address(&self) -> A {
        self.address
    }
}

/// Without the secrets.
impl<A: fmt::Debug> fmt::Debug for Session<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("own_id", &self.own_id)
            .field("other_id", &self.other_id)
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}
