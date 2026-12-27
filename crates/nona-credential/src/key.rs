// SPDX-License-Identifier: MIT OR Apache-2.0

//! Public keys as they stand in records, and the names that follow from them.

#[cfg(kani)]
pub(crate) mod proofs;

use core::fmt;

use nona_cbor::{Item, Items, Writer};
use nona_crypto::{Hash, Signature, VerifyingKey};

use crate::Refusal;
use crate::form::{array, bytes, get};

/// The name of a realm or of a node: a digest of its keys (`spec/01-credentials.md`, section 2).
///
/// It is shown as 64 hexadecimal digits, which is also its form as text in a record.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Id([u8; Id::SIZE]);

impl Id {
    /// Its size in bytes.
    pub const SIZE: usize = 32;

    /// An ID that was stored, or that somebody has stated.
    pub const fn from_bytes(bytes: [u8; Id::SIZE]) -> Self {
        Id(bytes)
    }

    /// Its bytes.
    pub const fn as_bytes(&self) -> &[u8; Id::SIZE] {
        &self.0
    }

    /// The name of whatever has these keys, in the strict form.
    pub(crate) fn of(encoded: &[u8]) -> Self {
        let mut id = [0; Id::SIZE];
        for (to, from) in id.iter_mut().zip(Hash::Sha256.of(&[encoded]).as_slice()) {
            *to = *from;
        }
        Id(id)
    }

    pub(crate) fn read(item: &Item<'_>) -> Option<Self> {
        Some(Id(bytes(item)?.try_into().ok()?))
    }

    /// Its form as text.
    pub(crate) fn digits(&self) -> [u8; 2 * Id::SIZE] {
        let digit = |value: u8| match value {
            0..=9 => b'0'.saturating_add(value),
            _ => b'a'.saturating_add(value.saturating_sub(10)),
        };
        let mut digits = [0; 2 * Id::SIZE];
        for (pair, byte) in digits.as_chunks_mut().0.iter_mut().zip(self.0) {
            *pair = [digit(byte >> 4), digit(byte & 0x0f)];
        }
        digits
    }
}

impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(core::str::from_utf8(&self.digits()).map_err(|_| fmt::Error)?)
    }
}

impl fmt::Debug for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Id({self})")
    }
}

/// What a COSE_Key says about its type and its curve.
const EC2: i64 = 2;
const P_256: i64 = 1;
const COORDINATE_SIZE: usize = 32;

/// A public key as it stands in a record: a COSE_Key with its algorithm and nothing that is not
/// needed.
#[derive(Clone)]
pub struct Key<'a> {
    encoded: &'a [u8],
    algorithm: Signature,
    x: &'a [u8],
    y: &'a [u8],
}

impl<'a> Key<'a> {
    /// The size of the longest key as it stands in a record.
    pub const MAX_SIZE: usize = 77;

    /// Reads a key that has arrived by itself, for example that of a node that wants to be
    /// admitted, and checks it.
    pub fn read(encoded: &'a [u8]) -> Result<Self, Refusal> {
        let item = Item::read(encoded).map_err(|_| Refusal::Malformed)?;
        let key = Key::find(&item).ok_or(Refusal::Malformed)?;
        key.verifying()?;
        Ok(key)
    }

    /// Writes a public key into `buffer` as it stands in a record. [`Key::MAX_SIZE`] bytes are
    /// always enough.
    pub fn write(
        algorithm: Signature,
        public: &[u8],
        buffer: &'a mut [u8],
    ) -> Result<Self, Refusal> {
        VerifyingKey::check(algorithm, public)?;
        let (_, coordinates) = public.split_first().ok_or(Refusal::BadKey)?;
        let (x, y) = coordinates
            .split_at_checked(COORDINATE_SIZE)
            .ok_or(Refusal::BadKey)?;
        let mut writer = Writer::new(buffer);
        put_key(&mut writer, algorithm, x, y);
        Key::find(&writer.finish()?).ok_or(Refusal::Failed)
    }

    /// The name of the node that has this key for its sessions.
    pub fn id(&self) -> Id {
        Id::of(self.encoded)
    }

    /// Its bytes as they stand in a record.
    pub fn encoded(&self) -> &'a [u8] {
        self.encoded
    }

    /// The algorithm to which it belongs.
    pub fn algorithm(&self) -> Signature {
        self.algorithm
    }

    /// Checks it, and gives what can check a signature.
    pub fn verifying(&self) -> Result<VerifyingKey, Refusal> {
        match self.algorithm {
            Signature::Esp256 => {
                let mut public = [0; Signature::Esp256.public_size()];
                let bytes = [4].iter().chain(self.x).chain(self.y);
                for (to, from) in public.iter_mut().zip(bytes) {
                    *to = *from;
                }
                Ok(VerifyingKey::check(self.algorithm, &public)?)
            }
        }
    }

    /// Takes a key out of an item, if the item is one. Whether the point is on the curve is
    /// not checked here.
    ///
    /// It looks for what a key needs, writes a key from that, and compares the two. So nothing
    /// else can be in there, and nothing can stand there in another way.
    pub(crate) fn find(item: &Item<'a>) -> Option<Self> {
        let algorithm = Signature::Esp256;
        let [x, y] = [bytes(&get(item, -2)?)?, bytes(&get(item, -3)?)?];
        if x.len() != COORDINATE_SIZE || y.len() != COORDINATE_SIZE {
            return None;
        }
        let mut again = [0; Key::MAX_SIZE];
        let mut writer = Writer::new(&mut again);
        put_key(&mut writer, algorithm, x, y);
        let encoded = item.encoded();
        (writer.finish().ok()?.encoded() == encoded).then_some(Key {
            encoded,
            algorithm,
            x,
            y,
        })
    }

    pub(crate) fn put(&self, writer: &mut Writer<'_>) {
        put_key(writer, self.algorithm, self.x, self.y);
    }
}

fn put_key(writer: &mut Writer<'_>, algorithm: Signature, x: &[u8], y: &[u8]) {
    writer.map(5).int(1).int(EC2);
    writer.int(3).int(algorithm.cose_number());
    writer.int(-1).int(P_256).int(-2).bytes(x).int(-3).bytes(y);
}

impl PartialEq for Key<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.encoded == other.encoded
    }
}

impl Eq for Key<'_> {}

impl fmt::Debug for Key<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Key({:?})", self.algorithm)
    }
}

/// Several public keys, in the order in which their owner has them. There is one at least, and
/// none of them comes twice.
#[derive(Clone)]
pub struct Keys<'a>(Items<'a>);

impl<'a> Keys<'a> {
    /// Takes them out of an item, if it is a list of keys.
    pub(crate) fn find(item: &Item<'a>) -> Option<Self> {
        let items = array(item)?;
        if items.is_empty() || !items.clone().all(|item| Key::find(&item).is_some()) {
            return None;
        }
        let keys = Keys(items);
        let is_there_once = |key: &Key<'_>| keys.clone().filter(|other| other == key).count() == 1;
        keys.clone().all(|key| is_there_once(&key)).then_some(keys)
    }

    /// Whether every one of them is a key.
    pub(crate) fn check(&self) -> Result<(), Refusal> {
        self.clone().try_for_each(|key| key.verifying().map(drop))
    }
}

impl<'a> Iterator for Keys<'a> {
    type Item = Key<'a>;

    fn next(&mut self) -> Option<Key<'a>> {
        // All of them were keys when this was made, so it ends only at the end.
        Key::find(&self.0.next()?)
    }
}

impl fmt::Debug for Keys<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Keys({} bytes)", self.0.encoded().len())
    }
}

/// The root public keys of a realm. Everybody in the realm has stored them, and trusts nothing
/// that does not go back to them.
#[derive(Clone, Debug)]
pub struct Root<'a> {
    encoded: &'a [u8],
    keys: Keys<'a>,
    realm: Id,
}

impl<'a> Root<'a> {
    /// No root is longer.
    pub const MAX_SIZE: usize = 1024;

    /// Reads a root that was stored or that has arrived, and checks its keys.
    pub fn read(encoded: &'a [u8]) -> Result<Self, Refusal> {
        if encoded.len() > Self::MAX_SIZE {
            return Err(Refusal::TooLong);
        }
        let item = Item::read(encoded).map_err(|_| Refusal::Malformed)?;
        let keys = Keys::find(&item).ok_or(Refusal::Malformed)?;
        keys.check()?;
        let realm = Id::of(encoded);
        Ok(Root {
            encoded,
            keys,
            realm,
        })
    }

    /// Makes the root of a new realm. The order of the keys is a part of it.
    pub fn write(keys: &[Key<'_>], buffer: &'a mut [u8]) -> Result<Self, Refusal> {
        let mut writer = Writer::new(buffer);
        writer.array(keys.len());
        keys.iter().for_each(|key| key.put(&mut writer));
        let root = writer.finish();
        let root = root.map_err(|error| Refusal::limited(error, Self::MAX_SIZE))?;
        Root::read(root.encoded())
    }

    /// Its bytes, as everybody in the realm stores them.
    pub fn encoded(&self) -> &'a [u8] {
        self.encoded
    }

    /// The name of the realm. It covers all of the keys, so another key makes another realm.
    pub fn realm(&self) -> Id {
        self.realm
    }

    /// Its keys. All of them sign the credential of a Head.
    pub fn keys(&self) -> Keys<'a> {
        self.keys.clone()
    }
}
