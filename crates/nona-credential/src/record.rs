// SPDX-License-Identifier: MIT OR Apache-2.0

//! Signed records in general (`spec/01-credentials.md`, section 1).

#[cfg(kani)]
pub(crate) mod proofs;

use core::fmt;

use nona_cbor::{Item, Items, Writer};
use nona_crypto::{Signature, SigningKey};

use crate::form::{array, bytes, entries, four, get, int, is_empty_map, text, three};
use crate::{Key, Keys, Refusal};

/// The labels of the two header parameters: the type of a record, and an algorithm.
const TYP: i64 = 16;
const ALG: i64 = 1;

/// A signature covers an array of five items, `sig-structure` in `spec/01-credentials.cddl`. These
/// are the first bytes of it, the word at the beginning included.
const BEGINNING: &[u8] = b"\x85\x69Signature";
/// The item before the last one: data from outside, of which there are none.
const NO_BYTES: &[u8] = b"\x40";

/// A signed record that has the right form. Nobody knows yet whether its signatures are right.
#[derive(Clone)]
pub struct Record<'a> {
    /// Its header and its payload, each as the item that the signatures cover.
    header: Item<'a>,
    payload: Item<'a>,
    content: &'a [u8],
    signatures: Items<'a>,
}

impl<'a> Record<'a> {
    /// Reads a record of this kind that has at most so many bytes.
    pub fn read(encoded: &'a [u8], kind: &str, most: usize) -> Result<Self, Refusal> {
        if encoded.len() > most {
            return Err(Refusal::TooLong);
        }
        let (record, found) = Self::find(encoded).ok_or(Refusal::Malformed)?;
        if found == kind {
            Ok(record)
        } else {
            Err(Refusal::Kind)
        }
    }

    /// The record and the name of its kind.
    fn find(encoded: &'a [u8]) -> Option<(Self, &'a str)> {
        let [header, unprotected, payload, signatures] = four(array(&Item::read(encoded).ok()?)?)?;
        let kind = text(&parameter(&header, TYP)?)?;
        let record = Record {
            content: bytes(&payload)?,
            header,
            payload,
            signatures: array(&signatures)?,
        };
        let has_form = is_empty_map(&unprotected)
            && !record.signatures.is_empty()
            && record
                .signatures
                .clone()
                .all(|item| Signed::find(&item).is_some());
        has_form.then_some((record, kind))
    }

    /// What the record says. It is not certain before [`Record::verify`] has succeeded.
    pub fn payload(&self) -> &'a [u8] {
        self.content
    }

    /// Whether the record has exactly one signature for each of these keys, in this order, and
    /// all of them are right.
    ///
    /// The keys are those of the signer. **They must come from somewhere else than the record,**
    /// because they decide how many signatures there have to be.
    pub fn verify(&self, keys: Keys<'_>) -> Result<(), Refusal> {
        // First whether the two lists fit together, and then whether the signatures are right.
        self.go_through(keys.clone(), |signed, key| {
            let has_algorithm = signed.algorithm == key.algorithm().cose_number();
            has_algorithm.then_some(()).ok_or(Refusal::Signatures)
        })?;
        self.go_through(keys, |signed, key| {
            let parts = parts_of(&self.header, &signed.header, &self.payload);
            Ok(key.verifying()?.verify(&parts, signed.signature)?)
        })
    }

    /// Does something with every signature and the key that belongs to it. If one of them has no
    /// partner, or if there is nothing at all, the record does not have the right signatures.
    fn go_through(
        &self,
        mut keys: Keys<'_>,
        mut work: impl FnMut(&Signed<'a>, &Key<'_>) -> Result<(), Refusal>,
    ) -> Result<(), Refusal> {
        let mut signatures = self.signatures.clone();
        let mut is_first = true;
        loop {
            match (signatures.next(), keys.next()) {
                (Some(item), Some(key)) => {
                    let signed = Signed::find(&item).ok_or(Refusal::Signatures)?;
                    work(&signed, &key)?;
                }
                (None, None) if !is_first => return Ok(()),
                _ => return Err(Refusal::Signatures),
            }
            is_first = false;
        }
    }
}

impl fmt::Debug for Record<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Record({} bytes)", self.content.len())
    }
}

/// The only parameter in a protected header, if it has this label.
fn parameter<'a>(header: &Item<'a>, label: i64) -> Option<Item<'a>> {
    let map = Item::read(bytes(header)?).ok()?;
    (entries(&map)?.count() == 1).then(|| get(&map, label))?
}

/// What a signature covers, one after the other. An item in the strict form stands in that array
/// just as it stands in the record.
fn parts_of<'a>(header: &Item<'a>, own: &Item<'a>, payload: &Item<'a>) -> [&'a [u8]; 5] {
    [
        BEGINNING,
        header.encoded(),
        own.encoded(),
        NO_BYTES,
        payload.encoded(),
    ]
}

/// One signature with its header.
struct Signed<'a> {
    header: Item<'a>,
    algorithm: i64,
    signature: &'a [u8],
}

impl<'a> Signed<'a> {
    fn find(item: &Item<'a>) -> Option<Self> {
        let [header, unprotected, signature] = three(array(item)?)?;
        let algorithm = int(&parameter(&header, ALG)?)?;
        is_empty_map(&unprotected).then_some(Signed {
            header,
            algorithm,
            signature: bytes(&signature)?,
        })
    }
}

/// A key that signs a record, and the random bytes that it needs for that.
#[derive(Clone, Copy)]
pub struct Signer<'a> {
    /// The private key.
    pub key: &'a SigningKey,
    /// As many as [`Signature::random_size`] says, and never the same again.
    pub random: &'a [u8],
}

/// Without the random bytes.
impl fmt::Debug for Signer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signer({:?})", self.key.algorithm())
    }
}

/// More than the header of a record or of a signature needs.
const HEADER_SIZE: usize = 64;
/// The longest signature.
const SIGNATURE_SIZE: usize = Signature::Esp256.size();

/// A byte string with this content, as an item.
pub(crate) fn byte_string<'b>(content: &[u8], buffer: &'b mut [u8]) -> Result<Item<'b>, Refusal> {
    let mut writer = Writer::new(buffer);
    writer.bytes(content);
    Ok(writer.finish()?)
}

/// A protected header with one parameter, which `put` writes.
fn header<'b>(
    label: i64,
    put: impl FnOnce(&mut Writer<'_>),
    buffer: &'b mut [u8; HEADER_SIZE],
) -> Result<Item<'b>, Refusal> {
    let mut content = [0; HEADER_SIZE];
    let mut writer = Writer::new(&mut content);
    put(writer.map(1).int(label));
    byte_string(writer.finish()?.encoded(), buffer)
}

/// Signs a payload with each of these keys, and writes the record. The payload is a byte string
/// already.
pub(crate) fn write<'b>(
    kind: &str,
    payload: &Item<'_>,
    signers: &[Signer<'_>],
    buffer: &'b mut [u8],
) -> Result<&'b [u8], Refusal> {
    if signers.is_empty() {
        return Err(Refusal::Signatures);
    }
    let mut space = [0; HEADER_SIZE];
    let record = header(TYP, |writer| _ = writer.text(kind), &mut space)?;
    let mut writer = Writer::new(buffer);
    writer.array(4).item(&record).map(0).item(payload);
    writer.array(signers.len());
    for signer in signers {
        let algorithm = signer.key.algorithm();
        let mut space = [0; HEADER_SIZE];
        let own = header(
            ALG,
            |writer| _ = writer.int(algorithm.cose_number()),
            &mut space,
        )?;
        let mut signature = [0; SIGNATURE_SIZE];
        let signature = signature
            .get_mut(..algorithm.size())
            .ok_or(Refusal::Failed)?;
        let parts = parts_of(&record, &own, payload);
        signer.key.sign(&parts, signer.random, signature)?;
        writer.array(3).item(&own).map(0).bytes(signature);
    }
    Ok(writer.finish()?.encoded())
}
