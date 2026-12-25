// SPDX-License-Identifier: MIT OR Apache-2.0

//! A proof for Kani: no two secrets are made from the same thing, unless they are meant for the
//! same purpose. And what stands in for this file in the proofs about the two nodes: there any
//! secrets are as good as others.

use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use super::*;

/// The most messages with a wrong tag (`spec/02-session.md`, section 3.8).
pub(crate) const LIMIT: u32 = 1 << 14;

/// How often a message was opened. A static is the only way to tell a stand-in.
static OPENED: AtomicUsize = AtomicUsize::new(0);

/// The last step of wiping: it changes nothing, but no compiler can know that.
pub(crate) fn no_barrier<T: ?Sized>(_: &T) {}

pub(crate) fn any_opening<'a: 'a, 'b>(
    _: &Source<'a>,
    _: &Associated,
    _: &[u8],
    buffer: &'b mut Plaintext,
) -> Result<&'b [u8], Refusal> {
    OPENED.fetch_add(1, Relaxed);
    match kani::any() {
        0_u8 => Err(Refusal::NotAuthentic),
        1 => Err(Refusal::Failed),
        _ => Ok(&buffer[..0]),
    }
}

pub(crate) fn any_sealing<'a: 'a>(
    _: &Source<'a>,
    _: &Associated,
    _: &[u8],
    sealed: &mut [u8],
) -> Result<(), Refusal> {
    sealed.fill_with(kani::any);
    kani::any::<bool>().then_some(()).ok_or(Refusal::Failed)
}

pub(crate) fn any_keystream(
    _: &Derivation,
    _: Label,
    _: &Digest,
    text: &mut [u8],
) -> Result<(), Refusal> {
    text.fill_with(kani::any);
    kani::any::<bool>().then_some(()).ok_or(Refusal::Failed)
}

const NOTHING: Associated = Associated {
    bytes: [0; STRUCTURE_SIZE],
    size: 0,
};

pub(crate) fn any_associated_3(
    _: &[u8],
    _: &Digest,
    _: &Credentials<'_>,
) -> Result<Associated, Refusal> {
    kani::any::<bool>()
        .then_some(NOTHING)
        .ok_or(Refusal::Failed)
}

pub(crate) fn any_associated_4(_: &Digest) -> Result<Associated, Refusal> {
    kani::any::<bool>()
        .then_some(NOTHING)
        .ok_or(Refusal::Failed)
}

fn any_secret() -> Result<Derivation, Refusal> {
    kani::any::<bool>().then(kani::any).ok_or(Refusal::Failed)
}

pub(crate) fn any_second_secret(
    _: Suite,
    _: &Derivation,
    _: &Digest,
    _: &[u8],
) -> Result<Derivation, Refusal> {
    any_secret()
}

pub(crate) fn any_last_secret(_: Suite, _: &Derivation, _: &Digest) -> Result<Derivation, Refusal> {
    any_secret()
}

pub(crate) fn any_transcript_4(
    _: Suite,
    _: &Digest,
    _: &[u8],
    _: &[u8],
    _: &Credentials<'_>,
) -> Result<Digest, Refusal> {
    kani::any::<bool>()
        .then(|| Digest::Sha256(kani::any()))
        .ok_or(Refusal::Failed)
}

/// In every state a message with a wrong tag is counted and nothing else, and after too many
/// of them no other one is tried. These are the counts before a message and after it.
pub(crate) fn check_failures(result: Result<(), Refusal>, before: u32, after: u32) {
    let is_wrong = result == Err(Refusal::NotAuthentic);
    assert_eq!(after, before + u32::from(is_wrong));
    assert!(after <= LIMIT && OPENED.load(Relaxed) <= 1);
    if before == LIMIT {
        assert!(result.is_err() && OPENED.load(Relaxed) == 0);
    }
    kani::cover!(is_wrong);
    kani::cover!(result == Err(Refusal::WornOut));
    kani::cover!(result.is_ok());
}

/// The label, the context and the size can all be read from what a secret is derived from. So
/// it is never the same for two purposes. This holds for every label that an application can
/// use, for every size that HKDF has, and for a short context. That it holds for a digest as
/// well is proved on the C side.
#[kani::proof]
#[kani::stub(nona_cbor::Items::read, nona_cbor::any_sequence)]
#[kani::unwind(10)]
fn a_purpose_of_its_own() {
    let label: u16 = kani::any();
    let size: u16 = kani::any();
    let bytes: [u8; 2] = kani::any();
    let context = kani::slice::any_slice_of_array(&bytes);
    let mut buffer = [0; INFO_SIZE];
    let Ok(info) = info(label.into(), context, size.into(), &mut buffer) else {
        return;
    };
    // An integer below 65,536 has one, two or three bytes, and the first one says which.
    let integer = |bytes: &[u8]| match bytes[0] {
        byte @ 0..=0x17 => (u16::from(byte), 1),
        0x18 => (u16::from(bytes[1]), 2),
        _ => (u16::from(bytes[1]) << 8 | u16::from(bytes[2]), 3),
    };
    let (read_label, at) = integer(info);
    assert_eq!(read_label, label);
    let length = usize::from(info[at] - 0x40);
    assert_eq!(length, context.len());
    assert!(length == 0 || info[at + 1] == context[0]);
    assert!(length < 2 || info[at + 2] == context[1]);
    let (read_size, more) = integer(&info[at + 1 + length..]);
    assert_eq!(read_size, size);
    assert_eq!(at + 1 + length + more, info.len());
    kani::cover!(label > 1000 && length == 2 && size > 1000);
}
