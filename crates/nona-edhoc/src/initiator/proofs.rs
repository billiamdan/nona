// SPDX-License-Identifier: MIT OR Apache-2.0

//! Proofs for Kani about messages 3 and 4. What the messages and the secrets are does not
//! matter for them, so any stand in for them.

use super::*;
use crate::schedule::proofs::{LIMIT, check_failures};

/// Whatever fails on the way: as long as there is no message 3, the node keeps what it needs
/// for another try. With message 3 that is gone, so there is no second one.
#[kani::proof]
#[kani::stub(nona_cbor::Items::read, nona_cbor::any_sequence)]
#[kani::stub(crate::form::write_string, crate::form::proofs::any_writing)]
#[kani::stub(crate::schedule::Source::seal, crate::schedule::proofs::any_sealing)]
#[kani::stub(
    crate::schedule::apply_keystream,
    crate::schedule::proofs::any_keystream
)]
#[kani::stub(
    crate::schedule::Associated::with_message_3,
    crate::schedule::proofs::any_associated_3
)]
#[kani::stub(
    crate::schedule::second_secret,
    crate::schedule::proofs::any_second_secret
)]
#[kani::stub(
    crate::schedule::transcript_4,
    crate::schedule::proofs::any_transcript_4
)]
#[kani::stub(nona_crypto::optimization_barrier, crate::schedule::proofs::no_barrier)]
#[kani::unwind(129)]
fn one_message_3() {
    let id = Id::new(&[]).unwrap();
    let mut waiting = Sent1 {
        suite: Suite::Suite2,
        private: Some(kani::any()),
        message_1: Digest::Sha256(kani::any()),
        own_id: id,
    };
    let got = Got2 {
        before: &mut waiting,
        th_3: Digest::Sha256(kani::any()),
        secret: kani::any(),
        other_id: id,
    };
    let shared = SharedKey {
        name: b"\x07",
        secret: &[0; 16],
    };
    let credentials = Credentials::new(b"\x01", b"\x02").unwrap();
    let result = got.answer(&shared, &credentials, &mut []).map(|_| ());
    assert_eq!(waiting.private.is_none(), result.is_ok());
    kani::cover!(result.is_ok());
    kani::cover!(result == Err(Refusal::Failed));
    kani::cover!(matches!(result, Err(Refusal::NoSpace { .. })));
}

#[kani::proof]
#[kani::stub(crate::form::read_string, crate::form::proofs::any_string)]
#[kani::stub(crate::form::check_rest, crate::form::proofs::any_rest)]
#[kani::stub(crate::schedule::Source::open, crate::schedule::proofs::any_opening)]
#[kani::stub(
    crate::schedule::Associated::with_message_4,
    crate::schedule::proofs::any_associated_4
)]
#[kani::stub(crate::schedule::last_secret, crate::schedule::proofs::any_last_secret)]
#[kani::stub(nona_crypto::optimization_barrier, crate::schedule::proofs::no_barrier)]
#[kani::unwind(129)]
fn message_4() {
    let id = Id::new(&[]).unwrap();
    let mut waiting = Sent3 {
        suite: Suite::Suite2,
        th_4: Digest::Sha256(kani::any()),
        secret: kani::any(),
        own_id: id,
        other_id: id,
        failures: kani::any(),
    };
    kani::assume(waiting.failures <= LIMIT);
    let before = waiting.failures;
    let result = waiting.receive(&[]).map(|_| ());
    check_failures(result, before, waiting.failures);
}
