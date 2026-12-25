// SPDX-License-Identifier: MIT OR Apache-2.0

//! A proof for Kani about message 3. What the messages and the secrets are does not matter for
//! it, so any stand in for them.

use super::*;
use crate::schedule::proofs::{LIMIT, check_failures};

/// Any name of one byte, and something sealed.
fn any_parts(message: &Message3) -> Result<(&[u8], &[u8]), Refusal> {
    let parts = (message.plaintext.get(..1), message.plaintext.get(1..9));
    match parts {
        (Some(name), Some(sealed)) => Ok((name, sealed)),
        _ => Err(Refusal::Failed),
    }
}

#[kani::proof]
#[kani::stub(Message3::parts, any_parts)]
#[kani::stub(crate::form::check_rest, crate::form::proofs::any_rest)]
#[kani::stub(crate::schedule::Source::open, crate::schedule::proofs::any_opening)]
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
fn message_3() {
    let id = Id::new(&[]).unwrap();
    let mut waiting = Sent2 {
        suite: Suite::Suite2,
        th_3: Digest::Sha256(kani::any()),
        secret: kani::any(),
        own_id: id,
        other_id: id,
        failures: kani::any(),
    };
    kani::assume(waiting.failures <= LIMIT);
    let before = waiting.failures;
    let message = Message3 {
        plaintext: Plaintext::new([kani::any(); MOST_BESIDES_KEY]),
        size: 9,
    };
    let shared = SharedKey {
        name: b"\x07",
        secret: &[0; 16],
    };
    let credentials = Credentials::new(b"\x01", b"\x02").unwrap();
    let result = waiting.accept(&message, &shared, &credentials).map(|_| ());
    check_failures(result, before, waiting.failures);
    // The key is tried only if it has the right name.
    assert!((result == Err(Refusal::UnknownKey)) == (message.plaintext[0] != 7));
}
