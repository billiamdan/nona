// SPDX-License-Identifier: MIT OR Apache-2.0

//! The proof for Kani that a credential is accepted only if it has passed every check of
//! `spec/01-credentials.md`, section 4.2, and that nobody is called withdrawn or too old whose
//! signatures were not right. A reader knows up to two withdrawn nodes here. What a record, a key
//! and the claims are is up to the other proofs and the tests, so any stand in for them.

use core::sync::atomic::Ordering::Relaxed;

use super::*;
use crate::key::proofs::{CHECKS, IS_ONE_BAD, any_keys, place_of, root_of, some_id};
use crate::record::proofs::{IS_SIGNED, SIGNERS};

/// Names differ in their first byte here, so this is a name.
fn name(first: u8) -> Id {
    some_id(&[first])
}

/// The signer is a Head with this name and this epoch, or `None` for the root.
fn check_result(
    trust: &Trust<'_>,
    result: &Result<Credential<'_>, Refusal>,
    encoded: &[u8],
    signer: Option<(Id, u32)>,
    keys: &Keys<'_>,
) {
    let is_genuine = IS_SIGNED.load(Relaxed) && !IS_ONE_BAD.load(Relaxed);
    match result {
        Ok(found) => {
            assert!(is_genuine && SIGNERS.load(Relaxed) == place_of(keys));
            // The key and the realm are the first two bytes, see any_claims.
            assert!(found.id == name(encoded[0]) && trust.root.realm() == name(encoded[1]));
            match (&found.holder, signer) {
                (Holder::Head { epoch, .. }, None) => {
                    assert!(*epoch >= trust.epoch && CHECKS.load(Relaxed) == 2);
                    assert_eq!(found.epoch, *epoch);
                }
                (Holder::Extension { signer: by }, Some(signer)) => {
                    assert_eq!((*by, found.epoch), signer);
                    assert!(!trust.withdrawn.contains(&found.id));
                }
                (Holder::Client { signer: by, until }, Some(signer)) => {
                    assert_eq!((*by, found.epoch), signer);
                    assert!(!trust.withdrawn.contains(&found.id));
                    assert!(trust.time.is_some_and(|time| time < *until));
                }
                _ => panic!("it does not have the expected role"),
            }
        }
        // Only the epoch ends the credential of a Head, and never by itself that of another node.
        Err(Refusal::OldEpoch) => assert!(is_genuine && signer.is_none()),
        Err(Refusal::Withdrawn | Refusal::NoClock | Refusal::Expired) => {
            assert!(is_genuine && signer.is_some())
        }
        Err(_) => {}
    }
}

/// Any reader with this root and these withdrawn nodes.
fn any_trust<'a>(root: &'a [u8], withdrawn: &'a [Id]) -> Trust<'a> {
    Trust {
        root: root_of(root, name(kani::any())),
        epoch: kani::any(),
        withdrawn: withdrawn.get(kani::any()..).unwrap_or_default(),
        time: kani::any(),
    }
}

#[kani::proof]
#[kani::stub(Record::read, crate::record::proofs::any_record)]
#[kani::stub(Record::verify, crate::record::proofs::any_signatures)]
#[kani::stub(Claims::read, crate::claims::proofs::any_claims)]
#[kani::stub(Key::verifying, crate::key::proofs::any_verifying)]
#[kani::stub(Keys::check, crate::key::proofs::any_checks)]
#[kani::stub(Id::of, crate::key::proofs::some_id)]
#[kani::unwind(33)]
fn a_head_has_passed_every_check() {
    let withdrawn = [name(kani::any()), name(kani::any())];
    let trust = any_trust(&[1], &withdrawn);
    let encoded: [u8; 4] = kani::any();
    let result = trust.check_head(&encoded);
    check_result(&trust, &result, &encoded, None, &trust.root.keys());
    let refusal = result.err();
    kani::cover!(refusal.is_none());
    kani::cover!(refusal == Some(Refusal::OldEpoch));
    kani::cover!(refusal == Some(Refusal::Role));
}

#[kani::proof]
#[kani::stub(Record::read, crate::record::proofs::any_record)]
#[kani::stub(Record::verify, crate::record::proofs::any_signatures)]
#[kani::stub(Claims::read, crate::claims::proofs::any_claims)]
#[kani::stub(Key::verifying, crate::key::proofs::any_verifying)]
#[kani::stub(Keys::check, crate::key::proofs::any_checks)]
#[kani::stub(Id::of, crate::key::proofs::some_id)]
#[kani::unwind(33)]
fn another_node_has_passed_every_check() {
    let withdrawn = [name(kani::any()), name(kani::any())];
    let trust = any_trust(&[1], &withdrawn);
    let encoded: [u8; 4] = kani::any();
    let (signer, epoch, keys) = (name(kani::any()), kani::any(), any_keys(&[2]));
    let result = trust.check(&encoded, &Signer::Head(signer, epoch, keys.clone()));
    check_result(&trust, &result, &encoded, Some((signer, epoch)), &keys);
    let role = result.as_ref().ok().map(Credential::role);
    kani::cover!(role == Some(Role::Client));
    kani::cover!(role == Some(Role::Extension));
    let refusal = result.err();
    kani::cover!(refusal == Some(Refusal::Expired));
    kani::cover!(refusal == Some(Refusal::Withdrawn));
    kani::cover!(refusal == Some(Refusal::OtherSigner));
}
