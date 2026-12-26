// SPDX-License-Identifier: MIT OR Apache-2.0

//! A proof for Kani about tags, and a stand-in for the claims.

use super::*;
use crate::key::proofs::{any_keys, key_of, some_id};

const LONGEST: usize = 34;

#[kani::proof]
#[kani::unwind(35)]
fn a_tag() {
    let bytes: [u8; LONGEST] = kani::any();
    let text = kani::slice::any_slice_of_array(&bytes);
    let at: usize = kani::any();
    if is_tag(text) {
        assert!((1..=32).contains(&text.len()) && text[0] != b'-');
        kani::assume(at < text.len());
        assert!(matches!(text[at], b'a'..=b'z' | b'0'..=b'9' | b'-'));
        kani::cover!(text.len() == 32);
    }
}

/// Stands in for [`Claims::read`]. The payload says which claims these are. Its first bytes are the
/// key, the realm, the signer and the role.
pub(crate) fn any_claims<'a: 'a>(payload: &'a [u8]) -> Result<Claims<'a>, Refusal> {
    let [_, realm, signer, role] = *payload else {
        return Err(Refusal::BadContent);
    };
    let signer = some_id(&[signer]);
    let holder = match role {
        1 => Holder::Head {
            epoch: kani::any(),
            keys: any_keys(payload),
        },
        2 => Holder::Extension { signer },
        3 => Holder::Client {
            signer,
            until: kani::any(),
        },
        _ => return Err(Refusal::BadContent),
    };
    Ok(Claims {
        realm: some_id(&[realm]),
        key: key_of(payload),
        tags: Tags(nona_cbor::entries_of(&[])),
        holder,
    })
}
