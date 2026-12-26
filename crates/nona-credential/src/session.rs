// SPDX-License-Identifier: MIT OR Apache-2.0

//! How a credential belongs together with a session (`spec/01-credentials.md`, section 6).

use nona_cbor::Writer;

use crate::{Id, Refusal};

/// The names of shared keys have two bytes between nodes of Nona, and at most so many with others.
const LONGEST_NAME: usize = 8;

/// The size of the longest small credential.
pub const SESSION_CREDENTIAL_SIZE: usize = 84;

const SUB: i64 = 2;
const CNF: i64 = 8;
const COSE_KEY: i64 = 1;
const KTY: i64 = 1;
const SYMMETRIC: i64 = 4;
const KID: i64 = 2;

/// Writes the small credential of this node for its handshakes with another one.
///
/// Both nodes put that of each of them into the handshake, and it is never sent. It contains the
/// name of the *first* key that the two have shared. So it stays the same while the shared keys
/// are replaced, and also when the credential of the node is.
pub fn session_credential<'b>(
    id: &Id,
    first_key: &[u8],
    buffer: &'b mut [u8],
) -> Result<&'b [u8], Refusal> {
    if first_key.len() > LONGEST_NAME {
        return Err(Refusal::BadContent);
    }
    let digits = id.digits();
    let name = core::str::from_utf8(&digits).map_err(|_| Refusal::Failed)?;
    let mut writer = Writer::new(buffer);
    writer.map(2).int(SUB).text(name);
    writer.int(CNF).map(1).int(COSE_KEY);
    writer.map(2).int(KTY).int(SYMMETRIC);
    writer.int(KID).bytes(first_key);
    Ok(writer.finish()?.encoded())
}
