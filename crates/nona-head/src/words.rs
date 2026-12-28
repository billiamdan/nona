// SPDX-License-Identifier: MIT OR Apache-2.0

//! Words for the log. A node never gets to choose any of them: they stand for the numbers in its
//! descriptor, and of a text only the size is shown.

use nona_capability::Descriptor;
use nona_local::talk::Owned;

/// The name of what the capability is, and its number.
pub(crate) fn capability(descriptor: &Descriptor<'_>, number: u8) -> String {
    let found = descriptor.capability(number).and_then(|it| it.what.name());
    format!("{} ({number})", found.unwrap_or("unknown"))
}

/// Values in a row.
pub(crate) fn values(values: &[Owned]) -> String {
    let one = |value: &Owned| match value {
        Owned::Nothing => "nothing".to_owned(),
        Owned::Truth(truth) => truth.to_string(),
        Owned::Number(number) => number.to_string(),
        Owned::Text(text) => format!("a text of {} bytes", text.len()),
        Owned::Bytes(bytes) => format!("{} bytes", bytes.len()),
    };
    values.iter().map(one).collect::<Vec<_>>().join(", ")
}
