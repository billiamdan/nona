// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rust against C: both libraries read the same messages and must say the
//! same about each, in every detail (ADR-0029).
//!
//! The C side runs as a program of its own, `cbor_judge`, so the C core has to
//! be built first. That is why the test is ignored unless it is asked for:
//!
//! ```text
//! cmake -S firmware/core -B build/firmware-core && cmake --build build/firmware-core
//! cargo test --workspace -- --ignored
//! ```
//!
//! `NONA_MESSAGES=5000000` makes it try that many random messages, and
//! `NONA_SEED` makes it try others.

mod common;

use common::{Form, Source, short_messages, verdict};
use nona_testkit::{compare_with_c, hex, setting};

#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn rust_and_c_agree() {
    let mut source = Source::new(setting("NONA_SEED", 3));
    let random = (0..setting("NONA_MESSAGES", 200_000)).map(move |_| source.message());
    let compared = compare_with_c(
        "cbor_judge",
        short_messages().chain(random).map(|message| {
            [Form::Item, Form::Sequence]
                .map(|form| {
                    let question = format!("{} {}", form.name(), hex(&message));
                    (question, verdict(form, &message))
                })
                .into()
        }),
    );
    println!("the same answer to {compared} questions");
    assert!(compared > 2_000_000);
}
