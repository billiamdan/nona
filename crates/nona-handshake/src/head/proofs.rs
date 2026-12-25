// SPDX-License-Identifier: MIT OR Apache-2.0

//! Proofs for Kani about what everybody can cause at a Head: it reads the payload of any request,
//! and it calls ten times at the most in a second, which begins with the first of these calls.

use super::*;

const LONGEST: usize = 12;

/// The check of CBOR is proved in its own crate. Here any bytes stand for any items that fit
/// into them.
#[kani::proof]
#[kani::stub(nona_cbor::Items::read, nona_cbor::any_sequence)]
#[kani::stub(<nona_cbor::Items as core::iter::Iterator>::next, nona_cbor::any_next)]
#[kani::unwind(14)]
fn any_payload() {
    let bytes: [u8; LONGEST] = kani::any();
    let payload = kani::slice::any_slice_of_array(&bytes);
    match Payload::read(payload) {
        Ok(Payload::First(message) | Payload::Second(_, message)) => {
            assert!(!message.is_empty() && message.len() < payload.len());
            assert_eq!(message.as_ptr_range().end, payload.as_ptr_range().end);
            kani::cover!(message.len() == LONGEST - 1);
        }
        Err(refusal) => {
            assert!(refusal == Refusal::Error || refusal == Refusal::Handshake(Edhoc::Malformed));
            kani::cover!(refusal == Refusal::Error);
            kani::cover!(refusal != Refusal::Error && !payload.is_empty());
        }
    }
}

/// From any state, so after any number of calls.
#[kani::proof]
fn ten_calls_in_a_second() {
    let before = (kani::any(), kani::any());
    let mut budget = Budget {
        since: before.0,
        count: before.1,
    };
    kani::assume(before.1 <= 10);
    let now = kani::any();
    kani::assume(now >= before.0);
    let is_new = before.1 == 0 || now >= before.0.saturating_add(1_000);
    let is_left = budget.take(now);
    assert_eq!(is_left, is_new || before.1 < 10);
    let expected = match (is_left, is_new) {
        (true, true) => (now, 1),
        (true, false) => (before.0, before.1 + 1),
        (false, _) => before,
    };
    assert_eq!((budget.since, budget.count), expected);
    kani::cover!(!is_left);
    kani::cover!(is_left && !is_new);
}

fn any_calls() -> Calls {
    let calls = Calls {
        last: kani::any(),
        gap: kani::any(),
        is_doubted: kani::any(),
        is_owed: kani::any(),
        heard_at: kani::any(),
    };
    kani::assume(calls.gap >= 10_000 && calls.gap <= LONGEST_GAP);
    calls
}

/// The calls to one node (section 3.10). As long as the Head doubts, they go on, less and less
/// often. If there is another reason, one more goes out soon. And if a node has been quiet for
/// long, that is a reason to doubt.
#[kani::proof]
fn when_a_node_is_called() {
    let mut calls = any_calls();
    let (last, gap) = (calls.last, calls.gap);
    let (is_doubted, is_owed) = (calls.is_doubted, calls.is_owed);
    let time = calls.next();
    match last {
        None => assert_eq!(time, 0),
        Some(last) if is_owed => assert_eq!(time, last.saturating_add(1_000)),
        Some(last) if is_doubted => assert_eq!(time, last.saturating_add(gap)),
        Some(_) => assert_eq!(time, calls.heard_at.saturating_add(64 * 60_000)),
    }
    let now = kani::any();
    kani::assume(now >= time);
    calls.go_out(now);
    assert!(calls.last == Some(now) && !calls.is_owed && calls.is_doubted);
    let gets_longer = is_doubted && !is_owed && last.is_some();
    let expected = if gets_longer {
        (2 * gap).min(16 * 60_000)
    } else if is_doubted {
        gap
    } else {
        10_000
    };
    assert_eq!(calls.gap, expected);
    kani::cover!(is_owed && last.is_some());
    kani::cover!(gets_longer && calls.gap == LONGEST_GAP && gap < LONGEST_GAP);
    kani::cover!(!is_doubted && last.is_some());
}

/// Another reason brings one more call within a second. Only a new doubt begins from the start.
#[kani::proof]
fn a_head_doubts() {
    let mut calls = any_calls();
    let (last, gap, was_doubted) = (calls.last, calls.gap, calls.is_doubted);
    calls.doubt();
    assert!(calls.is_doubted && calls.is_owed);
    assert_eq!(calls.gap, if was_doubted { gap } else { 10_000 });
    assert_eq!(calls.next(), last.map_or(0, |at| at.saturating_add(1_000)));
    kani::cover!(!was_doubted && gap > 10_000);
}

/// As soon as the node has said something, there is nothing more to call it for, for an hour.
#[kani::proof]
fn a_head_hears_a_node() {
    let mut calls = any_calls();
    kani::assume(calls.last.is_some());
    let now = kani::any();
    calls.hear(now);
    assert!(!calls.is_doubted && !calls.is_owed);
    assert_eq!(calls.next(), now.saturating_add(64 * 60_000));
    kani::cover!(calls.last > Some(now));
}
