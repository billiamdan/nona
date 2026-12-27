// SPDX-License-Identifier: MIT OR Apache-2.0

//! The proof for Kani about what is new, for a node that may have been started again in between, and
//! that may have a slow clock.

use super::*;

#[kani::proof]
fn what_is_new_has_happened_since() {
    // On the clock of the Head: when it heard of the event for the last time, when it asked, when the
    // node answered, when that arrived, and when the event was. All of it is within about a minute.
    let [heard_at, asked_at, said_at, now, happened]: [u16; 5] = kani::any();
    let [heard_at, asked_at, said_at, now, happened] =
        [heard_at, asked_at, said_at, now, happened].map(u64::from);
    kani::assume(heard_at <= asked_at && asked_at <= said_at && said_at <= now);
    kani::assume(happened <= said_at);
    let (known, count): (Option<u64>, u64) = (kani::any(), kani::any());
    // To the node it seems shorter than it is, but by no more than a second.
    let slow = u64::from(kani::any::<u16>());
    kani::assume(slow <= 1000 && slow <= said_at - happened);
    // Whole seconds, rounded down. A division would be hard work for the solver.
    let (age, seconds) = (said_at - happened - slow, u64::from(kani::any::<u8>()));
    kani::assume(seconds * 1000 <= age && age < (seconds + 1) * 1000);

    let mut event = LastEvent {
        count: known,
        heard_at,
    };
    let is_first: bool = kani::any();
    let is_new = event.has_happened(now, is_first.then_some(asked_at), count, seconds);
    let is_another = known.is_some_and(|known| known != count);
    if is_new && !is_another {
        // Whatever the node counts, this is certainly not what the Head knows already.
        assert!(is_first && happened > heard_at);
        kani::cover!(known.is_some());
        kani::cover!(known.is_none());
    }
    assert!(if count == 0 {
        !is_new
    } else {
        is_new || !is_another
    });
    // What was two seconds after the last message or more is noticed, if the answer says it at once.
    if is_first && said_at == asked_at && count > 0 && happened >= heard_at + 2000 {
        assert!(is_new);
        kani::cover!(!is_another);
    }
    assert_eq!((event.count, event.heard_at), (Some(count), now));
}

/// The largest numbers that a node can state do no harm.
#[kani::proof]
fn any_numbers() {
    let mut event = LastEvent {
        count: kani::any(),
        heard_at: kani::any(),
    };
    let is_new = event.has_happened(kani::any(), kani::any(), kani::any(), kani::any());
    kani::cover!(is_new);
}
