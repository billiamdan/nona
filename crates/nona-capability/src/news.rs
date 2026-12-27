// SPDX-License-Identifier: MIT OR Apache-2.0

//! What is new about an event (`spec/03-node-interface.md`, section 2.3).

#[cfg(kani)]
mod proofs;

const SECOND: u64 = 1000;

/// What a Head remembers of an event that it follows, for as long as it runs. Every event of every
/// node needs one of its own.
///
/// All times are in milliseconds, on **a clock that nobody sets, and that goes on while the computer
/// sleeps.** The time of day is no such clock, and neither is [`Instant`] on every system.
///
/// [`Instant`]: https://doc.rust-lang.org/std/time/struct.Instant.html
///
/// ```
/// use nona_capability::LastEvent;
///
/// // The Head has just been started. It asks to follow a button, which was pressed twice before.
/// let mut button = LastEvent::new(0);
/// assert!(!button.has_happened(1_020, Some(1_000), 2, 7));
/// // A report: somebody has pressed it once more.
/// assert!(button.has_happened(15_000, None, 3, 0));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LastEvent {
    /// The count in the last message, if there was one.
    count: Option<u64>,
    /// When that arrived. Before the first one, this is the time from which on the Head cares.
    heard_at: u64,
}

impl LastEvent {
    /// Nothing has been heard of it yet, and only what happens from this time on counts. Usually
    /// that is the start of the Head.
    ///
    /// If the Head follows the event already and somebody else wants to know of it from now on, a
    /// copy of the one that is there is right, and a new one is not: the next message will be a
    /// report, and only the message before it shows whether it says something new.
    pub const fn new(since: u64) -> Self {
        LastEvent {
            count: None,
            heard_at: since,
        }
    }

    /// A message of a follow says how the event stands: a report, or the answer with which the
    /// follow begins. Returns whether it has happened since the message before.
    ///
    /// The count and the seconds are those of [`Heard::Event`](crate::Heard::Event). `asked_at` is for
    /// the first message of a follow, and says when the request for it went out.
    ///
    /// The answer to a request that began no follow must not come here. It can be older than a
    /// report that has arrived before it.
    pub fn has_happened(
        &mut self,
        now: u64,
        asked_at: Option<u64>,
        count: u64,
        seconds: u64,
    ) -> bool {
        // The node may have been started again, and have come to the same count by chance. The
        // seconds are rounded down, and its clock may be slower than that of the Head.
        let age = seconds.checked_add(2).and_then(|it| it.checked_mul(SECOND));
        let earliest = age.and_then(|age| self.heard_at.checked_add(age));
        let is_later = asked_at
            .zip(earliest)
            .is_some_and(|(asked_at, earliest)| asked_at >= earliest);
        let is_another = self.count.is_some_and(|known| known != count);
        *self = LastEvent {
            count: Some(count),
            heard_at: now,
        };
        count > 0 && (is_another || is_later)
    }
}
