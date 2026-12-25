// SPDX-License-Identifier: MIT OR Apache-2.0

//! What changes in a context: the numbers, what has been accepted, and what may
//! go back to the other node as a proof.
//!
//! These are the rules of `spec/02-session.md`, sections 1.3 to 1.5 and 1.7,
//! and nothing else. There is no cryptography here, so that they can be tested
//! by themselves.

use nona_crypto::Limits;

use crate::Refusal;
use crate::bytes::{Few, Shortest};

#[cfg(kani)]
pub(crate) mod proofs;

/// From this size on, an Echo value belongs to an application. The values that
/// prove a start are shorter, so that neither is mistaken for the other.
const MIN_ECHO_SIZE: usize = 8;
/// No Echo value is longer (RFC 9175, section 2.2.1).
const MAX_ECHO_SIZE: usize = 40;

/// Whether this can be the Echo value of an application.
pub(crate) fn is_of_application(echo: &[u8]) -> bool {
    (MIN_ECHO_SIZE..=MAX_ECHO_SIZE).contains(&echo.len())
}

#[derive(Debug)]
#[cfg_attr(test, derive(Clone, Hash))]
pub(crate) struct State {
    limits: Limits,
    /// The stored number with which the node started.
    start: u64,
    /// The highest number known to be stored. All numbers below may be used.
    stored: u64,
    /// The highest number that the caller was told to store.
    reserved: u64,
    /// The number of the next message.
    next: u64,
    /// The lowest number that a request may still have.
    lowest: u64,
    /// No message from before the start has this number or a higher one. `None` as
    /// long as that is not known of any.
    fresh_from: Option<u64>,
    /// The last short Echo value that the other node sent, or nothing.
    echo: Few<{ MIN_ECHO_SIZE - 1 }>,
    /// How many messages were not authentic.
    failures: u32,
}

impl State {
    pub(crate) fn new(stored: u64, limits: Limits) -> Result<Self, Refusal> {
        if stored > limits.messages {
            return Err(Refusal::BadParameter);
        }
        Ok(State {
            limits,
            start: stored,
            stored,
            reserved: stored,
            next: stored,
            lowest: 0,
            // A node that never stored a number has never accepted anything.
            fresh_from: (stored == 0).then_some(0),
            echo: Few::NONE,
            failures: 0,
        })
    }

    /// The number to store so that `count` more messages can be protected. No
    /// lower one ever follows it, because it may be on its way to the storage.
    pub(crate) fn reserve(&mut self, count: u32) -> Result<u64, Refusal> {
        if self.next >= self.limits.messages {
            return Err(Refusal::WornOut);
        }
        let end = self.next.saturating_add(count.max(1).into());
        let end = end.min(self.limits.messages);
        self.reserved = self.reserved.max(self.stored).max(end);
        Ok(self.reserved)
    }

    /// This number is stored now.
    pub(crate) fn stored(&mut self, number: u64) {
        self.stored = self.stored.max(number.min(self.limits.messages));
    }

    /// Whether so many of the next numbers may be used.
    pub(crate) fn has(&self, count: u64) -> Result<(), Refusal> {
        let end = self.next.saturating_add(count);
        if end > self.limits.messages {
            return Err(Refusal::WornOut);
        }
        if end > self.stored {
            return Err(Refusal::StoreFirst);
        }
        Ok(())
    }

    /// The number of the next message, if it may be used.
    pub(crate) fn next(&self) -> Result<u64, Refusal> {
        self.has(1).map(|()| self.next)
    }

    /// The same if the message is a request or the answer to one. This node protects the
    /// one and opens the other, so both have to be possible. Otherwise somebody would
    /// act on the request, and nobody would hear the answer.
    pub(crate) fn next_of_two(&self) -> Result<u64, Refusal> {
        self.can_open()?;
        self.next()
    }

    /// How many numbers may be used now.
    pub(crate) fn left(&self) -> u64 {
        self.stored.saturating_sub(self.next)
    }

    /// Whether half of what the key can bear is used up: half of its numbers, or half of the
    /// messages that may fail.
    pub(crate) fn is_half_worn(&self) -> bool {
        self.next >= self.limits.messages / 2 || self.failures >= self.limits.failures / 2
    }

    /// Whether all of it is: there is no number left, or too many messages have failed.
    pub(crate) fn is_worn_out(&self) -> bool {
        self.next >= self.limits.messages || self.failures >= self.limits.failures
    }

    /// The next message is about to be protected, so its number is used up.
    pub(crate) fn use_next(&mut self) {
        self.next = self.next.saturating_add(1);
    }

    /// Whether not too many messages have turned out not to be authentic.
    fn can_open(&self) -> Result<(), Refusal> {
        match self.failures < self.limits.failures {
            true => Ok(()),
            false => Err(Refusal::WornOut),
        }
    }

    /// Whether an answer may be opened.
    pub(crate) fn may_open(&self) -> Result<(), Refusal> {
        self.can_open()?;
        // Every start has to cost numbers. Otherwise two of them could look the
        // same, and forged messages could be tried out without end.
        if self.stored <= self.start {
            return Err(Refusal::StoreFirst);
        }
        Ok(())
    }

    /// A message was not authentic.
    pub(crate) fn failed(&mut self) {
        self.failures = self.failures.saturating_add(1);
    }

    /// Whether a request with this number would be newer than all before it.
    pub(crate) fn may_accept(&self, number: u64) -> Result<(), Refusal> {
        if number < self.lowest {
            return Err(Refusal::NotNew);
        }
        Ok(())
    }

    /// An authentic request had this number.
    pub(crate) fn accepted(&mut self, number: u64) {
        self.lowest = self.lowest.max(number.saturating_add(1));
    }

    /// Whether the authentic request with this number is certain to be from after the
    /// start. `echo` is the value of its Echo option.
    pub(crate) fn is_proven(&mut self, number: u64, echo: Option<&[u8]>) -> bool {
        if echo == Some(self.challenge().as_slice()) {
            self.is_fresh(number);
        }
        self.fresh_from.is_some_and(|from| number >= from)
    }

    /// The message with this number was protected after the start, and so were all
    /// that have a higher one.
    fn is_fresh(&mut self, number: u64) {
        self.fresh_from = Some(self.fresh_from.map_or(number, |from| from.min(number)));
    }

    /// The value that proves a request when it comes back in an Echo option.
    pub(crate) fn challenge(&self) -> Shortest {
        Shortest::integer(self.start)
    }

    /// The other node has put this Echo value into an answer. If it is a short
    /// one, it is the only one that may go back from now on.
    pub(crate) fn note_echo(&mut self, value: &[u8]) {
        match Few::join(&[value]) {
            Some(short) if !value.is_empty() => self.echo = short,
            _ => {}
        }
    }

    /// The value that was noted last, or nothing.
    pub(crate) fn echo(&self) -> &[u8] {
        self.echo.as_slice()
    }

    /// Whether a request may contain this Echo value. Under another key, or
    /// before it was asked for, a short one could prove an old request later.
    pub(crate) fn may_echo(&self, value: &[u8]) -> bool {
        is_of_application(value) || (!value.is_empty() && value == self.echo.as_slice())
    }

    /// The other node has answered request number `request` with a message that
    /// has the number `response`. If the request was sent after the start, so
    /// was the response.
    pub(crate) fn answered(&mut self, request: u64, response: u64) {
        if request >= self.start {
            self.is_fresh(response);
        }
    }
}
