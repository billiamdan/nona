// SPDX-License-Identifier: MIT OR Apache-2.0

//! What becomes of a command (`spec/03-node-interface.md`, sections 4.1 to 4.3): how long it is
//! good, when it goes out once more, and what the Head may say about it afterwards.
//!
//! This only decides, like [`crate::anew`]. **The Head repeats a command by itself in one case: the
//! node wants a proof that it is new.** The chapter allows more. But then somebody has waited for a
//! while already, and can say once more what they want.

#[cfg(test)]
mod every_order;

use nona_capability::{NodeRefuses, Proof, Tier};
use nona_proto::Reason;

/// A wish is good for so many milliseconds.
const GOOD_FOR: u64 = 10_000;
/// After so many proofs that the node has not accepted, the Head stops.
const MOST_STALE: u8 = 3;

/// How a request has ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ending {
    /// The node has done it, or has begun.
    Done,
    /// It wants a proof that the command is new, with this value in it.
    Again(Proof),
    /// It does not do it.
    Refused(NodeRefuses),
    /// The Head has to refuse the answer.
    Wrong,
    /// The node was started again, and wants a proof that the message is new. The conversation says
    /// this only where it does not repeat the request by itself.
    Restarted,
    /// There was no answer, or the wish is over before there was one.
    Silence,
}

/// What the Head says in the end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Verdict {
    /// It is done, or has begun.
    Done,
    /// Nothing has come of it, and nothing will.
    Nothing,
    /// Nobody knows whether it was carried out.
    Unknown,
}

/// A command that somebody has given.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Wish {
    /// It invokes an action. Otherwise it writes a property.
    is_action: bool,
    /// The descriptor says that it can do harm, so the node demands a proof. If only a policy of
    /// the Head was stricter, the node would not know that.
    demands_proof: bool,
    until: u64,
    /// What the next request has in it, or the one that is open.
    proof: Option<Proof>,
    /// How many proofs the node has not accepted.
    stale: u8,
    /// One of the requests that have ended may have been carried out.
    may_be_done: bool,
}

impl Wish {
    /// Somebody wants this now. The tier is the one in the descriptor.
    pub fn new(now: u64, is_action: bool, tier: Tier) -> Self {
        Wish {
            is_action,
            demands_proof: tier.needs_proof(),
            until: now.saturating_add(GOOD_FOR),
            proof: None,
            stale: 0,
            may_be_done: false,
        }
    }

    /// From this time on nobody wants it any more. It must not go out then, and the Head gives up a
    /// request that is still open.
    pub fn until(&self) -> u64 {
        self.until
    }

    /// What the next request has to have in it.
    pub fn proof(&self) -> Option<&Proof> {
        self.proof.as_ref()
    }

    /// Whether the node asks for a proof first, so that it takes two answers until this is done.
    pub fn takes_two(&self) -> bool {
        self.demands_proof && self.proof.is_none()
    }

    /// A request for it has ended like this. `None` if it has to go out once more.
    pub fn has_ended(&mut self, now: u64, ending: &Ending) -> Option<Verdict> {
        if *ending == Ending::Done {
            return Some(Verdict::Done);
        }
        self.may_be_done |= !self.is_certainly_not_done(ending);
        if let Ending::Again(proof) = *ending {
            self.stale += u8::from(self.proof.is_some());
            if now < self.until && self.stale < MOST_STALE {
                self.proof = Some(proof);
                return None;
            }
        }
        Some(self.without_success())
    }

    /// What there is to say if it was not done, and no request is open.
    pub fn without_success(&self) -> Verdict {
        match self.may_be_done {
            true => Verdict::Unknown,
            false => Verdict::Nothing,
        }
    }

    /// Whether the node has certainly not carried out the request that has ended like this.
    fn is_certainly_not_done(&self, ending: &Ending) -> bool {
        let had_proof = self.proof.is_some();
        match ending {
            Ending::Done => false,
            Ending::Refused(refused) if refused.reason() == Some(Reason::Unavailable) => true,
            // It has begun, and nobody knows how far it has got.
            Ending::Refused(refused) if refused.code.class() == 5 => false,
            // If this was to write a property, the conversation may have sent it twice and not said
            // so. Then this is about the second time. The first one can have been carried out if it
            // had a proof in it. If none is demanded, the Head believes the node, because an error
            // does no harm there.
            Ending::Again(_) | Ending::Refused(_) => {
                self.is_action || !self.demands_proof || !had_proof
            }
            Ending::Wrong => false,
            Ending::Restarted | Ending::Silence => self.demands_proof && !had_proof,
        }
    }
}

#[cfg(test)]
mod tests {
    use nona_capability::{NodeRefuses, Proof, Tier};
    use nona_coap::Code;
    use nona_proto::Reason;

    use super::{Ending, Verdict, Wish};

    fn refused(reason: Reason) -> Ending {
        Ending::Refused(NodeRefuses {
            code: Code(reason.code()),
            number: Some(reason.number()),
        })
    }

    fn proof(number: u8) -> Proof {
        Proof::new(&[number; 8]).unwrap()
    }

    /// The table of what a Head may claim, in its rows and columns: an action or a property,
    /// harmless or not, and whether the request had a proof in it. The Head must not claim too
    /// much, and it should not say that nobody knows where it does know.
    #[test]
    fn every_ending_says_what_it_can() {
        use Verdict::{Nothing, Unknown};
        let gone = Ending::Silence;
        let restarted = Ending::Restarted;
        let other = refused(Reason::OtherDescriptor);
        let unavailable = refused(Reason::Unavailable);
        let failed = refused(Reason::Failed);
        let action = true;
        let property = false;
        #[rustfmt::skip]
        let table = [
            //                          other    unavail. failed   wrong    restart  silence
            (action,   Tier::Routine,       false, [Nothing, Nothing, Unknown, Unknown, Unknown, Unknown]),
            (action,   Tier::Consequential, false, [Nothing, Nothing, Unknown, Unknown, Nothing, Nothing]),
            (action,   Tier::Critical,      true,  [Nothing, Nothing, Unknown, Unknown, Unknown, Unknown]),
            (property, Tier::Routine,       false, [Nothing, Nothing, Unknown, Unknown, Unknown, Unknown]),
            (property, Tier::Critical,      false, [Nothing, Nothing, Unknown, Unknown, Nothing, Nothing]),
            (property, Tier::Consequential, true,  [Unknown, Nothing, Unknown, Unknown, Unknown, Unknown]),
        ];
        for (is_action, tier, has_proof, verdicts) in table {
            let endings = [other, unavailable, failed, Ending::Wrong, restarted, gone];
            for (ending, verdict) in endings.iter().zip(verdicts) {
                let mut wish = Wish::new(1_000, is_action, tier);
                if has_proof {
                    let again = Ending::Again(proof(1));
                    assert_eq!(wish.has_ended(1_100, &again), None);
                }
                let what = (is_action, tier, has_proof, ending);
                assert_eq!(wish.has_ended(1_200, ending), Some(verdict), "{what:?}");
            }
        }
    }

    #[test]
    fn a_proof_goes_back_at_once_and_the_newest_counts() {
        let mut wish = Wish::new(1_000, true, Tier::Critical);
        assert!(wish.proof().is_none());
        for number in 1..=3 {
            // The first refusal is about a request without a proof.
            assert_eq!(wish.has_ended(2_000, &Ending::Again(proof(number))), None);
            assert_eq!(wish.proof(), Some(&proof(number)));
        }
        let last = wish.has_ended(2_000, &Ending::Again(proof(4)));
        assert_eq!(last, Some(Verdict::Nothing), "that was the third proof");
    }

    #[test]
    fn nothing_goes_out_after_ten_seconds() {
        let mut wish = Wish::new(1_000, false, Tier::Critical);
        assert_eq!(wish.until(), 11_000);
        let mut late = wish.clone();
        assert_eq!(wish.has_ended(10_999, &Ending::Again(proof(1))), None);
        let ended = late.has_ended(11_000, &Ending::Again(proof(1)));
        assert_eq!(ended, Some(Verdict::Nothing));
        // Nobody has sent it yet, because something else was open.
        let waits = Wish::new(1_000, true, Tier::Routine);
        assert_eq!(waits.without_success(), Verdict::Nothing);
    }

    #[test]
    fn whatever_may_have_been_done_once_is_not_forgotten() {
        let mut wish = Wish::new(1_000, false, Tier::Critical);
        assert_eq!(wish.has_ended(1_100, &Ending::Again(proof(1))), None);
        // This can hide that the first of two requests was carried out.
        assert_eq!(wish.has_ended(1_200, &Ending::Again(proof(2))), None);
        let last = wish.has_ended(1_300, &refused(Reason::Unavailable));
        assert_eq!(last, Some(Verdict::Unknown));
    }
}
