// SPDX-License-Identifier: MIT OR Apache-2.0

//! The gate: whatever somebody wants from a node passes here (ADR-0007). What the Head asks by
//! itself does not. That can only be a new session, the descriptor, and to follow what the approved
//! one has.
//!
//! This first one is written in the code. There is one who can want something so far, and that is
//! the owner, who may do whatever a node offers. A policy language takes the place of this function
//! when others can ask as well (ADR-0019): people with fewer rights, rules, and models.

use nona_capability::{Capability, Descriptor, Request};
use nona_local::talk::{Standing, Why};

/// Who wants something.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Who {
    /// The owner, at this computer: whoever can open the socket in the folder of the Head.
    Owner,
}

/// Whether a node may be asked for more than its descriptor.
pub(crate) fn is_in_use(standing: &Standing) -> Result<(), Why> {
    match standing {
        Standing::InUse => Ok(()),
        Standing::Withdrawn => Err(Why::Withdrawn),
        Standing::OutForNow => Err(Why::NotWithdrawn),
        // Nobody knows what a number means to this node now.
        Standing::SetAside(_) => Err(Why::SetAside),
        Standing::Approved => Err(Why::NotBack),
        Standing::Unusable(name) => Err(Why::Descriptor(name.clone())),
        Standing::WithoutKeys => Err(Why::NoKeys),
    }
}

/// Permits a request, or says why not. **What is not permitted here must not be sent.**
///
/// It is asked when somebody wants something, and once more right before that goes out, because the
/// node can have been set aside or withdrawn in between.
pub(crate) fn decide(
    who: Who,
    standing: &Standing,
    approved: &Descriptor<'_>,
    request: &Request<'_>,
) -> Result<Capability, Why> {
    is_in_use(standing)?;
    let capability = approved.check(request);
    let capability = capability.map_err(|refusal| Why::NotOffered(refusal.name().into()))?;
    match who {
        // Whoever gives the command by hand has decided about it, also if it can do harm. The node
        // demands a proof that such a command is new.
        Who::Owner => Ok(capability),
    }
}
