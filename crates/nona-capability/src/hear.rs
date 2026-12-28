// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a Head makes of an answer (`spec/03-node-interface.md`, section 5.3). The numbers in the
//! comments are the rows of the table there. A node need not keep to its own descriptor, so
//! everything is checked.

#[cfg(kani)]
mod proofs;

use nona_cbor::{Item, Items};
use nona_coap::{Code, Message, option};
use nona_proto::Reason;

use crate::form::{array, int, number};
use crate::{Capability, Data, Descriptor, Few, Kind, Proof, Refusal, Request, Value};

/// What a node has said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Heard<'a> {
    /// The values of a property. Each can be [`Value::Nothing`].
    Values(Few<Value<'a>>),
    /// The state of an event. [`LastEvent`](crate::LastEvent) finds out whether that is new. **A
    /// program acts on it by itself only if the seconds are less than ten** (section 2.3).
    Event {
        /// How often it has happened since the node was started. If this is 0, so are the seconds,
        /// and there are no values.
        count: u64,
        /// How many seconds ago the last one was when the node said so, rounded down.
        seconds: u64,
        /// What the last one had to say.
        values: Few<Value<'a>>,
    },
    /// The node has done it, or has begun. These are the results.
    Done(Few<Value<'a>>),
    /// The node has not done it this time, and wants the same command once more, with this proof that
    /// it is new. After the third proof that the node does not accept, the Head stops (section 4.2).
    ///
    /// If it was to write a property, the transport may have sent it twice. Then the node can have
    /// done it the first time, before it was started again (section 4.1).
    Again(Proof),
    /// The node does not do it. If the code is of class 4, the two do not agree about what the node
    /// has. **Then the Head begins anew with this node:** it reads the descriptor and follows
    /// everything again (section 1.3). But a request to follow, which is the Head's own, is no reason
    /// for that. Otherwise a single capability with a fault would keep it busy without end.
    ///
    /// If it was to write a property, the transport may have sent it twice. Then this is about the
    /// second time, and the node can have done it the first time. Section 4.1 says what a Head may
    /// claim.
    Refused(NodeRefuses),
}

/// How a node says that it does not do something.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeRefuses {
    /// The code of its answer, of class 4 or 5.
    pub code: Code,
    /// The number of the reason, if there was one.
    pub number: Option<u16>,
}

impl NodeRefuses {
    /// The reason, if it was stated and is known here. It is for people: what a Head does next
    /// depends on the class of the code. Only two of them say more than that. With
    /// [`Reason::Unavailable`] the node has not begun this time. With [`Reason::OtherDescriptor`] it
    /// refuses every other request as well until the Head has read its descriptor.
    pub fn reason(&self) -> Option<Reason> {
        Reason::from_number(self.number?)
    }

    fn read(answer: &Message<'_>) -> Option<Self> {
        let item = Item::read(answer.payload()).ok();
        matches!(answer.code().class(), 4 | 5).then_some(NodeRefuses {
            code: answer.code(),
            number: item
                .and_then(|item| number(&item))
                .filter(|&number| number > 0),
        })
    }
}

/// Checks 1 and 2 for something else than a refusal.
pub(crate) fn check_outside(
    answer: &Message<'_>,
    known: &[u16],
    code: Code,
) -> Result<Option<NodeRefuses>, Refusal> {
    // 1. One that is there twice counts as one that nobody knows (RFC 7252, section 5.4.5).
    let is_there_twice = |&number: &u16| {
        let same = answer.options().filter(|option| option.number == number);
        same.count() > 1
    };
    if answer.options().unknown_critical(known).is_some() || known.iter().any(is_there_twice) {
        return Err(Refusal::BadOption);
    }
    // 2
    match NodeRefuses::read(answer) {
        None if answer.code() != code => Err(Refusal::Code),
        refused => Ok(refused),
    }
}

/// Check 3: an array with something in it, or nothing at all.
fn items_of<'a>(payload: &'a [u8]) -> Result<Option<Items<'a>>, Refusal> {
    if payload.is_empty() {
        return Ok(None);
    }
    let item = Item::read(payload).map_err(|_| Refusal::Malformed)?;
    match array(&item) {
        Some(items) if !items.is_empty() => Ok(Some(items)),
        _ => Err(Refusal::Malformed),
    }
}

/// Checks 5 and 6 for as many items as there are descriptions.
fn values_of<'a>(
    items: impl Iterator<Item = Item<'a>>,
    wanted: &Few<Data>,
) -> Result<Few<Value<'a>>, Refusal> {
    let mut values = Few::EMPTY;
    for (item, data) in items.zip(wanted.iter()) {
        let value = Value::find(&item).ok_or(Refusal::Type)?;
        if value != Value::Nothing {
            data.check(&value)?;
        }
        values.push(value).ok_or(Refusal::Count)?;
    }
    Ok(values)
}

/// Check 4, and the two behind it.
fn all_values_of<'a>(
    items: Option<Items<'a>>,
    wanted: &Few<Data>,
) -> Result<Few<Value<'a>>, Refusal> {
    let count = items.clone().map_or(0, Iterator::count);
    if count != wanted.len() {
        return Err(Refusal::Count);
    }
    values_of(items.into_iter().flatten(), wanted)
}

fn event_of<'a>(items: Option<Items<'a>>, wanted: &Few<Data>) -> Result<Heard<'a>, Refusal> {
    let mut items = items.ok_or(Refusal::Count)?;
    let count = items.next().ok_or(Refusal::Count)?;
    // 4: as long as the event has not happened, there is nothing behind the count.
    let has_happened = int(&count) != Some(0);
    let behind = if has_happened {
        wanted.len().saturating_add(1)
    } else {
        0
    };
    if items.clone().count() != behind {
        return Err(Refusal::Count);
    }
    // 5 and 6
    let number = |item: &Item<'_>| -> Result<u64, Refusal> {
        let number = int(item).ok_or(Refusal::Type)?;
        number.try_into().map_err(|_| Refusal::OutOfRange)
    };
    let count = number(&count)?;
    let seconds = items.next().map_or(Ok(0), |seconds| number(&seconds))?;
    Ok(Heard::Event {
        count,
        seconds,
        values: values_of(items, wanted)?,
    })
}

impl Descriptor<'_> {
    /// What the answer to a request says, or a report from something that is followed. The request is
    /// the one that was sent, or that began the follow.
    ///
    /// If this refuses the answer to a command, the command may have been carried out all the same.
    pub fn hear<'a>(
        &self,
        request: &Request<'_>,
        answer: &Message<'a>,
    ) -> Result<Heard<'a>, Refusal> {
        let found = self.capability(request.number());
        let capability = found.ok_or(Refusal::NoCapability)?;
        let code = match request.is_command() {
            true => Code::CHANGED,
            false => Code::CONTENT,
        };
        if let Some(refused) = check_outside(answer, &[], code)? {
            let echo = answer.option(option::ECHO).and_then(Proof::new);
            return Ok(match echo {
                Some(proof) if request.is_command() && refused.code == Code::UNAUTHORIZED => {
                    Heard::Again(proof)
                }
                _ => Heard::Refused(refused),
            });
        }
        let items = items_of(answer.payload())?;
        said_by(&capability, request, items)
    }
}

fn said_by<'a>(
    capability: &Capability,
    request: &Request<'_>,
    items: Option<Items<'a>>,
) -> Result<Heard<'a>, Refusal> {
    match (&capability.kind, request.is_command()) {
        (Kind::Event(event), _) => event_of(items, &event.values),
        (Kind::Property(property), false) => {
            Ok(Heard::Values(all_values_of(items, &property.values)?))
        }
        (Kind::Action(action), true) => Ok(Heard::Done(all_values_of(items, &action.results)?)),
        // Nothing comes back when a property is written.
        (Kind::Property(_), true) => Ok(Heard::Done(all_values_of(items, &Few::EMPTY)?)),
        // Nobody can have asked for that.
        (Kind::Action(_), false) => Err(Refusal::Method),
    }
}
