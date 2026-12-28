// SPDX-License-Identifier: MIT OR Apache-2.0

//! How a Head reads the descriptor of a node (`spec/03-node-interface.md`, section 2.4).

use core::fmt;

use nona_coap::{BadBlock, Block, Body, Code, Message, Writer, option};

use crate::hear::check_outside;
use crate::{Descriptor, NodeRefuses, Refusal};

/// The path of the descriptor. It is the same in every version of the protocol.
const PATH: &[u8] = b"d";

/// Asks for a descriptor, one block after the other, until all of it is there.
///
/// The space for it can be borrowed, as here. A program that does something else between two
/// answers keeps this somewhere, and gives it a `Vec` that belongs to it.
///
/// ```
/// use nona_capability::{Descriptor, Fetch, Fetched};
/// use nona_coap::{Code, Writer};
///
/// let mut space = [0; Descriptor::MAX_SIZE];
/// let mut fetch = Fetch::new(&mut space);
/// let mut message = [0; 32];
/// assert_eq!(fetch.ask(&mut message)?.encoded(), b"\x01\xb1d");
///
/// // The answer of the node arrives. A real descriptor is longer.
/// let mut buffer = [0; 32];
/// let mut answer = Writer::new(&mut buffer, Code::CONTENT);
/// answer.payload(b"\xa1\x00\x01");
/// match fetch.hear(&answer.finish()?)? {
///     Fetched::Part => { /* ask for the next one */ }
///     Fetched::Refused(_) => { /* the node does not give it */ }
///     Fetched::All => {
///         // This node speaks another version of the protocol.
///         let refusal = Descriptor::read(fetch.encoded()).unwrap_err();
///         assert_eq!(refusal.name(), "version");
///     }
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct Fetch<B> {
    buffer: B,
    body: Body,
    /// The block to ask for. `None` at the beginning.
    next: Option<Block>,
    /// How much of the buffer is there.
    size: usize,
}

/// How far that has come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fetched {
    /// There is more to ask for.
    Part,
    /// All of it is there.
    All,
    /// The node does not give it.
    Refused(NodeRefuses),
}

impl<B: AsRef<[u8]> + AsMut<[u8]>> Fetch<B> {
    /// Begins. The space should have [`Descriptor::MAX_SIZE`] bytes.
    pub fn new(buffer: B) -> Self {
        let limit = buffer.as_ref().len().min(Descriptor::MAX_SIZE);
        Fetch {
            buffer,
            body: Body::new(limit),
            next: None,
            size: 0,
        }
    }

    /// Writes the next request.
    pub fn ask<'m>(&self, buffer: &'m mut [u8]) -> Result<Message<'m>, Refusal> {
        let mut writer = Writer::new(buffer, Code::GET);
        writer.option(option::URI_PATH, PATH);
        if let Some(block) = self.next {
            writer.option(option::BLOCK2, block.value().as_slice());
        }
        Ok(writer.finish()?)
    }

    /// Takes the answer to that. What it refuses changes nothing. But then the descriptor cannot be
    /// read to the end, also if it has changed on the way, which is [`BadBlock::Incomplete`]. **The
    /// beginning is over,** and the next one starts with a new [`Fetch`] (sections 1.3 and 2.4).
    pub fn hear(&mut self, answer: &Message<'_>) -> Result<Fetched, Refusal> {
        if let Some(refused) = check_outside(answer, &[option::BLOCK2], Code::CONTENT)? {
            return Ok(Fetched::Refused(refused));
        }
        let block = answer.option(option::BLOCK2).map(Block::read).transpose()?;
        let place = |block: Option<Block>| block.map_or(0, Block::begin);
        if place(block) != place(self.next) {
            return Err(BadBlock::OtherBlock.into());
        }
        let payload = answer.payload();
        let mark = answer.option(option::ETAG);
        let (begin, is_complete) = self.body.put(block, mark, payload.len())?;
        // There is room, because the limit of the body is the size of the buffer at most.
        for (to, from) in self.buffer.as_mut().iter_mut().skip(begin).zip(payload) {
            *to = *from;
        }
        self.size = begin.saturating_add(payload.len());
        match block {
            Some(block) if !is_complete => {
                self.next = Some(block.after(block)?);
                Ok(Fetched::Part)
            }
            _ => Ok(Fetched::All),
        }
    }

    /// What there is so far. After [`Fetched::All`] that is the descriptor, for
    /// [`Descriptor::read`].
    pub fn encoded(&self) -> &[u8] {
        self.buffer.as_ref().get(..self.size).unwrap_or_default()
    }
}

/// Shows no more than the size: nobody has checked yet what the node has sent.
impl<B> fmt::Debug for Fetch<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fetch({} bytes so far)", self.size)
    }
}
