// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bodies that are too large for one message (RFC 7959, and
//! `spec/02-session.md`, section 2.8).
//!
//! Whoever sends a body calls [`Part::cut`] for every block. Whoever receives one
//! has a [`Body`], which says where each block belongs. The bytes themselves stay
//! with the caller.

#[cfg(kani)]
mod proofs;

use core::fmt;

use crate::{Code, Token};

/// The highest number of a block. It has 20 bits.
const MAX_NUMBER: u32 = 0xf_ffff;

/// The size of a full block: 16, 32, 64, 128, 256, 512 or 1,024 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlockSize {
    exponent: u8,
}

impl BlockSize {
    /// 1,024 bytes.
    pub const LARGEST: BlockSize = BlockSize { exponent: 6 };

    /// `None` if there is no such size.
    pub fn new(bytes: usize) -> Option<Self> {
        (0..=Self::LARGEST.exponent)
            .map(|exponent| BlockSize { exponent })
            .find(|size| size.bytes() == bytes)
    }

    /// How many bytes these are.
    pub fn bytes(self) -> usize {
        16 << (self.exponent & 7)
    }
}

/// What a Block1 or a Block2 option says: which block it is, whether more follow,
/// and the size of a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Block {
    number: u32,
    more: bool,
    size: BlockSize,
}

impl Block {
    /// The first block of a body, to ask for it in blocks of this size.
    pub const fn first(size: BlockSize) -> Self {
        Block {
            number: 0,
            more: false,
            size,
        }
    }

    /// Reads the value of the option.
    pub fn read(value: &[u8]) -> Result<Self, BadBlock> {
        let value = match *value {
            [] => 0,
            [low] => u32::from(low),
            [middle, low] => u32::from_be_bytes([0, 0, middle, low]),
            [high, middle, low] => u32::from_be_bytes([0, high, middle, low]),
            _ => return Err(BadBlock::Length),
        };
        let [.., low] = value.to_be_bytes();
        let size = BlockSize { exponent: low & 7 };
        if size > BlockSize::LARGEST {
            return Err(BadBlock::Size);
        }
        Ok(Block {
            number: value >> 4,
            more: low & 8 != 0,
            size,
        })
    }

    /// The value of the option.
    pub fn value(self) -> BlockValue {
        let low = u32::from(self.size.exponent | u8::from(self.more) << 3);
        BlockValue((self.number << 4 | low).to_be_bytes())
    }

    /// Which block it is, counted from 0.
    pub fn number(self) -> u32 {
        self.number
    }

    /// Whether more blocks follow. In a request for a block this means nothing.
    pub fn more(self) -> bool {
        self.more
    }

    /// The size of a block.
    pub fn size(self) -> BlockSize {
        self.size
    }

    /// Where the block begins in the body. This is less than 2^30.
    pub fn begin(self) -> usize {
        usize::try_from(self.number)
            .unwrap_or(usize::MAX)
            .saturating_mul(self.size.bytes())
    }

    /// The block with this size that begins at the same place, or at the next
    /// smaller one if there is none.
    fn at(begin: usize, size: BlockSize) -> Result<Self, BadBlock> {
        let number = begin >> (size.exponent & 7).saturating_add(4);
        match u32::try_from(number) {
            Ok(number) if number <= MAX_NUMBER => Ok(Block {
                number,
                more: false,
                size,
            }),
            _ => Err(BadBlock::NoSuchBlock),
        }
    }

    /// The block that comes after this one, when the other node has `confirmed` it.
    /// The other node may want smaller blocks from now on.
    pub fn after(self, confirmed: Block) -> Result<Block, BadBlock> {
        if confirmed.number != self.number {
            return Err(BadBlock::OtherBlock);
        }
        let begin = self.begin().saturating_add(self.size.bytes());
        Block::at(begin, self.size.min(confirmed.size))
    }
}

/// The value of a Block option as it is written: an integer without leading zeros.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockValue([u8; 4]);

impl BlockValue {
    /// Its bytes.
    pub fn as_slice(&self) -> &[u8] {
        let zeros = self.0.iter().take_while(|&&byte| byte == 0).count();
        self.0.get(zeros..).unwrap_or(&[])
    }
}

/// A part of a body, to be sent in one message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Part {
    /// For the option. `None` if the body fits into one message, and nobody has
    /// asked for a block.
    pub block: Option<Block>,
    /// Where it begins in the body.
    pub begin: usize,
    /// How many bytes it has.
    pub size: usize,
}

impl Part {
    /// Cuts a part from a body of `total` bytes. `largest` is the size that the
    /// node itself wants for its blocks. `asked` comes from the option in the
    /// request, or from [`Block::after`].
    pub fn cut(total: usize, largest: BlockSize, asked: Option<Block>) -> Result<Self, BadBlock> {
        let block = match asked {
            None if total <= largest.bytes() => {
                return Ok(Part {
                    block: None,
                    begin: 0,
                    size: total,
                });
            }
            None => Block::first(largest),
            Some(asked) => Block::at(asked.begin(), asked.size.min(largest))?,
        };
        let begin = block.begin();
        let left = total.saturating_sub(begin);
        if left == 0 && begin > 0 {
            return Err(BadBlock::NoSuchBlock);
        }
        let size = left.min(block.size.bytes());
        Ok(Part {
            block: Some(Block {
                more: size < left,
                ..block
            }),
            begin,
            size,
        })
    }
}

/// A body that arrives in blocks. Only blocks from the same node and for the same
/// resource belong into one.
#[derive(Debug, Clone)]
pub struct Body {
    limit: usize,
    /// Where the next block has to begin. `None` if only the first one can come.
    next: Option<usize>,
    mark: Option<Token>,
}

impl Body {
    /// Begins with nothing. The body may have up to `limit` bytes.
    pub fn new(limit: usize) -> Self {
        Body {
            limit,
            next: None,
            mark: None,
        }
    }

    /// Says where the payload of a block belongs, and whether the body is complete
    /// with it.
    ///
    /// `block` is what the option says, and `None` if there is none. `size` is the
    /// size of the payload. `mark` is the value of the option by which the blocks of
    /// one body are recognised: ETag in an answer, Request-Tag in a request. One of
    /// more than eight bytes does not count.
    ///
    /// The first block always begins a new body. A block that is refused changes
    /// nothing.
    pub fn put(
        &mut self,
        block: Option<Block>,
        mark: Option<&[u8]>,
        size: usize,
    ) -> Result<(usize, bool), BadBlock> {
        let is_full = |block: Block| match block.more {
            true => size == block.size.bytes(),
            false => size <= block.size.bytes(),
        };
        if !block.is_none_or(is_full) {
            return Err(BadBlock::Payload);
        }
        let begin = block.map_or(0, Block::begin);
        let mark = mark.and_then(Token::new);
        if begin > 0 && (self.next != Some(begin) || self.mark != mark) {
            return Err(BadBlock::Incomplete);
        }
        let end = begin.checked_add(size).filter(|&end| end <= self.limit);
        let end = end.ok_or(BadBlock::TooLarge)?;
        let is_complete = !block.is_some_and(Block::more);
        self.next = (!is_complete).then_some(end);
        self.mark = mark;
        Ok((begin, is_complete))
    }
}

/// What is wrong with a block. The names are those of `spec/02-session.md`,
/// section 2.8.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BadBlock {
    /// The value of the option has more than three bytes.
    Length,
    /// It states the size 7, which does not exist.
    Size,
    /// The payload does not have the size that the option states.
    Payload,
    /// A block before it is missing, or it belongs to another body.
    Incomplete,
    /// The body becomes larger than it may be.
    TooLarge,
    /// The body ends before it, or its number has more than 20 bits.
    NoSuchBlock,
    /// The answer is about another block than the one that was sent.
    OtherBlock,
}

impl BadBlock {
    /// The name in the specification.
    pub const fn name(self) -> &'static str {
        match self {
            BadBlock::Length => "block-length",
            BadBlock::Size => "block-size",
            BadBlock::Payload => "block-payload",
            BadBlock::Incomplete => "incomplete",
            BadBlock::TooLarge => "too-large",
            BadBlock::NoSuchBlock => "no-such-block",
            BadBlock::OtherBlock => "other-block",
        }
    }

    /// The code of the answer to a request with such a block.
    pub const fn answer(self) -> Code {
        match self {
            BadBlock::Length => Code::BAD_OPTION,
            BadBlock::Incomplete => Code::INCOMPLETE,
            BadBlock::TooLarge => Code::TOO_LARGE,
            BadBlock::Size | BadBlock::Payload | BadBlock::NoSuchBlock | BadBlock::OtherBlock => {
                Code::BAD_REQUEST
            }
        }
    }
}

impl fmt::Display for BadBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a wrong block: {}", self.name())
    }
}

impl core::error::Error for BadBlock {}
