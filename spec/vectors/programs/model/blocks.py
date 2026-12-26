# SPDX-License-Identifier: MIT OR Apache-2.0
"""Large bodies in blocks: chapter 2, section 2.8."""

from typing import NamedTuple

from model.coap import integer
from model.refusals import Refused

HIGHEST_NUMBER = 0xFFFFF
LONGEST_MARK = 8


class Block(NamedTuple):
    """What the value of a Block option says."""

    number: int
    has_more: bool
    size: int


def read_block(value):
    if len(value) > 3:
        raise Refused("block-length")
    bits = int.from_bytes(value, "big")
    if bits & 7 == 7:
        raise Refused("block-size")
    return Block(bits >> 4, bool(bits & 8), 16 << (bits & 7))


def write_block(block):
    size = block.size.bit_length() - 5  # 16 is 0, and 1,024 is 6
    return integer(block.number << 4 | block.has_more << 3 | size)


def cut(total, largest, asked):
    """The part of a body of this size that is to be sent: its block, where it begins, its size.

    The largest block is that of the node that has the body, and the other one may have asked for
    a block. A body that fits goes without an option, unless somebody has asked for a block.
    """
    if asked is None:
        if total <= largest:
            return None, 0, total
        asked = Block(0, False, largest)
    size = min(asked.size, largest)
    begin = asked.number * asked.size
    number = begin // size
    if (begin >= total and begin > 0) or number > HIGHEST_NUMBER:
        raise Refused("no-such-block")
    end = min(total, begin + size)
    return Block(number, end < total, size), begin, end - begin


def after(sent, confirmed):
    """The block that comes after the one that was sent, when this is what the answer states."""
    if confirmed.number != sent.number:
        raise Refused("other-block")
    size = min(sent.size, confirmed.size)
    number = (sent.number + 1) * sent.size // size
    if number > HIGHEST_NUMBER:
        raise Refused("no-such-block")
    return Block(number, False, size)


class Body:
    """What a node has so far of a body that it receives."""

    def __init__(self, limit):
        self.limit = limit
        self.is_open = False
        self.next, self.mark = 0, None

    def put(self, block, mark, size):
        """Takes a payload of this size. Returns where it belongs and whether it was the last.

        The numbers are those of the checks in section 2.8. The first two are in read_block.
        """
        if mark is not None and len(mark) > LONGEST_MARK:
            mark = None
        if block is None:  # everything at once
            block = Block(0, False, size)
        elif size > block.size or (block.has_more and size < block.size):
            raise Refused("block-payload")  # 3
        begin = block.number * block.size
        goes_on = self.is_open and begin == self.next and mark == self.mark
        if block.number > 0 and not goes_on:
            raise Refused("incomplete")  # 4
        if begin + size > self.limit:
            raise Refused("too-large")  # 5
        self.next, self.mark, self.is_open = begin + size, mark, block.has_more
        return begin, not block.has_more
