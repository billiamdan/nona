# SPDX-License-Identifier: MIT OR Apache-2.0
"""Messages of CoAP and the datagrams around them: chapter 2, sections 1.2, 1.9 and 2.1."""

from typing import NamedTuple

from model.refusals import Unreadable

CONFIRMABLE, NOT_CONFIRMABLE, ACKNOWLEDGEMENT, RESET = range(4)

# Codes. The upper three bits are the class and the lower five the detail, so 0x45 is 2.05.
EMPTY = 0x00
GET, POST, PUT, DELETE, FETCH, PATCH, IPATCH = range(0x01, 0x08)
CHANGED, CONTENT = 0x44, 0x45
BAD_REQUEST, UNAUTHORIZED, FORBIDDEN, NOT_FOUND = 0x80, 0x81, 0x83, 0x84

# Options
URI_HOST, ETAG, OBSERVE, URI_PORT, OSCORE, URI_PATH = 3, 4, 6, 7, 9, 11
CONTENT_FORMAT, MAX_AGE, URI_QUERY = 12, 14, 15
PROXY_URI, PROXY_SCHEME, ECHO = 35, 39, 252

MARKER = 0xFF
MOST_IN_A_DATAGRAM = 1152


class Message(NamedTuple):
    """A message without its transport header."""

    code: int
    options: tuple = ()  # pairs of a number and a value, in the order of the numbers
    payload: bytes = b""

    def values(self, number):
        """The values of all options with this number."""
        return [value for other, value in self.options if other == number]

    def first(self, number):
        """The value of the first option with this number, or None. The others do not count."""
        return next(iter(self.values(number)), None)


class Datagram(NamedTuple):
    type: int
    id: int
    token: bytes
    message: Message


def is_request(code):
    return 0x01 <= code <= 0x1F


def is_answer(code):
    return code >> 5 in (2, 4, 5)


def is_critical(number):
    """Whether nobody may skip an option with this number (section 2.9)."""
    return number % 2 == 1


def integer(number):
    """An integer as the value of an option: in as few bytes as it needs, and 0 in none."""
    return number.to_bytes((number.bit_length() + 7) // 8, "big")


# Writing


def write_options(options):
    """Every option states how much larger its number is than the one before, and its size."""
    encoded, last = bytearray(), 0
    for number, value in options:
        assert number >= last, "the options are in order"
        halves, extended = [], b""
        for amount in (number - last, len(value)):
            half, more = _split(amount)
            halves.append(half)
            extended += more
        encoded += bytes([halves[0] << 4 | halves[1]]) + extended + value
        last = number
    return bytes(encoded)


def _split(amount):
    """What stands for this amount in half a byte, and in the bytes that extend it."""
    if amount < 13:
        return amount, b""
    if amount < 269:
        return 13, bytes([amount - 13])
    return 14, (amount - 269).to_bytes(2, "big")


def write_message(message):
    payload = bytes([MARKER]) + message.payload if message.payload else b""
    return bytes([message.code]) + write_options(message.options) + payload


def write_datagram(datagram):
    kind, number, token, message = datagram
    first = 0x40 | kind << 4 | len(token)
    encoded = write_message(message)
    return bytes([first, encoded[0]]) + number.to_bytes(2, "big") + token + encoded[1:]


# Reading


def read_message(data):
    """A code, and behind it the options and the payload (section 1.9)."""
    if not data:
        raise Unreadable("truncated")
    options, number, at = [], 0, 1
    while at < len(data) and data[at] != MARKER:
        halves = data[at] >> 4, data[at] & 15
        if 15 in halves:
            raise Unreadable("reserved")
        difference, at = _read_amount(data, halves[0], at + 1)
        number += difference
        if number > 0xFFFF:
            raise Unreadable("number")
        size, at = _read_amount(data, halves[1], at)
        if at + size > len(data):
            raise Unreadable("truncated")
        options.append((number, data[at : at + size]))
        at += size
    if at + 1 == len(data):
        raise Unreadable("empty-payload")
    return Message(data[0], tuple(options), data[at + 1 :])


def _read_amount(data, half, at):
    """The amount that half a byte stands for, with the bytes that extend it, and what is next."""
    size = {13: 1, 14: 2}.get(half, 0)
    if at + size > len(data):
        raise Unreadable("truncated")
    least = {13: 13, 14: 269}.get(half, half)
    return least + int.from_bytes(data[at : at + size], "big"), at + size


def read_datagram(data):
    """The numbers are those of the rules in section 2.1."""
    if len(data) > MOST_IN_A_DATAGRAM:
        raise Unreadable("too-long")  # 1
    if len(data) < 4:
        raise Unreadable("truncated")  # 2
    if data[0] >> 6 != 1:
        raise Unreadable("version")  # 3
    kind, token_size, code = data[0] >> 4 & 3, data[0] & 15, data[1]
    if token_size > 8:
        raise Unreadable("token-size")  # 4
    end = 4 + token_size
    if end > len(data):
        raise Unreadable("truncated")  # 5
    if not _go_together(kind, code):
        raise Unreadable("type")  # 6
    if code == EMPTY and len(data) > 4:
        raise Unreadable("not-empty")  # 7
    message = read_message(bytes([code]) + data[end:])  # 8
    return Datagram(kind, int.from_bytes(data[2:4], "big"), data[4:end], message)


def _go_together(kind, code):
    if code == EMPTY:
        return kind != NOT_CONFIRMABLE
    if is_request(code):
        return kind in (CONFIRMABLE, NOT_CONFIRMABLE)
    return is_answer(code) and kind != RESET
