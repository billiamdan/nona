# SPDX-License-Identifier: MIT OR Apache-2.0
"""The strict form of CBOR: chapter 0, section 1.

A value is an int, bytes, a str, a list, a dict, True, False or None.
"""

from model.refusals import Refused

UNSIGNED, NEGATIVE, BYTES, TEXT, ARRAY, MAP = range(6)  # the upper three bits of a first byte
OTHERS = {0xF4: False, 0xF5: True, 0xF6: None}
FIRST_BYTES = {major << 5 | low for major in range(6) for low in range(28)} | set(OTHERS)
SIZES = {24: 1, 25: 2, 26: 4, 27: 8}  # the lower five bits, and how many bytes extend the first
DEEPEST = 16


def write(value):
    """The only encoding that a value has (section 1.2)."""
    data = encoded(value)
    read_item(data)  # nobody hands out what a reader would refuse
    return data


def encoded(value):
    """The same without that check. The cases also make what is wrong on purpose. For that they have
    values with a method of their own (cases/forged.py)."""
    if hasattr(value, "encoded"):
        return value.encoded()
    if value is None or isinstance(value, bool):
        return bytes(first for first, other in OTHERS.items() if other is value)
    if isinstance(value, int):
        return head(UNSIGNED, value) if value >= 0 else head(NEGATIVE, -1 - value)
    if isinstance(value, bytes):
        return head(BYTES, len(value)) + value
    if isinstance(value, str):
        return head(TEXT, len(value.encode())) + value.encode()
    if isinstance(value, list):
        return head(ARRAY, len(value)) + b"".join(map(encoded, value))
    if isinstance(value, dict):
        entries = sorted((encoded(key), encoded(entry)) for key, entry in value.items())
        return head(MAP, len(value)) + b"".join(key + entry for key, entry in entries)
    raise TypeError(value)


def head(major, number):
    """The first byte of an item and the bytes that extend it, in the shortest form."""
    if number < 24:
        return bytes([major << 5 | number])
    low, size = next((low, size) for low, size in SIZES.items() if number < 1 << 8 * size)
    return bytes([major << 5 | low]) + number.to_bytes(size, "big")


def read_item(data):
    """The value of exactly one item."""
    value, end = _read(data, 0, 1, False)
    if end < len(data):
        raise Refused("trailing")
    return value


def read_sequence(data):
    """The values of any number of items in a row (section 1.4)."""
    values, at = [], 0
    while at < len(data):
        value, at = _read(data, at, 1, False)
        values.append(value)
    return values


def _read(data, at, level, is_key):
    """Reads the item that begins here. Returns its value and where it ends.

    The numbers are those of the checks in section 1.3.
    """
    if at == len(data):
        raise Refused("truncated")  # 1
    first = data[at]
    major, low, at = first >> 5, first & 31, at + 1
    if first not in FIRST_BYTES:
        raise Refused("not-allowed")  # 2
    if is_key and major not in (UNSIGNED, NEGATIVE, TEXT):
        raise Refused("key-type")  # 3
    if major in (ARRAY, MAP) and level > DEEPEST:
        raise Refused("too-deep")  # 4
    if first in OTHERS:
        return OTHERS[first], at
    number = low
    if low in SIZES:
        size = SIZES[low]
        if at + size > len(data):
            raise Refused("truncated")  # 5
        number, at = int.from_bytes(data[at : at + size], "big"), at + size
        if number < (24 if size == 1 else 1 << 4 * size):
            raise Refused("not-shortest")  # 6
    if major in (UNSIGNED, NEGATIVE):
        value = number if major == UNSIGNED else -1 - number
        if not -(2**63) <= value < 2**63:
            raise Refused("range")  # 7
        return value, at
    if number * (2 if major == MAP else 1) > len(data) - at:
        raise Refused("truncated")  # 8
    if major == BYTES:
        return data[at : at + number], at + number
    if major == TEXT:
        try:
            return data[at : at + number].decode("utf-8"), at + number
        except UnicodeDecodeError:
            raise Refused("text") from None  # 9
    if major == ARRAY:
        values = []
        for _ in range(number):
            value, at = _read(data, at, level + 1, False)
            values.append(value)
        return values, at
    entries, last_key = {}, b""
    for _ in range(number):
        begin = at
        key, at = _read(data, at, level + 1, True)
        if data[begin:at] <= last_key:
            raise Refused("key-order")  # 10
        last_key = data[begin:at]
        entries[key], at = _read(data, at, level + 1, False)
    return entries, at
