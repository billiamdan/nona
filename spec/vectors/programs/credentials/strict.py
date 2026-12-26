# SPDX-License-Identifier: MIT OR Apache-2.0
"""The strict form of CBOR, from the text of spec/00-conventions.md: a writer and a reader."""


class Raw(bytes):
    """Bytes that the writer copies as they are, to make something that it would never write."""


class Pairs(list):
    """A map with its entries in this order, right or wrong, and with keys that may come twice."""


def head(major, number):
    if number < 24:
        return bytes([major << 5 | number])
    for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if number < 1 << 8 * size:
            return bytes([major << 5 | info]) + number.to_bytes(size, "big")
    raise ValueError(number)


def write(value):
    if isinstance(value, Raw):
        return bytes(value)
    if value is None or isinstance(value, bool):
        return {False: b"\xf4", True: b"\xf5", None: b"\xf6"}[value]
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        return head(3, len(value.encode())) + value.encode()
    if isinstance(value, Pairs):
        return head(5, len(value)) + b"".join(write(k) + write(v) for k, v in value)
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(map(write, value))
    if isinstance(value, dict):
        entries = sorted((write(k), write(v)) for k, v in value.items())
        return head(5, len(value)) + b"".join(k + v for k, v in entries)
    raise TypeError(value)


class NotStrict(Exception):
    pass


class Item:
    """An item that has been read: its value, and its bytes as they arrived."""

    def __init__(self, value, encoded):
        self.value, self.encoded = value, encoded


def _item(data, at, level):
    start = at
    if at >= len(data):
        raise NotStrict
    major, info = data[at] >> 5, data[at] & 31
    at += 1
    if major == 7:
        if info not in (20, 21, 22):
            raise NotStrict
        return Item({20: False, 21: True, 22: None}[info], data[start:at]), at
    if major == 6 or info > 27:
        raise NotStrict
    number = info
    if info > 23:
        size = 1 << info - 24
        if at + size > len(data):
            raise NotStrict
        number = int.from_bytes(data[at : at + size], "big")
        at += size
        if head(major, number) != data[start:at]:
            raise NotStrict  # there is a shorter form
    if major < 2:
        if number >= 1 << 63:
            raise NotStrict
        return Item(number if major == 0 else -1 - number, data[start:at]), at
    if major < 4:
        if at + number > len(data):
            raise NotStrict
        content = data[at : at + number]
        at += number
        if major == 3:
            try:
                content = content.decode()
            except UnicodeDecodeError:
                raise NotStrict from None
        return Item(content, data[start:at]), at
    if level > 16:
        raise NotStrict
    if major == 4:
        items = []
        for _ in range(number):
            item, at = _item(data, at, level + 1)
            items.append(item)
        return Item(items, data[start:at]), at
    entries, last = {}, b""
    for _ in range(number):
        key, at = _item(data, at, level + 1)
        if type(key.value) not in (int, str) or key.encoded <= last:
            raise NotStrict
        last = key.encoded
        entries[key.value], at = _item(data, at, level + 1)
    return Item(entries, data[start:at]), at


def read(data):
    """One item, with items in the place of what an array or a map holds."""
    item, at = _item(data, 0, 1)
    if at != len(data):
        raise NotStrict
    return item
