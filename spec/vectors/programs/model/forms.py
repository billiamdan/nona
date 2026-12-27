# SPDX-License-Identifier: MIT OR Apache-2.0
"""How the models of the chapters look at what an item of CBOR holds, and refuse it."""

from model import cbor
from model.refusals import Refused


def need(condition, name):
    if not condition:
        raise Refused(name)


def read_item(data, name):
    """An item in the strict form of chapter 0. For whatever is none, this is the refusal."""
    try:
        return cbor.read_item(data)
    except Refused:
        raise Refused(name) from None


def is_int(value, low, high):
    return type(value) is int and low <= value <= high  # True is none


def is_bytes(value, size=None):
    return type(value) is bytes and size in (None, len(value))


def is_map(value, *keys):
    """Whether it is a map with exactly these keys, here in the order of the strict form."""
    return type(value) is dict and list(value) == list(keys)
