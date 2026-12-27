# SPDX-License-Identifier: MIT OR Apache-2.0
"""Descriptors, and what a value may be: chapter 4.

What stands in a descriptor is a value of model/cbor.py here. The forms are those of the file
04-descriptor.cddl, and the numbers behind a refusal those of the checks in section 4.
"""

import base64
from typing import NamedTuple, Optional

from model import cbor
from model.forms import is_bytes, is_int, is_map, need, read_item
from model.hkdf import digest
from model.refusals import Refused

VERSION = 0
MOST_BYTES = 4096
MOST_VALUES = 4
PROPERTY, ACTION, EVENT = 1, 2, 3
READ, WRITE, FOLLOW = 1, 2, 4
TRUTH, INTEGER, CHOICE, TEXT, BYTES = 1, 2, 3, 4, 5
LARGEST_32, HIGHEST_64 = 2**32 - 1, 2**63 - 1

# The registry of section 3.1: the kind of a semantic type, its values or arguments, and its
# results. An integer is stated with its unit.
CEL, PER_CENT_OF_BATTERY, PER_CENT, METRES_PER_SECOND_SQUARED, DEGREES_PER_SECOND = 1, 2, 3, 4, 5
CODE = [(CHOICE,), (INTEGER, 0), (INTEGER, 0)]
SWITCH, TOGGLE = 2, 3
REGISTRY = {
    1: (PROPERTY, [(INTEGER, CEL)], []),
    2: (PROPERTY, [(TRUTH,)], []),
    3: (ACTION, [], [(TRUTH,)]),
    4: (EVENT, [(CHOICE,)], []),
    5: (PROPERTY, [(TEXT,)], []),
    6: (PROPERTY, [(INTEGER, PER_CENT)], []),
    7: (PROPERTY, 3 * [(INTEGER, METRES_PER_SECOND_SQUARED)], []),
    8: (PROPERTY, 3 * [(INTEGER, DEGREES_PER_SECOND)], []),
    9: (ACTION, CODE, []),
    10: (EVENT, CODE, []),
    11: (PROPERTY, [(INTEGER, PER_CENT_OF_BATTERY)], []),
    12: (PROPERTY, [(TRUTH,)], []),
}


# The rules of section 4 that no CDDL can say. check_cddl.py does without them.


def is_in_order(lowest, highest):
    return lowest <= highest


def is_short_enough(pause, holds):
    return pause <= 1000 * holds


def has_right_step(step, values):
    return len(step) == (1 if INTEGER in types(values) else 0)


def can_be_shown(about, capabilities):
    shown = capabilities.get(about)
    return shown is not None and shown.kind == PROPERTY and shown.can(READ)


class Facts(NamedTuple):
    board: int
    firmware: bytes
    links: int
    sleep: int


class Capability(NamedTuple):
    kind: int
    type: int  # the semantic one
    access: int = 0
    values: tuple = ()  # each is a description of data as it stands there. For an action: arguments
    results: tuple = ()
    tier: int = 0  # of a command. 0 if there is none
    report: Optional[list] = None
    is_repeatable: Optional[bool] = None
    about: Optional[int] = None

    @property
    def kind_name(self):
        return {PROPERTY: "property", ACTION: "action", EVENT: "event"}[self.kind]

    def can(self, access):
        return bool(self.access & access)


class Descriptor(NamedTuple):
    data: bytes
    facts: Facts
    capabilities: dict  # by number

    @property
    def hash(self):
        return digest(self.data)

    @property
    def short_hash(self):
        """Section 5: the first three bytes in base64url."""
        return base64.urlsafe_b64encode(self.hash[:3]).decode()


def read(data):
    need(len(data) <= MOST_BYTES, "too-long")  # 1
    record = read_item(data, "malformed")  # 2
    need(type(record) is dict and type(record.get(0)) is int, "malformed")
    need(record[0] == VERSION, "version")  # 3
    need(is_map(record, 0, 1, 2), "bad-content")  # 4
    facts, entries = read_facts(record[1]), record[2]
    need(type(entries) is dict and all(is_int(key, 1, 255) for key in entries), "bad-content")
    capabilities = {number: read_capability(entry) for number, entry in entries.items()}
    for capability in capabilities.values():
        if capability.about is not None:
            need(can_be_shown(capability.about, capabilities), "bad-content")
    for capability in capabilities.values():  # 5
        need(keeps_to_the_registry(capability, capabilities), "registry")
    return Descriptor(data, facts, capabilities)


def read_facts(facts):
    """Section 1.2."""
    need(is_map(facts, 1, 2, 3, 4), "bad-content")
    need(is_int(facts[1], 1, LARGEST_32) and is_bytes(facts[2], 32), "bad-content")
    need(is_int(facts[3], 1, LARGEST_32) and is_int(facts[4], 0, LARGEST_32), "bad-content")
    return Facts(*facts.values())


def read_capability(entry):
    """Section 2.1. The entries are exactly those of the kind."""
    need(type(entry) is dict and is_int(entry.get(1), PROPERTY, EVENT), "bad-content")
    need(is_int(entry.get(2), 1, LARGEST_32), "bad-content")
    kind, semantic_type = entry[1], entry[2]
    if kind == PROPERTY:
        access = entry.get(3)
        need(type(access) is int and access in (1, 2, 3, 5, 7), "bad-content")
        can_write, can_follow = access & WRITE, access & FOLLOW
        need(
            is_map(entry, 1, 2, 3, 4, *([5] if can_write else []), *([6] if can_follow else [])),
            "bad-content",
        )
        values = read_list(entry[4], least=1)
        tier = read_tier(entry[5]) if can_write else 0
        report = read_report(entry[6], values, may_have_step=True) if can_follow else None
        return Capability(kind, semantic_type, access, values, tier=tier, report=report)
    if kind == EVENT:
        need(is_map(entry, 1, 2, 4, 6), "bad-content")
        values = read_list(entry[4])
        report = read_report(entry[6], values, may_have_step=False)
        return Capability(kind, semantic_type, READ | FOLLOW, values, report=report)
    need(is_map(entry, 1, 2, 5, 7, 8, 9) or is_map(entry, 1, 2, 5, 7, 8, 9, 10), "bad-content")
    need(type(entry[9]) is bool, "bad-content")
    about = entry.get(10)
    need(10 not in entry or is_int(about, 1, 255), "bad-content")
    return Capability(
        kind,
        semantic_type,
        values=read_list(entry[7]),
        results=read_list(entry[8]),
        tier=read_tier(entry[5]),
        is_repeatable=entry[9],
        about=about,
    )


def read_tier(value):
    need(is_int(value, 1, 3), "bad-content")
    return value


def read_list(value, least=0):
    need(type(value) is list and least <= len(value) <= MOST_VALUES, "bad-content")
    need(all(map(is_data, value)), "bad-content")
    return tuple(value)


def is_data(value):
    """Section 2.2."""
    if type(value) is not list or not value or type(value[0]) is not int:
        return False
    kind, *rest = value
    if kind == TRUTH:
        return rest == []
    if kind == INTEGER:
        if len(rest) != 4:
            return False
        unit, decimals, lowest, highest = rest
        is_right = is_int(unit, 0, LARGEST_32) and is_int(decimals, 0, 9)
        are_integers = type(lowest) is int and type(highest) is int
        return is_right and are_integers and is_in_order(lowest, highest)
    if kind == CHOICE:
        return len(rest) == 1 and is_int(rest[0], 1, LARGEST_32)
    return kind in (TEXT, BYTES) and len(rest) == 1 and is_int(rest[0], 1, 255)


def types(values):
    return [data[0] for data in values]


def read_report(value, values, may_have_step):
    """Section 2.3, and what section 2.2 says about values that can be followed."""
    need(not {TEXT, BYTES}.intersection(types(values)), "bad-content")
    need(type(value) is list and 2 <= len(value) <= (3 if may_have_step else 2), "bad-content")
    pause, holds, *step = value
    need(is_int(pause, 100, 3_600_000) and is_int(holds, 10, 3600), "bad-content")
    need(is_short_enough(pause, holds), "bad-content")
    need(not may_have_step or has_right_step(step, values), "bad-content")
    need(all(is_int(one, 1, HIGHEST_64) for one in step), "bad-content")
    return value


def keeps_to_the_registry(capability, capabilities):
    if capability.type not in REGISTRY:
        return True
    if capability.type == TOGGLE:
        need(capability.about is not None, "registry")
        need(capabilities[capability.about].type == SWITCH, "registry")
    kind, values, results = REGISTRY[capability.type]
    return (
        capability.kind == kind
        and [what_it_is(data) for data in capability.values] == values
        and [what_it_is(data) for data in capability.results] == results
    )


def what_it_is(data):
    """The type, and for an integer also its unit."""
    return tuple(data[:2]) if data[0] == INTEGER else (data[0],)


# Values, chapter 3, sections 2.2 and 5


def check_values(values, wanted, may_be_nothing=False):
    """Checks 8 to 10 for a list of values and the data that it should be."""
    need(len(values) == len(wanted), "count")
    for value, data in zip(values, wanted):
        if not (may_be_nothing and value is None):
            check_value(value, data)


def check_value(value, data):
    kind, *rest = data
    right_type = {TRUTH: bool, INTEGER: int, CHOICE: int, TEXT: str, BYTES: bytes}[kind]
    need(type(value) is right_type, "type")
    if kind == INTEGER:
        need(rest[2] <= value <= rest[3], "out-of-range")
    if kind == CHOICE:
        need(0 <= value < 32 and rest[0] >> value & 1, "out-of-range")
    if kind in (TEXT, BYTES):
        size = len(value.encode() if kind == TEXT else value)
        need(size <= rest[0], "out-of-range")


def is_allowed(value, data):
    try:
        check_value(value, data)
    except Refused:
        return False
    return True
