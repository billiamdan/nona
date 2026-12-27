# SPDX-License-Identifier: MIT OR Apache-2.0
"""What the nodes in the cases of chapters 3 and 4 have, piece by piece.

The numbers are those of 04-descriptor.cddl. Everything here is an entry of a descriptor as it
stands there, so a case can change any part of it and make what no node may show.
"""

import hashlib

from model import cbor

# Descriptions of data

TRUTH = [1]


def integer(lowest, highest, unit=0, decimals=0):
    return [2, unit, decimals, lowest, highest]


def choice(*numbers):
    return [3, sum(1 << number for number in numbers)]


def text(longest):
    return [4, longest]


def octets(longest):
    return [5, longest]


# Capabilities. The names of the entries are those of chapter 4, section 2.1.

ENTRIES = {
    "kind": 1, "what": 2, "access": 3, "values": 4, "tier": 5, "report": 6, "arguments": 7,
    "results": 8, "repeatable": 9, "about": 10,
}  # fmt: skip


def entries(**named):
    return {ENTRIES[name]: value for name, value in named.items() if value is not None}


def shown(what, *values, access=5, tier=None, report=(1000, 60)):
    """A property."""
    can_follow = access & 4
    return entries(
        kind=1,
        what=what,
        access=access,
        values=list(values),
        tier=tier,
        report=list(report) if can_follow else None,
    )


def done(what, *arguments, results=(), tier=1, repeatable=False, about=None):
    """An action."""
    return entries(
        kind=2,
        what=what,
        tier=tier,
        arguments=list(arguments),
        results=list(results),
        repeatable=repeatable,
        about=about,
    )


def happens(what, *values, report=(100, 60)):
    """An event."""
    return entries(kind=3, what=what, values=list(values), report=list(report))


def changed(record, **others):
    """With other values under these names, or without an entry if the value is Ellipsis."""
    record = record | {ENTRIES[name]: value for name, value in others.items()}
    return {label: value for label, value in record.items() if value is not ...}


# Why a node refuses something: the table of chapter 0, section 2.2, stated by hand

REASONS = {
    "bad-option": (1, "4.02"), "no-resource": (2, "4.04"), "other-descriptor": (3, "4.04"),
    "no-capability": (4, "4.04"), "method": (5, "4.05"), "malformed": (6, "4.00"),
    "count": (7, "4.00"), "type": (8, "4.00"), "out-of-range": (9, "4.00"), "stale": (10, "4.01"),
    "unavailable": (11, "5.03"), "failed": (12, "5.00"), "block-length": (13, "4.02"),
    "block-size": (14, "4.00"), "block-payload": (15, "4.00"), "incomplete": (16, "4.08"),
    "too-large": (17, "4.13"), "no-such-block": (18, "4.00"),
}  # fmt: skip


# Whole descriptors

FIRMWARE = hashlib.sha256(b"a firmware that never was").digest()
FACTS = {1: 1, 2: FIRMWARE, 3: 1, 4: 0}


def descriptor(capabilities, facts=None, version=0):
    return cbor.encoded({0: version, 1: facts or FACTS, 2: capabilities})


TEMPERATURE = shown(1, integer(-400, 1250, unit=1, decimals=1), report=(1000, 60, 2))
SWITCH = shown(2, TRUTH, access=7, tier=1, report=(100, 60))
TOGGLE = done(3, results=[TRUTH], about=2)

# The simulated node of Phase 0: chapter 4, section 2.4.
SIMULATED = {1: TEMPERATURE, 2: SWITCH, 3: TOGGLE}

# What the M5StickS3 can be made to say in Phase 1.
CODE = choice(1), integer(0, 65535), integer(0, 65535)
STICK_FACTS = {1: 2, 2: FIRMWARE, 3: 3, 4: 0}
STICK = {
    1: happens(4, choice(1, 2), report=(100, 3600)),
    2: happens(4, choice(1, 2), report=(100, 3600)),
    3: shown(5, text(200), access=3, tier=1),
    4: shown(6, integer(0, 100, unit=3), access=7, tier=1, report=(500, 600, 1)),
    5: shown(7, *3 * [integer(-3923, 3923, unit=4, decimals=2)], report=(500, 60, 10)),
    6: shown(8, *3 * [integer(-2000, 2000, unit=5)], report=(500, 60, 5)),
    7: done(9, *CODE, tier=2),
    8: happens(10, *CODE, report=(100, 3600)),
    9: shown(11, integer(0, 100, unit=2), report=(10_000, 3600, 1)),
    10: shown(12, TRUTH, report=(1000, 3600)),
}
