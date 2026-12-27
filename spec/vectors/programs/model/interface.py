# SPDX-License-Identifier: MIT OR Apache-2.0
"""How a Head asks a node, and what the node does: chapter 3. The reasons are in chapter 0, section 2.

The numbers behind a refusal are those of the checks in chapter 3, section 5.
"""

from typing import NamedTuple, Optional

from model import blocks, cbor, coap
from model.descriptor import (
    ACTION, EVENT, FOLLOW, HIGHEST_64, INTEGER, MOST_BYTES, READ, WRITE, check_values, is_allowed,
)  # fmt: skip
from model.forms import is_int, need, read_item
from model.refusals import Refused

CODES = {
    "bad-option": 0x82,
    "no-resource": 0x84,
    "other-descriptor": 0x84,
    "no-capability": 0x84,
    "method": 0x85,
    "malformed": 0x80,
    "count": 0x80,
    "type": 0x80,
    "out-of-range": 0x80,
    "stale": 0x81,
    "unavailable": 0xA3,
    "failed": 0xA0,
    "block-length": 0x82,
    "block-size": 0x80,
    "block-payload": 0x80,
    "incomplete": 0x88,
    "too-large": 0x8D,
    "no-such-block": 0x80,
}
REASONS = list(CODES)  # their numbers begin with 1

DESCRIPTOR_PATH = b"d"
BLOCK2 = 23
LARGEST_BLOCK = 1024
MOST_AGE = 10_000  # of a proof that a command is new, in milliseconds
SECOND = 1000


def reason_with(number):
    return REASONS[number - 1] if 1 <= number <= len(REASONS) else None


def refusal(name, options=()):
    return coap.Message(CODES[name], options, cbor.write(REASONS.index(name) + 1))


def asks_to_follow(request):
    """Chapter 2, section 1.6: the first Observe option is the integer 0 in three bytes at most."""
    value = request.first(coap.OBSERVE)
    return value is not None and len(value) <= 3 and not any(value)


def check_options(message, *known):
    """Every critical option has to be known, and none but Uri-Path can be there twice (RFC 7252,
    section 5.4.5)."""
    critical = [number for number, _ in message.options if coap.is_critical(number)]
    need(set(critical) <= set(known), "bad-option")
    once = [number for number in critical if number != coap.URI_PATH]
    need(len(once) == len(set(once)), "bad-option")


def read_payload(payload):
    """An array with something in it, or nothing at all (section 2.2)."""
    if not payload:
        return []
    values = read_item(payload, "malformed")
    need(type(values) is list and values, "malformed")
    return values


# The node


class Board:
    """What the hardware behind a node does. The stories say it, and look at what it was asked."""

    def __init__(self):
        self.values = {}  # of the properties by number
        self.outcome = "done"  # of the next command, or "unavailable" or "failed"
        self.results = []
        self.was_asked = None  # the last command and its values

    def command(self, what, number, values):
        self.was_asked = (what, number, values)
        return self.outcome


class Reported:
    """What a node remembers about one capability that can be followed."""

    def __init__(self):
        self.count, self.last, self.happened_at = 0, [], 0  # of an event
        self.is_followed = False
        self.at = 0  # when the last report was made, ...
        self.said = None  # ... what it said, ...
        self.latest = 0  # ... and when the next one goes out in any case


class Node:
    def __init__(self, descriptor, random):
        self.descriptor = descriptor
        self.random = random  # 64 bits, drawn at the start (section 4.2)
        self.board = Board()
        self.reported = {number: Reported() for number in descriptor.capabilities}

    # Section 5.1

    def answer(self, now, request, may_follow=True):
        """Returns the answer, and the number of the capability of which a follow begins, or None."""
        try:
            return self._answer(now, request, may_follow)
        except Refused as reason:
            options = ()
            if str(reason) == "stale":
                options = ((coap.ECHO, self.proof_at(now)),)
            return refusal(str(reason), options), None

    def _answer(self, now, request, may_follow):
        path = request.values(coap.URI_PATH)
        check_options(request, coap.URI_PATH, *([BLOCK2] if path == [DESCRIPTOR_PATH] else []))  # 1
        if path == [DESCRIPTOR_PATH]:
            need(request.code == coap.GET, "method")  # 5
            return self.part_of_descriptor(request.first(BLOCK2)), None
        need(len(path) == 2 and len(path[0]) == 4, "no-resource")  # 2
        need(path[0] == self.descriptor.short_hash.encode(), "other-descriptor")  # 3
        number, capability = self.find(path[1])  # 4
        need(is_possible(request.code, capability), "method")  # 5
        if request.code == coap.GET:
            has_room = may_follow or self.reported[number].is_followed
            return self.state_of(now, number, has_room and asks_to_follow(request))
        values = read_payload(request.payload)  # 7
        check_values(values, capability.values)  # 8 to 10
        if capability.tier >= 2:
            need(self.is_proof(now, request.first(coap.ECHO)), "stale")  # 11
        what = "write" if request.code == coap.PUT else "invoke"
        outcome = self.board.command(what, number, values)
        need(outcome == "done", outcome)  # 12, 13
        results = self.stated(self.board.results, capability.results)
        return coap.Message(coap.CHANGED, (), cbor.write(results) if results else b""), None

    def find(self, name):
        numbers = {str(number).encode(): number for number in self.descriptor.capabilities}
        need(name in numbers, "no-capability")
        return numbers[name], self.descriptor.capabilities[numbers[name]]

    def part_of_descriptor(self, asked):
        """Section 2.4."""
        data = self.descriptor.data
        asked = None if asked is None else blocks.read_block(asked)  # 6
        block, begin, size = blocks.cut(len(data), LARGEST_BLOCK, asked)
        options = ()
        if block is not None:
            options = ((coap.ETAG, self.descriptor.hash[:8]), (BLOCK2, blocks.write_block(block)))
        return coap.Message(coap.CONTENT, options, data[begin : begin + size])

    def stated(self, values, wanted):
        """What the node states instead of what the board has given it (section 2.2)."""
        padded = [*values, *[None] * len(wanted)]
        return [
            value if is_allowed(value, data) else None for value, data in zip(padded, wanted)
        ]

    def says(self, now, number):
        """The payload of an answer to a GET, before it is encoded."""
        capability, reported = self.descriptor.capabilities[number], self.reported[number]
        if capability.kind != EVENT:
            return self.stated(self.board.values.get(number, []), capability.values)
        if reported.count == 0:
            return [0]
        return [reported.count, (now - reported.happened_at) // SECOND, *reported.last]

    def state_of(self, now, number, follows):
        follows = follows and self.descriptor.capabilities[number].can(FOLLOW)
        if follows:
            self.reported[number].is_followed = True
            return self.report(now, number), number
        return coap.Message(coap.CONTENT, (), cbor.write(self.says(now, number))), None

    # Section 4.2

    def proof_at(self, now):
        return (now ^ self.random).to_bytes(8, "big")

    def is_proof(self, now, value):
        if value is None or len(value) != 8:
            return False
        return 0 <= now - (int.from_bytes(value, "big") ^ self.random) <= MOST_AGE

    # Section 3

    def report(self, now, number):
        capability, reported = self.descriptor.capabilities[number], self.reported[number]
        holds = capability.report[1]
        reported.at, reported.said = now, self.says(now, number)
        reported.latest = now + holds * SECOND
        options = ((coap.OBSERVE, b""), (coap.MAX_AGE, coap.integer(holds)))
        return coap.Message(coap.CONTENT, options, cbor.write(reported.said))

    def has_changed(self, now, number):
        capability, reported = self.descriptor.capabilities[number], self.reported[number]
        said, says = reported.said, self.says(now, number)
        if capability.kind == EVENT:
            return says[0] > said[0]
        return any(
            differs(old, new, data, capability.report)
            for old, new, data in zip(said, says, capability.values)
        )

    def due_at(self, now, number):
        """When the next report is due, as things are now."""
        reported = self.reported[number]
        if not self.has_changed(now, number):
            return reported.latest
        pause = self.descriptor.capabilities[number].report[0]
        return min(reported.at + pause, reported.latest)

    def poll(self, now):
        """The next report that is due, or when there is one, or None if nobody follows anything."""
        due = {
            number: self.due_at(now, number)
            for number, reported in self.reported.items()
            if reported.is_followed
        }
        if not due:
            return None
        ready = [number for number, at in due.items() if at <= now]
        if not ready:
            return min(due.values())
        first = min(ready, key=lambda number: (self.reported[number].at, number))
        return first, self.report(now, first)

    def turn(self, now, number):
        """One that had to wait goes out now, with the state as it is by then (chapter 2, section
        2.7)."""
        return self.report(now, number) if self.reported[number].is_followed else None

    def report_at(self, number, at):
        """It goes out at this time in any case, because the last one could not."""
        self.reported[number].latest = min(self.reported[number].latest, at)

    def happened(self, now, number, values):
        reported = self.reported[number]
        reported.count += 1
        reported.happened_at = now
        reported.last = self.stated(values, self.descriptor.capabilities[number].values)


def is_possible(code, capability):
    if capability.kind == ACTION:
        return code == coap.POST
    return (code == coap.GET and capability.can(READ)) or (
        code == coap.PUT and capability.can(WRITE)
    )


def differs(old, new, data, report):
    if old is None or new is None:
        return old is not new
    return abs(new - old) >= report[2] if data[0] == INTEGER else old != new


# The Head


class Heard(NamedTuple):
    """What a Head makes of an answer."""

    what: str  # values, event, done, again or refused
    values: list = []
    count: Optional[int] = None  # these two of an event
    seconds: Optional[int] = None
    echo: Optional[bytes] = None
    code: Optional[int] = None
    reason: Optional[int] = None


METHODS = {"read": coap.GET, "follow": coap.GET, "write": coap.PUT, "invoke": coap.POST}


def check_request(descriptor, what, number, values):
    """Section 5.2."""
    capability = descriptor.capabilities.get(number)
    need(capability is not None, "no-capability")  # 4
    is_right = is_possible(METHODS[what], capability)
    need(is_right and (what != "follow" or capability.can(FOLLOW)), "method")  # 5
    if what in ("write", "invoke"):
        check_values(values, capability.values)  # 8 to 10
    return capability


def ask(descriptor, what, number, values=(), echo=None):
    """What a Head sends."""
    check_request(descriptor, what, number, values)
    options = [(coap.OBSERVE, b"")] if what == "follow" else []
    options += [(coap.URI_PATH, descriptor.short_hash.encode())]
    options += [(coap.URI_PATH, str(number).encode())]
    options += [] if echo is None else [(coap.ECHO, echo)]
    payload = cbor.write(list(values)) if values else b""
    return coap.Message(METHODS[what], tuple(options), payload)


def hear(descriptor, what, number, answer):
    """Section 5.3."""
    capability = descriptor.capabilities[number]
    is_command = what in ("write", "invoke")
    check_options(answer)  # 1
    if answer.code >> 5 in (4, 5):
        echo = answer.first(coap.ECHO)
        if is_command and answer.code == coap.UNAUTHORIZED and echo is not None and 8 <= len(echo) <= 40:
            return Heard("again", echo=echo)
        return Heard("refused", code=answer.code, reason=read_reason(answer.payload))
    need(answer.code == (coap.CHANGED if is_command else coap.CONTENT), "code")  # 2
    items = read_payload(answer.payload)  # 3
    if capability.kind != EVENT:
        wanted = {"write": (), "invoke": capability.results}.get(what, capability.values)
        check_values(items, wanted, may_be_nothing=True)  # 4 to 6
        return Heard("done" if is_command else "values", items)
    if items and type(items[0]) is int and items[0] == 0:
        need(len(items) == 1, "count")
        return Heard("event", count=0)
    need(len(items) == 2 + len(capability.values), "count")  # 4
    for number in items[:2]:
        need(type(number) is int, "type")  # 5
        need(is_int(number, 0, HIGHEST_64), "out-of-range")  # 6
    check_values(items[2:], capability.values, may_be_nothing=True)
    return Heard("event", items[2:], count=items[0], seconds=items[1])


class LastEvent:
    """What a Head remembers of an event that it follows, to see what is new (section 2.3)."""

    def __init__(self, since):
        self.count, self.heard_at = None, since

    def has_happened(self, now, count, seconds, asked_at=None):
        """A message of a follow arrives. If it is the first one, its request went out at asked_at."""
        is_another = self.count is not None and count != self.count
        is_later = asked_at is not None and asked_at - (seconds + 2) * SECOND >= self.heard_at
        self.count, self.heard_at = count, now
        return count > 0 and (is_another or is_later)


class Fetch:
    """A Head reads the descriptor of a node (section 2.4), one block after the other."""

    def __init__(self):
        self.body, self.data, self.asked = blocks.Body(MOST_BYTES), b"", None

    def request(self):
        options = [(coap.URI_PATH, DESCRIPTOR_PATH)]
        if self.asked:
            options.append((BLOCK2, blocks.write_block(self.asked)))
        return coap.Message(coap.GET, tuple(options))

    def hear(self, answer):
        """Returns whether it is complete, or what the node has said instead."""
        check_options(answer, BLOCK2)  # 1
        if answer.code >> 5 in (4, 5):
            return Heard("refused", code=answer.code, reason=read_reason(answer.payload))
        need(answer.code == coap.CONTENT, "code")  # 2
        value = answer.first(BLOCK2)
        block = None if value is None else blocks.read_block(value)
        need(place_of(block) == place_of(self.asked), "other-block")
        begin, is_last = self.body.put(block, answer.first(coap.ETAG), len(answer.payload))
        self.data = self.data[:begin] + answer.payload
        if not is_last:
            self.asked = blocks.after(block, block)
        return is_last


def place_of(block):
    return 0 if block is None else block.number * block.size


def compare(old, new):
    """What is different in the new descriptor: nothing, only the firmware, or more (chapter 4,
    section 5)."""
    if old.data == new.data:
        return "same"
    is_same_offer = old._replace(data=b"", facts=old.facts._replace(firmware=b"")) == new._replace(
        data=b"", facts=new.facts._replace(firmware=b"")
    )
    return "firmware" if is_same_offer else "other"


def keeps_its_meaning(old, new, number):
    """Whether what a Head has stored about this number still goes with it (chapter 4, section 5)."""
    before, after = old.capabilities.get(number), new.capabilities.get(number)
    if before is None or after is None or meaning_of(before) != meaning_of(after):
        return False
    return before.about is None or keeps_its_meaning(old, new, before.about)


def meaning_of(capability):
    """An integer counts for its unit and its decimals here, and everything else for its type."""
    parts = [
        [data[:3] if data[0] == INTEGER else data[:1] for data in values]
        for values in (capability.values, capability.results)
    ]
    return capability.kind, capability.type, capability.tier, capability.about, parts


def read_reason(payload):
    """The number of the reason, or None if there is something else (chapter 0, section 2.2)."""
    try:
        number = cbor.read_item(payload)
    except Refused:
        return None
    return number if is_int(number, 1, 65535) else None
