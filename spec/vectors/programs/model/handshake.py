# SPDX-License-Identifier: MIT OR Apache-2.0
"""What is around the four messages of a handshake: chapter 2, sections 3.4 to 3.12.

Node begins handshakes with one Head, and Head answers those of its nodes. Times, addresses and
results are as in transport.py.
"""

import dataclasses
from typing import Any, NamedTuple, Optional

from model import cbor, coap, edhoc, p256
from model.coap import Datagram, Message
from model.refusals import Refused
from model.transport import PATIENCE, Repetition, empty

SECOND, MINUTE = 1_000, 60_000

# Section 3.7
PATH = ((coap.URI_PATH, b".well-known"), (coap.URI_PATH, b"edhoc"))
CRITICAL_AND_KNOWN = {coap.URI_HOST, coap.URI_PORT, coap.URI_PATH}
FORMAT_OF_REQUEST = (coap.CONTENT_FORMAT, coap.integer(65))
FORMAT_OF_ANSWER = (coap.CONTENT_FORMAT, coap.integer(64))
IT_BEGINS = cbor.write(True)  # in front of message 1

# Section 3.8
TIME_FOR_MESSAGE_3, TIME_FOR_COPIES = 100_000, MINUTE

# Section 3.9
SHORTEST_PAUSE, LONGEST_PAUSE = MINUTE, 64 * MINUTE
LONGEST_WAIT_FOR_QUIET = 2 * MINUTE

# Section 3.10
PLACES_FOR_CALLERS = 3
TIME_TO_SHOW, LONGEST_TIME_TO_SHOW = 15_000, 2 * MINUTE  # that the Head has the session
QUIET_AFTER_A_DOUBT = MINUTE
FIRST_WAIT_FOR_QUESTION, LONGEST_WAIT_FOR_QUESTION = 1_000, 64_000
EXTRA_WAIT_FOR_ANOTHER_HEAD = 15 * MINUTE
OFTEN_IN_VAIN = 16
FIRST_GAP, GAP_AFTER_HANDSHAKE, LONGEST_GAP = 10_000, 2 * MINUTE, 16 * MINUTE
SILENCE_IS_A_DOUBT = 64 * MINUTE
CALLS_IN_A_SECOND = 10

URGENT, CAN_WAIT = "urgent", "can wait"


class SharedKey(NamedTuple):
    name: bytes
    key: bytes


class Health(NamedTuple):
    """What a conversation says about itself (transport.Conversation.health)."""

    own_id: bytes
    accepted: int
    given_up: int
    wear: str
    business: str
    seen: Any
    other: Any


def is_usable(shared):
    """Section 3.2, also for the keys of other implementations."""
    return len(shared.name) <= 8 and 16 <= len(shared.key) <= 64


def outcome(side):
    """What comes out of a finished handshake (section 3.5): the session, and the next key."""
    session = side.export(0, b"", 16), side.export(1, b"", 8), side.other_id, side.own_id
    return session, SharedKey(side.export(3, b"", 2), side.export(2, b"", 32))


def is_for_handshakes(message):
    """Whether this is a POST to the right path, without an option that nobody here knows."""
    path = tuple(option for option in message.options if option[0] == coap.URI_PATH)
    critical = {number for number, _ in message.options if coap.is_critical(number)}
    return message.code == coap.POST and path == PATH and critical <= CRITICAL_AND_KNOWN


def is_protected(message):
    return bool(message.values(coap.OSCORE))


def without_repetition(addresses):
    """Each address in its first place, and None wherever it stands once more."""
    return [
        None if address in addresses[:place] else address for place, address in enumerate(addresses)
    ]


# The node that begins


@dataclasses.dataclass(eq=False)
class Caller:
    """An address from which a call has come (section 3.10)."""

    address: Any
    had_chance: bool = False
    was_asked: bool = False  # message 1 has gone there in this handshake


@dataclasses.dataclass(eq=False)
class SessionAtNode:
    """What a node knows about its session (section 3.10). Without one, it is only a beginning."""

    is_there: bool = False
    since: int = 0
    heard_at: int = 0  # when the node has accepted something, or began to ask because of silence
    accepted: int = 0
    given_up: int = 0
    wear: str = "fresh"
    business: str = "quiet"
    is_old: bool = False
    is_lost: bool = False
    doubted_at: Optional[int] = None  # until something is accepted, also if the session is lost
    doubts_until: Optional[int] = None  # then it is lost
    question: Optional[tuple] = None  # when it is due, and the wait after that


# What a node does at the moment.
IDLE, SENT_1, SENT_3, STORING = "nothing", "message 1", "message 3", "it stores the result"


class Node:
    def __init__(self, given, seen, other, credentials, longest_session, longest_silence):
        """The addresses are those of the Head. Each can be None. The credentials are two.

        After the first of the two times a session gets another key. After the second one without
        a word from the Head the node asks something. 0 stands for never.
        """
        if not edhoc.are_a_pair(*credentials):
            raise Refused("bad-parameter")
        self.credentials = credentials
        self.longest_session, self.longest_silence = longest_session, longest_silence
        # Six places for addresses, in the order of section 3.7: the one from which the last
        # accepted message came, the other one, the one that was given, and three of calls.
        self.seen, self.other, self.given = seen, other, given
        self.callers = [None] * PLACES_FOR_CALLERS
        # For each of them, how often a handshake there came to nothing after message 3.
        self.in_vain = [0] * (3 + PLACES_FOR_CALLERS)
        # The place that has its turn, and the one that has the last. None if there are no turns.
        self.turn = None
        # The pace (section 3.9). The shortest wait after the last beginning ends at soonest.
        self.pause = SHORTEST_PAUSE
        self.began_at = self.soonest = self.may_begin_at = 0
        self.held_since = None  # it waits until nothing is open
        self.was_urgent = self.is_wished = False
        # A call that is not taken up yet: how much later than soonest a handshake may begin.
        self.noted_call = None
        self.no_calls_until = 0
        self.time_to_show = TIME_TO_SHOW
        # The handshake
        self.stage = IDLE
        self.acknowledgement = None  # it goes out before everything else
        self.store_at, self.store_gap = None, MINUTE
        self.session = SessionAtNode()

    # Addresses (sections 3.7 and 3.10)

    def _addresses(self):
        """What is in the six places."""
        callers = [caller and caller.address for caller in self.callers]
        return [self.seen, self.other, self.given, *callers]

    def _places(self):
        """The same as far as it counts now. An address counts only in its first place."""
        addresses = self._addresses()
        if self._reason() != URGENT:
            addresses[3:] = [None] * PLACES_FOR_CALLERS
        return without_repetition(addresses)

    def set_address(self, address):
        if address != self.given:
            self.in_vain[2] = 0
            if address is not None:
                self.was_urgent = False  # so it begins to look for its Head anew
        self.given = address

    def _came_from(self, seen, other=None):
        """The last accepted message came from there. The address before becomes the other one."""
        before = self._addresses()
        if seen not in (None, self.seen):
            self.other = self.other if self.seen is None else self.seen
            self.seen = seen
        if other is not None:
            self.other = other
        pairs = zip(before, self._addresses(), self.in_vain)
        self.in_vain = [count if old == new else 0 for old, new, count in pairs]

    def _note_call(self, address):
        """A call, or a protected request that belongs to no session."""
        places = zip(self._addresses(), self.in_vain)
        is_of_another = any(place == (address, OFTEN_IN_VAIN) for place in places)
        extra = EXTRA_WAIT_FOR_ANOTHER_HEAD if is_of_another else 0
        if self.noted_call is None or extra < self.noted_call:
            self.noted_call = extra
        if address in self._addresses():
            return
        empty_ones = [place for place, caller in enumerate(self.callers) if caller is None]
        others = [
            place for place, caller in enumerate(self.callers) if caller and caller.had_chance
        ]
        for place in (empty_ones + others)[:1]:
            self.callers[place] = Caller(address)
            self.in_vain[3 + place] = 0

    def _turn_after(self, place, last):
        """The next place with an address, all the way round to the last one (section 3.7)."""
        places = self._places()
        while True:
            place = (place + 1) % len(places)
            if places[place] is not None:
                return place, last
            if place == last:
                return None

    def _next_turn(self):
        place, last = self.turn
        self.turn = None if place == last else self._turn_after(place, last)

    # Reasons, and the doubt (sections 3.9 and 3.10)

    def _reason(self):
        session = self.session
        if not session.is_there or session.is_lost or session.wear == "worn-out":
            return URGENT
        if self.is_wished or session.is_old or session.wear == "half-worn":
            return CAN_WAIT
        return None

    def _doubt(self, now):
        session = self.session
        if session.is_there and session.wear != "worn-out" and session.doubts_until is None:
            session.doubted_at, session.doubts_until = now, now + self.time_to_show
            session.question = now, FIRST_WAIT_FOR_QUESTION

    def _begin_session(self, now, accepted, given_up):
        question = now, FIRST_WAIT_FOR_QUESTION
        self.session = SessionAtNode(True, now, now, accepted, given_up, question=question)

    def _observe(self, now, health):
        """What the conversation says about the session."""
        if health is None:
            self.session = SessionAtNode()
            return
        if not self.session.is_there:
            self._begin_session(now, health.accepted, health.given_up)
        session = self.session
        session.wear, session.business = health.wear, health.business
        self._came_from(health.seen, health.other)
        if health.accepted != session.accepted:
            session.accepted, session.heard_at = health.accepted, now
            session.is_lost, session.question, self.noted_call = False, None, None
            if session.doubted_at is not None:
                twice = 2 * (now - session.doubted_at)
                self.time_to_show = max(TIME_TO_SHOW, min(twice, LONGEST_TIME_TO_SHOW))
                self.no_calls_until = now + QUIET_AFTER_A_DOUBT
                session.doubted_at = session.doubts_until = None
        is_over = session.doubts_until is not None and now >= session.doubts_until
        if is_over and session.business != "promised":
            session.is_lost, session.doubts_until, session.question = True, None, None
        if self.longest_session:
            session.is_old = now >= session.since + self.longest_session
        is_silent = self.longest_silence and now >= session.heard_at + self.longest_silence
        if is_silent and not session.is_lost:
            session.heard_at = now
            session.question = session.question or (now, FIRST_WAIT_FOR_QUESTION)

    # What is due. The order is that of README.md in the folder of the vectors

    def poll(self, now, random, health):
        if self.acknowledgement:
            address, number = self.acknowledgement
            self.acknowledgement = None
            return "send", address, empty(coap.ACKNOWLEDGEMENT, number)
        self._observe(now, health)
        waits = []
        due = self._poll_request(now, random, waits) or self._poll_storage(now, waits)
        if not due and self.stage == IDLE:
            due = self._poll_reasons(now, random, health, waits) or self._poll_question(now, waits)
        if due:
            return due
        if self.session.doubts_until is not None and now < self.session.doubts_until:
            waits.append(self.session.doubts_until)
        return ("wait", min(waits)) if waits else ("idle",)

    def _poll_request(self, now, random, waits):
        """The request of the handshake that is under way."""
        if self.stage not in (SENT_1, SENT_3):
            return None
        if self.patient_until is None:
            only_one = self.stage == SENT_1 and self.turn is not None
            places = [self.first] if only_one else [self.first, *self._places()]
            address = self.repetition.next_address(now, random, places)
            if address is not None:
                self._sent_to(address)
                return "send", address, self.request
            is_over, wait = self.repetition.is_over, self.repetition.due
        else:
            is_over, wait = now >= self.patient_until, self.patient_until
        if is_over:
            self._fail(now, random)
        else:
            waits.append(wait)
        return None

    def _sent_to(self, address):
        """Remembers where message 1 has gone."""
        if self.stage != SENT_1:
            return
        if address != self.first:
            self.only = None
        for caller in self.callers:
            if caller and caller.address == address:
                caller.was_asked = True

    def _fail(self, now, random):
        """The handshake that was under way has come to nothing."""
        got_message_2 = self.stage == SENT_3
        went_to_one_only = not got_message_2 and self.repetition.times == 1
        self.stage = IDLE
        # The address of a call had its chance if it had its turn, or if nobody has answered.
        if self.turn is not None or not got_message_2:
            for caller in self.callers:
                if caller and caller.was_asked:
                    caller.had_chance = True
        places = self._places()
        known = [place for place, address in enumerate(places) if address is not None]
        if self.turn is not None:
            self._next_turn()
        elif (got_message_2 or went_to_one_only) and len(known) > 1:
            # They begin behind where message 2 came from, or behind the only one that was asked.
            last = places.index(self.first) if self.first in places else known[0]
            self.turn = self._turn_after(last, last)
        if self.turn is None or self._reason() != URGENT:  # otherwise it is the shortest wait
            self.pause = min(2 * self.pause, LONGEST_PAUSE)
            self.may_begin_at = self.began_at + self.pause + random % (self.pause // 2 + 1)
        if got_message_2:
            self._led_nowhere(1)
            self._doubt(now)

    def _led_nowhere(self, count):
        """Nothing has come of message 3 there. An error counts for as much as many times."""
        for place, address in enumerate(self._addresses()):
            if address is not None and address in (self.first, self.only):
                self.in_vain[place] = min(self.in_vain[place] + count, OFTEN_IN_VAIN)

    def _poll_storage(self, now, waits):
        if self.stage == STORING and self.store_at is not None:
            if now >= self.store_at:
                self.store_at = None
                return ("store",)
            waits.append(self.store_at)
        return None

    def _poll_reasons(self, now, random, health, waits):
        """Whether it is time for a handshake (section 3.9)."""
        session = self.session
        if health and health.given_up != session.given_up:  # also if that was in a handshake
            session.given_up = health.given_up
            if not session.is_lost:
                self._doubt(now)
        is_urgent = self._reason() == URGENT
        if is_urgent and not self.was_urgent:  # it begins to look for its Head
            self.turn, self.pause = None, SHORTEST_PAUSE
            self.may_begin_at = min(self.may_begin_at, self.soonest)
        self.was_urgent = is_urgent
        if self.noted_call is not None and session.doubts_until is None:
            if now >= self.no_calls_until:
                self._take_up_call(now)
            else:
                waits.append(self.no_calls_until)

        reason = self._reason()
        if reason is None:
            self.held_since = None
            return None
        is_in_doubt = session.doubts_until is not None and session.wear != "worn-out"
        if is_in_doubt or not any(address is not None for address in self._places()):
            return None
        if now < self.may_begin_at:
            waits.append(self.may_begin_at)
            return None
        if reason == CAN_WAIT and session.business != "quiet":
            if self.held_since is None:
                self.held_since = now
            if now < self.held_since + LONGEST_WAIT_FOR_QUIET:
                waits.append(self.held_since + LONGEST_WAIT_FOR_QUIET)
                return None
        self.held_since, self.began_at = None, now
        self.soonest = now + SHORTEST_PAUSE + random % (SHORTEST_PAUSE // 2 + 1)
        self.may_begin_at = self.soonest
        return ("begin",)

    def _take_up_call(self, now):
        if self._reason() == URGENT:
            self.may_begin_at = min(self.may_begin_at, self.soonest + self.noted_call)
            if self.turn is not None:
                return  # it counts once more when all have had their turn
        else:
            self._doubt(now)
        self.noted_call = None

    def _poll_question(self, now, waits):
        """Whether the node has to ask its Head something under the session (section 3.10)."""
        session = self.session
        if session.question and session.business not in ("asking", "promised"):
            due, wait = session.question
            if now >= due:
                session.question = now + wait, min(2 * wait, LONGEST_WAIT_FOR_QUESTION)
                return ("ask",)
            waits.append(due)
        if session.is_there and self.longest_silence and not session.is_lost:
            waits.append(session.heard_at + self.longest_silence)
        if session.is_there and self.longest_session and not session.is_old:
            waits.append(session.since + self.longest_session)
        return None

    # What the caller does

    def wish(self):
        """The Head has asked for a handshake under the session."""
        self.is_wished = True

    def may_ask(self):
        """Whether a new request may go out under the session."""
        return self.stage == IDLE

    def begin(self, shared, own_id, random):
        """Begins with this shared key. The random bytes are a private key, tokens and IDs."""
        if not is_usable(shared):
            raise Refused("bad-parameter")
        if self.stage != IDLE:
            raise Refused("busy")
        known = [address for address in self._places() if address is not None]
        if not 1 <= len(own_id) <= 5 or not known:
            raise Refused("bad-parameter")
        side = edhoc.Initiator()
        message = side.begin(own_id, random[: p256.SIZE])
        self.side, self.shared, self.random = side, shared, random[p256.SIZE :]
        if self.turn is not None and self._places()[self.turn[0]] is None:
            self._next_turn()  # this address is gone in the meantime
        self.first = known[0] if self.turn is None else self._places()[self.turn[0]]
        # The only address to which message 1 has gone, as long as that is so.
        self.only = self.first
        for caller in self.callers:
            if caller:
                caller.was_asked = False
        self._put(0, IT_BEGINS + message)
        self.stage = SENT_1

    def _put(self, count, payload):
        """Makes the first or the second request. It has not gone out yet."""
        self.token = self.random[4 * count : 4 * count + 4]
        self.id = int.from_bytes(self.random[8 + 2 * count : 10 + 2 * count], "big")
        message = Message(coap.POST, (*PATH, FORMAT_OF_REQUEST), payload)
        self.request = coap.write_datagram(Datagram(coap.CONFIRMABLE, self.id, self.token, message))
        self.repetition, self.patient_until = Repetition(), None

    def stored(self, now, has_worked):
        """The result of the handshake is stored, or the storage has failed (section 3.6)."""
        if self.stage != STORING:
            return
        if not has_worked:
            self.store_at = now + self.store_gap
            self.store_gap = min(2 * self.store_gap, LONGEST_PAUSE)
            return
        self.stage, self.store_at, self.store_gap = IDLE, None, MINUTE
        self._came_from(self.finished_from)
        self.pause, self.turn = SHORTEST_PAUSE, None
        self.is_wished, self.noted_call = False, None
        self.callers = [None] * PLACES_FOR_CALLERS
        self.in_vain = [0] * len(self.in_vain)
        self._begin_session(now, 0, 0)

    # What arrives. The checks are those of the last table in section 3.12

    def receive(self, now, address, data):
        datagram = coap.read_datagram(data)  # 1
        kind, number, token, message = datagram
        if message.code == coap.EMPTY:
            is_for_message_3 = self.stage == SENT_3 and self.repetition.times
            if (
                kind != coap.ACKNOWLEDGEMENT
                or not is_for_message_3
                or number != self.id
                or address != self.first
                or self.patient_until is not None
            ):
                raise Refused("unexpected")  # 2
            self.patient_until = now + PATIENCE
            return ("nothing",)
        if coap.is_request(message.code):
            is_call = kind == coap.NOT_CONFIRMABLE and is_for_handshakes(message)
            is_call = is_call and not token and not message.payload
            if not is_call and not is_protected(message):
                raise Refused("unexpected")  # 2
            self._note_call(address)
            return ("nothing",)
        return self._receive_answer(now, address, datagram)

    def _receive_answer(self, now, address, datagram):
        kind, number, token, message = datagram
        is_open = self.stage in (SENT_1, SENT_3) and self.repetition.times
        if (
            not is_open
            or token != self.token
            or (kind == coap.ACKNOWLEDGEMENT and number != self.id)
        ):
            raise Refused("unexpected")  # 2
        if kind == coap.CONFIRMABLE:
            self.acknowledgement = address, number  # also if it is refused (section 3.7)
        if any(coap.is_critical(option) for option, _ in message.options):
            raise Refused("unexpected")  # 2
        if message.code != coap.CHANGED:
            if self.stage == SENT_3 and address == self.first:
                self._led_nowhere(OFTEN_IN_VAIN)
                if self.patient_until is None:
                    self.patient_until = now + PATIENCE
            raise Refused("error")  # 3
        if self.stage == SENT_1:
            head_id = self.side.receive_2(message.payload)  # 4
            answer = self.side.answer_2(*self.shared, *self.credentials)
            self.first = address  # message 3 is for whoever has sent message 2
            self._put(1, edhoc.write_short(head_id) + answer)
            self.stage = SENT_3
            return ("nothing",)
        self.side.receive_4(message.payload)  # 4
        self.stage, self.finished_from = STORING, address
        session, shared = outcome(self.side)
        return "finished", *shared, *session, address


# The Head


@dataclasses.dataclass(eq=False)
class Place:
    """An unfinished handshake (section 3.8)."""

    order: int
    side: edhoc.Responder
    address: Any
    began_at: int
    ends_at: Optional[int]  # None as long as its result is being stored
    answers: dict  # to the payloads that were accepted. None if there is none yet
    waits_for_3: bool = True

    def is_storing(self):
        return self.ends_at is None


class Pending(NamedTuple):
    """What has come out of a handshake and is not stored yet (section 3.6)."""

    ticket: int
    place: Place
    keys: list  # the one that the node has used, and the next one
    session: tuple
    message_3: tuple  # its payload, and where from it came with which message ID and token
    message_4: bytes


@dataclasses.dataclass(eq=False)
class KnownNode:
    """What a Head knows about one of its nodes."""

    number: int
    given: Any
    seen: Any
    other: Any
    credentials: tuple
    keys: list  # one or two shared keys, the older one first
    oldest_order: int  # a handshake that began before this one is too old
    pending: Optional[Pending] = None
    own_id: Optional[bytes] = None  # that of the Head in the session, if there is one
    accepted: int = 0
    given_up: int = 0
    wear: str = "fresh"
    renew_at: int = 0
    # The older key has to go: when to try next, and the first and last ticket of the tries.
    erase_at: Optional[int] = None
    erasing: Optional[tuple] = None
    # The doubt, and the calls (section 3.10)
    is_doubted: bool = True
    heard_at: int = 0
    owes_call: bool = False
    called_at: Optional[int] = None
    gap: int = FIRST_GAP

    def addresses(self):
        addresses = without_repetition([self.seen, self.other, self.given])
        return [address for address in addresses if address is not None]

    def came_from(self, seen, other=None):
        """The last accepted message came from there. The address before becomes the other one."""
        if seen not in (None, self.seen):
            self.other = self.other if self.seen is None else self.seen
            self.seen = seen
        if other is not None:
            self.other = other

    def doubt(self):
        """The Head calls until the doubt is over, and once more at once."""
        if not self.is_doubted:
            self.is_doubted, self.gap = True, FIRST_GAP
        self.owes_call = True

    def call_due(self):
        """When the next call goes out, or None if nobody knows where the node is."""
        if not self.addresses():
            return None
        if not self.is_doubted:
            return self.heard_at + SILENCE_IS_A_DOUBT
        if self.called_at is None:
            return 0
        return self.called_at + (SECOND if self.owes_call else self.gap)


class CallsInASecond:
    """No more than ten. A second begins with the first call after the last one was over."""

    def __init__(self):
        self.since, self.count = 0, 0

    def take(self, now):
        if self.count == 0 or now >= self.since + SECOND:
            self.since, self.count = now, 0
        if self.count == CALLS_IN_A_SECOND:
            return False
        self.count += 1
        return True


class Head:
    def __init__(self, places):
        assert places >= 2
        self.places, self.nodes = [None] * places, {}
        self.handshakes = self.tickets = self.calls = 0  # how many there were
        self.calls_to_nodes, self.calls_to_others = CallsInASecond(), CallsInASecond()
        # What goes out before everything else: an answer, or the same call to several addresses.
        # All of it goes out before the next datagram is taken in, if the caller does as README.md
        # says. Otherwise the next answer takes its place.
        self.outgoing = []

    # What the caller does

    def add(self, number, given, seen, other, credentials, keys):
        """The Head learns of a node. Every handshake that has begun before is too old."""
        are_right = edhoc.are_a_pair(*credentials) and all(map(is_usable, keys))
        if number in self.nodes or not are_right:
            raise Refused("bad-parameter")
        first = self.handshakes + 1
        self.nodes[number] = KnownNode(number, given, seen, other, credentials, keys, first)

    def set_address(self, number, address):
        node = self.nodes.get(number)
        if node:
            is_new = address is not None and address not in node.addresses()
            node.given = address
            if is_new and node.is_doubted:
                node.owes_call = True

    def remove(self, number):
        node = self.nodes.pop(number, None)
        if node:
            self._give_up(node)

    def health(self, now, number, health):
        """How the session with this node goes."""
        node = self.nodes.get(number)
        if not node or node.own_id is None or health.own_id != node.own_id:
            return
        node.came_from(health.seen, health.other)
        is_worn_out = health.wear == "worn-out"
        if health.accepted != node.accepted:
            node.accepted = health.accepted
            if not is_worn_out:
                node.heard_at, node.is_doubted, node.owes_call = now, False, False
            if len(node.keys) > 1:  # the node has the next key, so the old one goes
                old_key = node.keys.pop(0)
                node.erase_at = 0
                if node.pending and node.pending.keys[0] == old_key:
                    self._give_up(node)
        if health.given_up != node.given_up or (is_worn_out and node.wear != "worn-out"):
            node.doubt()
        node.given_up, node.wear = health.given_up, health.wear

    def _give_up(self, node):
        """Nothing can come any more of what this node has begun, and it needs no place."""
        if node.pending:
            self.places = [None if place is node.pending.place else place for place in self.places]
            node.pending = None

    def stored(self, now, number, ticket, has_worked):
        """Section 3.6. Returns the session if there is one now."""
        node = self.nodes.get(number)
        if not node:
            return ("nothing",)
        if has_worked and node.erasing and node.erasing[0] <= ticket <= node.erasing[1]:
            node.erase_at = node.erasing = None
        pending = node.pending
        if pending is None or pending.ticket != ticket:
            return ("nothing",)
        node.pending, place = None, pending.place
        payload, address, message_id, token = pending.message_3
        if not has_worked:
            place.waits_for_3, place.ends_at = True, place.began_at + TIME_FOR_MESSAGE_3
            del place.answers[payload]
            return ("nothing",)
        node.keys, node.own_id = pending.keys, pending.session[3]
        node.accepted, node.given_up, node.wear = 0, 0, "fresh"
        node.renew_at, node.erase_at, node.erasing = 0, None, None
        node.is_doubted, node.owes_call = True, False
        node.called_at, node.gap = now, GAP_AFTER_HANDSHAKE
        node.came_from(address)
        place.answers[payload], place.ends_at = pending.message_4, now + TIME_FOR_COPIES
        self._answer(address, message_id, token, coap.CHANGED, pending.message_4)
        return "session", *pending.session, address

    # What is due. The order is that of README.md in the folder of the vectors

    def poll(self, now):
        if self.outgoing:
            return "send", *self.outgoing.pop(0)
        self._look_at_places(now)
        waits = [place.ends_at for place in self.places if place and not place.is_storing()]
        due = (
            self._poll_old_keys(now, waits)
            or self._poll_calls(now, waits)
            or self._poll_worn_keys(now, waits)
        )
        if due:
            return due
        return ("wait", min(waits)) if waits else ("idle",)

    def _look_at_places(self, now):
        for number, place in enumerate(self.places):
            if place and not place.is_storing() and now >= place.ends_at:
                self.places[number] = None

    def _poll_old_keys(self, now, waits):
        """Only the next key of a node stays."""
        for node in self.nodes.values():
            if node.erase_at is None or node.pending:
                continue
            if now >= node.erase_at:
                self.tickets += 1
                first = node.erasing[0] if node.erasing else self.tickets
                node.erasing, node.erase_at = (first, self.tickets), now + MINUTE
                return "store", node.number, self.tickets, *node.keys[0]
            waits.append(node.erase_at)
        return None

    def _poll_calls(self, now, waits):
        """A call to the node that has waited longest."""
        nodes = [node for node in self.nodes.values() if node.call_due() is not None]
        if not nodes:
            return None
        node = min(nodes, key=KnownNode.call_due)
        if now < node.call_due():
            waits.append(node.call_due())
            return None
        if not self.calls_to_nodes.take(now):
            waits.append(self.calls_to_nodes.since + SECOND)
            return None
        if not node.is_doubted:  # there was no word for too long
            node.is_doubted, node.gap = True, FIRST_GAP
        elif not node.owes_call and node.called_at is not None:
            node.gap = min(2 * node.gap, LONGEST_GAP)
        node.called_at, node.owes_call = now, False
        call = self._call()
        self.outgoing = [(address, call) for address in node.addresses()]
        return "send", *self.outgoing.pop(0)

    def _call(self):
        number = self.calls % 2**16
        self.calls += 1
        message = Message(coap.POST, PATH)
        return coap.write_datagram(Datagram(coap.NOT_CONFIRMABLE, number, b"", message))

    def _poll_worn_keys(self, now, waits):
        """Half of a limit is used up, so the Head asks for a handshake (section 3.9)."""
        for node in self.nodes.values():
            if node.own_id is not None and node.wear == "half-worn":
                if now >= node.renew_at:
                    node.renew_at = now + 2 * MINUTE
                    return "renew", node.number
                waits.append(node.renew_at)
        return None

    # What arrives. The numbers are those of the second table in section 3.12

    def receive(self, now, address, data, random):
        """The random bytes are a private key, and four IDs of which the first free one counts."""
        kind, number, token, message = coap.read_datagram(data)  # 1
        if is_protected(message):
            self._doubt_because_of(now, address)
            raise Refused("unexpected")  # 2
        if kind != coap.CONFIRMABLE or not is_for_handshakes(message):
            raise Refused("unexpected")  # 3
        header = address, number, token
        try:
            result, answer = self._take(now, message.payload, header, random)
        except Refused as refusal:
            if str(refusal) not in ("failed", "error"):
                error = b"\x02\x02" if str(refusal) == "suite" else b"\x01\x67refused"
                self._answer(*header, coap.BAD_REQUEST, error)
            raise
        if answer:
            self._answer(*header, coap.CHANGED, answer)
        return result

    def _answer(self, address, number, token, code, payload):
        message = Message(code, (FORMAT_OF_ANSWER,), payload)
        datagram = Datagram(coap.ACKNOWLEDGEMENT, number, token, message)
        self.outgoing = [(address, coap.write_datagram(datagram))]

    def _doubt_because_of(self, now, address):
        """Somebody there believes in a session that the Head does not have (section 3.10)."""
        nodes = [node for node in self.nodes.values() if address in node.addresses()]
        for node in nodes:
            node.doubt()
        if not nodes and self.calls_to_others.take(now):
            self.outgoing = [(address, self._call())]

    def _take(self, now, payload, header, random):
        """Returns the result for the caller, and the answer if there is one already."""
        self._look_at_places(now)
        items = edhoc.read_items(payload, "malformed")  # 4
        begins = bool(items) and items[0] is True
        head_id = None if begins or not items else edhoc.read_short(items[0])
        if len(items) < 2 or not (begins or head_id is not None):
            raise Refused("malformed")  # 4
        if not begins and len(items) == 3 and edhoc.is_integer(items[1]):
            raise Refused("error")  # 5
        for place in self.places:
            if place and payload in place.answers:
                return ("nothing",), place.answers[payload]  # 6
        if begins:
            message = payload[len(IT_BEGINS) :]
            return self._take_1(now, payload, message, header[0], random)
        message = payload[len(edhoc.write_short(head_id)) :]
        return self._take_3(payload, message, head_id, header)

    def _take_1(self, now, payload, message, address, random):
        side = edhoc.Responder()
        node_id = side.receive_1(message)  # 8
        places = [place for place in self.places if place]
        taken = {node_id} | {place.side.own_id for place in places}
        taken |= {node.own_id for node in self.nodes.values()}
        private_key, ids = random[: p256.SIZE], random[p256.SIZE :]
        choices = [ids[at : at + 2] for at in range(0, len(ids), 2)]
        own_id = next((choice for choice in choices if choice not in taken), None)
        number = self._place_for(address)
        if own_id is None or number is None:
            raise Refused("failed")
        answer = side.answer_1(own_id, private_key)
        self.handshakes += 1
        self.places[number] = Place(
            self.handshakes, side, address, now, now + TIME_FOR_MESSAGE_3, {payload: answer}
        )
        return ("nothing",), answer

    def _place_for(self, address):
        """The number of the place that a new handshake from there gets, or None (3.8)."""
        if None in self.places:
            return self.places.index(None)
        from_there = [place for place in self.places if place.address == address]
        can_go = [place for place in self.places if not place.is_storing()]
        if 2 * len(from_there) >= len(self.places):
            can_go = [place for place in can_go if place in from_there]
        oldest = min(can_go, key=lambda place: place.order, default=None)
        return None if oldest is None else self.places.index(oldest)

    def _take_3(self, payload, message, head_id, header):
        place = next(
            (one for one in self.places if one and one.waits_for_3 and one.side.own_id == head_id),
            None,
        )
        if place is None:
            raise Refused("unknown-handshake")  # 7
        side = place.side
        node, used = self._find_key(side, side.receive_3(message))  # 8
        if place.order < node.oldest_order:
            raise Refused("too-old")  # 9
        answer = side.answer_3()
        session, next_key = outcome(side)
        self._give_up(node)
        node.oldest_order = place.order
        self.tickets += 1
        place.waits_for_3, place.ends_at, place.answers[payload] = False, None, None
        node.pending = Pending(
            self.tickets, place, [used, next_key], session, (payload, *header), answer
        )
        return ("store", node.number, self.tickets, *used, *next_key), None

    def _find_key(self, side, name):
        """Tries every key with this name, of all nodes (section 3.2)."""
        reason = "unknown-key"
        for node in self.nodes.values():
            for shared in node.keys:
                if shared.name != name:
                    continue
                try:
                    side.accept_3(*shared, *node.credentials)
                    return node, shared
                except Refused as refusal:
                    if str(refusal) != "not-authentic":
                        raise
                    reason = str(refusal)
        raise Refused(reason)
