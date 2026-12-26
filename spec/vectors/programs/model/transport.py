# SPDX-License-Identifier: MIT OR Apache-2.0
"""The conversation with one other node: chapter 2, section 2.

Times are in milliseconds, and an address can be anything that can be compared. What comes out of
a call is a tuple of words, in the order of README.md in the folder of the vectors.
"""

import dataclasses
from typing import Any, Optional

from model import aes_ccm, coap, oscore
from model.coap import (
    ACKNOWLEDGEMENT,
    CONFIRMABLE,
    ECHO,
    EMPTY,
    MAX_AGE,
    NOT_CONFIRMABLE,
    OBSERVE,
    OSCORE,
    RESET,
    Datagram,
    Message,
)  # fmt: skip
from model.refusals import Refused, Unreadable

MOST_IN_A_CONTENT = 1088  # what an application can send (section 2.1)
LONGEST_TOKEN = 8
LONGEST_OWN_ID = 5  # so that there is room for a number in the token (section 2.2)

# Section 2.4
SHORTEST_FIRST_WAIT, LONGEST_FIRST_WAIT = 2_000, 3_000
MOST_TIMES = 5
LAST_TIME = 45_000

PATIENCE = 30_000  # for an answer after an empty acknowledgement (section 2.5)
TIME_TO_ANSWER = 1_000  # before the acknowledgement goes out alone (section 2.2)
BETWEEN_CHALLENGES = 10_000  # section 1.5
COPIES_IN_A_SECOND, TIME_FOR_COPIES = 4, 60_000  # section 2.6
DEFAULT_MAX_AGE = 60  # seconds (section 2.7)
SHORTEST_SILENCE, LONGEST_SILENCE = 5_000, 15_000  # on top of it

FEW_NUMBERS, ONE_BLOCK = 20, 100  # when to store another number, and how far ahead

HARMLESS_TWICE = {coap.GET, coap.PUT, coap.DELETE, coap.FETCH, coap.IPATCH}


class Repetition:
    """When a confirmable message has to go out, and to which address (sections 2.2 and 2.4)."""

    def __init__(self):
        self.times = 0
        self.is_over = False
        self.begun = self.wait = self.due = 0
        self.place = 0  # of the address that gets this repetition next, and 0 if all have got it

    def next_address(self, now, random, places):
        """Where the message goes now, or None if it has to wait or is given up.

        The first place is where a new message of its kind would go. What is repeated goes to all
        others, too, but to no address twice.
        """
        while self.place:
            place, self.place = self.place, (self.place + 1) % len(places)
            if places[place] is not None and places[place] not in places[:place]:
                return places[place]
        if now < self.due:
            return None
        if self.times == 0:
            choices = LONGEST_FIRST_WAIT - SHORTEST_FIRST_WAIT + 1
            self.begun, self.wait = now, SHORTEST_FIRST_WAIT + random % choices
        elif self.times < MOST_TIMES and now - self.begun <= LAST_TIME:
            self.wait *= 2
            self.place = 1 if len(places) > 1 else 0
        else:
            self.is_over = True
            return None
        self.times += 1
        self.due = now + self.wait
        self.is_over = places[0] is None
        return places[0]


@dataclasses.dataclass(eq=False)
class OwnRequest:
    """The request that this node has open (section 2.5)."""

    content: Message  # without the value of a challenge
    request: oscore.SentRequest
    id: int
    token: bytes
    datagram: bytes
    has_proof: bool  # it carries the value of a challenge
    is_repeated: bool  # by the node itself, after a challenge
    repetition: Repetition = dataclasses.field(default_factory=Repetition)
    patient_until: Optional[int] = None  # after an empty acknowledgement


# What has become of a request of the other node.
OPEN = "the application has to answer it"
ACKNOWLEDGED = "the same, and an empty acknowledgement has gone out"
NEEDS_CHALLENGE = "it is not proven, and its challenge has to wait"
ON_ITS_WAY = "its answer goes by itself and is not acknowledged yet"
ANSWERED = "nothing more has to happen"
WITHOUT_ANSWER = (OPEN, ACKNOWLEDGED, NEEDS_CHALLENGE)


@dataclasses.dataclass(eq=False)
class OtherRequest:
    """The last request of the other node that was accepted or needs a challenge (section 2.6)."""

    id: int
    token: bytes  # that of its answer
    address: Any
    is_confirmable: bool
    request: oscore.ReceivedRequest
    tag: bytes  # by which a copy is recognised
    arrived: int
    ticket: Optional[int] = None  # there is none if it needs a challenge
    stage: str = OPEN
    due: int = 0  # when the acknowledgement or the challenge has to go out
    answer: Optional[Message] = None  # protected, also if it is a challenge
    # Where the answer still has to go: address, type, message ID and token.
    to_first: Optional[tuple] = None
    to_copy: Optional[tuple] = None
    # The answer that goes by itself.
    own_id: int = 0
    repetition: Optional[Repetition] = None
    # The replies to copies in the present second.
    second: Optional[int] = None
    replies: int = 0


@dataclasses.dataclass(eq=False)
class Follow:
    """Something that this node follows (section 2.7)."""

    id: int
    token: bytes
    request: oscore.SentRequest
    latest: Optional[int]  # the number of its last news
    silent_at: int


@dataclasses.dataclass(eq=False)
class Follower:
    """The other node follows this resource. The number is that of the request."""

    topic: int
    number: int
    token: bytes
    request: oscore.ReceivedRequest
    is_behind: bool = False


@dataclasses.dataclass(eq=False)
class News:
    """The notification that is on its way. The number is that of the request to follow."""

    number: int
    id: int
    datagram: bytes
    repetition: Repetition = dataclasses.field(default_factory=Repetition)


class Conversation:
    def __init__(self, context, given, first_id, room, knows_tokens):
        """Given is an address, or None. There is room for so many follows in each direction.

        A node knows the tokens of the other one if that is a node of Nona (section 2.2).
        """
        self.given, self.seen, self.other = given, None, None
        self.next_id, self.room, self.knows_tokens = first_id, room, knows_tokens
        self.keys = self.tickets = self.follow_ids = 0
        self.asking = None
        self.is_lost = False  # the key was replaced while a request was open
        self.follows = []
        self.ended = []  # the follows of which the application has to hear that they are over
        self._begin(context)

    def _begin(self, context):
        """Everything that belongs to one key (section 2.10)."""
        self.context = context
        self.keys += 1
        self.accepted = self.given_up = 0
        self.storing = None  # the number that is on its way to the storage
        self.reply = None  # an empty message, which goes out before everything else
        self.is_challenged = False  # requests have to carry the value of a challenge
        self.last_challenge = None
        self.asked = None
        self.followers, self.news = [], None  # the follower with the oldest message comes first

    def replace_key(self, context):
        self.is_lost = self.is_lost or self.asking is not None
        self.asking = None
        self._end_follows()
        self._begin(context)

    # Addresses (section 2.2)

    def set_address(self, address):
        self.given = address

    def came_from(self, address):
        """The last accepted message, or the last one of a handshake, has come from there."""
        if self.seen not in (None, address):
            self.other = self.seen
        self.seen = address

    def _home(self):
        return self.given if self.seen is None else self.seen

    def _places(self, first=None):
        """All addresses. The first one is where a message goes, or None if that is not asked."""
        return [first, self.seen, self.given, self.other]

    # What the application does. The numbers are those of the second table in section 2.11

    def ask(self, content):
        if self.asking or self.is_lost:
            raise Refused("busy")  # 1
        if self._home() is None:
            raise Refused("no-address")  # 2
        if len(self.context.recipient_id) > LONGEST_OWN_ID:
            raise Refused("bad-parameter")  # 3
        self.context.need(self._numbers())  # 5
        check_size(content)  # 6
        begins = content.values(OBSERVE) == [oscore.FOLLOW]
        # One that is over keeps its place until the application has heard of that (section 2.7).
        if begins and len(self.follows) + len(self.ended) >= self.room:
            raise Refused("no-room")  # 8
        self._ask(content, is_repeated=False)

    def _ask(self, content, is_repeated):
        self.context.need(self._numbers())
        complete = with_echo(content, self.context.echo) if self.is_challenged else content
        protected, request = self.context.protect_request(complete)
        number = self._new_id()
        token = self.context.recipient_id + oscore.shortest(request.number)
        datagram = coap.write_datagram(Datagram(CONFIRMABLE, number, token, protected))
        self.asking = OwnRequest(
            content, request, number, token, datagram, self.is_challenged, is_repeated
        )

    def give_up(self):
        """Something else is more urgent than the answer."""
        self.asking, self.is_lost = None, False

    def answer(self, ticket, topic, content):
        """The topic stands for the resource, in case that a follow begins with this answer."""
        asked = self.asked
        is_open = asked and asked.ticket == ticket and asked.stage in (OPEN, ACKNOWLEDGED)
        if not is_open:
            raise Refused("gone")  # 4
        check_size(content)  # 6
        goes_on(content)  # 7
        # The request has to ask for a follow, and the answer to agree (section 2.7).
        begins = asked.request.follows and content.values(OBSERVE) == [oscore.FOLLOW]
        over = [
            follower
            for follower in self.followers
            if (begins and follower.topic == topic)
            or (asked.request.follows and follower.token == asked.token)
        ]
        if begins and len(self.followers) - len(over) >= self.room:
            raise Refused("no-room")  # 8
        self._give(self.context.protect_answer(asked.request, content), asked.stage == OPEN)  # 9
        for follower in over:
            self._drop(follower.number)
        if begins:
            number = asked.request.number
            self.followers.append(Follower(topic, number, asked.token, asked.request))

    def tell(self, topic, content):
        """The application says how the resource is now."""
        follower = next((one for one in self.followers if one.topic == topic), None)
        if follower is None:
            return "nobody"
        if self.news or self._lacks() == "store-first":
            follower.is_behind = True
            return "later"
        self.context.need(self._numbers())  # 5
        check_size(content)  # 6
        has_more = goes_on(content)  # 7
        protected = self.context.protect_answer(follower.request, content)  # 9
        number = self._new_id()
        datagram = Datagram(CONFIRMABLE, number, follower.token, protected)
        self.news = News(follower.number, number, coap.write_datagram(datagram))
        self.followers.remove(follower)
        if has_more:
            follower.is_behind = False
            self.followers.append(follower)
        return "sent"

    def forget(self, follow_id):
        """The application does not want to follow this any more."""
        self.follows = [follow for follow in self.follows if follow.id != follow_id]
        self.ended = [ended for ended in self.ended if ended != follow_id]

    def is_stored(self, number, key):
        """The keys count from 1. A number of an earlier one says nothing about this one."""
        if key != self.keys:
            return
        self.context.is_stored(number)
        if self.storing is not None and number >= self.storing:
            self.storing = None

    # What several of these need

    def _new_id(self):
        number = self.next_id
        self.next_id = (number + 1) % 2**16
        return number

    def _numbers(self):
        """How many have to be left, so that a request that waits can be answered (1.7)."""
        return 2 if self.asked and self.asked.stage in WITHOUT_ANSWER else 1

    def _lacks(self):
        """Why there is no number for another message, or None if there is one."""
        try:
            self.context.need(self._numbers())
        except Refused as refusal:
            return str(refusal)
        return None

    def _token_for(self, number, token):
        """The token of an answer to the request with this number, which has this token."""
        known = self.context.sender_id + oscore.shortest(number)
        return known if self.knows_tokens and len(known) <= LONGEST_TOKEN else token

    def _give(self, protected, at_once):
        """An answer or a challenge goes in the acknowledgement, or in a message of its own."""
        asked = self.asked
        asked.answer, asked.stage = protected, ANSWERED
        if not asked.is_confirmable:
            asked.to_first = asked.address, NOT_CONFIRMABLE, self._new_id(), asked.token
        elif at_once:
            asked.to_first = asked.address, ACKNOWLEDGEMENT, asked.id, asked.token
        else:
            asked.stage, asked.own_id, asked.repetition = ON_ITS_WAY, self._new_id(), Repetition()

    def _drop(self, number):
        """If a follow has begun with the request with this number, it is over."""
        follower = next((one for one in self.followers if one.number == number), None)
        if follower:
            self.followers.remove(follower)
            if self.news and self.news.number == number:
                self.news = None

    def _end_follows(self, number=None):
        """Everything is over that this node follows, or what has no news after this number."""
        over = [
            follow
            for follow in self.follows
            if number is None or follow.latest is None or follow.latest < number
        ]
        self.ended += [follow.id for follow in over]
        self.follows = [follow for follow in self.follows if follow not in over]

    # What arrives

    def receive(self, now, random, address, data):
        datagram = coap.read_datagram(data)
        if datagram.message.code == EMPTY:
            return self._receive_empty(now, address, datagram)
        if coap.is_answer(datagram.message.code):
            return self._receive_answer(now, random, address, datagram)
        return self._receive_request(now, address, datagram)

    def _receive_empty(self, now, address, datagram):
        """Section 2.3."""
        if datagram.type == CONFIRMABLE:  # a ping
            self.reply = address, empty(RESET, datagram.id)
            return ("nothing",)
        about = self._about(address, datagram)
        if about is None:
            raise Refused("unexpected")
        if about is self.asking:
            about.patient_until = now + PATIENCE
        elif about is self.asked:
            about.stage = ANSWERED
            if datagram.type == RESET:
                self._drop(about.request.number)
        else:
            self.news = None
            if datagram.type == RESET:
                self._drop(about.number)
        return ("nothing",)

    def _about(self, address, datagram):
        """The message that waits for this acknowledgement or takes this reset, or None."""
        asking, asked, news = self.asking, self.asked, self.news
        if (
            asking
            and datagram.type == ACKNOWLEDGEMENT
            and asking.id == datagram.id
            and asking.repetition.times
            and asking.patient_until is None
            and address in self._places()
        ):
            return asking
        if (
            asked
            and asked.stage == ON_ITS_WAY
            and asked.own_id == datagram.id
            and asked.repetition.times
            and address in self._places(asked.address)
        ):
            return asked
        if news and news.id == datagram.id and news.repetition.times and address in self._places():
            return news
        return None

    def _receive_answer(self, now, random, address, datagram):
        kind, number, token, message = datagram
        asking, follow = self.asking, None
        if not (
            asking and asking.token == token and (kind != ACKNOWLEDGEMENT or asking.id == number)
        ):
            asking = None
            if kind != ACKNOWLEDGEMENT:
                follow = next((one for one in self.follows if one.token == token), None)
            if follow is None:
                if kind == CONFIRMABLE and self._is_ours(datagram):
                    self.reply = address, empty(RESET, number)
                raise Refused("unexpected")
        try:
            content = self.context.verify_answer((asking or follow).request, message)
        except Refused as refusal:
            if follow and kind == CONFIRMABLE and str(refusal) == "not-new":
                self.reply = address, empty(ACKNOWLEDGEMENT, number)
            raise
        self.accepted += 1
        self.came_from(address)
        if kind == CONFIRMABLE:
            self.reply = address, empty(ACKNOWLEDGEMENT, number)

        latest = oscore.read_stated(message.first(OSCORE)).number
        is_challenge = content.code == coap.UNAUTHORIZED and (
            oscore.is_challenge_value(content.first(ECHO))
        )
        if is_challenge:
            self.is_challenged = True
            self.follows = [one for one in self.follows if one is not follow]
            self._end_follows(latest)
        elif asking and asking.has_proof:
            self.is_challenged = False
        if asking:
            self.asking = None
        if asking and is_challenge:
            return self._repeat(asking)
        has_more = content.first(OBSERVE) is not None and content.code >> 5 == 2
        silent_at = now + holds_for(content) + SHORTEST_SILENCE
        silent_at += random % (LONGEST_SILENCE - SHORTEST_SILENCE + 1)
        if asking and has_more:
            self.follow_ids += 1
            follow = Follow(self.follow_ids, token, asking.request, latest, silent_at)
            self.follows.append(follow)
            return "follow", follow.id, content
        if asking:
            return "answer", content
        if has_more:
            follow.latest, follow.silent_at = latest, silent_at
            return "news", follow.id, content
        self.follows = [one for one in self.follows if one is not follow]
        return "end", follow.id, content

    def _repeat(self, asking):
        """What becomes of a request that was challenged (section 2.5)."""
        if asking.content.code in HARMLESS_TWICE and not asking.is_repeated:
            try:
                self._ask(asking.content, is_repeated=True)
                return ("nothing",)
            except Refused:  # there is no number left for it
                pass
        return ("restarted",)

    def _receive_request(self, now, address, datagram):
        """Section 2.6."""
        kind, number, token, message = datagram
        try:
            content, request = self.context.verify_request(message)
        except Refused as refusal:
            if str(refusal) == "not-new" and self._is_copy(now, address, datagram):
                return ("nothing",)
            raise
        asked = self.asked = OtherRequest(
            number, self._token_for(request.number, token), address, kind == CONFIRMABLE,
            request, message.payload[-aes_ccm.TAG_SIZE :], arrived=now,
        )  # fmt: skip
        if content is None:
            asked.stage = NEEDS_CHALLENGE
            if self.last_challenge is not None:
                asked.due = self.last_challenge + BETWEEN_CHALLENGES
            if now >= asked.due:
                self._challenge(now, at_once=True)
            elif asked.is_confirmable:
                self.reply = address, empty(ACKNOWLEDGEMENT, number)
            return ("nothing",)
        self.accepted += 1
        self.came_from(address)
        self.tickets += 1
        asked.ticket, asked.due = self.tickets, now + TIME_TO_ANSWER
        if asks_to_stop(content):
            for follower in [one for one in self.followers if one.token == asked.token]:
                self._drop(follower.number)
        return "request", asked.ticket, content

    def _is_copy(self, now, address, datagram):
        """Whether this is the last request once more, and gets a reply."""
        asked = self.asked
        is_same = asked and datagram.message.payload[-aes_ccm.TAG_SIZE :] == asked.tag
        if not is_same or datagram.type != CONFIRMABLE or now >= asked.arrived + TIME_FOR_COPIES:
            return False
        if asked.second is None or now >= asked.second + 1_000:
            asked.second, asked.replies = now, 0
        if asked.replies == COPIES_IN_A_SECOND:
            return False
        asked.replies += 1
        # Only a copy that gets a reply shows an address, now or later (section 2.2).
        if asked.ticket and address != self.seen:
            self.other = address
        token = self._token_for(asked.request.number, datagram.token)
        header, first = (datagram.id, token, address), (asked.id, asked.token, asked.address)
        if asked.answer or not asked.is_confirmable or header != first:
            asked.to_copy = address, ACKNOWLEDGEMENT, datagram.id, token
        else:
            self.reply = address, empty(ACKNOWLEDGEMENT, datagram.id)
            if asked.stage == OPEN:
                asked.stage = ACKNOWLEDGED
        return True

    def _challenge(self, now, at_once):
        self.last_challenge = now
        self._give(self.context.challenge(self.asked.request), at_once)

    # What is due. The order is that of README.md in the folder of the vectors

    def poll(self, now, random):
        waits = []
        due = (
            self._poll_reply()
            or self._poll_storage()
            or self._poll_asked(now, random, waits)
            or self._poll_asking(now, random, waits)
            or self._poll_news(now, random, waits)
            or self._poll_follows(now, waits)
        )
        if due:
            return due
        return ("wait", min(waits)) if waits else ("idle",)

    def _poll_reply(self):
        reply, self.reply = self.reply, None
        return reply and ("send", *reply)

    def _poll_storage(self):
        context = self.context
        is_short = (
            context.stored - context.next < FEW_NUMBERS and context.next < oscore.MOST_NUMBERS
        )
        if is_short and self.storing is None:
            number = context.reserve(ONE_BLOCK)
            if number > context.stored:
                self.storing = number
                return "store", number, self.keys
        return None

    def _poll_asked(self, now, random, waits):
        """What the request of the other node needs."""
        asked = self.asked
        if asked is None:
            return None
        if asked.stage == NEEDS_CHALLENGE and now >= asked.due:
            self._challenge(now, at_once=False)
        for receiver in ("to_first", "to_copy"):
            target = getattr(asked, receiver)
            if target and asked.answer:
                setattr(asked, receiver, None)
                address, *header = target
                return "send", address, coap.write_datagram(Datagram(*header, asked.answer))
        if asked.stage == OPEN and asked.is_confirmable:
            if now >= asked.due:
                asked.stage = ACKNOWLEDGED
                return "send", asked.address, empty(ACKNOWLEDGEMENT, asked.id)
            waits.append(asked.due)
        if asked.stage == NEEDS_CHALLENGE:
            waits.append(asked.due)
        if asked.stage == ON_ITS_WAY:
            places = self._places(asked.address)
            address = asked.repetition.next_address(now, random, places)
            if address is not None:
                datagram = Datagram(CONFIRMABLE, asked.own_id, asked.token, asked.answer)
                return "send", address, coap.write_datagram(datagram)
            if asked.repetition.is_over:
                asked.stage = ANSWERED
                self._drop(asked.request.number)
                if asked.ticket:  # a challenge does not count
                    self.given_up += 1
            else:
                waits.append(asked.repetition.due)
        return None

    def _poll_asking(self, now, random, waits):
        """The node's own request."""
        if self.is_lost:
            self.is_lost = False
            return ("no-answer",)
        asking = self.asking
        if asking is None:
            return None
        if asking.patient_until is None:
            places = self._places(self._home())
            address = asking.repetition.next_address(now, random, places)
            if address is not None:
                return "send", address, asking.datagram
            is_over, wait = asking.repetition.is_over, asking.repetition.due
        else:
            is_over, wait = now >= asking.patient_until, asking.patient_until
        if is_over:
            self.asking = None
            self.given_up += 1
            return ("no-answer",)
        waits.append(wait)
        return None

    def _poll_news(self, now, random, waits):
        news = self.news
        if news:
            address = news.repetition.next_address(now, random, self._places(self._home()))
            if address is not None:
                return "send", address, news.datagram
            if news.repetition.is_over:
                self._drop(news.number)
                self.news = None
                self.given_up += 1
            else:
                waits.append(news.repetition.due)
        behind = next((one for one in self.followers if one.is_behind), None)
        if behind and not self.news and self._lacks() is None:
            behind.is_behind = False
            return "behind", behind.topic
        return None

    def _poll_follows(self, now, waits):
        """What this node follows. Of several that are over, the one that began first comes out."""
        over = self.ended + [follow.id for follow in self.follows if now >= follow.silent_at]
        if over:
            self.forget(min(over))
            return "silent", min(over)
        waits += [follow.silent_at for follow in self.follows]
        return None

    # What can be asked without changing anything

    def belongs(self, address, data):
        """Whether a datagram is for this conversation, as far as anybody can see (2.2)."""
        try:
            datagram = coap.read_datagram(data)
            if datagram.message.code == EMPTY and datagram.type == CONFIRMABLE:
                return address in self._places()
            if datagram.message.code == EMPTY:
                return self._about(address, datagram) is not None
            if coap.is_answer(datagram.message.code):
                return self._is_ours(datagram)
            self.context.look_at(datagram.message, is_request=True)
            return True
        except (Refused, Unreadable):
            return False

    def _is_ours(self, datagram):
        """Whether an answer is protected and names this node at the front of its token."""
        is_protected = bool(datagram.message.values(OSCORE))
        return is_protected and datagram.token.startswith(self.context.recipient_id)

    def health(self):
        """The seven words that the handshake has to know (sections 3.9 and 3.10)."""
        if self.asking:
            business = "asking" if self.asking.patient_until is None else "promised"
        elif self.news or (self.asked and self.asked.stage != ANSWERED):
            business = "open"
        else:
            business = "quiet"
        return (
            self.context.recipient_id, self.accepted, self.given_up, self.context.wear(), business,
            self.seen, self.other,
        )  # fmt: skip


def empty(kind, number):
    return coap.write_datagram(Datagram(kind, number, b"", Message(EMPTY)))


def with_echo(content, echo):
    """The same request, and the value of a challenge in the place of its own (section 2.5)."""
    others = [option for option in content.options if option[0] != ECHO]
    options = sorted([*others, (ECHO, echo)], key=lambda option: option[0])
    return content._replace(options=tuple(options))


def check_size(content):
    if len(coap.write_message(content)) > MOST_IN_A_CONTENT:
        raise Refused("too-long")


def goes_on(content):
    """Whether a follow begins or goes on with this answer of the application."""
    has_observe = content.first(OBSERVE) is not None
    if has_observe and content.code >> 5 != 2:
        raise Refused("bad-content")
    return has_observe


def asks_to_stop(content):
    """Whether the Observe option of a request is 1. Zeros in front are allowed (1.6)."""
    value = content.first(OBSERVE)
    return value is not None and len(value) <= 3 and int.from_bytes(value, "big") == 1


def holds_for(content):
    """For how many milliseconds the state in an answer holds (section 2.7)."""
    value = content.first(MAX_AGE)
    seconds = DEFAULT_MAX_AGE if value is None or len(value) > 4 else int.from_bytes(value, "big")
    return seconds * 1_000
