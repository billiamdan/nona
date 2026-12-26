# SPDX-License-Identifier: MIT OR Apache-2.0
"""Makes 02-transport.txt: the conversation of two nodes, chapter 2, section 2.

In the stories content and datagrams are in hexadecimal, as they stand in the file. The head is at
the address 0a, the node at 0b, and a stranger at 0c. Every verb below carries out one line. The
result that it states has to be that of the model.
"""

from cases import crafted, datagrams
from cases.crafted import altered, damaged, message
from cases.vector_file import (
    Disagreement,
    VectorFile,
    from_hex,
    in_hex,
    or_none,
)
from model import coap, oscore, transport
from model.coap import (
    ACKNOWLEDGEMENT,
    CONFIRMABLE,
    DELETE,
    ECHO,
    FETCH,
    GET,
    IPATCH,
    MAX_AGE,
    NOT_CONFIRMABLE,
    OBSERVE,
    PATCH,
    POST,
    PUT,
    URI_PATH,
)
from model.refusals import Refused, Unreadable

FILE = VectorFile("""
Test vectors for the transport of messages: chapter 2 of the specification,
section 2. README.md in this folder explains the notation.

A story begins with its title, and nothing carries over from the one before.
Each line after it is something that happens to a node, and what comes out:

  peer NODE SECRET SALT ID_CONTEXT SENDER_ID RECIPIENT_ID STORED ADDRESS MESSAGE_ID PLACES TOKENS = ok
  stored NODE NUMBER KEY = ok                    a number is stored now
  rekey NODE SECRET SALT ID_CONTEXT SENDER_ID RECIPIENT_ID STORED = ok
  came-from NODE ADDRESS = ok                    the last message of the handshake
  ask NODE MESSAGE = ok                          the application asks
  answer NODE TICKET TOPIC MESSAGE = ok          the application answers
  tell NODE TOPIC MESSAGE = sent                 the application says how something is now
  give-up NODE = ok                              the application does not wait for its answer
  forget NODE FOLLOW = ok                        the application does not follow any more
  address NODE ADDRESS = ok                      the other node is at this address now
  receive NODE TIME RANDOM ADDRESS BYTES = ...   a datagram arrives
  poll NODE TIME RANDOM = ...                    what has to be done now
  belongs NODE ADDRESS BYTES = yes, or no        whether a datagram is for this conversation
  health NODE = ID ACCEPTED GIVEN_UP ...         how the conversation goes under this key

Any of them can also end in "refused NAME", and reading in "unreadable NAME".
In the stories the address of the head is 0a, that of the node 0b, and 0c is a
stranger. Times are in milliseconds. The last line gives the number of cases,
which is every line with a "=" except in comments.
""")


class Nodes:
    """Carries out the lines of a story, in the notation of README.md."""

    def __init__(self):
        self.conversations = {}

    def clear(self):
        self.conversations.clear()

    def answer(self, line):
        command, node, *words = line.split(" ")
        try:
            if command == "peer":
                self.conversations[node] = conversation_of(words)
                return "ok"
            result = self.carry_out(self.conversations[node], command, words)
        except Refused as refusal:
            return f"refused {refusal}"
        except Unreadable as reason:
            return f"unreadable {reason}"
        return shown(result)

    @staticmethod
    def carry_out(node, command, words):
        if command == "stored":
            return node.is_stored(*map(int, words))
        if command == "address":
            return node.set_address(or_none(words[0]))
        if command == "rekey":
            return node.replace_key(context_of(words))
        if command == "came-from":
            return node.came_from(from_hex(words[0]))
        if command == "ask":
            return node.ask(content_of(words[0]))
        if command == "give-up":
            return node.give_up()
        if command == "answer":
            ticket, topic, content = words
            return node.answer(int(ticket), int(topic), content_of(content))
        if command == "tell":
            return node.tell(int(words[0]), content_of(words[1]))
        if command == "forget":
            return node.forget(int(words[0]))
        if command == "receive":
            time, random, address, data = words
            return node.receive(int(time), int(random), from_hex(address), from_hex(data))
        if command == "poll":
            return node.poll(*map(int, words))
        if command == "belongs":
            return "yes" if node.belongs(*map(from_hex, words)) else "no"
        if command == "health":
            return node.health()
        raise ValueError(command)


def conversation_of(words):
    *context, address, first_id, room, tokens = words
    knows_tokens = {"known": True, "any": False}[tokens]
    return transport.Conversation(
        context_of(context), or_none(address), int(first_id, 16), int(room), knows_tokens
    )


def context_of(words):
    secret, salt, id_context, sender_id, recipient_id, stored = words
    ids = from_hex(sender_id), from_hex(recipient_id)
    return oscore.Context(from_hex(secret), from_hex(salt), or_none(id_context), *ids, int(stored))


def content_of(word):
    return coap.read_message(from_hex(word))


def shown(result):
    """The words that come out of a line."""
    words = result if type(result) is tuple else (result,)
    return "ok" if result is None else " ".join(map(shown_word, words))


def shown_word(word):
    if word is None:
        return "none"
    if isinstance(word, coap.Message):
        word = coap.write_message(word)
    return in_hex(word) if isinstance(word, bytes) else str(word)


NODES = Nodes()

# Secret, Master Salt and ID Context
KEY = "404142434445464748494a4b4c4d4e4f 5051525354555657 none"
SECOND_KEY = "505152535455565758595a5b5c5d5e5f - none"
THIRD_KEY = "606162636465666768696a6b6c6d6e6f - none"
IDS = {"head": "02 01", "node": "01 02"}  # Sender ID and Recipient ID
ADDRESS_OF_THE_OTHER = {"head": "0b", "node": "0a"}
FIRST_ID = {"head": "1000", "node": "2000"}
STRANGER = "0c"


# One line of the file each


def do(line, stated):
    return FILE.case(line, NODES.answer(line), stated)


def story(title, comment=""):
    FILE.blank()
    if comment:
        FILE.comment(comment)
    FILE.story(title)
    NODES.clear()


def asks(node, content, stated="ok"):
    do(f"ask {node} {content}", stated)


def gives_up(node):
    do(f"give-up {node}", "ok")


def answers(node, ticket, content, topic=0, stated="ok"):
    do(f"answer {node} {ticket} {topic} {content}", stated)


def tells(node, topic, content, stated="sent"):
    do(f"tell {node} {topic} {content}", stated)


def forgets(node, follow):
    do(f"forget {node} {follow}", "ok")


def gets(node, time, sender, datagram, stated, random=0):
    """A datagram arrives from this address."""
    do(f"receive {node} {time} {random} {sender} {datagram}", stated)


def polls(node, time, stated, random=0):
    do(f"poll {node} {time} {random}", stated)


def waits(node, time, until):
    polls(node, time, f"wait {until}")


def is_idle(node, time):
    polls(node, time, "idle")


def sends(node, time, to, stated, random=0):
    """The node sends a new datagram to this address. Returns the datagram.

    What is stated are its type, its message ID and its token, and if it matters its code and its
    options. The token of a request is written as the number of the request. The ID of the node
    that has asked belongs in front of that. Any other token has a = in front.
    """
    line = f"poll {node} {time} {random}"
    datagram = do(line, f"send {to} ...").split(" ")[2]
    context = NODES.conversations[node].context
    is_request = coap.is_request(bytes.fromhex(datagram)[1])
    kind, message_id, token, *more = stated.split(" ")
    token = token_of(token, context.recipient_id if is_request else context.sender_id)
    expected = " ".join([kind, message_id, in_hex(token), *more])
    result = datagrams.described(bytes.fromhex(datagram))
    if not f"{result} ".startswith(f"{expected} "):
        raise Disagreement(f"{line}\n  model:  {result}\n  stated: {expected}")
    return datagram


def token_of(token, asker=b"\x01"):
    """The bytes of a token that is written as in sends(). The head asks as 01."""
    return bytes.fromhex(token[1:]) if token.startswith("=") else asker + bytes.fromhex(token)


def repeats(node, time, to, datagram, random=0):
    """The node sends the same datagram again, to one address or to several."""
    for address in [to] if isinstance(to, str) else to:
        polls(node, time, f"send {address} {datagram}", random)


def acknowledges(node, time, to, message_id):
    polls(node, time, f"send {to} {ack(message_id)}")


def resets(node, time, to, message_id):
    polls(node, time, f"send {to} {reset(message_id)}")


def has_stored(node, number, key=1):
    do(f"stored {node} {number} {key}", "ok")


def replaces_key(node, stored=0, key=SECOND_KEY):
    do(f"rekey {node} {key} {IDS[node]} {stored}", "ok")


def is_given_address(node, address):
    do(f"address {node} {address}", "ok")


def had_handshake_with(node, address):
    """The last message of the handshake that has made the present key came from there."""
    do(f"came-from {node} {address}", "ok")


def belongs(node, sender, datagram, stated):
    do(f"belongs {node} {sender} {datagram}", stated)


def has_health(node, stated):
    do(f"health {node}", stated)


# Several lines


def starts(
    node, stored=0, address=None, first_id=None, room=4, is_ready=True, key=KEY, ids=None,
    tokens="known",
):  # fmt: skip
    """A node starts, and stores the next hundred numbers unless it is not ready for that."""
    ids, address = ids or IDS[node], address or ADDRESS_OF_THE_OTHER[node]
    first_id = first_id or FIRST_ID[node]
    do(f"peer {node} {key} {ids} {stored} {address} {first_id} {room} {tokens}", "ok")
    if is_ready:
        stores(node, stored + 100)


def stores(node, number, time=0, key=1):
    polls(node, time, f"store {number} {key}")
    has_stored(node, number, key)


def both_start(**parameters):
    starts("head", **parameters)
    starts("node", **parameters)


def exchange(time, content, number, message_id, ticket, reply=None):
    """The head asks something and gets its answer without any trouble. Returns both datagrams."""
    reply = reply or reading(215)
    asks("head", content)
    request = sends("head", time, "0b", f"con {message_id} {number}")
    gets("node", time + 10, "0a", request, f"request {ticket} {content}")
    answers("node", ticket, reply)
    answer = sends("node", time + 10, "0a", f"ack {message_id} {number}")
    gets("head", time + 20, "0b", answer, f"answer {reply}")
    return request, answer


def follow_begins(
    time=0, topic=7, number="00", message_id="1000", ticket=1, follow=1, content=None, reply=None,
    random=0,
):  # fmt: skip
    """The head asks to follow something, and the node agrees. Returns the request."""
    content, reply = content or FOLLOW, reply or update(215)
    asks("head", content)
    request = sends("head", time, "0b", f"con {message_id} {number} 0.05")
    gets("node", time + 10, "0a", request, f"request {ticket} {content}")
    answers("node", ticket, reply, topic)
    answer = sends("node", time + 10, "0a", f"ack {message_id} {number} 2.05")
    gets("head", time + 20, "0b", answer, f"follow {follow} {reply}", random)
    return request


# Another implementation has the key, too. It can ask and answer in ways that Nona never does


def others_partner_starts(room=4):
    """The node starts, and its partner is another implementation."""
    starts("node", room=room, tokens="any")


def others_ask(time, token, number, content, ticket, reply=None, topic=7):
    """Another implementation asks the node something, with a token of its own choice."""
    message_id = f"{0x1000 + number:04x}"
    request = others_request(message_id, token, number, content)
    gets("node", time, "0a", request, f"request {ticket} {content}")
    if reply:
        answers("node", ticket, reply, topic)
        sends("node", time, "0a", f"ack {message_id} {token}")


def others_request(message_id, token, number, content):
    """Whoever has the key of the head asks this, under this number."""
    protected = crafted.request(context_of(f"{KEY} {IDS['head']} 0".split(" ")), number, content)
    return datagram_of(CONFIRMABLE, message_id, token, protected)


def others_answer(message_id, token, number, content, own_number=None, kind=ACKNOWLEDGEMENT):
    """Whoever has the key of the node answers this to the request of the head with this number.

    The answer can have a number of its own. With another type it can be a notification.
    """
    context = context_of(f"{KEY} {IDS['node']} 0".split(" "))
    protected = crafted.answer(context, number, content, own_number)
    return datagram_of(kind, message_id, token, protected)


# Datagrams


def datagram_of(kind, message_id, token, content):
    datagram = coap.Datagram(kind, int(message_id, 16), token_of(token), content_of(content))
    return coap.write_datagram(datagram).hex()


def ack(message_id):
    return f"6000{message_id}"


def reset(message_id):
    return f"7000{message_id}"


def ping(message_id):
    return f"4000{message_id}"


def not_confirmable(datagram):
    return altered(datagram, type=NOT_CONFIRMABLE)


def confirmable(datagram):
    return altered(datagram, type=CONFIRMABLE)


def with_id(datagram, message_id):
    return altered(datagram, id=int(message_id, 16))


def with_token(datagram, token):
    """The token is written as in sends(), for a request of the head."""
    return altered(datagram, token=token_of(token))


# Content


def some_value(number):
    return b"\x18" + bytes([number])


def reading(number, *options):
    """An answer with this value."""
    return message(coap.CONTENT, *options, payload=some_value(number))


def update(number, *options):
    """The same as something that is followed."""
    return message(coap.CONTENT, (OBSERVE, b""), *options, payload=some_value(number))


def with_echo(content, value):
    return coap.write_message(transport.with_echo(content_of(content), value)).hex()


def proven(content, stored):
    """The same request with the proof that it is newer than the start with this number."""
    return with_echo(content, coap.integer(stored))


def challenge_with(stored):
    return message(coap.UNAUTHORIZED, (ECHO, coap.integer(stored)))


def follow(path):
    return message(GET, (OBSERVE, b""), (URI_PATH, path))


READ = message(GET, (URI_PATH, b"temp"))
FOLLOW = follow(b"temp")
STOP = message(GET, (OBSERVE, b"\x01"), (URI_PATH, b"temp"))
FOLLOW_A, FOLLOW_B, FOLLOW_C = follow(b"a"), follow(b"b"), follow(b"c")
SET = message(PUT, (URI_PATH, b"led"), payload=b"\xf5")
RUN = message(POST, (URI_PATH, b"gate"))
DONE = message(coap.CHANGED)
MISSING = message(coap.NOT_FOUND)


# The stories


def figures_of_rfc_7252():
    story(
        "RFC 7252, Figure 16: a request, and the answer in its acknowledgement",
        "The figures show messages without protection. Here they are protected.",
    )
    both_start()
    has_health("head", "01 0 0 fresh quiet none none")
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00 0.02 9:090002")
    waits("head", 0, 2000)
    has_health("head", "01 0 0 fresh asking none none")
    assert request == others_request("1000", "00", 0, READ), "the crafted ones are right"
    gets("node", 10, "0a", request, f"request 1 {READ}")
    has_health("node", "02 1 0 fresh open 0a none")
    answers("node", 1, reading(215))
    answer = sends("node", 10, "0a", "ack 1000 00 2.04 9:0100")
    is_idle("node", 10)
    has_health("node", "02 1 0 fresh quiet 0a none")
    gets("head", 20, "0b", answer, f"answer {reading(215)}")
    is_idle("head", 20)
    has_health("head", "01 1 0 fresh quiet 0b none")

    story("Figure 18: the request is lost")
    both_start()
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    waits("head", 1999, 2000)
    repeats("head", 2000, "0b", request)
    waits("head", 2000, 6000)
    gets("node", 2010, "0a", request, f"request 1 {READ}")
    answers("node", 1, reading(215))
    answer = sends("node", 2010, "0a", "ack 1000 00")
    gets("head", 2020, "0b", answer, f"answer {reading(215)}")
    is_idle("head", 2020)

    story("Figure 19: the answer is lost")
    both_start()
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, f"request 1 {READ}")
    answers("node", 1, reading(215))
    answer = sends("node", 10, "0a", "ack 1000 00")
    repeats("head", 2000, "0b", request)
    FILE.comment("The application does not hear of the repetition.")
    gets("node", 2010, "0a", request, "nothing")
    repeats("node", 2010, "0a", answer)
    is_idle("node", 2010)
    gets("head", 2020, "0b", answer, f"answer {reading(215)}")

    story("Figure 20: the answer takes time, and comes by itself")
    both_start()
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, f"request 1 {READ}")
    waits("node", 10, 1010)
    waits("node", 1009, 1010)
    acknowledges("node", 1010, "0a", "1000")
    is_idle("node", 1010)
    gets("head", 1020, "0b", ack("1000"), "nothing")
    waits("head", 1020, 31020)
    answers("node", 1, reading(215))
    separate = sends("node", 3000, "0a", "con 2000 00 2.04")
    waits("node", 3000, 5000)
    gets("head", 3010, "0b", separate, f"answer {reading(215)}")
    acknowledges("head", 3010, "0b", "2000")
    is_idle("head", 3010)
    gets("node", 3020, "0a", ack("2000"), "nothing")
    is_idle("node", 3020)

    story("Figure 20 again: the answer overtakes the acknowledgement")
    both_start()
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, f"request 1 {READ}")
    acknowledges("node", 1010, "0a", "1000")
    answers("node", 1, reading(215))
    separate = sends("node", 1011, "0a", "con 2000 00")
    gets("head", 1020, "0b", separate, f"answer {reading(215)}")
    acknowledges("head", 1020, "0b", "2000")
    gets("head", 1030, "0b", ack("1000"), "refused unexpected")
    is_idle("head", 1030)

    story("Figure 21: the head is restarted, and an answer arrives that it does not expect")
    both_start()
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    starts("head", stored=100, first_id="5000")
    gets("node", 10, "0a", request, f"request 1 {READ}")
    acknowledges("node", 1010, "0a", "1000")
    gets("head", 1020, "0b", ack("1000"), "refused unexpected")
    is_idle("head", 1020)
    answers("node", 1, reading(215))
    separate = sends("node", 2000, "0a", "con 2000 00")
    gets("head", 2010, "0b", separate, "refused unexpected")
    resets("head", 2010, "0b", "2000")
    is_idle("head", 2010)
    gets("node", 2020, "0a", reset("2000"), "nothing")
    is_idle("node", 2020)

    story(
        "Figure 22: a request that is not confirmable",
        "Another implementation may send such a request. The type is not protected, so here it is "
        "changed on the way.",
    )
    both_start()
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", not_confirmable(request), f"request 1 {READ}")
    is_idle("node", 10)
    is_idle("node", 1500)
    answers("node", 1, reading(215))
    answer = sends("node", 1500, "0a", "non 2000 00 2.04")
    is_idle("node", 1500)
    gets("head", 1510, "0b", answer, f"answer {reading(215)}")
    is_idle("head", 1510)
    FILE.comment("The same once more gets no reply.")
    gets("node", 1520, "0a", not_confirmable(request), "refused not-new")
    is_idle("node", 1520)
    FILE.comment("A copy whose type somebody has changed gets the answer in an acknowledgement.")
    gets("node", 1530, "0a", request, "nothing")
    sends("node", 1530, "0a", "ack 1000 00 2.04")
    is_idle("node", 1530)


def repeating():
    story("Nobody answers: five times, and every wait is twice as long as the one before")
    starts("head")
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    waits("head", 0, 2000)
    for time, until in ((2000, 6000), (6000, 14000), (14000, 30000), (30000, 62000)):
        waits("head", time - 1, time)
        repeats("head", time, "0b", request)
        waits("head", time, until)
    polls("head", 62000, "no-answer")
    has_health("head", "01 0 1 fresh quiet none none")
    is_idle("head", 62000)
    FILE.comment("Then the next request may go.")
    asks("head", READ)
    sends("head", 62000, "0b", "con 1001 01")
    FILE.comment("With another key the counts begin again.")
    replaces_key("head")
    has_health("head", "01 0 0 fresh quiet none none")

    story(
        "The first wait has up to 3 seconds, and the last time is then 45 seconds after the first"
    )
    starts("head")
    asks("head", READ)
    request = sends("head", 100000, "0b", "con 1000 00", random=1000)
    waits("head", 100000, 103000)
    FILE.comment("The random number matters the first time only.")
    for time, until in ((103000, 109000), (109000, 121000), (121000, 145000), (145000, 193000)):
        repeats("head", time, "0b", request, random=77)
        waits("head", time, until)
    polls("head", 193000, "no-answer")

    story("What the random number does")
    starts("head")
    time = 0
    for number, (random, wait) in enumerate(
        ((1, 2001), (1001, 2000), (1002, 2001), (2**32 - 1, 2619))
    ):
        message_id = f"{0x1000 + number:04x}"
        asks("head", READ)
        sends("head", time, "0b", f"con {message_id} {number:02x}", random=random)
        waits("head", time, time + wait)
        gets("head", time + 1, "0b", ack(message_id), "nothing")
        polls("head", time + 30001, "no-answer")
        time += 100000

    story("The token is the number of the request, in as few bytes as it needs")
    for number, token in (
        (0, "00"),
        (255, "ff"),
        (256, "0100"),
        (65535, "ffff"),
        (65536, "010000"),
    ):
        starts("head", stored=number)
        asks("head", READ)
        sends("head", 0, "0b", f"con 1000 {token}")

    story("A node that wakes up late")
    starts("head")
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    FILE.comment("The next wait begins when the message has really gone out.")
    repeats("head", 5000, "0b", request)
    waits("head", 5000, 9000)
    repeats("head", 45000, "0b", request)
    waits("head", 45000, 53000)
    FILE.comment("It has gone out only three times, but the 45 seconds are over.")
    polls("head", 53000, "no-answer")
    asks("head", READ)
    sends("head", 60000, "0b", "con 1001 01")
    polls("head", 105001, "no-answer")
    is_idle("head", 105001)

    story("An acknowledgement, and then no answer for 30 seconds")
    both_start()
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, f"request 1 {READ}")
    acknowledges("node", 1010, "0a", "1000")
    gets("head", 1020, "0b", ack("1000"), "nothing")
    waits("head", 1020, 31020)
    gets("head", 5000, "0b", ack("1000"), "refused unexpected")
    waits("head", 31019, 31020)
    polls("head", 31020, "no-answer")
    is_idle("head", 31020)
    FILE.comment("The answer comes too late, and the node hears that nobody waits for it.")
    answers("node", 1, reading(215))
    separate = sends("node", 31500, "0a", "con 2000 00")
    gets("head", 31510, "0b", separate, "refused unexpected")
    resets("head", 31510, "0b", "2000")
    gets("node", 31520, "0a", reset("2000"), "nothing")
    is_idle("node", 31520)

    story("An answer of its own is repeated, too, until it is acknowledged")
    both_start()
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, f"request 1 {READ}")
    acknowledges("node", 1010, "0a", "1000")
    gets("head", 1020, "0b", ack("1000"), "nothing")
    answers("node", 1, reading(215))
    separate = sends("node", 2000, "0a", "con 2000 00")
    repeats("node", 4000, "0a", separate)
    waits("node", 4000, 8000)
    gets("head", 4010, "0b", separate, f"answer {reading(215)}")
    FILE.comment(
        "Its acknowledgement is lost. When the answer comes once more, the head does not wait for "
        "it any more."
    )
    acknowledges("head", 4010, "0b", "2000")
    repeats("node", 8000, "0a", separate)
    gets("head", 8010, "0b", separate, "refused unexpected")
    resets("head", 8010, "0b", "2000")
    gets("node", 8020, "0a", reset("2000"), "nothing")
    is_idle("node", 8020)


def copies_of_a_request():
    story("The same answer goes out five times at most")
    both_start()
    request, answer = exchange(0, READ, "00", "1000", 1)
    for time in range(100, 104):
        gets("node", time, "0a", request, "nothing")
        repeats("node", time, "0a", answer)
    gets("node", 104, "0a", request, "refused not-new")
    is_idle("node", 104)

    story("A request is repeated while the application still works on it")
    both_start()
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, f"request 1 {READ}")
    gets("node", 500, "0a", request, "nothing")
    acknowledges("node", 500, "0a", "1000")
    is_idle("node", 500)
    FILE.comment("From now on the answer has to come by itself. A copy gets it at once.")
    answers("node", 1, reading(215))
    separate = sends("node", 600, "0a", "con 2000 00")
    waits("node", 600, 2600)
    gets("node", 2100, "0a", request, "nothing")
    answer = sends("node", 2100, "0a", "ack 1000 00 2.04")
    waits("node", 2100, 2600)
    gets("node", 2200, "0a", ack("2000"), "nothing")
    is_idle("node", 2200)
    gets("node", 2300, "0a", request, "nothing")
    repeats("node", 2300, "0a", answer)
    gets("head", 2310, "0b", answer, f"answer {reading(215)}")
    is_idle("head", 2310)
    FILE.comment("The head does not wait for the other one any more, and says so.")
    gets("head", 2320, "0b", separate, "refused unexpected")
    resets("head", 2320, "0b", "2000")

    story("No more than four replies in one second, and none after a minute")
    both_start()
    request, answer = exchange(0, RUN, "00", "1000", 1, reply=DONE)
    for time in range(100, 104):
        gets("node", time, STRANGER, request, "nothing")
        repeats("node", time, STRANGER, answer)
    gets("node", 104, STRANGER, request, "refused not-new")
    gets("node", 1099, "0a", request, "refused not-new")
    is_idle("node", 1099)
    FILE.comment("The second is over. It began with the first of the four.")
    gets("node", 1100, STRANGER, request, "nothing")
    repeats("node", 1100, STRANGER, answer)
    FILE.comment("The real sender would be next after two seconds at the earliest.")
    gets("node", 2010, "0a", request, "nothing")
    repeats("node", 2010, "0a", answer)
    gets("node", 60009, "0a", request, "nothing")
    repeats("node", 60009, "0a", answer)
    gets("node", 60010, "0a", request, "refused not-new")
    is_idle("node", 60010)

    story(
        "Somebody has changed the header of the copy that arrives first",
        "Anybody can change the header and pass on such a copy first. The command is carried out "
        "once, and its sender hears of it.",
    )
    changes = (
        (lambda request: with_id(request, "7777"), "ack 7777 00"),
        (lambda request: with_token(request, "=77"), "ack 1000 00"),
        (not_confirmable, "non 2000 00"),
        (lambda request: with_token(request, "="), "ack 1000 00"),
    )
    for change, to_the_stranger in changes:
        both_start()
        asks("head", RUN)
        request = sends("head", 0, "0b", "con 1000 00")
        gets("node", 5, STRANGER, change(request), f"request 1 {RUN}")
        answers("node", 1, DONE)
        sends("node", 5, STRANGER, to_the_stranger)
        gets("node", 10, "0a", request, "nothing")
        answer = sends("node", 10, "0a", "ack 1000 00 2.04")
        is_idle("node", 10)
        gets("head", 20, "0b", answer, f"answer {DONE}")

    story("The same, and the application takes its time")
    for message_id, sender in (("7777", "0a"), ("1000", STRANGER)):
        both_start()
        asks("head", RUN)
        request = sends("head", 0, "0b", "con 1000 00")
        gets("node", 5, sender, with_id(request, message_id), f"request 1 {RUN}")
        FILE.comment(
            "There is no answer yet. The node remembers where this one has to go to as well."
        )
        gets("node", 10, "0a", request, "nothing")
        waits("node", 10, 1005)
        acknowledges("node", 1005, sender, message_id)
        answers("node", 1, DONE)
        answer = sends("node", 1500, "0a", "ack 1000 00 2.04")
        sends("node", 1500, sender, "con 2000 00")
        gets("head", 1510, "0b", answer, f"answer {DONE}")

    story(
        "It makes no difference if somebody has changed the token",
        "The token of a request is the ID of the node that answers, 01 here, and the number of the "
        "request. So the node knows it by itself.",
    )
    for token in ("=77", "=", "=0177", "=0200", "=0102030405060708"):
        both_start()
        asks("head", RUN)
        request = sends("head", 0, "0b", "con 1000 00")
        gets("node", 5, "0a", with_token(request, token), f"request 1 {RUN}")
        acknowledges("node", 1005, "0a", "1000")
        gets("head", 1010, "0b", ack("1000"), "nothing")
        FILE.comment(
            "The head does not repeat its request any more. It gets its answer all the same."
        )
        answers("node", 1, DONE)
        separate = sends("node", 1500, "0a", "con 2000 00")
        gets("head", 1510, "0b", separate, f"answer {DONE}")
        acknowledges("head", 1510, "0b", "2000")
        gets("node", 1520, "0a", ack("2000"), "nothing")
        is_idle("node", 1520)
    FILE.comment("A copy with another token is the same as one without a change.")
    both_start()
    asks("head", RUN)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 5, "0a", request, f"request 1 {RUN}")
    gets("node", 10, "0a", with_token(request, "=77"), "nothing")
    acknowledges("node", 10, "0a", "1000")
    answers("node", 1, DONE)
    sends("node", 20, "0a", "con 2000 00")
    gets("node", 30, STRANGER, with_token(request, "=77"), "nothing")
    sends("node", 30, STRANGER, "ack 1000 00")
    waits("node", 30, 2020)

    story("Somebody has changed the message ID, and the application is quick")
    both_start()
    asks("head", RUN)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 5, STRANGER, with_id(request, "7777"), f"request 1 {RUN}")
    gets("node", 10, "0a", request, "nothing")
    waits("node", 10, 1005)
    answers("node", 1, DONE)
    sends("node", 100, STRANGER, "ack 7777 00")
    answer = sends("node", 100, "0a", "ack 1000 00")
    is_idle("node", 100)
    gets("head", 110, "0b", answer, f"answer {DONE}")

    story("Of several changed copies the last one counts")
    both_start()
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, f"request 1 {READ}")
    gets("node", 20, STRANGER, request, "nothing")
    gets("node", 30, "0d", with_id(request, "7777"), "nothing")
    waits("node", 30, 1010)
    answers("node", 1, reading(215))
    sends("node", 40, "0a", "ack 1000 00")
    sends("node", 40, "0d", "ack 7777 00")
    is_idle("node", 40)
    FILE.comment("They count for the limit of four replies in one second.")
    asks("head", READ, "refused busy")
    starts("head", stored=100)
    asks("head", READ)
    request = sends("head", 100, "0b", "con 1000 64")
    gets("node", 110, "0a", request, f"request 2 {READ}")
    for time in range(120, 124):
        gets("node", time, STRANGER, request, "nothing")
    gets("node", 130, "0d", request, "refused not-new")
    gets("node", 140, "0a", request, "refused not-new")
    answers("node", 2, reading(215))
    sends("node", 200, "0a", "ack 1000 64")
    sends("node", 200, STRANGER, "ack 1000 64")
    is_idle("node", 200)

    story("Before it is answered, a newer request arrives")
    both_start()
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, f"request 1 {READ}")
    gets("node", 20, STRANGER, request, "nothing")
    starts("head", stored=100)
    asks("head", READ)
    request = sends("head", 100, "0b", "con 1000 64")
    gets("node", 110, "0a", request, f"request 2 {READ}")
    answers("node", 2, reading(215))
    sends("node", 110, "0a", "ack 1000 64")
    is_idle("node", 110)

    story("A request arrives twice before its answer goes out")
    both_start()
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, f"request 1 {READ}")
    answers("node", 1, reading(215))
    gets("node", 10, "0a", request, "nothing")
    answer = sends("node", 10, "0a", "ack 1000 00 2.04")
    repeats("node", 10, "0a", answer)
    is_idle("node", 10)


def newer_requests():
    story("A newer request takes the place of one that is not answered yet")
    both_start()
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, f"request 1 {READ}")
    acknowledges("node", 1010, "0a", "1000")
    gets("head", 1020, "0b", ack("1000"), "nothing")
    polls("head", 31020, "no-answer")
    asks("head", SET)
    request_2 = sends("head", 31020, "0b", "con 1001 01")
    gets("node", 31030, "0a", request_2, f"request 2 {SET}")
    answers("node", 1, reading(215), stated="refused gone")
    waits("node", 31030, 32030)
    answers("node", 2, DONE)
    answer = sends("node", 31030, "0a", "ack 1001 01")
    FILE.comment("There is one answer to a request.")
    answers("node", 2, DONE, stated="refused gone")
    answers("node", 3, DONE, stated="refused gone")
    answers("node", 0, DONE, stated="refused gone")
    gets("head", 31040, "0b", answer, f"answer {DONE}")
    FILE.comment("The older request is not remembered any more.")
    gets("node", 31050, "0a", request, "refused not-new")
    is_idle("node", 31050)

    story("A newer request also ends the repetition of an older answer")
    both_start()
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, f"request 1 {READ}")
    acknowledges("node", 1010, "0a", "1000")
    answers("node", 1, reading(215))
    separate = sends("node", 1100, "0a", "con 2000 00")
    waits("node", 1100, 3100)
    gets("head", 1110, "0b", separate, f"answer {reading(215)}")
    acknowledges("head", 1110, "0b", "2000")
    asks("head", READ)
    request_2 = sends("head", 1200, "0b", "con 1001 01")
    gets("node", 1210, "0a", request_2, f"request 2 {READ}")
    waits("node", 1210, 2210)
    gets("node", 1220, "0a", ack("2000"), "refused unexpected")

    story(
        "The same message ID does not make a repetition",
        "The head is restarted and begins with the same message ID as before. The number says that "
        "the request is new.",
    )
    both_start()
    request, answer = exchange(0, READ, "00", "1000", 1)
    starts("head", stored=100)
    asks("head", SET)
    request_2 = sends("head", 100, "0b", "con 1000 64")
    gets("node", 110, "0a", request_2, f"request 2 {SET}")
    answers("node", 2, DONE)
    sends("node", 110, "0a", "ack 1000 64")
    FILE.comment("Not even the same token does.")
    starts("head", stored=200)
    asks("head", SET)
    request_3 = sends("head", 200, "0b", "con 1000 c8")
    gets("node", 210, "0a", with_token(request_3, "64"), f"request 3 {SET}")

    story("What a stranger sends is not remembered")
    both_start()
    request, answer = exchange(0, READ, "00", "1000", 1)
    asks("head", READ)
    request_2 = sends("head", 100, "0b", "con 1001 01")
    gets("node", 105, "0a", damaged(request_2), "refused not-authentic")
    is_idle("node", 105)
    gets("node", 110, "0a", request_2, f"request 2 {READ}")
    answers("node", 2, reading(216))
    answer_2 = sends("node", 110, "0a", "ack 1001 01")
    FILE.comment("The head has not been answered yet, and this is not the answer.")
    gets("head", 115, "0b", damaged(answer_2), "refused not-authentic")
    waits("head", 115, 2100)
    gets("head", 120, "0b", answer_2, f"answer {reading(216)}")

    story("The application never answers")
    both_start()
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, f"request 1 {READ}")
    acknowledges("node", 5000, "0a", "1000")
    is_idle("node", 5000)
    is_idle("node", 1000000)


def figures_of_rfc_7641():
    story("RFC 7641, Figure 3: following a resource")
    both_start()
    follow_begins()
    waits("head", 20, 65020)
    is_idle("node", 20)
    tells("node", 7, update(216))
    news = sends("node", 1000, "0a", "con 2000 00 2.05 6:01")
    waits("node", 1000, 3000)
    gets("head", 1010, "0b", news, f"news 1 {update(216)}")
    acknowledges("head", 1010, "0b", "2000")
    waits("head", 1010, 66010)
    gets("node", 1020, "0a", ack("2000"), "nothing")
    is_idle("node", 1020)
    FILE.comment("Nobody follows this one.")
    tells("node", 8, update(1), "nobody")

    story(
        "Figure 4: a notification is lost, the last state is out of date, and the head asks again"
    )
    both_start()
    follow_begins(reply=update(215, (MAX_AGE, coap.integer(15))), random=2500)
    waits("head", 20, 22520)
    tells("node", 7, update(216))
    sends("node", 1000, "0a", "con 2000 00")
    polls("head", 22520, "silent 1")
    is_idle("head", 22520)
    asks("head", FOLLOW)
    request = sends("head", 22520, "0b", "con 1001 01 0.05")
    gets("node", 22530, "0a", request, f"request 2 {FOLLOW}")
    FILE.comment(
        "The new follow replaces the old one, and the notification that was on its way goes no "
        "further."
    )
    answers("node", 2, update(216), 7)
    answer = sends("node", 22530, "0a", "ack 1001 01 2.05")
    is_idle("node", 22530)
    gets("head", 22540, "0b", answer, f"follow 2 {update(216)}")
    tells("node", 7, update(217))
    sends("node", 30000, "0a", "con 2001 01")

    story("Figure 6: the head has forgotten the follow, and a reset ends it")
    both_start()
    follow_begins()
    forgets("head", 1)
    is_idle("head", 20)
    tells("node", 7, update(216))
    news = sends("node", 1000, "0a", "con 2000 00")
    gets("head", 1010, "0b", news, "refused unexpected")
    resets("head", 1010, "0b", "2000")
    is_idle("head", 1010)
    gets("node", 1020, "0a", reset("2000"), "nothing")
    is_idle("node", 1020)
    tells("node", 7, update(217), "nobody")


def tokens_of_follows():
    story("Another implementation ends the follow", "Such a request has the token of the follow.")
    others_partner_starts()
    others_ask(0, "=aabb", 0, FOLLOW, 1, update(215))
    tells("node", 7, update(216))
    sends("node", 100, "0a", "con 2000 =aabb 2.05")
    gets("node", 110, "0a", ack("2000"), "nothing")
    others_ask(1000, "=aabb", 1, STOP, 2)
    tells("node", 7, update(217), "nobody")
    answers("node", 2, reading(217))
    sends("node", 1000, "0a", "ack 1001 =aabb 2.04")
    FILE.comment("With another token it ends nothing.")
    others_partner_starts()
    others_ask(0, "=aabb", 0, FOLLOW, 1, update(215))
    others_ask(1000, "=ccdd", 1, STOP, 2, reading(215))
    tells("node", 7, update(216))
    sends("node", 1020, "0a", "con 2000 =aabb")

    story(
        "Somebody has changed the token of another implementation",
        "Another implementation chooses its tokens itself, so the node cannot know that somebody "
        "has changed one. It brings back the first.",
    )
    others_partner_starts()
    request = others_request("1000", "=aabb", 0, RUN)
    gets("node", 0, "0a", with_token(request, "=77"), f"request 1 {RUN}")
    gets("node", 10, "0a", request, "nothing")
    waits("node", 10, 1000)
    acknowledges("node", 1000, "0a", "1000")
    answers("node", 1, DONE)
    sends("node", 1500, "0a", "ack 1000 =aabb")
    sends("node", 1500, "0a", "con 2000 =77")
    gets("node", 1510, "0a", reset("2000"), "nothing")
    is_idle("node", 1510)
    gets("node", 1600, "0a", request, "nothing")
    sends("node", 1600, "0a", "ack 1000 =aabb")
    is_idle("node", 1600)
    FILE.comment("A follow that begins with such a request ends with its first news.")
    others_partner_starts()
    request = others_request("1000", "=aabb", 0, FOLLOW)
    gets("node", 0, "0a", with_token(request, "="), f"request 1 {FOLLOW}")
    answers("node", 1, update(215), 7)
    sends("node", 0, "0a", "ack 1000 =")
    gets("node", 10, "0a", request, "nothing")
    sends("node", 10, "0a", "ack 1000 =aabb")
    tells("node", 7, update(216))
    sends("node", 100, "0a", "con 2000 =")
    gets("node", 110, "0a", reset("2000"), "nothing")
    tells("node", 7, update(217), "nobody")

    story(
        "A changed token does not touch another follow",
        "The token 0100 is that of the follow. Somebody has given it to the next request.",
    )
    both_start()
    follow_begins()
    asks("head", STOP)
    request = sends("head", 1000, "0b", "con 1001 01 0.05 6:01")
    gets("node", 1010, "0a", with_token(request, "00"), f"request 2 {STOP}")
    tells("node", 7, update(216))
    news = sends("node", 1010, "0a", "con 2000 00")
    gets("head", 1020, "0b", news, f"news 1 {update(216)}")
    both_start()
    follow_begins()
    asks("head", READ)
    request = sends("head", 1000, "0b", "con 1001 01")
    gets("node", 1010, "0a", with_token(request, "00"), f"request 2 {READ}")
    answers("node", 2, reading(216))
    answer = sends("node", 1010, "0a", "ack 1001 01")
    gets("head", 1020, "0b", answer, f"answer {reading(216)}")
    tells("node", 7, update(217))
    news = sends("node", 1100, "0a", "con 2000 00")
    gets("head", 1110, "0b", news, f"news 1 {update(217)}")
    FILE.comment(
        "And a follow that begins with such a request has its own token, not that of the other one."
    )
    both_start()
    follow_begins(topic=1, content=FOLLOW_A)
    asks("head", FOLLOW_B)
    request = sends("head", 1000, "0b", "con 1001 01")
    gets("node", 1010, "0a", with_token(request, "00"), f"request 2 {FOLLOW_B}")
    answers("node", 2, update(2), 2)
    answer = sends("node", 1010, "0a", "ack 1001 01")
    gets("head", 1015, "0b", answer, f"follow 2 {update(2)}")
    tells("node", 1, update(1))
    news = sends("node", 1015, "0a", "con 2000 00")
    gets("head", 1016, "0b", news, f"news 1 {update(1)}")
    gets("node", 1017, "0a", ack("2000"), "nothing")
    tells("node", 2, update(22))
    news = sends("node", 1100, "0a", "con 2001 01")
    gets("head", 1110, "0b", news, f"news 2 {update(22)}")

    story("An answer that nobody acknowledges ends no other follow")
    both_start()
    follow_begins()
    asks("head", READ)
    request = sends("head", 1000, "0b", "con 1001 01")
    gets("node", 1010, "0a", request, f"request 2 {READ}")
    acknowledges("node", 2010, "0a", "1001")
    answers("node", 2, reading(216))
    separate = sends("node", 3000, "0a", "con 2000 01")
    FILE.comment("Its news gets through in the meantime.")
    tells("node", 7, update(217))
    news = sends("node", 3100, "0a", "con 2001 00")
    gets("head", 3110, "0b", news, f"news 1 {update(217)}")
    gets("node", 3120, "0a", ack("2001"), "nothing")
    for time in (5000, 9000, 17000, 33000):
        repeats("node", time, "0a", separate)
    is_idle("node", 65000)
    tells("node", 7, update(218))
    sends("node", 65000, "0a", "con 2002 00")

    story(
        "What the Observe option of a request can say",
        "Another implementation may write an integer with zeros in front.",
    )
    ends, means_nothing = "nobody", "sent"
    for value, stated in (
        ("01", ends), ("0001", ends), ("000001", ends), ("00000001", means_nothing),
        ("02", means_nothing), ("0100", means_nothing), ("0101", means_nothing),
        ("010000", means_nothing), ("81", means_nothing),
    ):  # fmt: skip
        others_partner_starts()
        others_ask(0, "=aabb", 0, FOLLOW, 1, update(215))
        content = message(GET, (OBSERVE, bytes.fromhex(value)), (URI_PATH, b"temp"))
        others_ask(1010, "=aabb", 1, content, 2)
        tells("node", 7, update(216), stated)


def how_a_follow_goes_on_and_ends():
    story("The node ends the follow")
    both_start()
    follow_begins()
    FILE.comment("An answer that is not of class 2 has no Observe option.")
    tells("node", 7, message(coap.NOT_FOUND, (OBSERVE, b"")), "refused bad-content")
    tells("node", 7, MISSING)
    news = sends("node", 1000, "0a", "con 2000 00 2.04")
    tells("node", 7, update(216), "nobody")
    FILE.comment("It is still repeated until it is acknowledged.")
    repeats("node", 3000, "0a", news)
    gets("head", 3010, "0b", news, f"end 1 {MISSING}")
    acknowledges("head", 3010, "0b", "2000")
    is_idle("head", 3010)
    gets("node", 3020, "0a", ack("2000"), "nothing")
    is_idle("node", 3020)
    follow_begins(4000, number="01", message_id="1001", ticket=2, follow=2)
    FILE.comment("An answer of class 2 without the option ends it as well.")
    tells("node", 7, reading(217))
    news = sends("node", 5000, "0a", "con 2001 01")
    gets("head", 5010, "0b", news, f"end 2 {reading(217)}")

    story("The node declines")
    both_start()
    asks("head", FOLLOW)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, f"request 1 {FOLLOW}")
    answers("node", 1, reading(215), 7)
    answer = sends("node", 10, "0a", "ack 1000 00 2.04")
    gets("head", 20, "0b", answer, f"answer {reading(215)}")
    is_idle("head", 20)
    tells("node", 7, update(216), "nobody")

    story("States in between are skipped")
    both_start()
    follow_begins()
    tells("node", 7, update(216))
    news = sends("node", 1000, "0a", "con 2000 00")
    tells("node", 7, update(217), "later")
    tells("node", 7, update(218), "later")
    waits("node", 1500, 3000)
    repeats("node", 3000, "0a", news)
    waits("node", 3000, 7000)
    gets("head", 3010, "0b", news, f"news 1 {update(216)}")
    acknowledges("head", 3010, "0b", "2000")
    gets("node", 3020, "0a", ack("2000"), "nothing")
    polls("node", 3020, "behind 7")
    is_idle("node", 3020)
    tells("node", 7, update(218))
    news = sends("node", 3030, "0a", "con 2001 00")
    gets("head", 3040, "0b", news, f"news 1 {update(218)}")
    FILE.comment("If the application says so by itself, nobody has to ask.")
    tells("node", 7, update(219), "later")
    gets("node", 3050, "0a", ack("2001"), "nothing")
    tells("node", 7, update(219))
    sends("node", 3060, "0a", "con 2002 00")
    gets("node", 3070, "0a", ack("2002"), "nothing")
    is_idle("node", 3070)

    story(
        "Asking again while there is news",
        "The head forgets the first follow and begins another one.",
    )
    both_start(room=1)
    follow_begins()
    asks("head", FOLLOW, "refused no-room")
    forgets("head", 1)
    tells("node", 7, update(1))
    news = sends("node", 990, "0a", "con 2000 00")
    follow_begins(1000, number="01", message_id="1001", ticket=2, follow=2, reply=update(2))
    FILE.comment(
        "What was under way for the old one comes too late, and is no news. Its reset does not "
        "concern the new one."
    )
    gets("head", 1030, "0b", news, "refused unexpected")
    resets("head", 1030, "0b", "2000")
    gets("node", 1040, "0a", reset("2000"), "refused unexpected")
    tells("node", 7, update(3))
    news = sends("node", 1100, "0a", "con 2001 01")
    gets("head", 1110, "0b", news, f"news 2 {update(3)}")

    story(
        "A follow is renewed, and then declined",
        "Another implementation renews a follow with the token that it already has.",
    )
    others_partner_starts()
    others_ask(0, "=aabb", 0, FOLLOW, 1, update(215))
    others_ask(1000, "=aabb", 1, FOLLOW, 2, update(216))
    tells("node", 7, update(217))
    sends("node", 1100, "0a", "con 2000 =aabb")
    gets("node", 1110, "0a", ack("2000"), "nothing")
    FILE.comment("A request that does not ask to follow does not touch it.")
    others_ask(2000, "=aabb", 2, READ, 3, reading(217))
    tells("node", 7, update(218))
    sends("node", 2100, "0a", "con 2001 =aabb")
    gets("node", 2110, "0a", ack("2001"), "nothing")
    others_ask(3000, "=aabb", 3, FOLLOW, 4, reading(218))
    tells("node", 7, update(219), "nobody")

    story("Several resources take turns")
    both_start()
    follow_begins(topic=1, content=FOLLOW_A)
    follow_begins(100, 2, "01", "1001", ticket=2, follow=2, content=FOLLOW_B)
    follow_begins(200, 3, "02", "1002", ticket=3, follow=3, content=FOLLOW_C)
    tells("node", 1, update(1))
    sends("node", 1000, "0a", "con 2000 00")
    tells("node", 3, update(3), "later")
    tells("node", 1, update(11), "later")
    tells("node", 2, update(2), "later")
    gets("node", 1010, "0a", ack("2000"), "nothing")
    polls("node", 1010, "behind 2")
    tells("node", 2, update(2))
    sends("node", 1010, "0a", "con 2001 01")
    waits("node", 1010, 3010)
    gets("node", 1020, "0a", ack("2001"), "nothing")
    polls("node", 1020, "behind 3")
    tells("node", 3, update(3))
    sends("node", 1020, "0a", "con 2002 02")
    tells("node", 2, update(22), "later")
    gets("node", 1030, "0a", ack("2002"), "nothing")
    polls("node", 1030, "behind 1")
    tells("node", 1, update(11))
    sends("node", 1030, "0a", "con 2003 00")
    gets("node", 1040, "0a", ack("2003"), "nothing")
    polls("node", 1040, "behind 2")
    is_idle("node", 1040)

    story("A follow ends while the news of another one is on its way")
    others_partner_starts(room=2)
    others_ask(0, "=a1", 0, FOLLOW_A, 1, update(1), 1)
    others_ask(100, "=a2", 1, FOLLOW_B, 2, update(2), 2)
    tells("node", 1, update(11))
    news = sends("node", 1000, "0a", "con 2000 =a1")
    others_ask(1110, "=a2", 2, STOP, 3, reading(2))
    tells("node", 2, update(22), "nobody")
    repeats("node", 3000, "0a", news)
    FILE.comment("It begins again, and is renewed. Neither concerns the first one.")
    others_ask(4000, "=a2", 3, FOLLOW_B, 4, update(22), 2)
    repeats("node", 7000, "0a", news)
    others_ask(8000, "=a2", 4, FOLLOW_B, 5, update(22), 2)
    repeats("node", 15000, "0a", news)
    gets("node", 15020, "0a", ack("2000"), "nothing")
    tells("node", 1, update(12))
    sends("node", 15030, "0a", "con 2001 =a1")
    tells("node", 2, update(23), "later")
    gets("node", 15040, "0a", ack("2001"), "nothing")
    polls("node", 15040, "behind 2")
    tells("node", 2, update(23))
    sends("node", 15040, "0a", "con 2002 =a2")

    story("There is no room for another follow", "Two nodes with room for two and for one.")
    starts("head", room=2)
    starts("node", room=1)
    follow_begins(content=FOLLOW_A, topic=1)
    asks("head", FOLLOW_B)
    request = sends("head", 100, "0b", "con 1001 01")
    gets("node", 110, "0a", request, f"request 2 {FOLLOW_B}")
    answers("node", 2, message(coap.NOT_FOUND, (OBSERVE, b"")), 2, "refused bad-content")
    answers("node", 2, update(2), 2, "refused no-room")
    answers("node", 2, reading(2), 2)
    answer = sends("node", 110, "0a", "ack 1001 01")
    gets("head", 120, "0b", answer, f"answer {reading(2)}")
    FILE.comment("The same resource once more is no other follow.")
    follow_begins(200, 1, "02", "1002", ticket=3, follow=2, content=FOLLOW_A)
    tells("node", 1, update(11))
    sends("node", 300, "0a", "con 2000 02")
    FILE.comment("Now the head itself has no room.")
    asks("head", FOLLOW_B, "refused no-room")
    asks("head", STOP)
    sends("head", 300, "0b", "con 1003 03")

    story("Another implementation uses the token of a follow for another resource")
    others_partner_starts()
    others_ask(0, "=aabb", 0, FOLLOW_A, 1, update(1), 1)
    others_ask(100, "=aabb", 1, FOLLOW_B, 2, update(2), 2)
    tells("node", 1, update(11), "nobody")
    tells("node", 2, update(22))
    sends("node", 200, "0a", "con 2000 =aabb")


def news_that_gets_lost():
    story("Nobody acknowledges a notification")
    both_start()
    follow_begins(topic=1, content=FOLLOW_A)
    follow_begins(100, 2, "01", "1001", ticket=2, follow=2, content=FOLLOW_B)
    tells("node", 1, update(1))
    has_health("node", "02 2 0 fresh open 0a none")
    news = sends("node", 1000, "0a", "con 2000 00")
    for time in (3000, 7000, 15000, 31000):
        repeats("node", time, "0a", news)
    tells("node", 2, update(2), "later")
    waits("node", 31000, 63000)
    FILE.comment(
        "That follow is over. Whether anybody still follows the other one shows when it has news."
    )
    polls("node", 63000, "behind 2")
    has_health("node", "02 2 1 fresh quiet 0a none")
    tells("node", 1, update(1), "nobody")
    tells("node", 2, update(2))
    sends("node", 63000, "0a", "con 2001 01")
    gets("node", 63010, "0a", ack("2001"), "nothing")
    is_idle("node", 63010)

    story("Nobody acknowledges an answer")
    both_start()
    follow_begins(topic=1, content=FOLLOW_A)
    asks("head", READ)
    request = sends("head", 100, "0b", "con 1001 01")
    gets("node", 110, "0a", request, f"request 2 {READ}")
    acknowledges("node", 1110, "0a", "1001")
    answers("node", 2, reading(215))
    has_health("node", "02 2 0 fresh open 0a none")
    separate = sends("node", 2000, "0a", "con 2000 01")
    for time in (4000, 8000, 16000, 32000):
        repeats("node", time, "0a", separate)
    is_idle("node", 64000)
    has_health("node", "02 2 1 fresh quiet 0a none")
    FILE.comment(
        "It has nothing to do with the follow. With this one another follow begins, and ends."
    )
    gets("head", 64000, "0b", ack("1001"), "nothing")
    has_health("head", "01 1 0 fresh promised 0b none")
    polls("head", 94000, "no-answer")
    has_health("head", "01 1 1 fresh quiet 0b none")
    asks("head", FOLLOW_B)
    request = sends("head", 94000, "0b", "con 1002 02")
    gets("node", 94010, "0a", request, f"request 3 {FOLLOW_B}")
    acknowledges("node", 95010, "0a", "1002")
    answers("node", 3, update(2), 2)
    separate = sends("node", 96000, "0a", "con 2001 02")
    for time in (98000, 102000, 110000, 126000):
        repeats("node", time, "0a", separate)
    is_idle("node", 158000)
    tells("node", 2, update(22), "nobody")
    tells("node", 1, update(11))
    sends("node", 158000, "0a", "con 2002 00")

    story("An answer and a notification do not wait for each other")
    both_start()
    follow_begins(topic=1, content=FOLLOW_A)
    follow_begins(100, 2, "01", "1001", ticket=2, follow=2, content=FOLLOW_B)
    tells("node", 1, update(1))
    news = sends("node", 1000, "0a", "con 2000 00")
    asks("head", READ)
    request = sends("head", 1000, "0b", "con 1002 02")
    gets("node", 1010, "0a", request, f"request 3 {READ}")
    acknowledges("node", 2010, "0a", "1002")
    tells("node", 2, update(2), "later")
    answers("node", 3, reading(215))
    separate = sends("node", 2500, "0a", "con 2001 02")
    waits("node", 2500, 3000)
    FILE.comment("Each of the two is repeated in its own time.")
    repeats("node", 3000, "0a", news)
    waits("node", 3000, 4500)
    repeats("node", 4500, "0a", separate)
    waits("node", 4500, 7000)
    gets("node", 4600, "0a", ack("2000"), "nothing")
    polls("node", 4600, "behind 2")
    tells("node", 2, update(2))
    sends("node", 4600, "0a", "con 2002 01")
    waits("node", 4600, 6600)
    gets("node", 4700, "0a", ack("2001"), "nothing")
    waits("node", 4700, 6600)
    gets("node", 4800, "0a", ack("2002"), "nothing")
    is_idle("node", 4800)

    story("An answer does not wait for a notification that nobody acknowledges")
    both_start()
    follow_begins()
    tells("node", 7, update(216))
    news = sends("node", 1000, "0a", "con 2000 00")
    for time in (3000, 7000, 15000, 31000):
        repeats("node", time, "0a", news)
    asks("head", READ)
    request = sends("head", 50000, "0b", "con 1001 01")
    gets("node", 50010, "0a", request, f"request 2 {READ}")
    acknowledges("node", 51010, "0a", "1001")
    answers("node", 2, reading(215))
    sends("node", 52000, "0a", "con 2001 01")
    waits("node", 52000, 54000)
    gets("node", 52010, "0a", ack("2001"), "nothing")
    waits("node", 52010, 63000)
    FILE.comment("The notification is given up all the same, and with it the follow.")
    is_idle("node", 63000)
    tells("node", 7, update(217), "nobody")

    story("The answer that begins a follow comes by itself")
    both_start()
    asks("head", FOLLOW)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, f"request 1 {FOLLOW}")
    acknowledges("node", 1010, "0a", "1000")
    gets("head", 1020, "0b", ack("1000"), "nothing")
    answers("node", 1, update(215), 7)
    separate = sends("node", 1100, "0a", "con 2000 00 2.05")
    tells("node", 7, update(216))
    news = sends("node", 1100, "0a", "con 2001 00 2.05")
    gets("head", 1110, "0b", separate, f"follow 1 {update(215)}")
    acknowledges("head", 1110, "0b", "2000")
    gets("head", 1111, "0b", news, f"news 1 {update(216)}")
    acknowledges("head", 1111, "0b", "2001")
    gets("node", 1120, "0a", ack("2001"), "nothing")
    gets("node", 1121, "0a", ack("2000"), "nothing")
    is_idle("node", 1121)
    tells("node", 7, update(217))
    sends("node", 1200, "0a", "con 2002 00")

    story(
        "A reset for the answer that begins a follow",
        "That ends the follow, and nobody needs the news any more that is on its way.",
    )
    both_start()
    asks("head", FOLLOW)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, f"request 1 {FOLLOW}")
    acknowledges("node", 1010, "0a", "1000")
    answers("node", 1, update(215), 7)
    sends("node", 1100, "0a", "con 2000 00 2.05")
    tells("node", 7, update(216))
    sends("node", 1100, "0a", "con 2001 00")
    gets("node", 1120, "0a", reset("2000"), "nothing")
    is_idle("node", 1120)
    tells("node", 7, update(216), "nobody")

    story("A notification overtakes the answer that begins the follow")
    both_start()
    asks("head", FOLLOW)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, f"request 1 {FOLLOW}")
    answers("node", 1, update(215), 7)
    answer = sends("node", 10, "0a", "ack 1000 00")
    tells("node", 7, update(216))
    news = sends("node", 100, "0a", "con 2000 00")
    gets("head", 110, "0b", news, f"follow 1 {update(216)}")
    acknowledges("head", 110, "0b", "2000")
    gets("head", 120, "0b", answer, "refused unexpected")
    waits("head", 120, 65110)

    story("A notification arrives twice, and one arrives late")
    both_start()
    follow_begins()
    tells("node", 7, update(216))
    news = sends("node", 1000, "0a", "con 2000 00")
    gets("head", 1010, "0b", news, f"news 1 {update(216)}")
    acknowledges("head", 1010, "0b", "2000")
    FILE.comment("The acknowledgement is lost.")
    repeats("node", 3000, "0a", news)
    gets("head", 3010, "0b", news, "refused not-new")
    acknowledges("head", 3010, "0b", "2000")
    waits("head", 3010, 66010)
    gets("node", 3020, "0a", ack("2000"), "nothing")
    tells("node", 7, update(217))
    news_2 = sends("node", 4000, "0a", "con 2001 00")
    FILE.comment("A forged acknowledgement makes the node go on too soon.")
    gets("node", 4010, "0a", ack("2001"), "nothing")
    tells("node", 7, update(218))
    news_3 = sends("node", 4020, "0a", "con 2002 00")
    gets("head", 4030, "0b", news_3, f"news 1 {update(218)}")
    acknowledges("head", 4030, "0b", "2002")
    gets("head", 4040, "0b", news_2, "refused not-new")
    acknowledges("head", 4040, "0b", "2001")
    FILE.comment("One that is not confirmable gets no acknowledgement.")
    gets("head", 4050, "0b", not_confirmable(news_2), "refused not-new")
    waits("head", 4050, 69030)
    FILE.comment("Neither does one that is not authentic.")
    gets("node", 4060, "0a", ack("2002"), "nothing")
    tells("node", 7, update(219))
    news_4 = sends("node", 4060, "0a", "con 2003 00")
    gets("head", 4070, "0b", damaged(news_4), "refused not-authentic")
    waits("head", 4070, 69030)
    gets("head", 4080, "0b", news_4, f"news 1 {update(219)}")

    story("A notification that is not confirmable")
    both_start()
    follow_begins()
    tells("node", 7, update(216))
    news = sends("node", 1000, "0a", "con 2000 00")
    gets("head", 1010, "0b", not_confirmable(news), f"news 1 {update(216)}")
    waits("head", 1010, 66010)
    forgets("head", 1)
    gets("head", 1020, "0b", not_confirmable(news), "refused unexpected")
    is_idle("head", 1020)

    story("For how long a state holds")
    both_start()
    follow_begins(reply=update(1, (MAX_AGE, b"")))
    waits("head", 20, 5020)
    cases = (  # the option as it stands there, the seconds that it gives, and the random part
        ([b"\x3c"], 60, 0, 0),
        ([b"\x00\x3c"], 60, 10000, 10000),
        ([b"\x01\x51\x80"], 86400, 10001, 0),
        ([b"\xff\xff\xff\xff"], 4294967295, 1, 1),
        ([b"\x00\x00\x00\x00\x01"], 60, 0, 0),
        ([b"\x05", b"\x06"], 5, 0, 0),
        ([], 60, 2**32 - 1, 7842),
    )
    for count, (values, seconds, random, more) in enumerate(cases):
        time, message_id = 1000 + 100 * count, f"{0x2000 + count:04x}"
        content = update(2, *((MAX_AGE, value) for value in values))
        tells("node", 7, content)
        news = sends("node", time, "0a", f"con {message_id} 00")
        gets("head", time + 10, "0b", news, f"news 1 {content}", random)
        acknowledges("head", time + 10, "0b", message_id)
        waits("head", time + 10, time + 10 + seconds * 1000 + 5000 + more)
        gets("node", time + 20, "0a", ack(message_id), "nothing")


def challenges():
    story("The node has been restarted, and the head repeats a harmless request by itself")
    starts("head")
    starts("node", stored=100)
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, "nothing")
    challenge = sends("node", 10, "0a", "ack 1000 00 2.04 9:0164")
    is_idle("node", 10)
    gets("head", 20, "0b", challenge, "nothing")
    request_2 = sends("head", 20, "0b", "con 1001 01 0.02 9:090102")
    waits("head", 20, 2020)
    gets("node", 30, "0a", request_2, f"request 1 {proven(READ, 100)}")
    answers("node", 1, reading(215))
    answer = sends("node", 30, "0a", "ack 1001 01")
    gets("head", 40, "0b", answer, f"answer {reading(215)}")
    FILE.comment("One request with the value got through. The next one does not need it.")
    exchange(100, READ, "02", "1002", 2)

    story("The methods that may be repeated, and those that may not")
    harmless_twice = (GET, PUT, DELETE, FETCH, IPATCH)
    for code in (GET, POST, PUT, DELETE, FETCH, PATCH, IPATCH, 0x08, 0x1F):
        starts("head")
        starts("node", stored=100)
        content = message(code, (URI_PATH, b"x"))
        asks("head", content)
        request = sends("head", 0, "0b", "con 1000 00")
        gets("node", 10, "0a", request, "nothing")
        challenge = sends("node", 10, "0a", "ack 1000 00")
        if code in harmless_twice:
            gets("head", 20, "0b", challenge, "nothing")
            request = sends("head", 20, "0b", "con 1001 01")
            gets("node", 30, "0a", request, f"request 1 {proven(content, 100)}")
        else:
            gets("head", 20, "0b", challenge, "restarted")
            is_idle("head", 20)

    story("After a challenge every request carries its value until one gets through")
    starts("head")
    starts("node", stored=100)
    asks("head", RUN)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, "nothing")
    challenge = sends("node", 10, "0a", "ack 1000 00")
    FILE.comment(
        "Nobody knows whether the node has carried this out before. The head does not repeat it by "
        "itself."
    )
    gets("head", 20, "0b", challenge, "restarted")
    is_idle("head", 20)
    asks("head", READ)
    sends("head", 100, "0b", "con 1001 01")
    FILE.comment("This one is lost. A forged acknowledgement ends the repetition.")
    gets("head", 110, "0b", ack("1001"), "nothing")
    polls("head", 30110, "no-answer")
    asks("head", RUN)
    request = sends("head", 30200, "0b", "con 1002 02")
    gets("node", 30210, "0a", request, f"request 1 {proven(RUN, 100)}")
    answers("node", 1, DONE)
    answer = sends("node", 30210, "0a", "ack 1002 02")
    gets("head", 30220, "0b", answer, f"answer {DONE}")
    exchange(30300, RUN, "03", "1003", 2, reply=DONE)

    story("The value of a challenge takes the place of an application's own Echo option")
    starts("head")
    starts("node", stored=100)
    asks("head", RUN)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, "nothing")
    challenge = sends("node", 10, "0a", "ack 1000 00")
    gets("head", 20, "0b", challenge, "restarted")
    path, last = (URI_PATH, b"led"), (292, b"\x07")
    own = message(PUT, path, (ECHO, b"8 bytes!"), last, payload=b"\xf4")
    asks("head", own)
    request = sends("head", 100, "0b", "con 1001 01")
    with_the_proof = message(PUT, path, (ECHO, coap.integer(100)), last, payload=b"\xf4")
    gets("node", 110, "0a", request, f"request 1 {with_the_proof}")
    answers("node", 1, DONE)
    answer = sends("node", 110, "0a", "ack 1001 01")
    gets("head", 120, "0b", answer, f"answer {DONE}")
    FILE.comment("Afterwards there is room for it again.")
    exchange(200, own, "02", "1002", 2, reply=DONE)

    story("A 4.01 that is no challenge")
    both_start()
    unauthorized = message(coap.UNAUTHORIZED)
    with_long_echo = message(coap.UNAUTHORIZED, (ECHO, b"8 bytes!"))
    exchange(0, READ, "00", "1000", 1, reply=unauthorized)
    exchange(100, READ, "01", "1001", 2, reply=with_long_echo)
    exchange(200, READ, "02", "1002", 3)
    FILE.comment("An application cannot make a challenge.")
    asks("head", READ)
    request = sends("head", 300, "0b", "con 1003 03")
    gets("node", 310, "0a", request, f"request 4 {READ}")
    answers("node", 4, challenge_with(100), stated="refused bad-content")
    FILE.comment(
        "Another implementation may send an Echo option with nothing in it, or with another code."
    )
    empty_echo = message(coap.UNAUTHORIZED, (ECHO, b""))
    gets("head", 320, "0b", others_answer("1003", "03", 3, empty_echo), f"answer {empty_echo}")
    asks("head", READ)
    sends("head", 400, "0b", "con 1004 04")
    other_code = message(coap.FORBIDDEN, (ECHO, coap.integer(100)))
    gets("head", 420, "0b", others_answer("1004", "04", 4, other_code), f"answer {other_code}")
    asks("head", READ)
    request = sends("head", 500, "0b", "con 1005 05")
    gets("node", 510, "0a", request, f"request 5 {READ}")

    story("A challenge of another implementation can have up to seven bytes")
    both_start()
    asks("head", READ)
    sends("head", 0, "0b", "con 1000 00")
    challenge = message(coap.UNAUTHORIZED, (ECHO, b"7 bytes"))
    gets("head", 20, "0b", others_answer("1000", "00", 0, challenge), "nothing")
    request = sends("head", 20, "0b", "con 1001 01")
    gets("node", 30, "0a", request, f"request 1 {with_echo(READ, b'7 bytes')}")


def challenges_that_have_to_wait():
    story("A request has to wait for its challenge, and a changed copy was there first")
    both_start()
    old_request, _ = exchange(0, RUN, "00", "1000", 1, reply=DONE)
    starts("node", stored=100)
    gets("node", 1000, STRANGER, old_request, "nothing")
    sends("node", 1000, STRANGER, "ack 1000 00")
    asks("head", READ)
    request = sends("head", 3000, "0b", "con 1001 01")
    FILE.comment(
        "Somebody has changed its type. Whatever is not confirmable gets no acknowledgement."
    )
    gets("node", 3010, STRANGER, not_confirmable(request), "nothing")
    waits("node", 3010, 11000)
    gets("node", 3020, "0a", request, "nothing")
    waits("node", 3020, 11000)
    sends("node", 11000, STRANGER, "non 2000 01")
    challenge = sends("node", 11000, "0a", "ack 1001 01")
    is_idle("node", 11000)
    gets("head", 11010, "0b", challenge, "nothing")
    request = sends("head", 11010, "0b", "con 1002 02")
    gets("node", 11020, "0a", request, f"request 1 {proven(READ, 100)}")

    story("A challenge that was held back ends only what is older")
    both_start()
    old_request = follow_begins(topic=1, content=FOLLOW_A)
    starts("node", stored=100)
    FILE.comment(
        "Somebody repeats the request of the head after the restart, and keeps the challenge."
    )
    gets("node", 1000, STRANGER, not_confirmable(old_request), "nothing")
    challenge = sends("node", 1000, STRANGER, "non 2000 00 2.04 9:0164")
    FILE.comment(
        "The node asks something, and its start is proven. The head follows another resource."
    )
    asks("node", READ)
    request = sends("node", 1100, "0a", "con 2001 65")
    gets("head", 1110, "0b", request, f"request 1 {READ}")
    answers("head", 1, reading(1))
    answer = sends("head", 1110, "0b", "ack 2001 65")
    gets("node", 1120, "0a", answer, f"answer {reading(1)}")
    follow_begins(2000, 2, "02", "1001", ticket=1, follow=2, content=FOLLOW_B)
    gets("head", 3000, STRANGER, challenge, f"end 1 {challenge_with(100)}")
    waits("head", 3000, 67020)
    tells("node", 2, update(22))
    news = sends("node", 3100, "0a", "con 2002 02")
    gets("head", 3110, "0b", news, f"news 2 {update(22)}")

    story("A challenge for a follow says nothing about a request that is open")
    both_start()
    old_request = follow_begins(topic=1, content=FOLLOW_A)
    follow_begins(100, 2, "01", "1001", ticket=2, follow=2, content=FOLLOW_B)
    starts("node", stored=100)
    asks("head", RUN)
    request = sends("head", 1000, "0b", "con 1002 02")
    gets("node", 1010, STRANGER, not_confirmable(old_request), "nothing")
    challenge = sends("node", 1010, STRANGER, "non 2000 00")
    FILE.comment("Everything that the head follows is over. The request goes on.")
    gets("head", 1020, STRANGER, challenge, f"end 1 {challenge_with(100)}")
    polls("head", 1020, "silent 2")
    waits("head", 1020, 3000)
    repeats("head", 3000, (STRANGER, "0b"), request)
    gets("node", 3010, "0a", request, "nothing")
    acknowledges("node", 3010, "0a", "1002")
    challenge = sends("node", 11010, "0a", "con 2001 02")
    gets("head", 11020, "0b", challenge, "restarted")

    story("One challenge in ten seconds")
    both_start()
    old_request, _ = exchange(0, RUN, "00", "1000", 1, reply=DONE)
    starts("node", stored=100)
    FILE.comment(
        "A stranger replays an old command from another address. That is where the challenge goes."
    )
    gets("node", 1000, STRANGER, old_request, "nothing")
    challenge = sends("node", 1000, STRANGER, "ack 1000 00")
    is_idle("node", 1000)
    gets("node", 2000, STRANGER, old_request, "nothing")
    repeats("node", 2000, STRANGER, challenge)
    FILE.comment("A new request has to wait. It is acknowledged at once.")
    asks("head", READ)
    request = sends("head", 3000, "0b", "con 1001 01")
    gets("node", 3010, "0a", request, "nothing")
    acknowledges("node", 3010, "0a", "1001")
    waits("node", 3010, 11000)
    gets("head", 3020, "0b", ack("1001"), "nothing")
    waits("head", 3020, 33020)
    FILE.comment("From now on everything older is refused.")
    gets("node", 4000, STRANGER, old_request, "refused not-new")
    waits("node", 10999, 11000)
    challenge = sends("node", 11000, "0a", "con 2000 01 2.04 9:0165")
    waits("node", 11000, 13000)
    FILE.comment("It is lost, and repeated.")
    repeats("node", 13000, "0a", challenge)
    gets("head", 13010, "0b", challenge, "nothing")
    acknowledges("head", 13010, "0b", "2000")
    request = sends("head", 13010, "0b", "con 1002 02")
    gets("node", 13020, "0a", ack("2000"), "nothing")
    gets("node", 13020, "0a", request, f"request 1 {proven(READ, 100)}")

    story("A challenge that nobody acknowledges is not counted")
    starts("head")
    asks("head", RUN)
    first_request = sends("head", 0, "0b", "con 1000 00")
    gives_up("head")
    is_idle("head", 0)
    asks("head", READ)
    second_request = sends("head", 0, "0b", "con 1001 01")
    FILE.comment(
        "The node has been started again. Somebody brings it two old requests, one after the other."
    )
    starts("node", stored=100)
    gets("node", 1000, STRANGER, first_request, "nothing")
    sends("node", 1000, STRANGER, "ack 1000 00")
    gets("node", 2000, STRANGER, second_request, "nothing")
    acknowledges("node", 2000, STRANGER, "1001")
    challenge = sends("node", 11000, STRANGER, "con 2000 01")
    has_health("node", "02 0 0 fresh open none none")
    for time in (13000, 17000, 25000, 41000):
        repeats("node", time, (STRANGER, "0a"), challenge)
    waits("node", 41000, 73000)
    is_idle("node", 73000)
    has_health("node", "02 0 0 fresh quiet none none")


def one_number_stays_free():
    story("One number stays free for the answer that is owed")
    both_start()
    starts("node", is_ready=False)
    polls("node", 0, "store 100 1")
    has_stored("node", 3)
    follow_begins(topic=1, content=FOLLOW_A)
    asks("head", RUN)
    request = sends("head", 100, "0b", "con 1001 01")
    gets("node", 110, "0a", request, f"request 2 {RUN}")
    FILE.comment(
        "Two numbers are left. One is for the news that the command brings about, and one for its "
        "answer."
    )
    tells("node", 1, update(1))
    sends("node", 110, "0a", "con 2000 00 2.05 6:01 9:0101")
    asks("node", READ, "refused store-first")
    tells("node", 1, update(2), "later")
    answers("node", 2, DONE)
    sends("node", 110, "0a", "ack 1001 01 2.04 9:0102")
    gets("node", 120, "0a", ack("2000"), "nothing")
    is_idle("node", 120)
    FILE.comment("News waits until there is a number.")
    tells("node", 1, update(3), "later")
    is_idle("node", 120)
    has_stored("node", 100)
    polls("node", 130, "behind 1")
    tells("node", 1, update(3))
    sends("node", 130, "0a", "con 2001 00 2.05 6:03 9:0103")

    story("A request that would go out again after a challenge leaves that number, too")
    starts("head", is_ready=False)
    polls("head", 0, "store 100 1")
    has_stored("head", 2)
    starts("node", stored=100)
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    asks("node", RUN)
    request_2 = sends("node", 5, "0a", "con 2000 64")
    gets("head", 8, "0b", request_2, f"request 1 {RUN}")
    gets("node", 10, "0a", request, "nothing")
    challenge = sends("node", 10, "0a", "ack 1000 00 2.04")
    gets("head", 20, "0b", challenge, "restarted")
    answers("head", 1, DONE)
    answer = sends("head", 20, "0b", "ack 2000 64 2.04 9:0101")
    gets("node", 30, "0a", answer, f"answer {DONE}")

    story("One number stays free for the challenge that is owed")
    both_start()
    old_request_1, _ = exchange(0, RUN, "00", "1000", 1, reply=DONE)
    old_request_2, _ = exchange(100, RUN, "01", "1001", 2, reply=DONE)
    starts("node", stored=100, is_ready=False)
    polls("node", 900, "store 200 1")
    has_stored("node", 102)
    gets("node", 1000, STRANGER, old_request_1, "nothing")
    sends("node", 1000, STRANGER, "ack 1000 00 2.04 9:0164")
    is_idle("node", 1000)
    gets("node", 2000, STRANGER, old_request_2, "nothing")
    acknowledges("node", 2000, STRANGER, "1001")
    waits("node", 2000, 11000)
    asks("node", READ, "refused store-first")
    sends("node", 11000, STRANGER, "con 2000 01 2.04 9:0165")

    story("The last answer under a key can go out once more")
    starts("head")
    starts("node", is_ready=False)
    polls("node", 0, "store 100 1")
    has_stored("node", 1)
    asks("head", RUN)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, f"request 1 {RUN}")
    answers("node", 1, DONE)
    answer = sends("node", 10, "0a", "ack 1000 00")
    FILE.comment("The node has no stored number any more. But it needs none to say the same again.")
    repeats("head", 2000, "0b", request)
    gets("node", 2010, "0a", request, "nothing")
    repeats("node", 2010, "0a", answer)
    gets("head", 2020, "0b", answer, f"answer {DONE}")
    FILE.comment("The same at the end of a key.")
    starts("head")
    starts("node", stored=1048574, is_ready=False)
    polls("node", 0, "store 1048576 1")
    has_stored("node", 1048576)
    asks("head", FOLLOW)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, "nothing")
    challenge = sends("node", 10, "0a", "ack 1000 00 2.04 9:030ffffe")
    gets("head", 20, "0b", challenge, "nothing")
    request = sends("head", 20, "0b", "con 1001 01")
    gets("node", 30, "0a", request, f"request 1 {proven(FOLLOW, 1048574)}")
    answers("node", 1, update(215), 7)
    answer = sends("node", 30, "0a", "ack 1001 01 2.05 6:0fffff 9:030fffff")
    repeats("head", 2020, "0b", request)
    gets("node", 2030, "0a", request, "nothing")
    repeats("node", 2030, "0a", answer)
    gets("head", 2040, "0b", answer, f"follow 1 {update(215)}")
    FILE.comment("There can be no news and no question under this key.")
    tells("node", 7, update(216), "refused worn-out")
    asks("node", READ, "refused worn-out")
    is_idle("node", 2040)
    FILE.comment("One number is left when a request arrives. Nothing else gets it.")
    starts("head")
    starts("node", stored=1048573, is_ready=False)
    polls("node", 0, "store 1048576 1")
    has_stored("node", 1048576)
    asks("head", FOLLOW)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, "nothing")
    challenge = sends("node", 10, "0a", "ack 1000 00 2.04 9:030ffffd")
    gets("head", 20, "0b", challenge, "nothing")
    request = sends("head", 20, "0b", "con 1001 01")
    gets("node", 30, "0a", request, f"request 1 {proven(FOLLOW, 1048573)}")
    answers("node", 1, update(215), 7)
    answer = sends("node", 30, "0a", "ack 1001 01 2.05 6:0ffffe 9:030ffffe")
    gets("head", 40, "0b", answer, f"follow 1 {update(215)}")
    asks("head", RUN)
    request = sends("head", 100, "0b", "con 1002 02")
    gets("node", 110, "0a", request, f"request 2 {RUN}")
    tells("node", 7, update(216), "refused worn-out")
    asks("node", READ, "refused worn-out")
    answers("node", 2, DONE)
    answer = sends("node", 110, "0a", "ack 1002 02 2.04 9:030fffff")
    gets("head", 120, "0b", answer, f"answer {DONE}")
    tells("node", 7, update(216), "refused worn-out")

    story("A node without a number for the answer accepts no request")
    starts("head")
    starts("node", is_ready=False)
    polls("node", 0, "store 100 1")
    has_stored("node", 1)
    exchange(0, READ, "00", "1000", 1)
    asks("head", RUN)
    request = sends("head", 100, "0b", "con 1001 01")
    gets("node", 110, "0a", request, "refused store-first")
    is_idle("node", 110)
    has_stored("node", 100)
    repeats("head", 2100, "0b", request)
    gets("node", 2110, "0a", request, f"request 2 {RUN}")
    FILE.comment("At the end of a key nothing is carried out any more.")
    starts("head")
    starts("node", stored=1048575, is_ready=False)
    polls("node", 0, "store 1048576 1")
    has_stored("node", 1048576)
    asks("head", RUN)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, "nothing")
    challenge = sends("node", 10, "0a", "ack 1000 00")
    gets("head", 20, "0b", challenge, "restarted")
    asks("head", RUN)
    request = sends("head", 30, "0b", "con 1001 01")
    gets("node", 40, "0a", request, "refused worn-out")
    is_idle("node", 40)


def several_challenges():
    story("Of several requests only the last one gets a challenge")
    both_start()
    old_request_1, _ = exchange(0, RUN, "00", "1000", 1, reply=DONE)
    old_request_2, _ = exchange(100, RUN, "01", "1001", 2, reply=DONE)
    old_request_3, _ = exchange(200, RUN, "02", "1002", 3, reply=DONE)
    starts("node", stored=100)
    gets("node", 1000, STRANGER, old_request_1, "nothing")
    sends("node", 1000, STRANGER, "ack 1000 00")
    gets("node", 1100, STRANGER, old_request_2, "nothing")
    acknowledges("node", 1100, STRANGER, "1001")
    waits("node", 1100, 11000)
    gets("node", 1200, STRANGER, old_request_3, "nothing")
    acknowledges("node", 1200, STRANGER, "1002")
    gets("node", 1300, STRANGER, old_request_2, "refused not-new")
    FILE.comment("While it waits, a repetition gets its acknowledgement again.")
    gets("node", 1400, STRANGER, old_request_3, "nothing")
    acknowledges("node", 1400, STRANGER, "1002")
    asks("head", READ)
    request = sends("head", 1500, "0b", "con 1003 03")
    gets("node", 1510, "0a", request, "nothing")
    acknowledges("node", 1510, "0a", "1003")
    sends("node", 11000, "0a", "con 2000 03")
    waits("node", 11000, 13000)
    gets("node", 11020, "0a", ack("2000"), "nothing")
    is_idle("node", 11020)

    story("A repeated challenge is not another challenge")
    both_start()
    old_request_1, _ = exchange(0, READ, "00", "1000", 1)
    old_request_2, _ = exchange(100, READ, "01", "1001", 2)
    old_request_3, _ = exchange(200, READ, "02", "1002", 3)
    starts("node", stored=100)
    gets("node", 1000, "0a", old_request_1, "nothing")
    challenge = sends("node", 1000, "0a", "ack 1000 00")
    gets("node", 9000, "0a", old_request_1, "nothing")
    repeats("node", 9000, "0a", challenge)
    FILE.comment("The ten seconds count from the first time.")
    gets("node", 10999, "0a", old_request_2, "nothing")
    acknowledges("node", 10999, "0a", "1001")
    sends("node", 11000, "0a", "con 2000 01")
    gets("node", 21000, "0a", old_request_3, "nothing")
    sends("node", 21000, "0a", "ack 1002 02")

    story("The node is restarted once more before the repeated request arrives")
    starts("head")
    starts("node", stored=100)
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, "nothing")
    challenge = sends("node", 10, "0a", "ack 1000 00")
    gets("head", 20, "0b", challenge, "nothing")
    request_2 = sends("head", 20, "0b", "con 1001 01")
    starts("node", stored=200)
    gets("node", 30, "0a", request_2, "nothing")
    challenge_2 = sends("node", 30, "0a", "ack 1001 01")
    FILE.comment("Once is enough.")
    gets("head", 40, "0b", challenge_2, "restarted")
    is_idle("head", 40)
    FILE.comment("The next request has the new value, and may be repeated again.")
    asks("head", READ)
    request_3 = sends("head", 100, "0b", "con 1002 02")
    gets("node", 110, "0a", request_3, f"request 1 {proven(READ, 200)}")

    story("A challenge for a request that carried an older value")
    starts("head")
    starts("node", stored=100)
    asks("head", RUN)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, "nothing")
    challenge = sends("node", 10, "0a", "ack 1000 00")
    gets("head", 20, "0b", challenge, "restarted")
    starts("node", stored=200)
    asks("head", READ)
    request = sends("head", 100, "0b", "con 1001 01")
    gets("node", 110, "0a", request, "nothing")
    challenge = sends("node", 110, "0a", "ack 1001 01")
    gets("head", 120, "0b", challenge, "nothing")
    request = sends("head", 120, "0b", "con 1002 02")
    gets("node", 130, "0a", request, f"request 1 {proven(READ, 200)}")

    story("The node was restarted and has forgotten who follows it")
    both_start()
    old_request, _ = exchange(0, RUN, "00", "1000", 1, reply=DONE)
    request = follow_begins(100, number="01", message_id="1001", ticket=2)
    starts("node", stored=100)
    tells("node", 7, update(216), "nobody")
    gets("node", 1000, STRANGER, old_request, "nothing")
    sends("node", 1000, STRANGER, "ack 1000 00")
    gets("node", 1100, STRANGER, request, "nothing")
    acknowledges("node", 1100, STRANGER, "1001")
    challenge = sends("node", 11000, STRANGER, "con 2000 01")
    FILE.comment("Whoever replays the old request can only make the head notice that sooner.")
    gets("head", 11010, STRANGER, challenge, f"end 1 {challenge_with(100)}")
    acknowledges("head", 11010, STRANGER, "2000")
    is_idle("head", 11010)
    asks("head", READ)
    request = sends("head", 11020, STRANGER, "con 1002 02")
    gets("node", 11030, "0a", request, f"request 1 {proven(READ, 100)}")

    story("A challenge ends whatever the node has followed there")
    both_start()
    lasts = update(1, (MAX_AGE, coap.integer(3600)))
    follow_begins(topic=1, content=FOLLOW_A, reply=lasts)
    follow_begins(100, 2, "01", "1001", ticket=2, follow=2, content=FOLLOW_B, reply=lasts)
    FILE.comment(
        "Each state holds for an hour. But the node has been restarted, and has forgotten who "
        "follows it."
    )
    starts("node", stored=100)
    waits("head", 1000, 3605020)
    asks("head", READ)
    request = sends("head", 1000, "0b", "con 1002 02")
    gets("node", 1010, "0a", request, "nothing")
    challenge = sends("node", 1010, "0a", "ack 1002 02")
    gets("head", 1020, "0b", challenge, "nothing")
    request = sends("head", 1020, "0b", "con 1003 03")
    polls("head", 1020, "silent 1")
    polls("head", 1020, "silent 2")
    gets("node", 1030, "0a", request, f"request 1 {proven(READ, 100)}")
    answers("node", 1, reading(215))
    answer = sends("node", 1030, "0a", "ack 1003 03")
    gets("head", 1040, "0b", answer, f"answer {reading(215)}")
    is_idle("head", 1040)

    story("A challenge begins no follow, and the repeated request does")
    starts("head")
    starts("node", stored=100)
    asks("head", FOLLOW)
    request = sends("head", 0, "0b", "con 1000 00 0.05")
    gets("node", 10, "0a", request, "nothing")
    challenge = sends("node", 10, "0a", "ack 1000 00 2.04")
    gets("head", 20, "0b", challenge, "nothing")
    request = sends("head", 20, "0b", "con 1001 01 0.05")
    gets("node", 30, "0a", request, f"request 1 {proven(FOLLOW, 100)}")
    answers("node", 1, update(215), 7)
    answer = sends("node", 30, "0a", "ack 1001 01")
    gets("head", 40, "0b", answer, f"follow 1 {update(215)}")


def questions_after_a_restart():
    story("Both nodes have been restarted, and the node asks first")
    both_start()
    old_request, _ = exchange(0, RUN, "00", "1000", 1, reply=DONE)
    starts("head", stored=100)
    starts("node", stored=100)
    asks("node", READ)
    request = sends("node", 0, "0a", "con 2000 64")
    gets("head", 10, "0b", request, "nothing")
    challenge = sends("head", 10, "0b", "ack 2000 64")
    gets("node", 20, "0a", challenge, "nothing")
    request = sends("node", 20, "0a", "con 2001 65")
    gets("head", 30, "0b", request, f"request 1 {proven(READ, 100)}")
    answers("head", 1, reading(215))
    answer = sends("head", 30, "0b", "ack 2001 65")
    gets("node", 40, "0a", answer, f"answer {reading(215)}")
    FILE.comment(
        "The answer to a question of its own has proven the start. The head's next request needs "
        "no challenge."
    )
    exchange(100, READ, "66", "1000", 1)
    gets("node", 150, STRANGER, old_request, "refused not-new")
    is_idle("node", 150)

    story("The node asks first after a restart, while a request of the head is still open")
    both_start()
    exchange(0, READ, "00", "1000", 1)
    FILE.comment("Nobody is there when the head asks.")
    asks("head", READ)
    request = sends("head", 1000, "0b", "con 1001 01")
    starts("node", stored=100, first_id="3000")
    asks("node", READ)
    request_2 = sends("node", 2000, "0a", "con 3000 64")
    gets("head", 2010, "0b", request_2, f"request 1 {READ}")
    answers("head", 1, reading(1))
    answer = sends("head", 2010, "0b", "ack 3000 64")
    gets("node", 2020, "0a", answer, f"answer {reading(1)}")
    FILE.comment(
        "The head's request is older than its answer, so it needs a challenge, but it is not too "
        "old."
    )
    repeats("head", 3000, "0b", request)
    gets("node", 3010, "0a", request, "nothing")
    challenge = sends("node", 3010, "0a", "ack 1001 01 2.04 9:0165")
    gets("head", 3020, "0b", challenge, "nothing")
    request = sends("head", 3020, "0b", "con 1002 03")
    gets("node", 3030, "0a", request, f"request 1 {proven(READ, 100)}")
    answers("node", 1, reading(215))
    answer = sends("node", 3030, "0a", "ack 1002 03")
    gets("head", 3040, "0b", answer, f"answer {reading(215)}")

    story("Requests that are not confirmable, after a restart")
    both_start()
    old_request, _ = exchange(0, READ, "00", "1000", 1)
    old_request_2, _ = exchange(100, READ, "01", "1001", 2)
    starts("node", stored=100)
    gets("node", 1000, "0a", not_confirmable(old_request), "nothing")
    sends("node", 1000, "0a", "non 2000 00")
    is_idle("node", 1000)
    gets("node", 1010, "0a", not_confirmable(old_request), "refused not-new")
    is_idle("node", 1010)
    gets("node", 1100, "0a", not_confirmable(old_request_2), "nothing")
    waits("node", 1100, 11000)
    sends("node", 11000, "0a", "non 2001 01")
    is_idle("node", 11000)


def what_is_not_protected():
    def others_news(message_id, token):
        """A notification for the head with two conversations (see two_conversations below)."""
        context = context_of(f"{SECOND_KEY} 03 02 0".split(" "))
        outside = ((OBSERVE, coap.integer(1)),)
        news = crafted.answer(context, 0, update(216), 1, None, outside, coap.CONTENT)
        return datagram_of(CONFIRMABLE, message_id, token, news)

    story("A ping")
    both_start()
    gets("node", 0, "0a", ping("1234"), "nothing")
    resets("node", 0, "0a", "1234")
    is_idle("node", 0)
    gets("node", 0, STRANGER, ping("ffff"), "nothing")
    resets("node", 0, STRANGER, "ffff")
    is_idle("node", 0)

    story("An answer that belongs to another conversation gets no reset")
    starts("head")
    news = others_news("6000", "=0300")
    FILE.comment(
        "The token begins with an ID that is not the one of this conversation. Whoever sends that "
        "believes in a session that is not there."
    )
    belongs("head", "0b", news, "no")
    gets("head", 10, "0b", news, "refused unexpected")
    is_idle("head", 10)
    FILE.comment("Without protection it belongs to no conversation, whatever its token is.")
    not_protected = datagram_of(
        CONFIRMABLE, "6000", "=0100", message(coap.CONTENT, payload=b"\x01")
    )
    belongs("head", "0b", not_protected, "no")
    gets("head", 10, "0b", not_protected, "refused unexpected")
    is_idle("head", 10)
    FILE.comment("This one belongs here, but nobody waits for it.")
    news = others_news("6000", "=0100")
    belongs("head", "0b", news, "yes")
    gets("head", 10, "0b", news, "refused unexpected")
    resets("head", 10, "0b", "6000")
    is_idle("head", 10)
    FILE.comment(
        "So does this one, although no request can have a token without a number. The next one has "
        "none at all."
    )
    news = others_news("6001", "=01")
    belongs("head", "0b", news, "yes")
    gets("head", 10, "0b", news, "refused unexpected")
    resets("head", 10, "0b", "6001")
    news = others_news("6002", "=")
    belongs("head", "0b", news, "no")
    gets("head", 10, "0b", news, "refused unexpected")
    is_idle("head", 10)

    story("A forged acknowledgement")
    both_start()
    asks("head", READ)
    FILE.comment("Nothing has gone out yet.")
    gets("head", 0, "0b", ack("1000"), "refused unexpected")
    request = sends("head", 0, "0b", "con 1000 00")
    FILE.comment("The address and the message ID have to be right.")
    gets("head", 10, STRANGER, ack("1000"), "refused unexpected")
    gets("head", 10, "0b", ack("1001"), "refused unexpected")
    waits("head", 10, 2000)
    gets("head", 20, "0b", ack("1000"), "nothing")
    waits("head", 20, 30020)
    FILE.comment("The request goes no further, but its answer is still welcome.")
    gets("node", 25000, "0a", request, f"request 1 {READ}")
    answers("node", 1, reading(215))
    answer = sends("node", 25000, "0a", "ack 1000 00")
    gets("head", 25010, "0b", answer, f"answer {reading(215)}")

    story("A forged reset for a request does nothing")
    starts("head")
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("head", 10, "0b", reset("1000"), "refused unexpected")
    waits("head", 10, 2000)
    repeats("head", 2000, "0b", request)

    story("A forged reset ends a follow, and the head notices it later")
    both_start()
    follow_begins()
    tells("node", 7, update(216))
    sends("node", 1000, "0a", "con 2000 00")
    gets("node", 1005, STRANGER, reset("2000"), "refused unexpected")
    gets("node", 1005, "0a", reset("2001"), "refused unexpected")
    gets("node", 1010, "0a", reset("2000"), "nothing")
    is_idle("node", 1010)
    tells("node", 7, update(217), "nobody")
    waits("head", 65019, 65020)
    polls("head", 65020, "silent 1")

    story("Nothing that is not protected gets through, and none of it gets a reply")
    both_start()
    gets("node", 0, "0a", "40011234b474656d70", "refused not-protected")
    is_idle("node", 0)
    gets("node", 0, "0a", "50021234ff00", "refused not-protected")
    is_idle("node", 0)
    asks("head", READ)
    sends("head", 0, "0b", "con 1000 00")
    gets("head", 10, "0b", "624510000100ff18d7", "refused not-protected")
    waits("head", 10, 2000)
    gets("head", 10, "0b", "628110000100", "refused not-protected")
    gets("head", 10, "0b", "424520000100ff18d7", "refused not-protected")
    waits("head", 10, 2000)

    story("Datagrams that cannot be read")
    both_start()
    for datagram, reason in (
        ("", "truncated"),
        ("4001", "truncated"),
        ("80011234", "version"),
        ("49011234", "token-size"),
        ("60011234", "type"),
        ("70451234", "type"),
        ("50001234", "type"),
        ("400012340011", "not-empty"),
        ("40011234f0", "reserved"),
        ("40011234ff", "empty-payload"),
        ("40e11234", "type"),
        ("45" + "00" * 1152, "too-long"),
    ):
        gets("node", 0, "0a", datagram or "-", f"unreadable {reason}")
    is_idle("node", 0)


def answers_that_nobody_waits_for():
    story("Answers that nobody waits for")
    both_start()
    request, answer = exchange(0, READ, "00", "1000", 1)
    gets("head", 30, "0b", answer, "refused unexpected")
    is_idle("head", 30)
    asks("head", READ)
    request = sends("head", 100, "0b", "con 1001 01")
    gets("node", 110, "0a", request, f"request 2 {READ}")
    answers("node", 2, reading(216))
    answer = sends("node", 110, "0a", "ack 1001 01")
    FILE.comment(
        "In an acknowledgement the token and the message ID have to be right, otherwise only the "
        "token."
    )
    gets("head", 120, "0b", with_token(answer, "00"), "refused unexpected")
    gets("head", 120, "0b", with_token(answer, "0001"), "refused unexpected")
    gets("head", 120, "0b", with_token(answer, ""), "refused unexpected")
    gets("head", 120, "0b", with_id(answer, "1000"), "refused unexpected")
    waits("head", 120, 2100)
    FILE.comment("The same as confirmable messages, for which the sender wants to hear something.")
    gets("head", 120, "0b", confirmable(with_token(answer, "02")), "refused unexpected")
    resets("head", 120, "0b", "1001")
    waits("head", 120, 2100)
    gets("head", 130, "0b", confirmable(with_id(answer, "abcd")), f"answer {reading(216)}")
    acknowledges("head", 130, "0b", "abcd")

    story("An old answer does not pass for a new one")
    both_start()
    request, answer = exchange(0, READ, "00", "1000", 1)
    asks("head", READ)
    request = sends("head", 100, "0b", "con 1001 01")
    gets("head", 110, "0b", with_id(with_token(answer, "01"), "1001"), "refused not-authentic")
    waits("head", 110, 2100)
    FILE.comment("The head's own request, sent back to it.")
    gets("head", 110, "0b", request, "refused unknown-context")
    waits("head", 110, 2100)


def addresses():
    story("The node has got another address")
    both_start()
    asks("node", READ)
    request = sends("node", 0, "0a", "con 2000 00")
    gets("head", 10, "0d", request, f"request 1 {READ}")
    answers("head", 1, reading(215))
    sends("head", 10, "0d", "ack 2000 00")
    asks("head", READ)
    request = sends("head", 100, "0d", "con 1000 01")
    FILE.comment(
        "What is repeated goes to the address that the head was given, too. That is the same "
        "message, so there is only one wait for both."
    )
    for time, until in ((2100, 6100), (6100, 14100), (14100, 30100), (30100, 62100)):
        repeats("head", time, ("0d", "0b"), request)
        waits("head", time, until)
    polls("head", 62100, "no-answer")
    asks("head", READ)
    sends("head", 70000, "0d", "con 1001 02")
    gets("head", 70010, STRANGER, ack("1001"), "refused unexpected")
    gets("head", 70010, "0b", ack("1001"), "nothing")

    story("A stranger passes a message on from another address")
    both_start()
    follow_begins()
    asks("node", READ)
    request = sends("node", 100, "0a", "con 2000 01")
    gets("head", 110, STRANGER, request, f"request 1 {READ}")
    answers("head", 1, reading(1))
    answer = sends("head", 110, STRANGER, "ack 2000 01")
    FILE.comment("The original arrives after it, and gets the same answer.")
    gets("head", 120, "0b", request, "nothing")
    repeats("head", 120, "0b", answer)
    gets("node", 130, "0a", answer, f"answer {reading(1)}")
    FILE.comment("The head's next request goes to the stranger at first, and then to the node.")
    asks("head", READ)
    request = sends("head", 200, STRANGER, "con 1001 02")
    repeats("head", 2200, (STRANGER, "0b"), request)
    gets("node", 2210, "0a", request, f"request 2 {READ}")
    answers("node", 2, reading(215))
    answer = sends("node", 2210, "0a", "ack 1001 02")
    gets("head", 2220, "0b", answer, f"answer {reading(215)}")
    asks("head", READ)
    sends("head", 2300, "0b", "con 1002 03")

    story("Answers and notifications go to two addresses as well")
    both_start()
    asks("head", FOLLOW)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0e", request, f"request 1 {FOLLOW}")
    acknowledges("node", 1010, "0e", "1000")
    answers("node", 1, update(215), 7)
    separate = sends("node", 1100, "0e", "con 2000 00")
    repeats("node", 3100, ("0e", "0a"), separate)
    repeats("node", 7100, ("0e", "0a"), separate)
    gets("node", 7110, STRANGER, ack("2000"), "refused unexpected")
    gets("node", 7110, "0a", ack("2000"), "nothing")
    tells("node", 7, update(216))
    news = sends("node", 8000, "0e", "con 2001 00")
    repeats("node", 10000, ("0e", "0a"), news)
    repeats("node", 14000, ("0e", "0a"), news)
    gets("node", 14010, STRANGER, ack("2001"), "refused unexpected")
    gets("node", 14010, "0e", ack("2001"), "nothing")
    is_idle("node", 14010)

    story("What is not proven does not change the address")
    both_start()
    asks("node", RUN)
    old_request = sends("node", 0, "0a", "con 2000 00")
    starts("head", stored=100)
    gets("head", 10, STRANGER, old_request, "nothing")
    sends("head", 10, STRANGER, "ack 2000 00")
    asks("head", READ)
    sends("head", 20, "0b", "con 1000 65")
    FILE.comment("Neither does a copy of it show one.")
    starts("head", stored=100, address="none")
    gets("head", 10, STRANGER, old_request, "nothing")
    sends("head", 10, STRANGER, "ack 2000 00")
    gets("head", 20, "0d", old_request, "nothing")
    sends("head", 20, "0d", "ack 2000 00")
    asks("head", READ, "refused no-address")
    belongs("head", STRANGER, ping("0009"), "no")
    belongs("head", "0d", ping("0009"), "no")
    FILE.comment("Not even if there was an accepted request under the key before.")
    starts("head", address="none")
    starts("node")
    asks("node", READ)
    request = sends("node", 0, "0a", "con 2000 00")
    gets("head", 10, "0b", request, f"request 1 {READ}")
    gives_up("node")
    replaces_key("head", stored=100)
    replaces_key("node")
    polls("head", 20, "store 200 2")
    has_stored("head", 200, key=2)
    polls("node", 20, "store 100 2")
    has_stored("node", 100, key=2)
    asks("node", RUN)
    request = sends("node", 30, "0a", "con 2001 00")
    gets("head", 40, "0b", request, "nothing")
    sends("head", 40, "0b", "ack 2001 00")
    gets("head", 50, "0d", request, "nothing")
    sends("head", 50, "0d", "ack 2001 00")
    belongs("head", "0b", ping("0009"), "yes")
    belongs("head", "0d", ping("0009"), "no")

    story("The head knows no address before the node has asked something")
    starts("head", address="none")
    starts("node")
    asks("head", READ, "refused no-address")
    is_idle("head", 0)
    asks("node", READ)
    request = sends("node", 0, "0a", "con 2000 00")
    gets("head", 10, "0d", damaged(request), "refused not-authentic")
    asks("head", READ, "refused no-address")
    gets("head", 10, "0d", request, f"request 1 {READ}")
    answers("head", 1, reading(1))
    sends("head", 10, "0d", "ack 2000 00")
    asks("head", READ)
    request = sends("head", 20, "0d", "con 1000 01")
    repeats("head", 2020, "0d", request)
    gets("head", 2030, "0b", ack("1000"), "refused unexpected")
    gets("head", 2030, "0d", ack("1000"), "nothing")

    story("A node is given another address")
    starts("head", address="none")
    starts("node")
    asks("head", READ, "refused no-address")
    is_given_address("head", "0b")
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    is_given_address("head", "0d")
    repeats("head", 2000, "0d", request)
    repeats("head", 6000, "0d", request)
    gets("head", 6010, "0b", ack("1000"), "refused unexpected")
    gets("node", 6010, "0a", request, f"request 1 {READ}")
    answers("node", 1, reading(215))
    answer = sends("node", 6010, "0a", "ack 1000 00")
    gets("head", 6020, "0d", answer, f"answer {reading(215)}")
    FILE.comment(
        "The last message came from 0d. The address that the node is given is the other one that "
        "it knows."
    )
    is_given_address("head", "0e")
    asks("head", READ)
    request = sends("head", 7000, "0d", "con 1001 01")
    repeats("head", 9000, ("0d", "0e"), request)
    FILE.comment("If it is taken away in the middle, the message goes on to the first one alone.")
    repeats("head", 13000, "0d", request)
    is_given_address("head", "none")
    waits("head", 13000, 21000)
    repeats("head", 21000, "0d", request)
    waits("head", 21000, 37000)

    story("A request that can go nowhere any more")
    starts("head")
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    is_given_address("head", "none")
    waits("head", 10, 2000)
    FILE.comment("The request does not have to go out before there is an address again.")
    is_given_address("head", "0d")
    repeats("head", 2000, "0d", request)
    is_given_address("head", "none")
    waits("head", 5999, 6000)
    polls("head", 6000, "no-answer")
    is_idle("head", 6000)
    asks("head", READ, "refused no-address")
    FILE.comment(
        "After an acknowledgement nothing has to go out any more, so the address does not matter."
    )
    is_given_address("head", "0b")
    asks("head", READ)
    sends("head", 7000, "0b", "con 1001 01")
    gets("head", 7010, "0b", ack("1001"), "nothing")
    is_given_address("head", "none")
    waits("head", 7010, 37010)
    polls("head", 37010, "no-answer")


def addresses_that_change():
    story("If no address was given, the second one is the one before the last")
    starts("head", address="none")
    starts("node")
    asks("node", READ)
    request = sends("node", 0, "0a", "con 2000 00")
    gets("head", 10, "0b", request, f"request 1 {READ}")
    answers("head", 1, reading(1))
    answer = sends("head", 10, "0b", "ack 2000 00")
    gets("node", 20, "0a", answer, f"answer {reading(1)}")
    exchange(100, READ, "01", "1000", 1)
    FILE.comment("Somebody passes on the next question of the node before it arrives itself.")
    asks("node", READ)
    request = sends("node", 200, "0a", "con 2001 02")
    gets("head", 210, STRANGER, request, f"request 2 {READ}")
    answers("head", 2, reading(2))
    sends("head", 210, STRANGER, "ack 2001 02")
    gets("head", 220, "0b", request, "nothing")
    answer = sends("head", 220, "0b", "ack 2001 02")
    gets("node", 230, "0a", answer, f"answer {reading(2)}")
    belongs("head", STRANGER, ping("0009"), "yes")
    belongs("head", "0b", ping("0009"), "yes")
    belongs("head", "0d", ping("0009"), "no")
    FILE.comment("What the head asks goes there first, and then to the node.")
    asks("head", RUN)
    request = sends("head", 300, STRANGER, "con 1001 03")
    repeats("head", 2300, (STRANGER, "0b"), request)
    gets("node", 2310, "0a", request, f"request 2 {RUN}")
    answers("node", 2, DONE)
    answer = sends("node", 2310, "0a", "ack 1001 03")
    gets("head", 2320, "0b", answer, f"answer {DONE}")
    asks("head", READ)
    sends("head", 2400, "0b", "con 1002 04")

    story("An answer that comes from elsewhere does not cut the connection")
    starts("head", address="none")
    starts("node")
    asks("node", READ)
    request = sends("node", 0, "0a", "con 2000 00")
    gets("head", 10, "0b", request, f"request 1 {READ}")
    answers("head", 1, reading(1))
    sends("head", 10, "0b", "ack 2000 00")
    asks("head", READ)
    request = sends("head", 10, "0b", "con 1000 01")
    gets("node", 20, "0a", request, f"request 1 {READ}")
    answers("node", 1, reading(215))
    answer = sends("node", 20, "0a", "ack 1000 01")
    gets("head", 30, STRANGER, answer, f"answer {reading(215)}")
    asks("head", READ)
    request = sends("head", 100, STRANGER, "con 1001 02")
    repeats("head", 2100, (STRANGER, "0b"), request)
    repeats("head", 6100, (STRANGER, "0b"), request)

    story("An ID that is too long for a token")
    starts("head", stored=65536, ids="02 0102030405")
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 010000")
    starts("node", ids="0102030405 02")
    gets("node", 10, "0a", request, f"request 1 {READ}")
    answers("node", 1, reading(215))
    sends("node", 10, "0a", "ack 1000 010000")
    starts("head", ids="02 010203040506")
    asks("head", READ, "refused bad-parameter")
    is_idle("head", 0)
    FILE.comment("It can still answer.")
    starts("node", ids="010203040506 02")
    asks("node", READ)
    request = sends("node", 0, "0a", "con 2000 00")
    gets("head", 10, "0b", request, f"request 1 {READ}")
    answers("head", 1, reading(1))
    sends("head", 10, "0b", "ack 2000 00")
    FILE.comment(
        "The longest token has eight bytes. A number for which there is no room is not from a node "
        "of Nona."
    )
    starts("node", ids="0102030405 02")
    request = others_request("1000", "=77", 2**24 - 1, READ)
    gets("node", 0, "0a", request, f"request 1 {READ}")
    answers("node", 1, reading(1))
    sends("node", 0, "0a", "ack 1000 =0102030405ffffff")
    request = others_request("1001", "=77", 2**24, READ)
    gets("node", 10, "0a", request, f"request 2 {READ}")
    answers("node", 2, reading(2))
    sends("node", 10, "0a", "ack 1001 =77")

    story("A copy of the last request shows another address")
    starts("head", address="none")
    starts("node")
    asks("node", FOLLOW)
    request = sends("node", 0, "0a", "con 2000 00")
    gets("head", 10, STRANGER, request, f"request 1 {FOLLOW}")
    has_health("head", "01 1 0 fresh open 0c none")
    acknowledges("head", 1010, STRANGER, "2000")
    repeats("node", 2000, "0a", request)
    gets("head", 2010, "0b", request, "nothing")
    has_health("head", "01 1 0 fresh open 0c 0b")
    answers("head", 1, update(215), 7)
    answer = sends("head", 2020, "0b", "ack 2000 00")
    separate = sends("head", 2020, STRANGER, "con 1000 00")
    gets("node", 2030, "0a", answer, f"follow 1 {update(215)}")
    repeats("head", 4020, (STRANGER, "0b"), separate)
    gets("node", 4030, "0a", separate, "refused not-new")
    acknowledges("node", 4030, "0a", "1000")
    gets("head", 4040, "0b", ack("1000"), "nothing")
    is_idle("head", 4040)
    tells("head", 7, update(216))
    news = sends("head", 5000, STRANGER, "con 1001 00")
    repeats("head", 7000, (STRANGER, "0b"), news)
    gets("node", 7010, "0a", news, f"news 1 {update(216)}")
    acknowledges("node", 7010, "0a", "1001")
    gets("head", 7020, "0b", ack("1001"), "nothing")
    asks("head", READ)
    request = sends("head", 8000, STRANGER, "con 1002 02")
    repeats("head", 10000, (STRANGER, "0b"), request)
    gets("node", 10010, "0a", request, f"request 1 {READ}")
    answers("node", 1, reading(1))
    answer = sends("node", 10010, "0a", "ack 1002 02")
    gets("head", 10020, "0b", answer, f"answer {reading(1)}")
    FILE.comment("The last one counts, whether it is that of a copy or of an accepted message.")
    asks("node", READ)
    request = sends("node", 11000, "0a", "con 2001 02")
    gets("head", 11010, STRANGER, request, f"request 2 {READ}")
    belongs("head", "0b", ping("0009"), "yes")
    gets("head", 11020, "0d", request, "nothing")
    belongs("head", "0d", ping("0009"), "yes")
    belongs("head", "0b", ping("0009"), "no")
    starts("head", address="none")
    starts("node")
    asks("node", READ)
    request = sends("node", 0, "0a", "con 2000 00")
    gets("head", 10, "0b", request, f"request 1 {READ}")
    gets("head", 20, "0d", request, "nothing")
    belongs("head", "0d", ping("0009"), "yes")
    gets("head", 30, STRANGER, request, "nothing")
    belongs("head", STRANGER, ping("0009"), "yes")
    belongs("head", "0d", ping("0009"), "no")
    gets("head", 40, "0b", request, "nothing")
    belongs("head", STRANGER, ping("0009"), "yes")
    gives_up("node")
    asks("node", READ)
    request = sends("node", 50, "0a", "con 2001 01")
    gets("head", 60, "0b", request, f"request 2 {READ}")
    belongs("head", STRANGER, ping("0009"), "yes")
    gives_up("node")
    asks("node", READ)
    request = sends("node", 70, "0a", "con 2002 02")
    gets("head", 80, "0e", request, f"request 3 {READ}")
    belongs("head", STRANGER, ping("0009"), "no")
    belongs("head", "0b", ping("0009"), "yes")

    story("An answer that goes by itself finds a better address")
    starts("head")
    starts("node", address="none")
    asks("head", FOLLOW)
    request = sends("head", 100, "0b", "con 1000 00")
    gets("node", 110, STRANGER, request, f"request 1 {FOLLOW}")
    gets("node", 120, "0a", request, "nothing")
    FILE.comment("The node asks something itself, and the answer shows where the head is.")
    asks("node", READ)
    request_2 = sends("node", 130, STRANGER, "con 2000 00")
    acknowledges("node", 1110, STRANGER, "1000")
    answers("node", 1, update(215), 7)
    answer = sends("node", 1500, "0a", "ack 1000 00")
    separate = sends("node", 1500, STRANGER, "con 2001 00")
    gets("head", 1520, "0b", answer, f"follow 1 {update(215)}")
    repeats("node", 2130, (STRANGER, "0a"), request_2)
    gets("head", 2150, "0b", request_2, f"request 1 {READ}")
    answers("head", 1, reading(1))
    answer = sends("head", 2150, "0b", "ack 2000 00")
    gets("node", 2170, "0a", answer, f"answer {reading(1)}")
    repeats("node", 3500, (STRANGER, "0a"), separate)
    gets("head", 3510, "0b", separate, "refused not-new")
    acknowledges("head", 3510, "0b", "2001")
    gets("node", 3520, "0a", ack("2001"), "nothing")
    is_idle("node", 3520)
    tells("node", 7, update(216))
    news = sends("node", 4000, "0a", "con 2002 00")
    gets("head", 4010, "0b", news, f"news 1 {update(216)}")


def several_addresses():
    story(
        "Four addresses, and an acknowledgement from any of them",
        "The node was given 0a. The request comes from 0e, and then two answers come from "
        "elsewhere.",
    )
    for sender, stated in (
        ("0e", "nothing"),
        (STRANGER, "nothing"),
        ("0a", "nothing"),
        ("0d", "nothing"),
        ("0f", "refused unexpected"),
    ):
        both_start()
        asks("head", READ)
        request = sends("head", 0, "0b", "con 1000 00")
        gets("node", 10, "0e", request, f"request 1 {READ}")
        acknowledges("node", 1010, "0e", "1000")
        for count, (to, sender_of_answer) in enumerate((("0e", "0d"), ("0d", STRANGER))):
            asks("node", READ)
            request = sends("node", 1010, to, f"con {0x2000 + count:04x} {count:02x}")
            gets("head", 1020 + count, "0b", request, f"request {count + 1} {READ}")
            answers("head", count + 1, reading(1))
            answer = sends("head", 1020 + count, "0b", f"ack {0x2000 + count:04x} {count:02x}")
            gets("node", 1030 + count, sender_of_answer, answer, f"answer {reading(1)}")
        answers("node", 1, reading(215))
        separate = sends("node", 2000, "0e", "con 2002 00")
        waits("node", 2000, 4000)
        repeats("node", 4000, ("0e", STRANGER, "0a", "0d"), separate)
        waits("node", 4000, 8000)
        gets("node", 4010, sender, ack("2002"), stated)

    story(
        "Somebody passes on messages from two addresses",
        "Whoever has two addresses can take the place of both. The connection comes back with a "
        "new message of the real node.",
    )
    starts("head", address="none")
    starts("node")
    asks("node", READ)
    request = sends("node", 0, "0a", "con 2000 00")
    gets("head", 10, "0b", request, f"request 1 {READ}")
    gives_up("node")
    asks("node", READ)
    request = sends("node", 20, "0a", "con 2001 01")
    gets("head", 30, STRANGER, request, f"request 2 {READ}")
    gives_up("node")
    asks("node", READ)
    request = sends("node", 40, "0a", "con 2002 02")
    gets("head", 50, "0d", request, f"request 3 {READ}")
    answers("head", 3, reading(1))
    sends("head", 50, "0d", "ack 2002 02")
    asks("head", READ)
    request = sends("head", 100, "0d", "con 1000 01")
    repeats("head", 2100, ("0d", STRANGER), request)
    repeats("head", 6100, ("0d", STRANGER), request)
    gives_up("node")
    asks("node", READ)
    request_2 = sends("node", 7000, "0a", "con 2003 03")
    gets("head", 7010, "0b", request_2, f"request 4 {READ}")
    answers("head", 4, reading(3))
    sends("head", 7010, "0b", "ack 2003 03")
    repeats("head", 14100, ("0b", "0d"), request)
    FILE.comment("With an address that was given that does not work.")
    starts("head")
    starts("node")
    asks("node", READ)
    request = sends("node", 0, "0a", "con 2000 00")
    gets("head", 10, STRANGER, request, f"request 1 {READ}")
    gives_up("node")
    asks("node", READ)
    request = sends("node", 40, "0a", "con 2001 01")
    gets("head", 50, "0d", request, f"request 2 {READ}")
    answers("head", 2, reading(1))
    sends("head", 50, "0d", "ack 2001 01")
    asks("head", READ)
    request = sends("head", 100, "0d", "con 1000 01")
    repeats("head", 2100, ("0d", "0b"), request)


def two_conversations():
    story(
        "One head with two conversations",
        "The head has given the names 01 and 03 to the two nodes. Its tokens begin with them, so "
        "0100 and 0300 can be told apart.",
    )
    starts("head")
    starts("node")
    starts("other-head", key=SECOND_KEY, ids="02 03", address="0d", first_id="5000")
    starts("other-node", key=SECOND_KEY, ids="03 02", address="0a", first_id="6000")
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    asks("other-head", FOLLOW)
    request_2 = sends("other-head", 0, "0d", "con 5000 00")
    FILE.comment("A request states its sender.")
    belongs("node", "0a", request, "yes")
    belongs("node", STRANGER, request, "yes")
    belongs("other-node", "0a", request, "yes")
    belongs("head", "0b", request, "no")
    FILE.comment(
        "It is no protected request any more: only the tag is left, or a bit of the option is set "
        "that must not be."
    )
    only_tag = request[: request.index("ff") + 2 * 9]
    belongs("node", "0a", only_tag, "no")
    gets("node", 0, "0a", only_tag, "refused malformed")
    belongs("node", "0a", only_tag + "00", "yes")
    reserved = request.replace("9309", "9329", 1)
    assert reserved != request
    belongs("node", "0a", reserved, "no")
    asks("node", READ)
    request_3 = sends("node", 0, "0a", "con 2000 00")
    belongs("head", "0b", request_3, "yes")
    belongs("other-head", "0b", request_3, "no")
    belongs("other-head", "0d", "4002123400b474656d70", "no")
    FILE.comment("An answer has the token of a request.")
    gets("other-node", 10, "0a", request_2, f"request 1 {FOLLOW}")
    answers("other-node", 1, update(215), 7)
    answer_2 = sends("other-node", 10, "0a", "ack 5000 00")
    belongs("other-head", STRANGER, answer_2, "yes")
    belongs("head", "0d", answer_2, "no")
    gets("other-head", 20, "0d", answer_2, f"follow 1 {update(215)}")
    tells("other-node", 7, update(216))
    news = sends("other-node", 100, "0a", "con 6000 00")
    belongs("other-head", STRANGER, news, "yes")
    belongs("head", STRANGER, news, "no")
    gets("other-head", 110, STRANGER, news, f"news 1 {update(216)}")
    acknowledges("other-head", 110, STRANGER, "6000")
    FILE.comment("It still names that conversation, although nobody waits for it any more.")
    belongs("other-head", "0d", answer_2, "yes")
    FILE.comment(
        "An acknowledgement or a reset has the message ID of something that is under way, and "
        "comes from where that went. A ping is only an address."
    )
    belongs("head", "0b", ack("1000"), "yes")
    belongs("head", "0b", reset("1000"), "no")
    belongs("head", "0d", ack("1000"), "no")
    belongs("other-head", "0d", ack("1000"), "no")
    belongs("other-head", "0d", ack("5000"), "no")
    belongs("other-node", "0a", ack("6000"), "yes")
    belongs("other-node", "0a", reset("6000"), "yes")
    belongs("other-node", STRANGER, reset("6000"), "no")
    belongs("other-node", "0a", reset("6001"), "no")
    belongs("head", "0b", ping("0001"), "yes")
    belongs("head", "0d", ping("0001"), "no")
    belongs("other-head", STRANGER, ping("0001"), "yes")
    belongs("other-head", "0d", ping("0001"), "yes")
    belongs("other-head", "0b", ping("0001"), "no")
    FILE.comment("What cannot be read belongs to nobody.")
    belongs("head", "0b", "4000", "no")
    FILE.comment("All of this has changed nothing.")
    waits("head", 200, 2000)


def another_key():
    story("The key is replaced while things are open")
    both_start()
    follow_begins()
    asks("head", READ)
    request = sends("head", 100, "0b", "con 1001 01")
    gets("node", 110, "0a", request, f"request 2 {READ}")
    tells("node", 7, update(216))
    has_health("node", "02 2 0 fresh open 0a none")
    news = sends("node", 110, "0a", "con 2000 00")
    replaces_key("head")
    replaces_key("node")
    FILE.comment("What was counted under the old key does not count any more.")
    has_health("head", "01 0 0 fresh quiet 0b none")
    has_health("node", "02 0 0 fresh quiet 0a none")
    FILE.comment("The first number has to be stored. Then the head hears what is over.")
    stores("head", 100, 200, key=2)
    polls("head", 200, "no-answer")
    polls("head", 200, "silent 1")
    is_idle("head", 200)
    stores("node", 100, 200, key=2)
    is_idle("node", 200)
    FILE.comment("The node cannot answer the old request any more, and nobody follows it.")
    answers("node", 2, reading(215), stated="refused gone")
    tells("node", 7, update(217), "nobody")
    FILE.comment("What is under way under the old key is worth nothing now.")
    gets("node", 210, "0a", request, "refused not-authentic")
    gets("head", 210, "0b", news, "refused unexpected")
    resets("head", 210, "0b", "2000")
    FILE.comment("The numbers begin again, and the message IDs and the tickets go on.")
    asks("head", READ)
    request = sends("head", 300, "0b", "con 1002 00")
    gets("node", 310, "0a", request, f"request 3 {READ}")
    answers("node", 1, reading(1), stated="refused gone")
    answers("node", 3, reading(217))
    answer = sends("node", 310, "0a", "ack 1002 00")
    gets("head", 320, "0b", answer, f"answer {reading(217)}")
    follow_begins(400, number="01", message_id="1003", ticket=4, follow=2)

    story(
        "A follow under a new key does not pass for one under the old key",
        "The request that begins a follow has the same number under both keys, and so the same "
        "token.",
    )
    both_start()
    follow_begins()
    for node in ("head", "node"):
        replaces_key(node)
        stores(node, 100, 100, key=2)
    asks("head", FOLLOW)
    request = sends("head", 100, "0b", "con 1001 00")
    gets("node", 110, "0a", request, f"request 2 {FOLLOW}")
    answers("node", 2, update(1), 7)
    answer = sends("node", 110, "0a", "ack 1001 00")
    gets("head", 120, "0b", answer, f"follow 2 {update(1)}")
    tells("node", 7, update(2))
    news = sends("node", 200, "0a", "con 2000 00")
    gets("head", 210, "0b", news, f"news 2 {update(2)}")
    acknowledges("head", 210, "0b", "2000")
    polls("head", 210, "silent 1")
    waits("head", 210, 65210)

    story("Replies that are due under the old key do not go out under the new one")
    both_start()
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, f"request 1 {READ}")
    gets("node", 20, STRANGER, request, "nothing")
    answers("node", 1, reading(215))
    replaces_key("node")
    stores("node", 100, 30, key=2)
    is_idle("node", 30)
    gets("node", 40, STRANGER, request, "refused not-authentic")
    answers("node", 1, reading(215), stated="refused gone")

    story("An application gives up its request at the moment at which the key is replaced")
    both_start()
    asks("head", READ)
    sends("head", 0, "0b", "con 1000 00")
    replaces_key("head")
    FILE.comment(
        "Until it hears that the request is over, or gives it up, it cannot ask again. Then there "
        "is nothing more to hear."
    )
    asks("head", READ, "refused busy")
    gives_up("head")
    stores("head", 100, 10, key=2)
    is_idle("head", 10)
    asks("head", READ)
    sends("head", 20, "0b", "con 1001 00")

    story("All of this can happen in the first millisecond of a clock")
    both_start()
    asks("head", FOLLOW)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 0, "0a", request, f"request 1 {FOLLOW}")
    answers("node", 1, update(1), 7)
    answer = sends("node", 0, "0a", "ack 1000 00")
    gets("head", 0, "0b", answer, f"follow 1 {update(1)}")
    replaces_key("head")
    stores("head", 100, 0, key=2)
    polls("head", 0, "silent 1")
    is_idle("head", 0)

    story("The storage is so slow that the key has been replaced in the meantime")
    starts("head", is_ready=False)
    polls("head", 0, "store 100 1")
    replaces_key("head")
    polls("head", 10, "store 100 2")
    FILE.comment("This was the number for the old key. Nothing is stored for the new one yet.")
    has_stored("head", 100)
    asks("head", READ, "refused store-first")
    is_idle("head", 20)
    has_stored("head", 100, key=2)
    asks("head", READ)
    sends("head", 30, "0b", "con 1000 00")

    story("The key is replaced while a number is on its way to the storage")
    starts("head", stored=80, is_ready=False)
    polls("head", 0, "store 180 1")
    gets("head", 0, "0b", ping("1234"), "nothing")
    replaces_key("head")
    FILE.comment("The new key needs a number of its own, and the ping gets no reply any more.")
    stores("head", 100, 10, key=2)
    is_idle("head", 10)
    asks("head", READ)
    sends("head", 20, "0b", "con 1000 00")

    story("A new key has had no challenge")
    starts("head")
    starts("node", stored=100)
    asks("head", RUN)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, "nothing")
    challenge = sends("node", 10, "0a", "ack 1000 00")
    gets("head", 20, "0b", challenge, "restarted")
    replaces_key("head")
    stores("head", 100, 30, key=2)
    replaces_key("node", stored=50)
    stores("node", 150, 30, key=2)
    FILE.comment(
        "The head brings no value back that belongs to the old key. The node may send a challenge "
        "at once."
    )
    asks("head", READ)
    request = sends("head", 40, "0b", "con 1001 00")
    gets("node", 50, "0a", request, "nothing")
    challenge = sends("node", 50, "0a", "ack 1001 00")
    gets("head", 60, "0b", challenge, "nothing")
    request = sends("head", 60, "0b", "con 1002 01")
    gets("node", 70, "0a", request, f"request 1 {proven(READ, 50)}")

    story("After a handshake a request goes to where its last message came from")
    starts("node")
    starts("head")
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, f"request 1 {READ}")
    replaces_key("node")
    had_handshake_with("node", "0d")
    has_health("node", "02 0 0 fresh quiet 0d 0a")
    stores("node", 100, 20, key=2)
    asks("node", READ)
    request = sends("node", 20, "0d", "con 2000 00")
    repeats("node", 2020, ("0d", "0a"), request)
    waits("node", 2020, 6020)
    FILE.comment("With the key alone, nobody has said that the other node is somewhere else.")
    replaces_key("node", key=THIRD_KEY)
    has_health("node", "02 0 0 fresh quiet 0d 0a")
    FILE.comment(
        "The same with the first session. The address that the node was given is another one."
    )
    starts("node", is_ready=False)
    had_handshake_with("node", "0d")
    has_health("node", "02 0 0 fresh quiet 0d none")
    stores("node", 100)
    asks("node", READ)
    request = sends("node", 0, "0d", "con 2000 00")
    repeats("node", 2000, ("0d", "0a"), request)


def numbers_in_the_storage():
    story("Numbers are stored ahead")
    starts("node", is_ready=False)
    starts("head")
    FILE.comment("Before that, nothing can be sent or accepted.")
    asks("node", READ, "refused store-first")
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, "refused store-first")
    polls("node", 10, "store 100 1")
    is_idle("node", 10)
    gets("node", 11, "0a", request, "refused store-first")
    FILE.comment("The storage is slow. Once it has one number, the node can use one.")
    has_stored("node", 1)
    is_idle("node", 12)
    repeats("head", 2000, "0b", request)
    gets("node", 2010, "0a", request, f"request 1 {READ}")
    answers("node", 1, reading(215))
    answer = sends("node", 2010, "0a", "ack 1000 00")
    gets("head", 2020, "0b", answer, f"answer {reading(215)}")
    asks("node", READ, "refused store-first")
    has_stored("node", 100)
    asks("node", READ)
    sends("node", 2100, "0a", "con 2000 01")
    FILE.comment("Whoever has fewer than 20 numbers left asks for the next hundred.")
    starts("node", is_ready=False)
    polls("node", 0, "store 100 1")
    has_stored("node", 21)
    is_idle("node", 0)
    has_stored("node", 100)
    is_idle("node", 0)
    starts("node", stored=80, is_ready=False)
    polls("node", 0, "store 180 1")
    has_stored("node", 100)
    is_idle("node", 0)
    has_stored("node", 180)
    is_idle("node", 0)

    story("The write of a number fails, and the caller has to try again")
    starts("node", is_ready=False)
    polls("node", 0, "store 100 1")
    FILE.comment(
        "This comes once for each number. Until it is stored, the node can neither send nor accept "
        "anything, however long that takes."
    )
    is_idle("node", 1000)
    asks("node", READ, "refused store-first")
    request = others_request("1000", "00", 0, READ)
    gets("node", 2000, "0a", request, "refused store-first")
    a_week = 7 * 24 * 60 * 60 * 1000
    is_idle("node", a_week)
    asks("node", READ, "refused store-first")
    FILE.comment("After a week the same number has been written once more, and that has worked.")
    has_stored("node", 100)
    is_idle("node", a_week)
    asks("node", READ)
    sends("node", a_week, "0a", "con 2000 00")

    story("Half of a key is used up")
    starts("head", stored=2**19 - 1)
    has_health("head", "01 0 0 fresh quiet none none")
    asks("head", READ)
    has_health("head", "01 0 0 half-worn asking none none")
    replaces_key("head")
    has_health("head", "01 0 0 fresh quiet none none")
    FILE.comment("With the last number everything is used up.")
    starts("head", stored=2**20 - 1, is_ready=False)
    stores("head", 2**20)
    has_health("head", "01 0 0 half-worn quiet none none")
    asks("head", READ)
    has_health("head", "01 0 0 worn-out asking none none")

    story("The end of a key")
    starts("head", stored=1048574, is_ready=False)
    polls("head", 0, "store 1048576 1")
    has_stored("head", 1048576)
    FILE.comment("There is nothing more to be stored.")
    is_idle("head", 0)
    asks("head", READ)
    sends("head", 0, "0b", "con 1000 0ffffe")
    gets("head", 10, "0b", ack("1000"), "nothing")
    polls("head", 30010, "no-answer")
    asks("head", READ)
    sends("head", 30010, "0b", "con 1001 0fffff")
    gets("head", 30020, "0b", ack("1001"), "nothing")
    polls("head", 60020, "no-answer")
    asks("head", READ, "refused worn-out")
    is_idle("head", 60020)
    FILE.comment("Under a new key it goes on.")
    replaces_key("head")
    stores("head", 100, 60030, key=2)
    asks("head", READ)
    sends("head", 60030, "0b", "con 1002 00")


def the_application():
    story("Something is more urgent than the open request")
    both_start()
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    asks("head", RUN, "refused busy")
    gives_up("head")
    is_idle("head", 10)
    asks("head", RUN)
    request_2 = sends("head", 10, "0b", "con 1001 01")
    FILE.comment("Nobody waits for the answer to the first one any more.")
    gets("node", 20, "0a", request, f"request 1 {READ}")
    answers("node", 1, reading(215))
    answer = sends("node", 20, "0a", "ack 1000 00")
    gets("head", 30, "0b", answer, "refused unexpected")
    gets("node", 40, "0a", request_2, f"request 2 {RUN}")
    answers("node", 2, DONE)
    answer = sends("node", 40, "0a", "ack 1001 01")
    gets("head", 50, "0b", answer, f"answer {DONE}")
    FILE.comment("If the second one overtakes it, the first one is too old.")
    asks("head", SET)
    request = sends("head", 100, "0b", "con 1002 02")
    gives_up("head")
    asks("head", RUN)
    request_2 = sends("head", 110, "0b", "con 1003 03")
    gets("node", 120, "0a", request_2, f"request 3 {RUN}")
    gets("node", 130, "0a", request, "refused not-new")
    FILE.comment("Without a request there is nothing to give up.")
    gives_up("node")
    waits("node", 130, 1120)

    story("One request at a time")
    both_start()
    asks("head", READ)
    asks("head", SET, "refused busy")
    request = sends("head", 0, "0b", "con 1000 00")
    asks("head", SET, "refused busy")
    gets("head", 10, "0b", ack("1000"), "nothing")
    asks("head", SET, "refused busy")
    FILE.comment("Whoever is asked can ask at the same time.")
    gets("node", 20, "0a", request, f"request 1 {READ}")
    asks("node", READ)
    request_2 = sends("node", 20, "0a", "con 2000 00")
    gets("head", 30, "0b", request_2, f"request 1 {READ}")
    answers("head", 1, reading(1))
    answer_2 = sends("head", 30, "0b", "ack 2000 00")
    gets("node", 40, "0a", answer_2, f"answer {reading(1)}")
    answers("node", 1, reading(2))
    answer = sends("node", 40, "0a", "ack 1000 00")
    gets("head", 50, "0b", answer, f"answer {reading(2)}")
    asks("head", SET)
    FILE.comment("An answer goes before a request.")
    request = sends("head", 60, "0b", "con 1001 02")
    gets("node", 70, "0a", request, f"request 2 {SET}")
    asks("node", READ)
    answers("node", 2, DONE)
    sends("node", 70, "0a", "ack 1001 02")
    sends("node", 70, "0a", "con 2001 02")
    waits("node", 70, 2070)

    story("What an application must not send")
    both_start()
    for content in (
        reading(1),
        message(coap.EMPTY),
        message(GET, (coap.URI_HOST, b"x")),
        message(GET, (OBSERVE, b"\x00")),
        message(GET, (OBSERVE, b""), (OBSERVE, b"")),
        message(GET, (coap.OSCORE, b"")),
        message(GET, (ECHO, b"\x01")),
        message(GET, (ECHO, b"x" * 41)),
    ):
        asks("head", content, "refused bad-content")
    asks("head", "01f0", "unreadable reserved")
    asks("head", "-", "unreadable truncated")
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, f"request 1 {READ}")
    for content in (
        READ,
        message(coap.EMPTY),
        update(1),
        message(coap.NOT_FOUND, (OBSERVE, b"")),
        message(coap.CONTENT, (OBSERVE, b"\x01")),
        message(coap.CONTENT, (coap.URI_PORT, b"\x01")),
        message(coap.CONTENT, (ECHO, b"\x01")),
    ):
        answers("node", 1, content, stated="refused bad-content")
    FILE.comment("The request can still be answered.")
    answers("node", 1, reading(1))
    sends("node", 10, "0a", "ack 1000 00")
    starts("head")
    starts("node")
    follow_begins()
    for content in (
        READ,
        message(coap.CONTENT, (OBSERVE, b"\x01")),
        message(coap.CONTENT, (OBSERVE, b""), (OBSERVE, b"")),
        message(coap.CONTENT, (OBSERVE, b""), (ECHO, b"\x01")),
    ):
        tells("node", 7, content, "refused bad-content")
    tells("node", 7, update(1))
    sends("node", 100, "0a", "con 2000 00")


def sizes():
    def of_size(size, code, *options):
        """Content with so many bytes."""
        rest = size - len(message(code, *options)) // 2 - 1
        return message(code, *options, payload=b"\x07" * rest)

    story("The largest messages")
    both_start()
    longest_request = of_size(1088, PUT, (OBSERVE, b""))
    longest_answer = of_size(1088, coap.CONTENT, (OBSERVE, b""))
    too_long = of_size(1089, coap.NOT_FOUND, (OBSERVE, b""))
    asks("head", of_size(1089, PUT), "refused too-long")
    asks("head", of_size(1089, coap.CONTENT), "refused too-long")
    asks("head", longest_request)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, f"request 1 {longest_request}")
    answers("node", 1, too_long, stated="refused too-long")
    answers("node", 1, longest_answer, 7)
    answer = sends("node", 10, "0a", "ack 1000 00")
    gets("head", 20, "0b", answer, f"follow 1 {longest_answer}")
    tells("node", 7, too_long, "refused too-long")
    tells("node", 7, longest_answer)
    news = sends("node", 100, "0a", "con 2000 00")
    gets("head", 110, "0b", news, f"news 1 {longest_answer}")
    FILE.comment(
        "With the longest IDs, the highest numbers and the value of a challenge they still fit."
    )
    starts("head", stored=1048000, ids="10101010101010 2020202020")
    starts("node", stored=1048000, ids="2020202020 10101010101010")
    asks("head", longest_request)
    request = sends("head", 0, "0b", "con 1000 0ffdc0")
    gets("node", 10, "0a", request, "nothing")
    challenge = sends("node", 10, "0a", "ack 1000 0ffdc0")
    gets("head", 20, "0b", challenge, "nothing")
    request = sends("head", 20, "0b", "con 1001 0ffdc1")
    assert len(request) // 2 == 1127
    gets("node", 30, "0a", request, f"request 1 {proven(longest_request, 1048000)}")

    story("The message ID goes from ffff to 0000")
    starts("head", first_id="fffe")
    starts("node")
    exchange(0, READ, "00", "fffe", 1)
    exchange(100, READ, "01", "ffff", 2)
    exchange(200, READ, "02", "0000", 3)


def follows_and_their_places():
    story("A follow that is over keeps its place until the application has heard of that")
    both_start(room=1)
    follow_begins()
    replaces_key("head")
    stores("head", 100, 30, key=2)
    asks("head", FOLLOW, "refused no-room")
    polls("head", 30, "silent 1")
    asks("head", FOLLOW)
    sends("head", 30, "0b", "con 1001 00 0.05")

    story("An application forgets a follow that is over, before it has heard of that")
    both_start(room=1)
    follow_begins()
    replaces_key("head")
    stores("head", 100, 30, key=2)
    FILE.comment("It follows nothing with the number 2, so that frees no place.")
    forgets("head", 2)
    asks("head", FOLLOW, "refused no-room")
    forgets("head", 1)
    asks("head", FOLLOW)
    sends("head", 30, "0b", "con 1001 00 0.05")
    waits("head", 30, 2030)

    story(
        "An answer that begins no follow is not refused for want of room",
        "The node has room for one follow, and that is taken.",
    )
    starts("head", room=2)
    starts("node", room=1)
    follow_begins(content=FOLLOW_A, topic=1)
    asks("head", READ)
    request = sends("head", 100, "0b", "con 1001 01")
    gets("node", 110, "0a", request, f"request 2 {READ}")
    FILE.comment("Nobody has asked to follow this. Without the option the answer goes out.")
    answers("node", 2, update(2), 2, "refused bad-content")
    answers("node", 2, reading(2), 2)
    answer = sends("node", 110, "0a", "ack 1001 01")
    gets("head", 120, "0b", answer, f"answer {reading(2)}")
    asks("head", FOLLOW_B)
    request = sends("head", 200, "0b", "con 1002 02")
    gets("node", 210, "0a", request, f"request 3 {FOLLOW_B}")
    FILE.comment("Whoever agrees to a follow has the option in the answer once, and empty.")
    for options in ([(OBSERVE, b"\x01")], [(OBSERVE, b""), (OBSERVE, b"")]):
        wrong = message(coap.CONTENT, *options, payload=some_value(3))
        answers("node", 3, wrong, 2, "refused bad-content")
    answers("node", 3, update(3), 2, "refused no-room")
    answers("node", 3, reading(3), 2)
    answer = sends("node", 210, "0a", "ack 1002 02")
    gets("head", 220, "0b", answer, f"answer {reading(3)}")


def how_follows_end():
    story("A challenge ends a follow that has begun with an answer without a number")
    starts("head")
    asks("head", FOLLOW)
    sends("head", 0, "0b", "con 1000 00")
    FILE.comment("Another implementation can leave the number out there. It counts as the oldest.")
    gets("head", 10, "0b", others_answer("1000", "00", 0, update(1)), f"follow 1 {update(1)}")
    asks("head", RUN)
    sends("head", 100, "0b", "con 1001 01")
    challenge = others_answer("1001", "01", 1, challenge_with(100), own_number=5)
    gets("head", 110, "0b", challenge, "restarted")
    polls("head", 110, "silent 1")
    is_idle("head", 110)

    story("Whether a challenge ends a follow depends on its last news, and not on its first answer")
    starts("head")
    asks("head", FOLLOW_A)
    sends("head", 0, "0b", "con 1000 00")
    answer = others_answer("1000", "00", 0, update(1), own_number=3)
    gets("head", 10, "0b", answer, f"follow 1 {update(1)}")
    asks("head", FOLLOW_B)
    sends("head", 20, "0b", "con 1001 01")
    answer = others_answer("1001", "01", 1, update(1), own_number=4)
    gets("head", 30, "0b", answer, f"follow 2 {update(1)}")
    news = others_answer("7000", "00", 0, update(2), 9, NOT_CONFIRMABLE)
    gets("head", 40, "0b", news, f"news 1 {update(2)}")
    asks("head", RUN)
    sends("head", 100, "0b", "con 1002 02")
    FILE.comment("This was held up. Its number is lower than that of the news for the first one.")
    challenge = others_answer("1002", "02", 2, challenge_with(100), own_number=6)
    gets("head", 110, "0b", challenge, "restarted")
    polls("head", 110, "silent 2")
    waits("head", 110, 65040)
    news = others_answer("7001", "00", 0, update(3), 10, NOT_CONFIRMABLE)
    gets("head", 120, "0b", news, f"news 1 {update(3)}")

    story("An answer of class 4 or 5 ends a follow, also if it has the option")
    for code in (coap.NOT_FOUND, 0xA0):
        starts("head")
        asks("head", FOLLOW)
        sends("head", 0, "0b", "con 1000 00")
        answer = others_answer("1000", "00", 0, update(1), own_number=0)
        gets("head", 10, "0b", answer, f"follow 1 {update(1)}")
        last = message(code, (OBSERVE, b""))
        news = others_answer("7000", "00", 0, last, 1, NOT_CONFIRMABLE)
        gets("head", 100, "0b", news, f"end 1 {last}")
        is_idle("head", 100)

    story("The last news of a follow is given up, and that of another one can go out")
    both_start()
    follow_begins(content=FOLLOW_A, topic=1)
    follow_begins(100, 2, "01", "1001", ticket=2, follow=2, content=FOLLOW_B)
    tells("node", 1, reading(1))
    tells("node", 1, reading(1), "nobody")
    news = sends("node", 1000, "0a", "con 2000 00")
    tells("node", 2, update(2), "later")
    for time in (3000, 7000, 15000, 31000):
        repeats("node", time, "0a", news)
    waits("node", 31000, 63000)
    polls("node", 63000, "behind 2")
    has_health("node", "02 2 1 fresh quiet 0a none")
    tells("node", 2, update(3))
    sends("node", 63000, "0a", "con 2001 01")


def the_value_of_a_challenge():
    story("An answer to a request without the value of the challenge does not show that it arrived")
    both_start()
    old_request = follow_begins()
    asks("head", READ)
    request = sends("head", 100, "0b", "con 1001 01")
    gets("node", 110, "0a", request, f"request 2 {READ}")
    answers("node", 2, reading(215))
    late_answer = sends("node", 110, "0a", "ack 1001 01")
    FILE.comment(
        "This answer is held up. In the meantime the node is started again, and a stranger repeats "
        "an old request. The challenge gets to the head."
    )
    starts("node", stored=100)
    gets("node", 1000, STRANGER, not_confirmable(old_request), "nothing")
    challenge = sends("node", 1000, STRANGER, "non 2000 00 2.04 9:0164")
    gets("head", 1010, STRANGER, challenge, f"end 1 {challenge_with(100)}")
    gets("head", 1020, "0b", late_answer, f"answer {reading(215)}")
    FILE.comment("That request had gone out before the challenge. So the next one has the value.")
    asks("head", READ)
    request = sends("head", 1100, "0b", "con 1002 02")
    gets("node", 1110, "0a", request, f"request 1 {proven(READ, 100)}")
    answers("node", 1, reading(216))
    answer = sends("node", 1110, "0a", "ack 1002 02")
    gets("head", 1120, "0b", answer, f"answer {reading(216)}")
    FILE.comment("It has arrived now, and the one after that goes without it.")
    asks("head", READ)
    request = sends("head", 1200, "0b", "con 1003 03")
    gets("node", 1210, "0a", request, f"request 2 {READ}")


def copies_and_what_is_none():
    story("Only a copy that gets a reply shows an address")
    both_start()
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, f"request 1 {READ}")
    answers("node", 1, reading(215))
    answer = sends("node", 10, "0a", "ack 1000 00")
    FILE.comment("One that is not confirmable gets none.")
    gets("node", 20, STRANGER, not_confirmable(request), "refused not-new")
    has_health("node", "02 1 0 fresh quiet 0a none")
    gets("node", 30, "0d", request, "nothing")
    has_health("node", "02 1 0 fresh quiet 0a 0d")
    repeats("node", 30, "0d", answer)
    FILE.comment("Neither does the fifth one in a second.")
    for time in (40, 50, 60):
        gets("node", time, "0d", request, "nothing")
        repeats("node", time, "0d", answer)
    gets("node", 70, "0e", request, "refused not-new")
    FILE.comment("Nor does any other, a minute after the request.")
    gets("node", 60010, "0e", request, "refused not-new")
    has_health("node", "02 1 0 fresh quiet 0a 0d")

    story("A copy shows its address at once, also if its reply comes later")
    both_start()
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, f"request 1 {READ}")
    gets("node", 20, "0d", request, "nothing")
    has_health("node", "02 1 0 fresh open 0a 0d")
    waits("node", 20, 1010)
    answers("node", 1, reading(215))
    answer = sends("node", 30, "0a", "ack 1000 00")
    repeats("node", 30, "0d", answer)

    story("The tag of the last request under another number makes no copy of it")
    both_start()
    request, _ = exchange(0, READ, "00", "1000", 1)
    with_another_number = request.replace("93090002", "93090102", 1)
    assert with_another_number != request
    gets("node", 100, "0a", with_another_number, "refused not-authentic")
    is_idle("node", 100)

    story("A copy of a request with bad content, before any other one has come")
    starts("node")
    request = others_request("1000", "00", 0, reading(215))
    gets("node", 0, "0a", request, "refused bad-content")
    gets("node", 10, "0a", request, "refused not-new")
    is_idle("node", 10)

    story("A confirmable copy of a request that was not confirmable")
    both_start()
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", not_confirmable(request), f"request 1 {READ}")
    is_idle("node", 10)
    FILE.comment(
        "Its type is another one. So it gets no acknowledgement now, and the answer later."
    )
    gets("node", 20, "0a", request, "nothing")
    is_idle("node", 20)
    answers("node", 1, reading(215))
    sends("node", 30, "0a", "non 2000 00")
    sends("node", 30, "0a", "ack 1000 00")
    is_idle("node", 30)


def early_and_late_acknowledgements():
    story("An acknowledgement before the message has gone out, and a second one after it")
    both_start()
    asks("head", FOLLOW)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, f"request 1 {FOLLOW}")
    acknowledges("node", 1010, "0a", "1000")
    answers("node", 1, update(1), 7)
    FILE.comment("The answer has the message ID 2000, but nobody can know that yet.")
    gets("node", 1010, "0a", ack("2000"), "refused unexpected")
    sends("node", 1010, "0a", "con 2000 00")
    gets("node", 1020, "0a", ack("2000"), "nothing")
    gets("node", 1030, "0a", ack("2000"), "refused unexpected")
    FILE.comment("The same with a notification.")
    tells("node", 7, update(2))
    gets("node", 1040, "0a", ack("2001"), "refused unexpected")
    sends("node", 1040, "0a", "con 2001 00")
    gets("node", 1050, "0a", ack("2001"), "nothing")
    gets("node", 1060, "0a", ack("2001"), "refused unexpected")
    is_idle("node", 1060)


def without_a_number_or_a_sender():
    story("A request that does not say its number or who has sent it belongs to no conversation")
    starts("node")
    context = context_of(f"{KEY} {IDS['head']} 0".split(" "))
    for option, stated in (("090002", "yes"), ("0100", "no"), ("0802", "no")):
        protected = crafted.request(context, 0, READ, option)
        request = datagram_of(CONFIRMABLE, "1000", "00", protected)
        belongs("node", "0a", request, stated)
        if stated == "no":
            gets("node", 0, "0a", request, "refused malformed")


def numbers_and_questions():
    story("Another hundred numbers are stored when fewer than twenty are left")
    starts("head")
    FILE.comment("The storage says the same once more, and then something older.")
    has_stored("head", 100)
    has_stored("head", 50)
    is_idle("head", 0)
    for number in range(80):
        asks("head", READ)
        sends("head", 0, "0b", f"con {0x1000 + number:04x} {number:02x}")
        gives_up("head")
    FILE.comment("What the application gives up does not count.")
    has_health("head", "01 0 0 fresh quiet none none")
    FILE.comment("There are twenty left. With one more request there are nineteen.")
    is_idle("head", 0)
    asks("head", READ)
    stores("head", 181)
    sends("head", 0, "0b", "con 1050 50")
    gives_up("head")
    is_idle("head", 0)
    asks("head", READ)
    sends("head", 0, "0b", "con 1051 51")

    story(
        "The last number of a key is free for a request, once nobody waits for an answer any more"
    )
    starts("head")
    starts("node", stored=1048573, is_ready=False)
    stores("node", 1048576)
    asks("head", READ)
    request = sends("head", 0, "0b", "con 1000 00")
    gets("node", 10, "0a", request, "nothing")
    challenge = sends("node", 10, "0a", "ack 1000 00 2.04 9:030ffffd")
    gets("head", 20, "0b", challenge, "nothing")
    request = sends("head", 20, "0b", "con 1001 01")
    gets("node", 30, "0a", request, f"request 1 {proven(READ, 1048573)}")
    FILE.comment(
        "Two numbers are left. As long as this waits for its answer, one of them is for that."
    )
    answers("node", 1, reading(1))
    answer = sends("node", 30, "0a", "ack 1001 01 2.04 9:030ffffe")
    gets("head", 40, "0b", answer, f"answer {reading(1)}")
    asks("node", READ)
    request = sends("node", 40, "0a", "con 2000 0fffff")
    gets("head", 50, "0b", request, f"request 1 {READ}")
    answers("head", 1, reading(2))
    answer = sends("head", 50, "0b", "ack 2000 0fffff")
    gets("node", 60, "0a", answer, f"answer {reading(2)}")
    asks("node", READ, "refused worn-out")

    story("What is checked first if an application asks something")
    starts("node", room=0, is_ready=False)
    too_long = message(PUT, payload=bytes(1087))
    too_long_and_no_room = message(GET, (OBSERVE, b""), payload=bytes(1087))
    FILE.comment("Whether there is a number, then the size, and then the room for a follow.")
    asks("node", too_long, "refused store-first")
    asks("node", FOLLOW, "refused store-first")
    stores("node", 100)
    asks("node", too_long, "refused too-long")
    asks("node", too_long_and_no_room, "refused too-long")
    asks("node", FOLLOW, "refused no-room")
    FILE.comment("With the option twice no follow can begin, so this is no want of room.")
    asks("node", message(GET, (OBSERVE, b""), (OBSERVE, b"")), "refused bad-content")
    asks("node", READ)

    story("The key is replaced twice before the application has heard that its request is over")
    both_start()
    asks("head", READ)
    sends("head", 0, "0b", "con 1000 00")
    replaces_key("head")
    replaces_key("head", key=THIRD_KEY)
    asks("head", READ, "refused busy")
    stores("head", 100, 10, key=3)
    polls("head", 10, "no-answer")
    has_health("head", "01 0 0 fresh quiet none none")
    is_idle("head", 10)
    asks("head", READ)
    sends("head", 10, "0b", "con 1001 00")


def news_after_the_time():
    story("News arrives after the time of a follow, before the application has heard of the end")
    both_start()
    follow_begins()
    waits("head", 20, 65020)
    tells("node", 7, update(216))
    news = sends("node", 65030, "0a", "con 2000 00")
    FILE.comment("The head has slept too long. It takes in first what has arrived in the meantime.")
    gets("head", 70000, "0b", news, f"news 1 {update(216)}")
    acknowledges("head", 70000, "0b", "2000")
    waits("head", 70000, 135000)
    gets("node", 70010, "0a", ack("2000"), "nothing")
    tells("node", 7, update(217))
    news = sends("node", 135000, "0a", "con 2001 00")
    polls("head", 135000, "silent 1")
    FILE.comment("Now the application has heard of it, so this comes too late.")
    gets("head", 135010, "0b", news, "refused unexpected")
    resets("head", 135010, "0b", "2001")


def make():
    FILE.clear()
    figures_of_rfc_7252()
    repeating()
    copies_of_a_request()
    newer_requests()
    figures_of_rfc_7641()
    tokens_of_follows()
    how_a_follow_goes_on_and_ends()
    news_that_gets_lost()
    challenges()
    challenges_that_have_to_wait()
    one_number_stays_free()
    several_challenges()
    questions_after_a_restart()
    what_is_not_protected()
    answers_that_nobody_waits_for()
    addresses()
    addresses_that_change()
    several_addresses()
    two_conversations()
    another_key()
    numbers_in_the_storage()
    the_application()
    sizes()
    follows_and_their_places()
    how_follows_end()
    the_value_of_a_challenge()
    copies_and_what_is_none()
    early_and_late_acknowledgements()
    without_a_number_or_a_sender()
    numbers_and_questions()
    news_after_the_time()
    FILE.section("The number of cases above.")
    return FILE.text()
