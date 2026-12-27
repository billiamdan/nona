# SPDX-License-Identifier: MIT OR Apache-2.0
"""Makes 02-oscore.txt: the protection of messages, chapter 2, section 1.

In the stories a message is written in hexadecimal, as it stands in the file. NODES has the nodes
of the story that is being told, and every verb below carries out one line.
"""

from cases import crafted
from cases.crafted import message
from cases.vector_file import VectorFile, flipped, from_hex, or_none
from model import coap, oscore
from model.coap import ECHO, OBSERVE, OSCORE, URI_PATH
from model.refusals import Refused, Unreadable

FILE = VectorFile("""
Test vectors for message protection: chapter 2 of the specification, section 1.
README.md in this folder explains the notation.

A story begins with its title, and nothing carries over from the one before.
Each line after it is something that a node does, and what comes out:

  context NODE SECRET SALT ID_CONTEXT SENDER_ID RECIPIENT_ID STORED = ok
  reserve NODE COUNT = NUMBER                    the number to store
  stored NODE NUMBER = ok                        it is stored now
  protect-request NODE SLOT MESSAGE OUTER = BYTES
  verify-request NODE SLOT BYTES = accepted MESSAGE, or unproven
  protect-response NODE SLOT MESSAGE = BYTES
  challenge NODE SLOT = BYTES
  verify-response NODE SLOT BYTES = accepted MESSAGE

Any of them can also end in "refused NAME", and reading in "unreadable NAME".
The last line gives the number of cases, which is every line with a "=" except
in comments.
""")


class Nodes:
    """Carries out the lines of a story, in the notation of README.md."""

    def __init__(self):
        self.clear()

    def clear(self):
        self.contexts, self.sent, self.received = {}, {}, {}

    def answer(self, line):
        command, name, *words = line.split(" ")
        try:
            return getattr(self, command.replace("-", "_"))(name, *words)
        except Refused as refusal:
            return f"refused {refusal}"
        except Unreadable as reason:
            return f"unreadable {reason}"

    def context(self, name, secret, salt, id_context, sender_id, recipient_id, stored):
        """A node of the same name is replaced, and with it all that it has remembered."""
        for slots in (self.sent, self.received):
            for key in [key for key in slots if key[0] == name]:
                del slots[key]
        self.contexts[name] = oscore.Context(
            from_hex(secret), from_hex(salt), or_none(id_context), from_hex(sender_id),
            from_hex(recipient_id), int(stored),
        )  # fmt: skip
        return "ok"

    def reserve(self, name, count):
        return str(self.contexts[name].reserve(int(count)))

    def stored(self, name, number):
        self.contexts[name].is_stored(int(number))
        return "ok"

    def protect_request(self, name, slot, content, outside):
        content = coap.read_message(from_hex(content))
        outside = coap.read_message(b"\x00" + from_hex(outside))
        assert not outside.payload, "only options can stand here"
        message, request = self.contexts[name].protect_request(content, outside.options)
        self.sent[name, slot] = request
        return coap.write_message(message).hex()

    def verify_request(self, name, slot, message):
        message = coap.read_message(from_hex(message))
        content, request = self.contexts[name].verify_request(message)
        self.received[name, slot] = request
        return f"accepted {coap.write_message(content).hex()}" if content else "unproven"

    def protect_response(self, name, slot, content):
        request = self.received[name, slot]
        assert request.is_proven, "only a challenge answers any other"
        message = self.contexts[name].protect_answer(request, coap.read_message(from_hex(content)))
        return coap.write_message(message).hex()

    def challenge(self, name, slot):
        request = self.received[name, slot]
        assert not request.is_proven
        return coap.write_message(self.contexts[name].challenge(request)).hex()

    def verify_response(self, name, slot, message):
        message = coap.read_message(from_hex(message))
        content = self.contexts[name].verify_answer(self.sent[name, slot], message)
        return f"accepted {coap.write_message(content).hex()}"


NODES = Nodes()


# One line of the file each


def do(line, stated=None):
    return FILE.case(line, NODES.answer(line), stated)


def story(title, comment=""):
    FILE.blank()
    if comment:
        FILE.comment(comment)
    FILE.story(title)
    NODES.clear()


def starts(node, parameters, stored=0):
    do(f"context {node} {parameters} {stored}", "ok")


def reserves(node, count, number):
    do(f"reserve {node} {count}", str(number))


def has_stored(node, number):
    do(f"stored {node} {number}", "ok")


def asks(node, slot, content, outside="-", stated=None):
    """The node protects a request. Returns the message."""
    return do(f"protect-request {node} {slot} {content} {outside}", stated)


def accepts(node, slot, request, content):
    do(f"verify-request {node} {slot} {request}", f"accepted {content}")


def has_no_proof(node, slot, request):
    """The request is authentic, but it could be from before the node was started."""
    do(f"verify-request {node} {slot} {request}", "unproven")


def challenges(node, slot, stated=None):
    return do(f"challenge {node} {slot}", stated)


def answers(node, slot, content, stated=None):
    return do(f"protect-response {node} {slot} {content}", stated)


def hears(node, slot, answer, content):
    do(f"verify-response {node} {slot} {answer}", f"accepted {content}")


def does_not_ask(node, slot, content, reason, outside="-"):
    asks(node, slot, content, outside, f"refused {reason}")


def does_not_accept(node, slot, request, reason):
    do(f"verify-request {node} {slot} {request}", f"refused {reason}")


def does_not_answer(node, slot, content, reason):
    answers(node, slot, content, f"refused {reason}")


def does_not_hear(node, slot, answer, reason):
    do(f"verify-response {node} {slot} {answer}", f"refused {reason}")


# Several lines


def is_ready(node, number, block=8):
    """The node reserves a block of numbers that ends there, and stores that."""
    reserves(node, block, number)
    has_stored(node, number)


def both_start(head=0, node=0, block=8):
    """A head and a node share a key. The numbers are those that they have stored before."""
    starts("head", f"{KEY} none 02 01", head)
    starts("node", f"{KEY} none 01 02", node)
    is_ready("head", head + block, block)
    is_ready("node", node + block, block)


# Messages


def outside(*options):
    """Options for outside the protection, in a row."""
    return coap.write_options(options).hex()


def crafted_request(sender, number, content, option=None, others=(), code=coap.POST):
    """What this node could send if it broke the rules."""
    return crafted.request(NODES.contexts[sender], number, content, option, others, code)


def crafted_answer(
    sender, request, content, number=None, option=None, others=(), code=coap.CHANGED
):
    """The same for an answer to the request with this number."""
    context = NODES.contexts[sender]
    return crafted.answer(context, request, content, number, option, others, code)


def changed(protected, place, bits=0x01):
    return flipped(bytes.fromhex(protected), place, bits).hex()


KEY = "404142434445464748494a4b4c4d4e4f 5051525354555657"
GET = message(coap.GET, (URI_PATH, b"tv1"))
ON = message(coap.PUT, (URI_PATH, b"led"), payload=b"\xf5")
OFF = message(coap.PUT, (URI_PATH, b"led"), payload=b"\xf4")
DONE = message(coap.CHANGED)
TEMPERATURE = message(coap.CONTENT, payload=b"\x18\x19")
FOLLOW = message(coap.GET, (OBSERVE, b""), (URI_PATH, b"temp"))
STOP = message(coap.GET, (OBSERVE, b"\x01"), (URI_PATH, b"temp"))
HOST = (coap.URI_HOST, b"localhost")
PORT = (coap.URI_PORT, (5683).to_bytes(2, "big"))


def challenge_with(number):
    """What a challenge says: the number with which the node has started."""
    return message(coap.UNAUTHORIZED, (ECHO, coap.integer(number)))


def notification(value):
    return message(coap.CONTENT, (OBSERVE, b""), payload=bytes([value]))


# The stories


def of_rfc_8613():
    secret, salt = "0102030405060708090a0b0c0d0e0f10", "9e7ca92223786340"
    hello = message(coap.CONTENT, payload=b"Hello World!")
    host = outside(HOST)

    story(
        "RFC 8613, C.4 and C.7: a request, and a response without a number",
        "The RFC shows whole CoAP messages. Here the first four bytes and the token are left out.",
    )
    request = "02396c6f63616c686f7374620914ff612f1092f1776f1c1668b3825e"
    starts("client", f"{secret} {salt} none - 01", 20)
    is_ready("client", 21, block=1)
    asks("client", 1, GET, host, stated=request)
    hears("client", 1, "4490ffdbaad1e9a7e7b2a813d3c31524378303cdafae119106", hello)

    story("RFC 8613, C.4 and C.8: the same request at the server, and a response with a number")
    starts("server", f"{secret} {salt} none 01 -")
    is_ready("server", 1, block=1)
    accepts("server", 1, request, GET)
    answers("server", 1, hello, "44920100ff4d4c13669384b67354b2b6175ff4b8658c666a6cf88e")

    story("RFC 8613, C.5: no salt, and a sender with a name")
    request = "02396c6f63616c686f737463091400ff4ed339a5a379b0b8bc731fffb0"
    starts("client", f"{secret} - none 00 01", 20)
    is_ready("client", 21, block=1)
    asks("client", 1, GET, host, stated=request)
    starts("server", f"{secret} - none 01 00")
    is_ready("server", 1, block=1)
    accepts("server", 1, request, GET)
    hears("client", 1, answers("server", 1, TEMPERATURE), TEMPERATURE)

    story("RFC 8613, C.6: with an ID Context")
    request = "02396c6f63616c686f73746b19140837cbf3210017a2d3ff72cd7273fd331ac45cffbe55c3"
    starts("client", f"{secret} {salt} 37cbf3210017a2d3 - 01", 20)
    is_ready("client", 21, block=1)
    asks("client", 1, GET, host, stated=request)
    starts("server", f"{secret} {salt} 37cbf3210017a2d3 01 -")
    is_ready("server", 1, block=1)
    accepts("server", 1, request, GET)
    hears("client", 1, answers("server", 1, TEMPERATURE), TEMPERATURE)


def the_ordinary_course():
    story("Both nodes ask and answer, each with one counter for everything")
    both_start()
    request = asks("head", 1, ON, stated="0293090002ff...")
    accepts("node", 1, request, ON)
    hears("head", 1, answers("node", 1, DONE, "44920100ff..."), DONE)
    event = message(coap.POST, (URI_PATH, b"event"), payload=b"\x01")
    accepts("head", 2, asks("node", 2, event, stated="0293090101ff..."), event)
    hears("node", 2, answers("head", 2, DONE, "44920101ff..."), DONE)
    accepts("node", 3, asks("head", 3, OFF, stated="0293090202ff..."), OFF)

    story("Numbers of one, two and three bytes, without leading zeros")
    both_start(head=254, block=4)
    for slot, option in enumerate(("9309fe02", "9309ff02", "940a010002", "940a010102")):
        accepts("node", slot, asks("head", slot, GET, stated=f"02{option}ff..."), GET)
    starts("head", f"{KEY} none 02 01", 65535)
    is_ready("head", 65537, block=2)
    for slot, option in enumerate(("940affff02", "950b01000002")):
        accepts("node", slot, asks("head", slot, GET, stated=f"02{option}ff..."), GET)

    story(
        "Numbers beyond those that Nona uses",
        "Another implementation may count further than 2^20. The RFC allows up to 2^40 - 1.",
    )
    both_start()
    for slot, number in enumerate((2**20, 2**24, 2**32 - 1, 2**32, 2**40 - 1)):
        accepts("node", slot, crafted_request("head", number, GET), GET)
    does_not_accept("node", 9, crafted_request("head", 2**40 - 2, GET), "not-new")

    story("The longest IDs, and an ID Context of 32 bytes")
    secret, id_context = KEY.split(" ")[0], bytes(range(32)).hex()
    starts("a", f"{secret} - {id_context} a0a1a2a3a4a5a6 b0b1b2b3b4b5b6")
    starts("b", f"{secret} - {id_context} b0b1b2b3b4b5b6 a0a1a2a3a4a5a6")
    is_ready("a", 8)
    is_ready("b", 8)
    accepts("b", 1, asks("a", 1, GET), GET)
    hears("a", 1, answers("b", 1, TEMPERATURE), TEMPERATURE)

    story("An empty ID Context is not the same as none")
    starts("a", f"{secret} - - 02 01")
    starts("b", f"{secret} - - 01 02")
    starts("c", f"{secret} - none 01 02")
    for node in "abc":
        is_ready(node, 8)
    request = asks("a", 1, GET, stated="029419000002ff...")
    does_not_accept("c", 1, request, "unknown-context")
    accepts("b", 1, request, GET)


def what_is_not_protected():
    story("What a node does not protect: requests", "Nothing here uses up a number.")
    both_start()
    for content in (
        message(coap.CONTENT), message(0x00), message(0x20), message(0xE1),
        message(coap.GET, (coap.URI_HOST, b"a")), message(coap.GET, PORT),
        message(coap.GET, (OSCORE, b"")), message(coap.GET, (coap.PROXY_URI, b"coap://a")),
        message(coap.GET, (coap.PROXY_SCHEME, b"coap")), message(coap.GET, (OBSERVE, b"\x02")),
        message(coap.GET, (OBSERVE, b"\x00")), message(coap.GET, (OBSERVE, b""), (OBSERVE, b"")),
    ):  # fmt: skip
        does_not_ask("head", 1, content, "bad-content")
    FILE.comment("Outside the protection only Uri-Host, Uri-Port and Proxy-Scheme are allowed.")
    for option in (
        (OSCORE, b""), (OBSERVE, b""), (URI_PATH, b"tv1"), (coap.PROXY_URI, b"coap://a"),
        (ECHO, b""),
    ):  # fmt: skip
        does_not_ask("head", 1, GET, "bad-content", outside(option))
    options = outside((coap.URI_HOST, b"a"), PORT, (coap.PROXY_SCHEME, b"coap"))
    accepts("node", 1, asks("head", 1, GET, options, "02316142163323090002d411636f6170ff..."), GET)

    story("What a node does not protect: responses")
    both_start()
    accepts("node", 1, asks("head", 1, GET), GET)
    for content in (
        message(0x01), message(0x00), message(0x20), message(0x60), message(0xC0), message(0xE1),
        message(coap.CONTENT, (coap.URI_HOST, b"a")), message(coap.CONTENT, (OSCORE, b"")),
        message(coap.CONTENT, (coap.PROXY_URI, b"a")), message(coap.CONTENT, (OBSERVE, b"")),
        message(coap.UNAUTHORIZED, (ECHO, bytes(7))), message(coap.UNAUTHORIZED, (ECHO, b"")),
        message(coap.UNAUTHORIZED, (ECHO, bytes(8)), (ECHO, b"\x08")),
        message(coap.UNAUTHORIZED, (ECHO, bytes(8)), (ECHO, bytes(8))),
        message(coap.UNAUTHORIZED, (ECHO, bytes(41))),
    ):  # fmt: skip
        does_not_answer("node", 1, content, "bad-content")
    content = message(coap.UNAUTHORIZED, (ECHO, bytes(range(8))))
    hears("head", 1, answers("node", 1, content, "44920100ff..."), content)
    answers("node", 1, message(coap.UNAUTHORIZED, (ECHO, bytes(40))))


def hostile_requests():
    story(
        "An OSCORE option that is missing, repeated or malformed",
        "The message itself would be authentic. None of these uses up its number.",
    )
    both_start()
    good = crafted_request("head", 5, GET)
    front, ciphertext = "0293090502ff", bytes.fromhex(good)[6:]
    assert good.startswith(front)
    does_not_accept("node", 1, GET, "not-protected")
    does_not_accept("node", 1, message(coap.POST, payload=bytes(20)), "not-protected")
    option = (OSCORE, bytes.fromhex("090502"))
    twice = message(coap.POST, option, option, payload=ciphertext[1:])
    does_not_accept("node", 1, twice, "malformed")
    for option in (
        "", "00", "09", "0c050505", "0a000502", "0b00000502", "0a000002", "0e05050505050502",
        "0f0505050505050502", "290502", "490502", "890502", "f90502", "0802", "0105", "010502",
        "1905", "190503aabb", "1905ff" + "aa" * 20, "110501aa02", "10", "18",
    ):  # fmt: skip
        does_not_accept("node", 1, crafted_request("head", 5, GET, option), "malformed")
    FILE.comment("No ciphertext, and one that is all tag.")
    does_not_accept("node", 1, front[:-2], "malformed")
    does_not_accept("node", 1, front + ciphertext[-8:].hex(), "malformed")
    accepts("node", 1, good, GET)

    story("Requests for another context")
    both_start()
    for option in (
        "090503",
        "0905",
        "09050202",
        "0905000000000000000002",
        "19050002",
        "190501aa02",
    ):
        does_not_accept("node", 1, crafted_request("head", 5, GET, option), "unknown-context")
    accepts("node", 1, crafted_request("head", 5, GET), GET)

    story("An ID Context may be left out, but not be wrong")
    starts("head", f"{KEY} aabb 02 01")
    starts("node", f"{KEY} aabb 01 02")
    is_ready("head", 8)
    is_ready("node", 8)
    for option in ("190501aa02", "190503aabbcc02", "19050002"):
        does_not_accept("node", 1, crafted_request("head", 5, GET, option), "unknown-context")
    accepts("node", 1, crafted_request("head", 5, GET, "090502"), GET)
    accepts("node", 2, crafted_request("head", 6, GET, "190602aabb02"), GET)

    story("Messages that are not authentic")
    both_start()
    good = crafted_request("head", 5, GET)
    first, last_before_tag, tag = (6, 0x80), (-9, 0x01), (-8, 0x80)
    for place in (first, last_before_tag, tag, (-1, 0x01)):
        does_not_accept("node", 1, changed(good, *place), "not-authentic")
    does_not_accept("node", 1, crafted_request("head", 5, GET, "090602"), "not-authentic")
    for other in (good[:-2], good + "00", front + "00" * 9):
        does_not_accept("node", 1, other, "not-authentic")
    FILE.comment("The node's own request, sent back to it as if the other one had sent it.")
    own = asks("node", 1, GET, stated="0293090001ff...")
    does_not_accept("node", 1, own, "unknown-context")
    does_not_accept("node", 1, own.replace("090001", "090002", 1), "not-authentic")
    FILE.comment(
        "What stands outside the protection does not matter, neither the code nor the options."
    )
    others = ((coap.ETAG, b"x"), (coap.URI_HOST, b"evil"), (OBSERVE, b""), (2049, b"y"))
    accepts("node", 1, crafted_request("head", 5, GET, None, others, coap.DELETE), GET)

    story("Requests out of order, and twice")
    both_start()
    requests = [asks("head", slot, content) for slot, content in enumerate((ON, OFF, ON))]
    accepts("node", 1, requests[1], OFF)
    does_not_accept("node", 0, requests[0], "not-new")
    does_not_accept("node", 1, requests[1], "not-new")
    accepts("node", 2, requests[2], ON)
    for request in requests:
        does_not_accept("node", 9, request, "not-new")

    story("Authentic, but not a CoAP request inside", "Each of these uses up its number.")
    both_start()
    with_protection = message(coap.GET, (OSCORE, b"\x09\x05\x02"), (URI_PATH, b"tv1"))
    for number, content in enumerate((
        "45", "00", "20", "e1", "01ff", "01d0", "01f0", "0190", "019109", with_protection,
        GET + "ff", "01e0ffff",
    )):  # fmt: skip
        does_not_accept("node", 1, crafted_request("head", number, content), "bad-content")
    does_not_accept("node", 1, crafted_request("head", 11, GET), "not-new")
    accepts("node", 1, crafted_request("head", 12, GET), GET)


def answers_and_questions():
    story("An answer belongs to one question")
    both_start()
    requests = [asks("head", slot, GET) for slot in (1, 2)]
    for slot in (1, 2):
        accepts("node", slot, requests[slot - 1], GET)
    first, second = message(coap.CONTENT, payload=b"\x01"), message(coap.CONTENT, payload=b"\x02")
    to_first, to_second = answers("node", 1, first), answers("node", 2, second)
    does_not_hear("head", 1, to_second, "not-authentic")
    does_not_hear("head", 2, to_first, "not-authentic")
    hears("head", 2, to_second, second)
    hears("head", 1, to_first, first)
    does_not_hear("head", 1, to_first, "not-new")
    FILE.comment("A second answer to the same question, with a higher number.")
    another = answers("node", 1, message(coap.CONTENT, payload=b"\x03"))
    does_not_hear("head", 1, another, "not-new")

    story(
        "A request that arrives after a later answer",
        "Requests are in order among themselves. An answer does not count there.",
    )
    both_start()
    accepts("head", 1, asks("node", 1, GET), GET)
    request = asks("head", 1, ON, stated="0293090002ff...")
    hears("node", 1, answers("head", 1, TEMPERATURE, "44920101ff..."), TEMPERATURE)
    accepts("node", 1, request, ON)

    story("Hostile answers", "A refused answer does not end the wait for the right one.")
    both_start()
    accepts("node", 1, asks("head", 1, GET), GET)
    does_not_hear("head", 1, TEMPERATURE, "not-protected")
    for option in ("00", "02", "06050505050505", "2100", "010001", "18", "110001", "020003"):
        does_not_hear("head", 1, crafted_answer("node", 0, TEMPERATURE, 0, option), "malformed")
    does_not_hear("head", 1, "449100", "malformed")
    good = crafted_answer("node", 0, TEMPERATURE, 3)
    assert good.startswith("44920103ff")
    does_not_hear("head", 1, changed(good, 5, 0x80), "not-authentic")
    does_not_hear("head", 1, changed(good, -1), "not-authentic")
    for option in ("0104", ""):
        other = crafted_answer("node", 0, TEMPERATURE, 3, option)
        does_not_hear("head", 1, other, "not-authentic")
    does_not_hear("head", 1, crafted_answer("node", 1, TEMPERATURE, 3), "not-authentic")
    for content in ("01", "00", "20", "60", "c0", "e1", "45ff", "4590", "4560ff01"):
        does_not_hear("head", 1, crafted_answer("node", 0, content, 4), "bad-content")
    FILE.comment(
        "An answer need not state its sender or an ID Context. What it states has to be right."
    )
    for option in ("0903", "090302", "09030100", "080102", "08", "1000", "110300", "19030001"):
        other = crafted_answer("node", 0, TEMPERATURE, 3, option)
        does_not_hear("head", 1, other, "unknown-context")
    FILE.comment("The outer code and other outer options do not matter.")
    others = ((coap.ETAG, b"x"), (OBSERVE, b""))
    good = crafted_answer("node", 0, TEMPERATURE, 3, None, others, code=0xA0)
    hears("head", 1, good, TEMPERATURE)

    story(
        "Answers that state their sender",
        "RFC 8613 allows it, and some implementations do it.",
    )
    both_start()
    for slot in (1, 2):
        accepts("node", slot, asks("head", slot, GET), GET)
    hears("head", 1, crafted_answer("node", 0, TEMPERATURE, 3, "090301"), TEMPERATURE)
    hears("head", 2, crafted_answer("node", 1, TEMPERATURE, None, "0801"), TEMPERATURE)
    starts("head", f"{KEY} aabb 02 -")
    starts("node", f"{KEY} aabb - 02")
    is_ready("head", 8)
    for slot in range(4):
        asks("head", slot, GET)
    for option in ("110302aabc", "110301aa", "110300", "190302aabb02"):
        other = crafted_answer("node", 0, TEMPERATURE, 3, option)
        does_not_hear("head", 0, other, "unknown-context")
    hears("head", 0, crafted_answer("node", 0, TEMPERATURE, 3, "110302aabb"), TEMPERATURE)
    hears("head", 1, crafted_answer("node", 1, TEMPERATURE, 4, "190402aabb"), TEMPERATURE)
    hears("head", 2, crafted_answer("node", 2, TEMPERATURE, 5, "0905"), TEMPERATURE)
    hears("head", 3, crafted_answer("node", 3, TEMPERATURE, None, "1802aabb"), TEMPERATURE)


def following():
    story("Following a resource")
    both_start(node=254, block=8)
    request = asks("head", 1, FOLLOW, stated="056033090002ff...")
    FILE.comment("The node has been restarted once, so it asks for a proof first (section 1.5).")
    has_no_proof("node", 1, request)
    hears("head", 1, challenges("node", 1), challenge_with(254))
    proof = (ECHO, coap.integer(254))
    again = message(coap.GET, (OBSERVE, b""), (URI_PATH, b"temp"), proof)
    accepts("node", 1, asks("head", 1, again), again)
    news = [
        answers("node", 1, notification(0x15), "4561ff3201ffff..."),
        answers("node", 1, notification(0x16), "4562010033020100ff..."),
        answers("node", 1, notification(0x17)),
        answers("node", 1, notification(0x18)),
    ]
    hears("head", 1, news[0], notification(0x15))
    hears("head", 1, news[2], notification(0x17))
    does_not_hear("head", 1, news[1], "not-new")
    does_not_hear("head", 1, news[2], "not-new")
    hears("head", 1, news[3], notification(0x18))
    FILE.comment("The option in a notification is empty, and there is one only.")
    does_not_answer("node", 1, message(coap.CONTENT, (OBSERVE, b"\x01")), "bad-content")
    twice = message(coap.CONTENT, (OBSERVE, b""), (OBSERVE, b""))
    does_not_answer("node", 1, twice, "bad-content")
    FILE.comment("An answer without the option ends it.")
    late = answers("node", 1, notification(0x19))
    end = answers("node", 1, message(coap.NOT_FOUND), "4493020104ff...")
    later = answers("node", 1, notification(0x1A))
    hears("head", 1, end, message(coap.NOT_FOUND))
    does_not_hear("head", 1, late, "not-new")
    does_not_hear("head", 1, later, "not-new")

    story("Notifications with numbers of two and three bytes")
    starts("head", f"{KEY} none 02 01")
    starts("node", f"{KEY} none 01 02", 65535)
    is_ready("head", 8)
    is_ready("node", 65543)
    has_no_proof("node", 1, asks("head", 1, FOLLOW))
    hears("head", 1, challenges("node", 1), challenge_with(65535))
    proof = (ECHO, coap.integer(65535))
    again = message(coap.GET, (OBSERVE, b""), (URI_PATH, b"temp"), proof)
    accepts("node", 2, asks("head", 2, again), again)
    news = answers("node", 2, notification(0x15), "45630100003403010000ff...")
    hears("head", 2, news, notification(0x15))

    story(
        "Notifications of another implementation",
        "The first one may do without a number. It counts as the oldest.",
    )
    both_start()

    def news_of(request, value, number=None, others=()):
        """What another implementation sends to whoever follows since this request."""
        content = notification(value)
        return crafted_answer("node", request, content, number, None, others, coap.CONTENT)

    asks("head", 1, FOLLOW)
    first = news_of(0, 0x15, others=((OBSERVE, b""),))
    hears("head", 1, first, notification(0x15))
    does_not_hear("head", 1, first, "not-new")
    hears("head", 1, news_of(0, 0x16, 0), notification(0x16))
    does_not_hear("head", 1, first, "not-new")
    asks("head", 2, FOLLOW)
    hears("head", 2, news_of(1, 0x17, 1, ((OBSERVE, bytes(3)),)), notification(0x17))
    does_not_hear("head", 2, crafted_answer("node", 1, notification(0x18)), "not-new")
    FILE.comment("The option inside should be empty. What counts is that it is there.")
    odd = message(coap.CONTENT, (OBSERVE, b"\x07"), payload=b"\x19")
    hears("head", 2, crafted_answer("node", 1, odd, 2), odd)
    hears("head", 2, crafted_answer("node", 1, notification(0x1A), 3), notification(0x1A))

    story("Notifications that nobody asked for")
    both_start()
    accepts("node", 1, asks("head", 1, STOP, stated="05610133090002ff..."), STOP)
    does_not_answer("node", 1, notification(0x15), "bad-content")
    does_not_hear("head", 1, crafted_answer("node", 0, notification(0x15), 0), "bad-content")
    hears("head", 1, answers("node", 1, TEMPERATURE), TEMPERATURE)
    FILE.comment("""
How a node reads the option in a request: 0 in any length up to 3 bytes means follow,
other values mean nothing, longer ones are not this option, and the first one counts.
""")
    for number, (values, follows) in enumerate((
        ([b"\x00"], True), ([bytes(3)], True), ([b"\x00\x01"], False), ([b"\x05"], False),
        ([bytes(4)], False), ([b"", b"\x01"], True), ([b"\x01", b""], False),
    ), 1):  # fmt: skip
        request = message(coap.GET, *((OBSERVE, value) for value in values))
        accepts("node", 1, crafted_request("head", number, request), request)
        if follows:
            answers("node", 1, notification(0x15))
        else:
            does_not_answer("node", 1, notification(0x15), "bad-content")

    story(
        "The options outside stand in the order of their numbers",
        "Uri-Host (3), Observe (6), Uri-Port (7), OSCORE (9) and Proxy-Scheme (39).",
    )
    both_start()
    options = outside(HOST, PORT, (coap.PROXY_SCHEME, b"coap"))
    host, scheme = b"localhost".hex(), b"coap".hex()
    request = asks("head", 1, FOLLOW, options, f"0539{host}3012163323090002d411{scheme}ff...")
    accepts("node", 1, request, FOLLOW)
    request = asks("head", 2, GET, options, f"0239{host}42163323090102d411{scheme}ff...")
    accepts("node", 2, request, GET)


def storing_numbers():
    story("A number is stored before it is used")
    starts("head", f"{KEY} none 02 01")
    starts("node", f"{KEY} none 01 02")
    is_ready("head", 8)
    request = asks("head", 1, GET)
    does_not_ask("node", 1, GET, "store-first")
    does_not_accept("node", 1, request, "store-first")
    FILE.comment("At least one number is reserved, even if none is asked for.")
    reserves("node", 0, 1)
    reserves("node", 1, 1)
    reserves("node", 2, 2)
    FILE.comment("Reserved is not stored.")
    does_not_ask("node", 1, GET, "store-first")
    does_not_accept("node", 1, request, "store-first")
    has_stored("node", 2)
    accepts("node", 1, request, GET)
    answers("node", 1, DONE)
    answers("node", 1, DONE)
    does_not_answer("node", 1, DONE, "store-first")
    is_ready("node", 4, block=2)
    answers("node", 1, DONE, "44920102ff...")
    FILE.comment("A block that is larger than what is asked for stays as it is.")
    has_stored("node", 20)
    reserves("node", 1, 20)
    reserves("node", 0, 20)
    reserves("node", 18, 21)
    FILE.comment(
        "Whoever asked before may be storing that number at this moment, so no lower one comes out."
    )
    reserves("node", 1, 21)
    reserves("node", 1000, 1003)
    reserves("node", 10, 1003)
    FILE.comment(
        "The same if the higher number is stored already. The report on a lower one may still come "
        "in later."
    )
    has_stored("node", 1003)
    has_stored("node", 4)
    reserves("node", 1, 1003)
    answers("node", 1, DONE)
    answers("node", 1, DONE)

    story("A request needs a number for its answer")
    starts("head", f"{KEY} none 02 01")
    starts("node", f"{KEY} none 01 02")
    is_ready("head", 8)
    is_ready("node", 1, block=1)
    first, second = asks("head", 1, GET), asks("head", 2, ON)
    accepts("node", 1, first, GET)
    answer = answers("node", 1, TEMPERATURE)
    FILE.comment("That was the last number. A copy of the request is still known by its own.")
    does_not_accept("node", 3, first, "not-new")
    FILE.comment(
        "If this one were carried out, nobody would hear of it. So it has to arrive again."
    )
    does_not_accept("node", 2, second, "store-first")
    is_ready("node", 2, block=1)
    accepts("node", 2, second, ON)
    done = answers("node", 2, DONE)
    FILE.comment("An answer needs no answer.")
    hears("head", 1, answer, TEMPERATURE)
    hears("head", 2, done, DONE)


def challenges_after_a_restart():
    story("After a restart: a challenge")
    both_start()
    on, off = asks("head", 1, ON), asks("head", 2, OFF)
    accepts("node", 1, on, ON)
    accepts("node", 2, off, OFF)
    hears("head", 1, answers("node", 1, DONE), DONE)
    FILE.comment("The power fails. The node knows only the number it has stored.")
    starts("node", f"{KEY} none 01 02", 8)
    does_not_accept("node", 1, on, "store-first")
    is_ready("node", 16)
    FILE.comment("Someone repeats an old command. It is challenged once, and never acted upon.")
    has_no_proof("node", 1, on)
    does_not_hear("head", 1, challenges("node", 1, "44920108ff..."), "not-new")
    does_not_accept("node", 1, on, "not-new")
    FILE.comment("""
The node carried out this one, too, before the power failed. But the head never got an answer,
and the challenge does not tell it.
""")
    has_no_proof("node", 2, off)
    hears("head", 2, challenges("node", 2), challenge_with(8))
    FILE.comment(
        "The head's next request is challenged as well. The answer to the challenge proves it."
    )
    without = asks("head", 3, ON)
    has_no_proof("node", 3, without)
    hears("head", 3, challenges("node", 3), challenge_with(8))
    on_with_8 = message(coap.PUT, (URI_PATH, b"led"), (ECHO, b"\x08"), payload=b"\xf5")
    proven = asks("head", 4, on_with_8)
    accepts("node", 4, proven, on_with_8)
    hears("head", 4, answers("node", 4, DONE), DONE)
    does_not_accept("node", 5, without, "not-new")
    does_not_accept("node", 5, proven, "not-new")
    FILE.comment("From now on requests need no proof.")
    accepts("node", 5, asks("head", 5, OFF), OFF)
    FILE.comment("After another restart the old proof is worth nothing.")
    starts("node", f"{KEY} none 01 02", 16)
    is_ready("node", 24)
    has_no_proof("node", 4, proven)
    has_no_proof("node", 6, asks("head", 6, GET))
    hears("head", 6, challenges("node", 6), challenge_with(16))

    story("After a restart: the next request brings the value back, whatever it asks for")
    both_start(node=300)
    gate, proof = (URI_PATH, b"gate"), (ECHO, coap.integer(300))
    open_it = message(coap.POST, gate, payload=b"\xf5")
    state, state_with_proof = message(coap.GET, gate), message(coap.GET, gate, proof)
    FILE.comment(
        "A POST. Its sender must not repeat it by itself, because nobody knows whether it was "
        "carried out before."
    )
    has_no_proof("node", 1, asks("head", 1, open_it))
    hears("head", 1, challenges("node", 1), challenge_with(300))
    FILE.comment(
        "Without the value, a request that asks for the state of the gate gets no further."
    )
    has_no_proof("node", 2, asks("head", 2, state))
    FILE.comment("With it, the start is proven.")
    accepts("node", 3, asks("head", 3, state_with_proof), state_with_proof)
    hears("head", 3, answers("node", 3, TEMPERATURE), TEMPERATURE)
    accepts("node", 4, asks("head", 4, open_it), open_it)

    story(
        "After a restart: a challenge that has to wait",
        "There is one in ten seconds at most, so the last request that came in between is "
        "challenged later (section 1.5).",
    )
    both_start()
    old = asks("head", 1, ON)
    accepts("node", 1, old, ON)
    starts("node", f"{KEY} none 01 02", 8)
    is_ready("node", 16)
    has_no_proof("node", 1, old)
    challenges("node", 1)
    FILE.comment("Two new requests come in at once. From then on every older one is refused.")
    has_no_proof("node", 2, asks("head", 2, OFF))
    has_no_proof("node", 3, asks("head", 3, GET))
    does_not_accept("node", 1, old, "not-new")
    FILE.comment(
        "The ten seconds are over. The value is the same for all, so one challenge is enough."
    )
    hears("head", 3, challenges("node", 3), challenge_with(8))
    accepts("node", 4, asks("head", 4, on_with_8), on_with_8)
    FILE.comment(
        "The node is restarted once more. While a request waits, the answer to a question of the "
        "node's own proves the start."
    )
    starts("node", f"{KEY} none 01 02", 16)
    is_ready("node", 24)
    has_no_proof("node", 5, asks("head", 5, OFF))
    accepts("head", 6, asks("node", 6, GET), GET)
    hears("node", 6, answers("head", 6, TEMPERATURE), TEMPERATURE)
    FILE.comment(
        "The request was not acted upon, so it still gets its challenge. After that, requests with "
        "the value and without are new."
    )
    hears("head", 5, challenges("node", 5), challenge_with(16))
    on_with_16 = message(coap.PUT, (URI_PATH, b"led"), (ECHO, b"\x10"), payload=b"\xf5")
    accepts("node", 7, asks("head", 7, on_with_16), on_with_16)
    accepts("node", 8, asks("head", 8, OFF), OFF)

    story(
        "After a restart: wrong answers to the challenge",
        "If there are several, the first one counts.",
    )
    both_start(node=300)
    for number, values in enumerate((
        [b"\x2c"], [b"\x01\x2d"], [b"\x00\x01\x2c"], [b""], [b"\x01\x2c\x00"],
        [b"\x2c", b"\x01\x2c"],
    )):  # fmt: skip
        has_no_proof("node", 1, crafted_request("head", number, with_echo(*values)))
    challenges("node", 1)
    content = with_echo(coap.integer(300), b"x")
    accepts("node", 1, crafted_request("head", 6, content), content)


def with_echo(*values):
    """A request that brings these values back, or has them for a purpose of its own."""
    return message(coap.GET, (URI_PATH, b"tv1"), *((ECHO, value) for value in values))


def values_of_a_challenge():
    story(
        "After a restart: a value from another key",
        "Here a block has 100 numbers, so 100 (64 in hexadecimal) is where a node often starts "
        "again.",
    )
    next_key = f"505152535455565758595a5b5c5d5e5f {KEY.split(' ')[1]}"

    def starts_with_100_numbers(node, key, stored):
        starts(node, f"{key} none {'02 01' if node == 'head' else '01 02'}", stored)
        is_ready(node, stored + 100, block=100)

    lock = (URI_PATH, b"lock")
    unlock_it = message(coap.PUT, lock, payload=b"\xf4")
    lock_it = message(coap.PUT, lock, payload=b"\xf5")
    unlock_with_100 = message(coap.PUT, lock, (ECHO, coap.integer(100)), payload=b"\xf4")
    starts_with_100_numbers("head", KEY, 0)
    starts_with_100_numbers("node", KEY, 100)
    has_no_proof("node", 1, asks("head", 1, unlock_it))
    hears("head", 1, challenges("node", 1), challenge_with(100))
    FILE.comment(
        "Before the head repeats its request, the two agree on a new key. The value does not "
        "belong there."
    )
    starts_with_100_numbers("head", next_key, 0)
    starts_with_100_numbers("node", next_key, 0)
    does_not_ask("head", 1, unlock_with_100, "bad-content")
    first = asks("head", 1, unlock_it)
    accepts("node", 1, first, unlock_it)
    second = asks("head", 2, lock_it)
    accepts("node", 2, second, lock_it)
    FILE.comment(
        "Now the node starts again with 100, this time under the new key. No request from before "
        "can contain the proof."
    )
    starts_with_100_numbers("node", next_key, 100)
    has_no_proof("node", 1, first)
    has_no_proof("node", 2, second)
    FILE.comment("The next one can, as soon as the head has been asked for it.")
    does_not_ask("head", 3, unlock_with_100, "bad-content")
    has_no_proof("node", 3, asks("head", 3, unlock_it))
    hears("head", 3, challenges("node", 3), challenge_with(100))
    accepts("node", 4, asks("head", 4, unlock_with_100), unlock_with_100)

    story(
        "Which Echo values a request may contain",
        "Values of 8 bytes and more belong to the applications. Shorter ones may only go back to "
        "where they came from.",
    )
    both_start(block=64)
    short, seven, long = b"\x64", bytes(range(1, 8)), bytes(range(8))

    def may_send(*values):
        asks("head", 9, with_echo(*values))

    def may_not_send(*values):
        does_not_ask("head", 9, with_echo(*values), "bad-content")

    def is_answered(*values, code=coap.CONTENT, options=(), request=None, refusal=None):
        """The head asks, and another implementation answers with these values."""
        number = NODES.contexts["head"].next
        asks("head", 1, GET)
        content = message(code, *options, *((ECHO, value) for value in values))
        answer = crafted_answer("node", number if request is None else request, content, number)
        if refusal:
            does_not_hear("head", 1, answer, refusal)
        else:
            hears("head", 1, answer, content)

    may_not_send(short)
    may_not_send(b"")
    may_not_send(seven)
    may_send(long)
    may_send(bytes(40))
    may_not_send(bytes(41))
    FILE.comment("There is room for one only.")
    may_not_send(long, short)
    may_not_send(long, long)
    may_not_send(b"", long)
    FILE.comment("Another implementation may send one with any code.")
    is_answered(short)
    may_send(short)
    may_send(long)
    may_not_send(b"\x65")
    may_not_send(b"\x00\x64")
    may_not_send(b"\x64\x00")
    may_not_send(b"")
    may_not_send(short, short)
    may_not_send(short, long)
    may_not_send(long, short)
    may_not_send(short, b"\x65")
    FILE.comment("Only the last one may go back, and only as a whole.")
    is_answered(seven, code=coap.UNAUTHORIZED)
    may_send(seven)
    may_not_send(short)
    may_not_send(seven[:6])
    may_not_send(seven[1:])
    FILE.comment(
        "Values of no bytes, or of 8 and more, change nothing. If there are several, the first one "
        "counts."
    )
    is_answered(b"")
    may_send(seven)
    is_answered(long, code=coap.UNAUTHORIZED)
    may_send(seven)
    is_answered(long, short)
    is_answered(b"", short)
    may_send(seven)
    may_not_send(short)
    is_answered(seven, short)
    may_send(seven)
    may_not_send(short)
    FILE.comment("Neither does anything that is refused.")
    is_answered(short, request=0, refusal="not-authentic")
    is_answered(short, options=((OBSERVE, b""),), refusal="bad-content")
    is_answered(short, code=coap.GET, refusal="bad-content")
    may_send(seven)
    may_not_send(short)
    is_answered(short)
    may_send(short)
    may_not_send(seven)
    FILE.comment("After a restart of its own the head has forgotten it.")
    starts("head", f"{KEY} none 02 01", 64)
    is_ready("head", 72)
    may_not_send(short)
    may_send(long)


def questions_after_a_restart():
    story("After a restart: the answer to a question of its own")
    both_start()
    old = asks("head", 1, ON)
    accepts("node", 1, old, ON)
    held_back = asks("head", 2, OFF)
    starts("node", f"{KEY} none 01 02", 8)
    is_ready("node", 16)
    accepts("head", 2, asks("node", 2, GET, stated="0293090801ff..."), GET)
    answer = answers("head", 2, TEMPERATURE, "44920102ff...")
    FILE.comment("Before the answer is there, nothing is proven.")
    has_no_proof("node", 3, old)
    hears("node", 2, answer, TEMPERATURE)
    FILE.comment("""
What has arrived before is too old. What never arrived can be from before the restart or
after it, so it needs a challenge.
""")
    does_not_accept("node", 3, old, "not-new")
    has_no_proof("node", 3, held_back)
    does_not_accept("node", 3, held_back, "not-new")
    FILE.comment("What the head has sent after its answer needs none.")
    accepts("node", 3, asks("head", 3, ON), ON)

    story("After a restart: an answer overtakes a request that brings the proof")
    starts("head", f"{KEY} none 02 01")
    is_ready("head", 8)
    starts("node", f"{KEY} none 01 02", 8)
    is_ready("node", 16)
    has_no_proof("node", 1, asks("head", 1, ON))
    hears("head", 1, challenges("node", 1), challenge_with(8))
    on_with_8 = message(coap.PUT, (URI_PATH, b"led"), (ECHO, b"\x08"), payload=b"\xf5")
    proven = asks("head", 1, on_with_8)
    accepts("head", 2, asks("node", 1, GET), GET)
    hears("node", 1, answers("head", 2, TEMPERATURE), TEMPERATURE)
    FILE.comment(
        "The answer proves everything after it. The request was protected before it, and proves "
        "itself."
    )
    accepts("node", 2, proven, on_with_8)
    does_not_accept("node", 3, proven, "not-new")

    story("After a restart: the answer arrives after a later request")
    both_start()
    starts("node", f"{KEY} none 01 02", 8)
    is_ready("node", 16)
    accepts("head", 1, asks("node", 1, GET), GET)
    answer = answers("head", 1, TEMPERATURE, "44920100ff...")
    request = asks("head", 1, ON, stated="0293090102ff...")
    has_no_proof("node", 2, request)
    hears("node", 1, answer, TEMPERATURE)
    FILE.comment("The number of that request stays used up.")
    does_not_accept("node", 3, request, "not-new")
    accepts("node", 3, asks("head", 2, ON), ON)

    story("After a restart: an answer without a number proves nothing")
    both_start()
    starts("node", f"{KEY} none 01 02", 8)
    is_ready("node", 16)
    asks("node", 1, GET)
    hears("node", 1, crafted_answer("head", 8, TEMPERATURE), TEMPERATURE)
    has_no_proof("node", 2, asks("head", 1, ON))
    FILE.comment("Neither does one that is refused.")
    asks("node", 2, GET)
    does_not_hear("node", 2, crafted_answer("head", 9, "01", 5), "bad-content")
    has_no_proof("node", 3, asks("head", 2, ON))


def limits():
    story("The last numbers of a key")
    starts("head", f"{KEY} none 02 01", 1048574)
    is_ready("head", 1048576)
    starts("node", f"{KEY} none 01 02")
    is_ready("node", 8)
    accepts("node", 1, asks("head", 1, GET, stated="02950b0ffffe02ff..."), GET)
    accepts("node", 2, asks("head", 2, GET, stated="02950b0fffff02ff..."), GET)
    does_not_ask("head", 3, GET, "worn-out")
    do("reserve head 1", "refused worn-out")
    FILE.comment("The end of a key is the highest number that can be stored.")
    has_stored("node", 2000000)
    reserves("node", 1, 1048576)
    FILE.comment("""
The key of the other direction is not affected. But a node that has no number left could not
answer a request, so it accepts none.
""")
    hears("head", 2, answers("node", 2, DONE), DONE)
    starts("head", f"{KEY} none 02 01", 1048576)
    does_not_accept("head", 4, asks("node", 4, GET), "worn-out")

    story("Parameters that make no context")
    secret = KEY.split(" ")[0]
    for parameters in (
        f"{secret[:30]} - none 02 01 0", f"{secret} - none 0202020202020202 01 0",
        f"{secret} - none 02 0101010101010101 0", f"{secret} - none 02 02 0",
        f"{secret} - none - - 0", f"{secret} - {'aa' * 33} 02 01 0",
        f"{secret} - none 02 01 1048577",
    ):  # fmt: skip
        do(f"context a {parameters}", "refused bad-parameter")

    story(
        "Messages that are too long",
        "A ciphertext has at most 4,096 bytes, its tag included.",
    )
    both_start()
    too_long = message(coap.POST, payload=b"a" * 4087)
    does_not_ask("head", 1, too_long, "too-long")
    does_not_accept("node", 1, "0293090002ff" + "61" * 4097, "too-long")
    does_not_accept("node", 1, "0293090002ff" + "61" * 4096, "not-authentic")
    FILE.comment("Whose message it is comes first.")
    does_not_accept("node", 1, "0293090003ff" + "61" * 4097, "unknown-context")
    asks("head", 1, GET)
    does_not_hear("head", 1, "4493090002ff" + "61" * 4097, "unknown-context")
    does_not_hear("head", 1, "44920100ff" + "61" * 4097, "too-long")
    FILE.comment("The size comes after the content, and before the numbers.")
    does_not_ask("head", 1, message(coap.CONTENT, payload=b"a" * 4087), "bad-content")
    starts("head", f"{KEY} none 02 01")
    does_not_ask("head", 1, too_long, "too-long")
    does_not_accept("head", 1, "0293090001ff" + "61" * 4097, "too-long")
    starts("head", f"{KEY} none 02 01", 1048576)
    does_not_ask("head", 1, too_long, "too-long")
    does_not_ask("head", 1, GET, "worn-out")


def numbers_with_an_id_context():
    story(
        "An ID Context, and a number of two, three or four bytes",
        "The first byte of the option counts the bytes of the number. Its other bits say that "
        "there is an ID Context (10) and a sender (08).",
    )
    starts("head", f"{KEY} aabb 02 01", 300)
    starts("node", f"{KEY} aabb 01 02")
    is_ready("head", 308)
    is_ready("node", 8)
    accepts("node", 1, asks("head", 1, GET, stated="02971a012c02aabb02ff..."), GET)
    starts("head", f"{KEY} aabb 02 01", 70000)
    is_ready("head", 70008)
    accepts("node", 2, asks("head", 2, GET, stated="02981b01117002aabb02ff..."), GET)
    FILE.comment("Only another implementation counts that far.")
    request = crafted_request("head", 2**24, GET, option="1c0100000002aabb02")
    accepts("node", 3, request, GET)


def two_answers_after_a_restart():
    story("After a restart: of two answers the one with the lower number proves more")
    both_start()
    starts("node", f"{KEY} none 01 02", 8)
    is_ready("node", 16)
    asks("node", 1, GET, stated="0293090801ff...")
    asks("node", 2, GET, stated="0293090901ff...")
    FILE.comment(
        "The head has protected both after it had got something from this start. The one that "
        "arrives first has the higher number."
    )
    hears("node", 1, crafted_answer("head", 8, TEMPERATURE, 50), TEMPERATURE)
    hears("node", 2, crafted_answer("head", 9, TEMPERATURE, 40), TEMPERATURE)
    has_no_proof("node", 3, crafted_request("head", 39, ON))
    accepts("node", 4, crafted_request("head", 41, ON), ON)


def the_longest_messages():
    story(
        "The longest messages",
        "With its tag of 8 bytes the ciphertext has 4,096 bytes, so the message has 4,088. One "
        "more is too much.",
    )
    both_start()
    longest_request = message(coap.POST, payload=b"a" * 4086)
    longest_answer = message(coap.CONTENT, payload=b"a" * 4086)
    accepts("node", 1, asks("head", 1, longest_request, stated="0293090002ff..."), longest_request)
    does_not_answer("node", 1, message(coap.CONTENT, payload=b"a" * 4087), "too-long")
    answer = answers("node", 1, longest_answer, stated="44920100ff...")
    hears("head", 1, answer, longest_answer)


def make():
    FILE.clear()
    of_rfc_8613()
    the_ordinary_course()
    what_is_not_protected()
    hostile_requests()
    answers_and_questions()
    following()
    storing_numbers()
    challenges_after_a_restart()
    values_of_a_challenge()
    questions_after_a_restart()
    limits()
    numbers_with_an_id_context()
    two_answers_after_a_restart()
    the_longest_messages()
    FILE.section("The number of cases above.")
    return FILE.text()
