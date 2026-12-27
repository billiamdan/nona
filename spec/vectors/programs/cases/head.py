# SPDX-License-Identifier: MIT OR Apache-2.0
"""Makes 03-head.txt: what a Head sends to a node, and what it makes of the answer.

Messages are stated in the notation of 02-coap.txt. The file has them as bytes.
"""

from cases.coap import shown as shown_message
from cases.offers import (
    FACTS, REASONS, SIMULATED, STICK, STICK_FACTS, SWITCH, TEMPERATURE, TRUTH, changed, choice,
    descriptor, done, happens, integer, octets, shown, text,
)  # fmt: skip
from cases.vector_file import VectorFile, from_hex, in_hex
from model import cbor, coap, interface
from model.descriptor import read as read_descriptor
from model.refusals import Refused

FILE = VectorFile("""
Test vectors for a Head that asks a node: chapter 3 of the specification, and section 5 of
chapter 4. README.md in this folder explains the notation. One case per line:

  knows HEAD DESCRIPTOR = ok                       it has stored this descriptor of a node
  asks HEAD WHAT NUMBER VALUES ECHO = MESSAGE      what it sends
  hears HEAD WHAT NUMBER MESSAGE = ...             what it makes of the answer to that
  fetch HEAD = MESSAGE                             it begins to read the descriptor of its node
  part HEAD MESSAGE = ...                          an answer to that, and what comes next
  compare DESCRIPTOR DESCRIPTOR = same | firmware | other NUMBERS    whether the second one may take
                                                   the place of the first without asking the owner,
                                                   and which numbers keep their meaning if not
  watches EVENT TIME = ok                          the Head wants to know of this event from then on
  news EVENT TIME ASKED COUNT SECONDS = new | old  a message says how the event stands, and the Head
                                                   compares it with the one before

Many of them can end in "refused" and a name instead.

The last line gives the number of cases, so that a reader notices a lost one.
""")
HEADS, FETCHES, EVENTS = {}, {}, {}
HIGHEST, LOWEST = 2**63 - 1, -(2**63)


def answer(line):
    """What comes out of a line of the notation."""
    try:
        return carry_out(*line.split(" "))
    except Refused as refusal:
        return f"refused {refusal}"


def carry_out(command, *words):
    if command == "compare":
        old, new = (read_descriptor(from_hex(word)) for word in words)
        result = interface.compare(old, new)
        if result != "other":
            return result
        kept = [str(n) for n in new.capabilities if interface.keeps_its_meaning(old, new, n)]
        return f"other {','.join(kept) or '-'}"
    if command == "watches":
        EVENTS[words[0]] = interface.LastEvent(int(words[1]))
        return "ok"
    if command == "news":
        name, now, asked_at, count, seconds = words
        asked_at = None if asked_at == "-" else int(asked_at)
        is_new = EVENTS[name].has_happened(int(now), int(count), int(seconds), asked_at)
        return "new" if is_new else "old"
    if command == "knows":
        HEADS[words[0]] = read_descriptor(from_hex(words[1]))
        return "ok"
    if command == "asks":
        head, what, number, values, echo = words
        values = cbor.read_item(from_hex(values)) if values != "-" else []
        echo = None if echo == "none" else from_hex(echo)
        asked = interface.ask(HEADS[head], what, int(number), values, echo)
        return in_hex(coap.write_message(asked))
    if command == "hears":
        head, what, number, data = words
        message = coap.read_message(from_hex(data))
        return says(interface.hear(HEADS[head], what, int(number), message))
    if command == "fetch":
        FETCHES[words[0]] = interface.Fetch()
        return in_hex(coap.write_message(FETCHES[words[0]].request()))
    if command == "part":
        fetch = FETCHES[words[0]]
        heard = fetch.hear(coap.read_message(from_hex(words[1])))
        if isinstance(heard, interface.Heard):
            return says(heard)
        if heard:
            return f"complete {in_hex(fetch.data)}"
        return f"next {in_hex(coap.write_message(fetch.request()))}"
    raise ValueError(command)


def says(heard):
    values = in_hex(cbor.write(heard.values)) if heard.values else "-"
    if heard.what in ("values", "done"):
        return f"{heard.what} {values}"
    if heard.what == "event":
        return f"event {heard.count} {heard.seconds} {values}" if heard.count else "event 0"
    if heard.what == "again":
        return f"again {in_hex(heard.echo)}"
    code = f"{heard.code >> 5}.{heard.code & 31:02}"
    if heard.reason is None:
        return f"node-refuses {code}"
    return f"node-refuses {code} {interface.reason_with(heard.reason) or heard.reason}"


# One line of the file each


def says_exactly(line, stated):
    FILE.case(line, answer(line), stated)


def story(title):
    FILE.blank()
    FILE.story(title)
    HEADS.clear()
    FETCHES.clear()
    EVENTS.clear()


def head(capabilities, facts=None):
    says_exactly(f"knows h {in_hex(descriptor(capabilities, facts))}", "ok")


def asks(what, number, values, stated, echo="none"):
    """What is stated is a message without its path, or the name of a refusal."""
    values = in_hex(cbor.encoded(list(values))) if values else "-"
    line = f"asks h {what} {number} {values} {echo}"
    result = answer(line)
    if not result.startswith("refused"):
        code, *rest = shown_message(coap.read_message(from_hex(result))).split(" ")
        path = [f"11:{HEADS['h'].short_hash.encode().hex()}", f"11:{str(number).encode().hex()}"]
        at = 1 if what == "follow" else 0
        assert rest[at : at + 2] == path, result
        shown = " ".join([code, *rest[:at], *rest[at + 2 :]])
        assert shown == stated, f"{line}\n  model:  {shown}\n  stated: {stated}"
        stated = result
    else:
        stated = f"refused {stated}"
    FILE.case(line, result, stated)


def message(code, payload=None, *options):
    payload = b"" if payload is None else payload
    payload = payload if isinstance(payload, bytes) else cbor.encoded(payload)
    return coap.Message(code, options, payload)


def hears(what, number, heard, stated):
    says_exactly(f"hears h {what} {number} {in_hex(coap.write_message(heard))}", stated)


CONTENT, CHANGED = coap.CONTENT, coap.CHANGED
OBSERVE, MAX_AGE = (coap.OBSERVE, b""), (coap.MAX_AGE, b"\x3c")


# The cases


def phase_0():
    story("The simulated node of Phase 0: its temperature, its relay, and the action that toggles it")
    head(SIMULATED)
    asks("read", 1, [], "0.01")
    hears("read", 1, message(CONTENT, [215]), "values 8118d7")
    asks("follow", 1, [], "0.01 6:-")
    hears("follow", 1, message(CONTENT, [215], OBSERVE, MAX_AGE), "values 8118d7")
    hears("follow", 1, message(CONTENT, [-7], OBSERVE, MAX_AGE), "values 8126")
    asks("write", 2, [True], "0.03 payload 81f5")
    hears("write", 2, message(CHANGED), "done -")
    asks("invoke", 3, [], "0.02")
    hears("invoke", 3, message(CHANGED, [False]), "done 81f4")


EVERYTHING = {
    1: shown(65_536, integer(-5, 300), access=1),
    2: shown(65_536, integer(-5, 300), access=2, tier=1),
    3: shown(65_536, choice(0, 5, 31), access=3, tier=2),
    4: shown(65_536, integer(-5, 300), report=(1000, 60, 1)),
    5: SWITCH,
    6: shown(65_536, text(255), octets(3), access=3, tier=1),
    7: done(65_536, TRUTH, integer(LOWEST, HIGHEST), choice(1), text(2), results=[text(3), TRUTH]),
    8: done(65_536),
    9: happens(65_536),
    10: happens(65_536, TRUTH, integer(0, 9)),
    255: shown(65_536, TRUTH, access=1),
}


def asking():
    story("What a Head may ask: a capability that is there, and in a way that the descriptor allows")
    head(EVERYTHING)
    for what in ("read", "follow", "write", "invoke"):
        for number in (0, 11, 254):
            asks(what, number, [], "no-capability")
    can = {1: "read", 2: "write", 3: "read write", 4: "read follow", 5: "read follow write",
           6: "read write", 7: "invoke", 8: "invoke", 9: "read follow", 10: "read follow",
           255: "read"}  # fmt: skip
    codes = {"read": "0.01", "follow": "0.01 6:-", "write": "0.03", "invoke": "0.02"}
    good = {2: [300], 3: [31], 5: [False], 6: ["", b""], 7: [True, 0, 1, "ab"], 8: []}
    for number, ways in can.items():
        for what, code in codes.items():
            values = good.get(number, []) if what in ("write", "invoke") else []
            payload = f" payload {in_hex(cbor.write(values))}" if values else ""
            asks(what, number, values, code + payload if what in ways.split() else "method")

    story("What a Head may send: as many values as the descriptor says, of the right type and range")
    head(EVERYTHING)
    for values in ([], [1, 1], [None, 1]):
        asks("write", 2, values, "count")
    for values in ([True], ["1"], [b"1"], [None]):
        asks("write", 2, values, "type")
    for value in (-5, 0, 300):
        asks("write", 2, [value], f"0.03 payload {in_hex(cbor.write([value]))}")
    for value in (-6, 301, LOWEST, HIGHEST, 2**32, 2**32 - 5):
        asks("write", 2, [value], "out-of-range")
    for value in (0, 5, 31):
        asks("write", 3, [value], f"0.03 payload {in_hex(cbor.write([value]))}")
    for value in (1, 30, 32, 37, -1, 2**32 + 5, LOWEST, HIGHEST):
        asks("write", 3, [value], "out-of-range")
    asks("write", 3, [True], "type")
    asks("write", 5, [1], "type")
    long = ["t" * 255, bytes(3)]
    asks("write", 6, long, f"0.03 payload {in_hex(cbor.write(long))}")
    for values, reason in (
        (["t" * 256, b""], "out-of-range"), (["ß" * 128, b""], "out-of-range"),
        (["", bytes(4)], "out-of-range"), ([b"", ""], "type"), (["t" * 256, 1], "out-of-range"),
        (["", 1], "type"), ([""], "count"),
    ):  # fmt: skip
        asks("write", 6, values, reason)
    two_bytes = ["ß" * 127, b""]
    asks("write", 6, two_bytes, f"0.03 payload {in_hex(cbor.write(two_bytes))}")
    limits = [False, LOWEST, 1, "é"]
    asks("invoke", 7, limits, f"0.02 payload {in_hex(cbor.write(limits))}")
    asks("invoke", 7, [False, HIGHEST, 2, "abc"], "out-of-range")
    asks("invoke", 7, [None, 0, 2, "abc"], "type")
    asks("invoke", 8, [True], "count")

    story("The longest command there is")
    head({1: done(65_536, *4 * [text(255)], repeatable=True)})
    longest = 4 * ["x" * 255]
    asks("invoke", 1, longest, f"0.02 payload {in_hex(cbor.write(longest))}")

    story("A command with the value that proves that it is new")
    head(EVERYTHING)
    asks("write", 3, [5], "0.03 252:0001020304050607 payload 8105", echo="0001020304050607")
    asks("invoke", 8, [], f"0.02 252:{'ab' * 40}", echo="ab" * 40)
    asks("read", 1, [], "0.01 252:0001020304050607", echo="0001020304050607")
    asks("write", 3, [1], "out-of-range", echo="0001020304050607")


def hearing():
    story("What a Head hears: the values of a property, and null in the place of any")
    head(EVERYTHING)
    hears("read", 1, message(CONTENT, [None]), "values 81f6")
    hears("read", 6, message(CONTENT, [None, b"abc"]), "values 82f643616263")
    hears("read", 6, message(CONTENT, ["€", None]), "values 8263e282acf6")
    for value in (-5, 300):
        hears("read", 1, message(CONTENT, [value]), f"values {in_hex(cbor.write([value]))}")
    FILE.comment("The node says something that its descriptor rules out.")
    for value in (-6, 301, HIGHEST, LOWEST, 2**32):
        hears("read", 1, message(CONTENT, [value]), "refused out-of-range")
    for value in (True, "1", b"1", [1], {}):
        hears("read", 1, message(CONTENT, [value]), "refused type")
    hears("read", 1, message(CONTENT, [1, 1]), "refused count")
    hears("read", 1, message(CONTENT), "refused count")
    for data in (b"\x01", b"\x80", b"\xa1\x01\x01", b"\xf6", b"\x81", b"\x81\x01\x00", b"\x81\x18\x01"):
        hears("read", 1, message(CONTENT, data), "refused malformed")
    hears("read", 3, message(CONTENT, [32]), "refused out-of-range")
    hears("read", 3, message(CONTENT, [4]), "refused out-of-range")
    hears("read", 6, message(CONTENT, ["", bytes(4)]), "refused out-of-range")
    hears("read", 6, message(CONTENT, ["t" * 256, 0]), "refused out-of-range")
    hears("read", 6, message(CONTENT, [0, bytes(4)]), "refused type")

    story("What a Head hears: whether a command was carried out, and its results")
    head(EVERYTHING)
    hears("write", 2, message(CHANGED), "done -")
    hears("write", 2, message(CHANGED, [1]), "refused count")
    hears("write", 2, message(CHANGED, b"\x80"), "refused malformed")
    hears("invoke", 8, message(CHANGED), "done -")
    hears("invoke", 8, message(CHANGED, [None]), "refused count")
    hears("invoke", 7, message(CHANGED, ["abc", True]), "done 8263616263f5")
    hears("invoke", 7, message(CHANGED, [None, None]), "done 82f6f6")
    hears("invoke", 7, message(CHANGED), "refused count")
    hears("invoke", 7, message(CHANGED, ["abcd", True]), "refused out-of-range")
    hears("invoke", 7, message(CHANGED, ["abc", 1]), "refused type")

    story("What a Head hears: how often an event has happened, how long ago, and what it had to say")
    head(EVERYTHING)
    for number in (9, 10):
        hears("read", number, message(CONTENT, [0]), "event 0")
        hears("follow", number, message(CONTENT, [0], OBSERVE, MAX_AGE), "event 0")
    hears("read", 9, message(CONTENT, [7, 0]), "event 7 0 -")
    hears("read", 9, message(CONTENT, [7, 3600]), "event 7 3600 -")
    hears("read", 9, message(CONTENT, [HIGHEST, HIGHEST]), f"event {HIGHEST} {HIGHEST} -")
    hears("read", 9, message(CONTENT, [7, 0, True]), "refused count")
    hears("read", 10, message(CONTENT, [1, 2, True, 9]), "event 1 2 82f509")
    hears("read", 10, message(CONTENT, [2**32, 2**32, None, None]), "event 4294967296 4294967296 82f6f6")
    for items, reason in (
        ([1], "count"), ([1, 0], "count"), ([1, 0, True], "count"), ([1, 0, True, 9, 9], "count"),
        ([0, 0], "count"), ([0, 0, True, 9], "count"), ([0, None], "count"), ([True], "count"),
        ([None], "count"), ([-1], "count"), ([False], "count"),
        ([False, 0, True, 9], "type"),
        ([-1, 0, True, 9], "out-of-range"), ([None, 0, True, 9], "type"), ([True, 0, True, 9], "type"),
        (["1", 0, True, 9], "type"), ([1, -1, True, 9], "out-of-range"), ([1, None, True, 9], "type"),
        ([1, True, True, 9], "type"), ([1, "0", True, 9], "type"), ([1, 0, 9, True], "type"),
        ([1, 0, True, 10], "out-of-range"), ([-1, None, 9, 9], "out-of-range"),
        ([1, -1, 9, 9], "out-of-range"),
    ):  # fmt: skip
        hears("read", 10, message(CONTENT, items), f"refused {reason}")
    hears("read", 9, message(CONTENT, [-1, 0]), "refused out-of-range")
    hears("read", 9, message(CONTENT, [None, 0]), "refused type")
    hears("read", 9, message(CONTENT, [1]), "refused count")
    hears("read", 9, message(CONTENT), "refused count")

    story("Codes and options that do not fit")
    head(EVERYTHING)
    for what, number, right in (("read", 1, CONTENT), ("write", 2, CHANGED), ("invoke", 8, CHANGED)):
        for code in (0x41, 0x42, 0x43, CHANGED, CONTENT, 0x5F):
            if code != right:
                hears(what, number, message(code, [1]), "refused code")
    for number in (1, 5, 13, 23, 27, 2049):
        hears("read", 1, message(CONTENT, [1], (number, b"")), "refused bad-option")
        hears("read", 1, message(0x84, 4, (number, b"")), "refused bad-option")
    options = [(4, b"12345678"), OBSERVE, (12, b"<"), MAX_AGE, (28, b"1"), (252, b"12345678")]
    hears("read", 1, message(CONTENT, [1], *options), "values 8101")
    hears("read", 1, message(0x5F, b"\xff", (13, b"")), "refused bad-option")
    hears("read", 1, message(0x5F, b"\xff"), "refused code")


def news():
    def begins(at, event="e"):
        says_exactly(f"watches {event} {at}", "ok")

    def tells(at, count, seconds, stated, asked=None, event="e"):
        says_exactly(f"news {event} {at} {'-' if asked is None else asked} {count} {seconds}", stated)

    story("Has a button been pressed? A Head compares each message of a follow with the one before")
    begins(0)
    FILE.comment("The first message. Two presses before the Head was started, and nothing since.")
    tells(1000, 2, 5, "old", asked=990)
    FILE.comment("Another press, and later the same state once more, an hour older.")
    tells(8000, 3, 0, "new")
    tells(3_608_000, 3, 3600, "old")
    FILE.comment("Two at once, and one of which the report was held up.")
    tells(3_609_000, 5, 0, "new")
    tells(3_700_000, 6, 88, "new")

    story("Another follow begins, and something has happened in between")
    begins(0)
    tells(1000, 0, 0, "old", asked=990)
    tells(5000, 1, 3, "new", asked=4990)
    tells(9000, 1, 7, "old", asked=8990)

    story("A message counts from its arrival, however long it was on its way")
    begins(0)
    tells(14_000, 1, 0, "new", asked=10_000)
    FILE.comment("The same press once more. 8 seconds before 20,000 the Head had not heard of it yet.")
    tells(20_200, 1, 6, "old", asked=20_000)

    story("The node was started again in between: its count begins with 0")
    begins(0)
    tells(1000, 0, 0, "old", asked=990)
    tells(2000, 5, 0, "new")
    tells(9000, 0, 0, "old", asked=8990)
    tells(9500, 1, 0, "new")
    FILE.comment("Again, and there was a press before the Head asked.")
    tells(20_000, 3, 1, "new", asked=19_990)
    FILE.comment("And again. A lower count shows it as well, however long ago the last one was.")
    tells(30_000, 2, 9, "new", asked=29_990)
    FILE.comment("So does one in the same follow, if a node ever says that.")
    tells(31_000, 1, 0, "new")

    story("By chance the count is the same as before. Then the seconds show that it was another press")
    begins(0)
    tells(1000, 0, 0, "old", asked=990)
    tells(2000, 1, 0, "new")
    FILE.comment("7 seconds before 9,000 is 2,000: later than that, also by a clock that is too slow.")
    tells(9010, 1, 5, "new", asked=9000)
    FILE.comment("One millisecond earlier it can have been the one before.")
    tells(20_000, 0, 0, "old", asked=19_000)
    tells(21_000, 1, 0, "new")
    tells(28_010, 1, 5, "old", asked=27_999)
    FILE.comment("Within one follow the count alone decides.")
    tells(90_000, 1, 0, "old")

    story("The Head was started again. What has happened since then is new, and nothing before that")
    begins(100_000)
    tells(103_010, 7, 1, "new", asked=103_000)
    begins(100_000)
    tells(103_010, 7, 2, "old", asked=103_000)
    begins(100_000)
    tells(103_010, 0, 0, "old", asked=103_000)
    tells(104_000, 1, 0, "new")
    FILE.comment("The largest numbers that a node can state.")
    tells(104_000, 2, HIGHEST, "new")
    tells(105_000, 2, HIGHEST, "old", asked=104_500)
    tells(106_000, HIGHEST, 0, "new")

    story("Each event has its own count")
    begins(0)
    begins(0, event="f")
    tells(1000, 1, 0, "old", asked=990)
    tells(1000, 2, 0, "old", asked=990, event="f")
    tells(2000, 2, 0, "new")
    tells(2000, 2, 1, "old", event="f")


def refusals():
    story("A node does not do what it was asked: every reason with its code")
    head(EVERYTHING)
    for name, (number, code) in REASONS.items():
        in_one_byte = int(code[0]) << 5 | int(code[2:])
        assert interface.CODES[name] == in_one_byte, name
        hears("write", 2, message(in_one_byte, number), f"node-refuses {code} {name}")
    FILE.comment("A reason that nobody knows yet, and anything else that is no reason.")
    for number in (19, 65_535):
        hears("read", 1, message(0x80, number), f"node-refuses 4.00 {number}")
    for data in (b"", b"\x00", b"\x20", b"\x1a\x00\x01\x00\x00", b"\x18\x04", b"\x81\x04", b"\x04\x04",
                 b"no", b"\xf6", b"\xff", b"\x1b\x00\x00\x00\x01\x00\x00\x00\x04"):  # fmt: skip
        hears("read", 1, message(0x84, data), "node-refuses 4.04")
    FILE.comment("The code counts, whatever the reason is.")
    hears("read", 1, message(0xBF, 4), "node-refuses 5.31 no-capability")
    hears("invoke", 7, message(0x9F, 10), "node-refuses 4.31 stale")

    story("The node wants a proof that a command is new")
    head(EVERYTHING)
    proof = (coap.ECHO, bytes(range(8)))
    hears("write", 3, message(0x81, 10, proof), "again 0001020304050607")
    hears("write", 3, message(0x81, None, proof), "again 0001020304050607")
    hears("write", 3, message(0x81, b"\xff", (coap.ECHO, bytes(40))), f"again {'00' * 40}")
    FILE.comment("Only a command can need one. For anything else this is a refusal like any other.")
    hears("read", 1, message(0x81, 10, proof), "node-refuses 4.01 stale")
    hears("follow", 1, message(0x81, 10, proof), "node-refuses 4.01 stale")
    FILE.comment("Another code, or an option that is too short, too long or not there.")
    hears("write", 3, message(0x80, 10, proof), "node-refuses 4.00 stale")
    hears("write", 3, message(0x83, 10, proof), "node-refuses 4.03 stale")
    for value in (b"", bytes(7), bytes(41)):
        hears("write", 3, message(0x81, 10, (coap.ECHO, value)), "node-refuses 4.01 stale")
    hears("write", 3, message(0x81, 10), "node-refuses 4.01 stale")
    FILE.comment("Only the first option counts.")
    both = (coap.ECHO, bytes(8)), (coap.ECHO, bytes(7))
    hears("write", 3, message(0x81, 10, *both), "again 0000000000000000")
    hears("write", 3, message(0x81, 10, *both[::-1]), "node-refuses 4.01 stale")


def fetching():
    def fetch():
        line = "fetch h"
        assert shown_message(coap.read_message(from_hex(answer(line)))) == "0.01 11:64"
        FILE.case(line, answer(line))

    def part(heard, stated):
        line = f"part h {in_hex(coap.write_message(heard))}"
        result = answer(line)
        if stated.startswith("next "):
            word, data = result.split(" ")
            shown = f"{word} {shown_message(coap.read_message(from_hex(data)))}"
            assert shown == f"next 0.01 11:64 {stated[5:]}", shown
            stated = result
        FILE.case(line, result, stated)

    def block(value, payload, mark=b"\1", code=CONTENT):
        marks = [] if mark is None else [(coap.ETAG, mark)]
        return message(code, payload, *marks, (23, bytes.fromhex(value)))

    data = bytes(number % 251 for number in range(4097))
    story("A Head reads a descriptor: at once, or in blocks")
    fetch()
    part(message(CONTENT, data[:600]), f"complete {data[:600].hex()}")
    fetch()
    part(block("0e", data[:1024]), "next 23:16")
    part(block("1e", data[1024:2048]), "next 23:26")
    part(block("26", data[2048:2049]), f"complete {data[:2049].hex()}")
    FILE.comment("The node chooses smaller blocks, at first and on the way.")
    fetch()
    part(block("0a", data[:64]), "next 23:12")
    part(block("48", data[64:80]), "next 23:50")
    part(block("50", data[80:81]), f"complete {data[:81].hex()}")

    story("What does not belong together, or is about another part")
    fetch()
    part(block("0a", data[:64]), "next 23:12")
    part(block("1a", data[64:128], mark=b"\2"), "refused incomplete")
    part(block("1a", data[64:128], mark=None), "refused incomplete")
    part(block("0a", data[:64]), "refused other-block")
    part(block("2a", data[64:128]), "refused other-block")
    part(block("2a", data[64:127]), "refused other-block")
    part(block("2a", data[64:128], mark=b"\2"), "refused other-block")
    part(message(CONTENT, data[:64]), "refused other-block")
    part(block("1a", data[64:127]), "refused block-payload")
    part(block("12", data[64:129]), "refused block-payload")
    part(block("1f", data[64:128]), "refused block-size")
    part(block("0000001a", data[64:128]), "refused block-length")
    FILE.comment("What was refused has changed nothing.")
    part(block("12", data[64:128]), f"complete {data[:128].hex()}")
    fetch()
    part(block("1a", data[64:128]), "refused other-block")
    part(block("0a", data[:63]), "refused block-payload")
    part(block("02", b""), "complete -")

    story("The longest descriptor, and one byte more")
    for size, stated in ((4096, f"complete {data[:4096].hex()}"), (4097, "refused too-large")):
        fetch()
        for number in range(3):
            begin = 1024 * number
            part(block(f"{number:x}e", data[begin : begin + 1024]), f"next 23:{number + 1:x}6")
        if size == 4096:
            part(block("36", data[3072:4096]), stated)
        else:
            part(block("3e", data[3072:4096]), "next 23:46")
            part(block("46", data[4096:4097]), stated)
    fetch()
    part(message(CONTENT, data[:4097]), "refused too-large")

    story("Something else than the descriptor")
    fetch()
    part(message(0x84, 2), "node-refuses 4.04 no-resource")
    part(message(0x80), "node-refuses 4.00")
    part(message(0xA3, 11), "node-refuses 5.03 unavailable")
    part(message(CHANGED, b"\1"), "refused code")
    part(message(CONTENT, b"\1", (27, b"")), "refused bad-option")
    part(message(CHANGED, b"\1", (27, b"")), "refused bad-option")
    part(message(CONTENT, data[:64], (23, b"\x0a"), (23, b"\x0a")), "refused bad-option")
    part(message(CONTENT, b"\1"), "complete 01")


def comparing():
    FILE.section("A node shows another descriptor: what is different in it?")

    def compares(old, new, stated):
        says_exactly(f"compare {in_hex(old)} {in_hex(new)}", stated)

    other = FACTS | {2: bytes(32)}
    compares(descriptor(SIMULATED), descriptor(SIMULATED), "same")
    compares(descriptor(SIMULATED), descriptor(SIMULATED, other), "firmware")
    compares(descriptor(STICK, STICK_FACTS), descriptor(STICK, STICK_FACTS | {2: bytes(32)}), "firmware")
    compares(descriptor({}), descriptor({}, other), "firmware")
    for label, value in ((1, 2), (3, 3), (4, 1)):
        for facts in (FACTS, other):
            compares(
                descriptor(SIMULATED), descriptor(SIMULATED, facts | {label: value}), "other 1,2,3"
            )
    for capabilities, kept in (
        ({}, "-"), ({1: TEMPERATURE, 2: SWITCH}, "1,2"), ({**SIMULATED, 4: SWITCH}, "1,2,3"),
        ({1: TEMPERATURE, 2: SWITCH, 4: SIMULATED[3]}, "1,2"),
        ({**SIMULATED, 1: changed(TEMPERATURE, report=[1000, 60, 1])}, "1,2,3"),
        ({**SIMULATED, 3: changed(SIMULATED[3], repeatable=True)}, "1,2,3"),
    ):  # fmt: skip
        for facts in (FACTS, other):
            compares(descriptor(SIMULATED), descriptor(capabilities, facts), f"other {kept}")
    FILE.comment("Another tier, another semantic type, another kind: that is another capability.")
    unknown = shown(65_536, TRUTH, access=7, tier=1, report=(100, 60))
    for before, after, kept in (
        (SWITCH, changed(SWITCH, tier=2), "-"), (SWITCH, unknown, "-"),
        (unknown, changed(unknown, what=65_537), "-"), (SWITCH, changed(SWITCH, access=2, report=...), "2"),
        (SWITCH, changed(SWITCH, access=5, tier=...), "-"), (happens(65_536), done(65_536), "-"),
        (happens(65_536), shown(65_536, TRUTH), "-"), (done(65_536), done(65_536, tier=3), "-"),
        (happens(65_536), happens(65_536, TRUTH), "-"), (happens(65_536, TRUTH), shown(65_536, TRUTH), "-"),
        (shown(65_536, TRUTH), shown(65_536, choice(1)), "-"),
        (shown(65_536, text(9), access=1), shown(65_536, octets(9), access=1), "-"),
    ):  # fmt: skip
        compares(descriptor({2: before}), descriptor({2: after}), f"other {kept}")
    FILE.comment("What an integer counts is a part of the meaning, and its limits are not.")
    tenths = integer(0, 99, unit=1, decimals=1)
    for other, kept in (
        (integer(0, 99, unit=1), "1"), (integer(0, 99, unit=2, decimals=1), "1"),
        (integer(-9, 100, unit=1, decimals=1), "1,2"), (choice(1), "1"),
    ):  # fmt: skip
        for before, after in ((TRUTH, tenths), (TRUTH, other)), ((tenths, TRUTH), (other, TRUTH)):
            both = [{1: SWITCH, 2: done(65_536, *values)} for values in (before, after)]
            compares(*map(descriptor, both), f"other {kept}")
        both = [{1: SWITCH, 2: done(65_536, results=[value])} for value in (tenths, other)]
        compares(*map(descriptor, both), f"other {kept}")
    FILE.comment("A choice and a text with other limits.")
    compares(
        descriptor({1: happens(4, choice(1)), 2: shown(5, text(9), access=1)}),
        descriptor({1: happens(4, choice(1, 2)), 2: shown(5, text(8), access=1)}), "other 1,2",
    )  # fmt: skip
    FILE.comment("An action is about something else, or about what has another meaning now.")
    two = {1: SWITCH, 2: SWITCH, 3: changed(SIMULATED[3], about=1), 4: done(65_536)}
    for changes, kept in (
        ({3: changed(SIMULATED[3], about=2)}, "1,2,4"), ({1: changed(SWITCH, tier=2)}, "2,4"),
        ({2: changed(SWITCH, tier=2)}, "1,3,4"), ({4: done(65_536, about=1)}, "1,2,3"),
    ):  # fmt: skip
        compares(descriptor(two), descriptor(two | changes), f"other {kept}")
        compares(descriptor(two | changes), descriptor(two), f"other {kept}")


def make():
    FILE.clear()
    phase_0()
    asking()
    hearing()
    news()
    refusals()
    fetching()
    comparing()
    FILE.section("The number of cases above.")
    return FILE.text()
