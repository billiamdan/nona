# SPDX-License-Identifier: MIT OR Apache-2.0
"""Makes 03-node.txt: stories about a node that somebody asks, chapter 3 without section 5.3.

What a node answers is stated in the notation of 02-coap.txt, such as "2.05 payload 8118d7". The
file has the same as bytes.
"""

from cases.coap import shown as shown_message
from cases.offers import (
    CODE, REASONS, SIMULATED, STICK, STICK_FACTS, SWITCH, TEMPERATURE, TRUTH, choice, descriptor,
    done, happens, integer, octets, shown, text,
)  # fmt: skip
from cases.vector_file import VectorFile, from_hex, in_hex
from model import cbor, coap, interface
from model.descriptor import read as read_descriptor

FILE = VectorFile("""
Test vectors for a node that is asked something: chapter 3 of the specification.
README.md in this folder explains the notation. Stories, one case per line:

  offers NODE DESCRIPTOR RANDOM = ok         it starts, and has drawn this number of 64 bits
  board NODE NUMBER VALUES = ok              this is how a property is from now on
  outcome NODE OUTCOME VALUES = ok           what comes of every command from now on
  happened NODE TIME NUMBER VALUES = ok      an event has happened
  serve NODE TIME MESSAGE = MESSAGE ...      a request arrives, and what the node does about it
  no-room NODE TIME MESSAGE = MESSAGE ...    the same, if there is no room for a follow
  reports NODE TIME = report NUMBER MESSAGE  it is asked what it has to report now
  turn NODE TIME NUMBER = report ...         a report had to wait, and its turn has come
  report-at NODE NUMBER TIME = ok            a report could not go out, and is due again then
  unfollow NODE NUMBER = ok                  nobody follows this any more

The last line gives the number of cases, so that a reader notices a lost one.
""")
NODES = {}
HIGHEST, LOWEST = 2**63 - 1, -(2**63)


def answer(line):
    """What comes out of a line of the notation."""
    command, name, *words = line.split(" ")
    if command == "offers":
        NODES[name] = interface.Node(read_descriptor(from_hex(words[0])), int(words[1]))
        return "ok"
    node = NODES[name]
    if command == "board":
        node.board.values[int(words[0])] = listed(words[1])
        return "ok"
    if command == "happened":
        node.happened(int(words[0]), int(words[1]), listed(words[2]))
        return "ok"
    if command == "outcome":
        node.board.outcome, node.board.results = words[0], listed(words[1])
        return "ok"
    if command in ("serve", "no-room"):
        node.board.was_asked = None
        request = coap.read_message(from_hex(words[1]))
        message, follows = node.answer(int(words[0]), request, may_follow=command == "serve")
        words = [in_hex(coap.write_message(message))]
        if follows is not None:
            words += ["follows", str(follows)]
        if node.board.was_asked:
            what, number, values = node.board.was_asked
            words += [what, str(number), as_listed(values)]
        return " ".join(words)
    if command == "reports":
        due = node.poll(int(words[0]))
        if due is None:
            return "idle"
        if isinstance(due, int):
            return f"wait {due}"
        return f"report {due[0]} {in_hex(coap.write_message(due[1]))}"
    if command == "turn":
        message = node.turn(int(words[0]), int(words[1]))
        if message is None:
            return "idle"
        return f"report {words[1]} {in_hex(coap.write_message(message))}"
    if command == "report-at":
        node.report_at(int(words[0]), int(words[1]))
        return "ok"
    if command == "unfollow":
        node.reported[int(words[0])].is_followed = False
        return "ok"
    raise ValueError(command)


def listed(word):
    """Values as they stand in a line."""
    return [] if word == "-" else cbor.read_item(from_hex(word))


def as_listed(values):
    return in_hex(cbor.write(list(values))) if values else "-"


# One line of the file each


def says(line, stated="ok"):
    FILE.case(line, answer(line), stated)


def readable(result):
    """The same with every message in the notation of 02-coap.txt."""
    words = result.split(" ")
    place = 2 if words[0] == "report" else 0
    if place < len(words) and words[0] not in ("wait", "idle"):
        words[place] = shown_message(coap.read_message(from_hex(words[place])))
    return " ".join(words)


def comes_out(line, stated):
    result = answer(line)
    assert readable(result) == stated, f"{line}\n  model:  {readable(result)}\n  stated: {stated}"
    FILE.case(line, result, result)


def story(title):
    FILE.blank()
    FILE.story(title)
    NODES.clear()


def node(capabilities, facts=None, random=0, name="n"):
    says(f"offers {name} {in_hex(descriptor(capabilities, facts))} {random}")


def board(number, *values):
    says(f"board n {number} {as_listed(values)}")


def outcome(what, *results):
    says(f"outcome n {what} {as_listed(results)}")


def happened(at, number, *values):
    says(f"happened n {at} {number} {as_listed(values)}")


def request(method, *path, payload=b"", before=(), behind=()):
    """The options before the path and behind it, in the order of their numbers."""
    segments = [segment if isinstance(segment, bytes) else str(segment).encode() for segment in path]
    options = [*before, *((coap.URI_PATH, segment) for segment in segments), *behind]
    return coap.Message(method, tuple(options), payload)


def of(number, name="n"):
    """The path of a capability."""
    return NODES[name].descriptor.short_hash, number


def serve(at, asked, stated, command="serve", name="n"):
    comes_out(f"{command} {name} {at} {in_hex(coap.write_message(asked))}", stated)


def reads(at, number, stated, **options):
    serve(at, request(coap.GET, *of(number), **options), stated)


FOLLOWING = [(coap.OBSERVE, b"")]


def follows(at, number, stated, **options):
    serve(at, request(coap.GET, *of(number), before=FOLLOWING), stated, **options)


def commands(at, method, number, values, stated, proof=None, payload=None):
    behind = [] if proof is None else [(coap.ECHO, proof)]
    if payload is None:
        payload = cbor.encoded(list(values)) if values else b""
    serve(at, request(method, *of(number), payload=payload, behind=behind), stated)


def writes(at, number, values, stated, **options):
    commands(at, coap.PUT, number, values, stated, **options)


def invokes(at, number, values, stated, **options):
    commands(at, coap.POST, number, values, stated, **options)


def polls(at, stated):
    comes_out(f"reports n {at}", stated)


def turn(at, number, stated):
    comes_out(f"turn n {at} {number}", stated)


def refused(reason, extra=""):
    number, code = REASONS[reason]
    return f"{code}{extra} payload {number:02x}"


def stale(proof):
    return refused("stale", f" 252:{proof}")


# The stories


def phase_0():
    story("The simulated node of Phase 0: a temperature, a relay, and an action that toggles it")
    node(SIMULATED)
    data = descriptor(SIMULATED)
    serve(1000, request(coap.GET, "d"), f"2.05 payload {data.hex()}")
    FILE.comment("21.5 degrees are 215 tenths.")
    board(1, 215)
    board(2, False)
    reads(1001, 1, "2.05 payload 8118d7")
    reads(1002, 2, "2.05 payload 81f4")
    FILE.comment("It is switched on. The board does that, and says from then on how it is.")
    writes(1003, 2, [True], "2.04 write 2 81f5")
    board(2, True)
    reads(1004, 2, "2.05 payload 81f5")
    FILE.comment("It is toggled. The result says how it is then.")
    outcome("done", False)
    invokes(1005, 3, [], "2.04 payload 81f4 invoke 3 -")


def asked_wrongly():
    story("What a node refuses, check by check: the options")
    node(SIMULATED)
    board(1, 215)
    for number in (1, 5, 13, 15, 17, 23, 27, 35, 39, 2049):
        before = [(number, b"\x06")] if number < coap.URI_PATH else []
        behind = [(number, b"\x06")] if number > coap.URI_PATH else []
        reads(0, 1, refused("bad-option"), before=before, behind=behind)
    FILE.comment("What is not critical does not count, and neither does the payload of a GET.")
    reads(0, 1, "2.05 payload 8118d7", before=[(4, b"1"), (coap.OBSERVE, b"\x01")])
    reads(0, 1, "2.05 payload 8118d7", behind=[(12, b"<"), (14, b""), (60, b"1"), (252, b"12345678")])
    reads(0, 1, "2.05 payload 8118d7", payload=b"\xff")

    story("What a node refuses, check by check: the path")
    node(SIMULATED)
    own = of(1)[0]
    for path in (
        (), ("",), ("D",), ("d", ""), ("d", "d"), ("", "d"), ("l",), ("r",), ("u",), ("d", 1),
        (own,), (own, 1, ""), ("", own, 1), (own, 1, 1), (own[:3], 1), (own + "A", 1), (1, own),
        (".well-known", "edhoc"), (".well-known", "core"),
    ):  # fmt: skip
        serve(0, request(coap.GET, *path), refused("no-resource"))
    FILE.comment("The descriptor of another node, and a hash that differs in one place.")
    other = read_descriptor(descriptor(STICK, STICK_FACTS)).short_hash
    letters = [own[:at] + chr(ord(own[at]) ^ 1) + own[at + 1 :] for at in range(4)]
    for name in (other, *letters, own.swapcase(), "aaaa", b"\x00\x00\x00\x00"):
        serve(0, request(coap.GET, name, 1), refused("other-descriptor"))
    serve(0, request(coap.GET, "aaaa", "x"), refused("other-descriptor"))
    for number in ("0", "4", "255", "256", "257", "01", "001", "+1", "-1", " 1", "1 ", "1.0", "", "x",
                   "0x1", "4294967297", "١"):  # fmt: skip
        serve(0, request(coap.GET, own, number), refused("no-capability"))

    story("The numbers of the capabilities: one, two and three digits")
    three = shown(65_536, TRUTH, access=1)
    node(dict.fromkeys((9, 10, 20, 72, 99, 100, 101, 199, 255), three))
    own = of(9)[0]
    for number in (9, 10, 20, 72, 99, 100, 101, 199, 255):
        reads(0, number, "2.05 payload 81f6")
    FILE.comment("What is no digit counts for nothing, also if its place in the alphabet would fit.")
    for number in ("x", ":", "1:", "0:", "/:", "09", "010", "0100", "0255", "1/9", "10 ", "2550", "511",
                   "1279", "65791"):  # fmt: skip
        serve(0, request(coap.GET, own, number), refused("no-capability"))

    story("What a node refuses, check by check: the method")
    node({
        1: shown(65_536, TRUTH, access=1), 2: shown(65_536, TRUTH, access=2, tier=1),
        3: shown(65_536, TRUTH, access=3, tier=1), 4: shown(65_536, TRUTH), 5: SWITCH,
        6: done(65_536), 7: happens(65_536),
    })  # fmt: skip
    can = {1: {1}, 2: {3}, 3: {1, 3}, 4: {1}, 5: {1, 3}, 6: {2}, 7: {1}}
    said = {1: "2.05 payload 81f6", 2: "2.04", 3: "2.04"}
    for number, methods in can.items():
        for method in range(1, 8):
            values = [True] if method == coap.PUT else []
            what = {2: f" invoke {number} -", 3: f" write {number} 81f5"}.get(method, "")
            result = said.get(method, "") + what if method in methods else refused("method")
            if number == 7 and method == 1:
                result = "2.05 payload 8100"
            commands(0, method, number, values, result)
    for method in (2, 3, 4, 5, 6, 7, 31):
        serve(0, request(method, "d"), refused("method"))


VALUES = {
    1: shown(65_536, integer(-5, 300), access=2, tier=1),
    2: shown(65_536, choice(0, 1, 31), access=2, tier=1),
    3: shown(65_536, text(3), access=2, tier=1),
    4: shown(65_536, octets(255), access=2, tier=1),
    5: done(65_536, TRUTH, integer(LOWEST, HIGHEST), text(255), octets(1)),
    6: done(65_536),
    7: shown(65_536, TRUTH, access=2, tier=1),
}


def values():
    story("What a node refuses, check by check: the form of a payload")
    node(VALUES)
    for data in ("00", "f5", "f6", "a0", "a10001", "4101", "6131", "80", "8100ff", "81", "9f00ff",
                 "8118", "811800", "81fb0000000000000000", "c100", "8161ff"):  # fmt: skip
        writes(0, 1, [], refused("malformed"), payload=bytes.fromhex(data))
        invokes(0, 6, [], refused("malformed"), payload=bytes.fromhex(data))

    story("What a node refuses, check by check: the number of values")
    node(VALUES)
    writes(0, 1, [], refused("count"))
    writes(0, 1, [1, 2], refused("count"))
    writes(0, 1, [None, None], refused("count"))
    invokes(0, 6, [None], refused("count"))
    invokes(0, 5, [], refused("count"))
    invokes(0, 5, [True, 0, ""], refused("count"))
    invokes(0, 5, [True, 0, "", b"", None], refused("count"))

    story("What a node refuses, check by check: the types")
    node(VALUES)
    of_each = {"truth": True, "number": 1, "text": "1", "bytes": b"1", "none": None}
    right = {1: "number", 2: "number", 3: "text", 4: "bytes", 7: "truth"}
    for number, kind in right.items():
        for other, value in {**of_each, "list": [1], "map": {1: 1}}.items():
            if other == kind:
                data = in_hex(cbor.write([value]))
                writes(0, number, [value], f"2.04 write {number} {data}")
            else:
                writes(0, number, [value], refused("type"))

    story("What a node refuses, check by check: the range")
    node(VALUES)
    for number, good, bad in (
        (1, (-5, 0, 300), (-6, 301, 2**32, HIGHEST, LOWEST, 2**32 - 5, 2**16)),
        (2, (0, 1, 31), (2, 30, 32, 33, 64, -1, -31, 2**32, 2**32 + 1, HIGHEST, LOWEST)),
        (3, ("", "abc", "ß1", "€"), ("abcd", "ß12", "€1", "😀")),
        (4, (b"", bytes(255)), (bytes(256), bytes(257), bytes(511))),
    ):
        for value in good:
            writes(0, number, [value], f"2.04 write {number} {in_hex(cbor.write([value]))}")
        for value in bad:
            writes(0, number, [value], refused("out-of-range"))

    story("Several arguments: the first one that is wrong decides")
    node(VALUES)
    largest = [False, LOWEST, "t" * 255, b"b"]
    invokes(0, 5, largest, f"2.04 invoke 5 {in_hex(cbor.write(largest))}")
    invokes(0, 5, [True, HIGHEST, "", b""], f"2.04 invoke 5 {in_hex(cbor.write([True, HIGHEST, '', b'']))}")
    invokes(0, 5, [True, 0, "t" * 256, 0], refused("out-of-range"))
    invokes(0, 5, [True, 0, 0, bytes(2)], refused("type"))
    invokes(0, 5, [True, None, "t" * 256, b""], refused("type"))
    invokes(0, 5, [True, 0, "", bytes(2)], refused("out-of-range"))
    invokes(0, 5, [True, 0, "", ""], refused("type"))


def order_of_checks():
    story("Two things are wrong, and the first check decides")
    node({1: VALUES[1], 2: done(65_536, TRUTH, tier=2)})
    own = of(1)[0]
    critical = [(17, b"")]
    serve(0, request(coap.GET, "x", behind=critical), refused("bad-option"))
    serve(0, request(coap.GET, "x", 1), refused("no-resource"))
    serve(0, request(coap.GET, "aaaa", 9), refused("other-descriptor"))
    serve(0, request(coap.DELETE, own, 9), refused("no-capability"))
    serve(0, request(coap.GET, own, 1, payload=b"\xff"), refused("method"))
    serve(0, request(coap.DELETE, "d", behind=[(23, b"\x07")]), refused("method"))
    serve(0, request(coap.DELETE, "d", behind=2 * [(23, b"\x07")]), refused("bad-option"))
    writes(0, 1, [], refused("malformed"), payload=bytes.fromhex("820018"))
    writes(0, 1, [None, 301], refused("count"))
    invokes(0, 2, [0], refused("type"))
    invokes(0, 2, [], refused("count"))
    outcome("unavailable")
    invokes(0, 2, [True], stale("0000000000000000"))
    writes(0, 1, [301], refused("out-of-range"))
    writes(0, 1, [300], refused("unavailable") + " write 1 8119012c")


def boards():
    story("The board cannot do it now, or it fails")
    node(SIMULATED)
    for what in ("unavailable", "failed", "done"):
        outcome(what, True)
        result = "2.04" if what == "done" else refused(what)
        writes(0, 2, [True], f"{result} write 2 81f5")
        invokes(0, 3, [], f"{result}{' payload 81f5' if what == 'done' else ''} invoke 3 -")

    story("The board does not know something, or says what the descriptor rules out")
    node({
        1: TEMPERATURE,
        2: shown(65_536, TRUTH, integer(0, 9), choice(1), report=(1000, 60, 1)),
        3: shown(65_536, text(3), octets(2), access=1),
        4: done(65_536, results=[integer(0, 9), text(3)]),
        5: shown(65_536, *4 * [integer(0, 9)], access=1),
    })  # fmt: skip
    for number, result in ((1, "81f6"), (2, "83f6f6f6"), (3, "82f6f6")):
        reads(0, number, f"2.05 payload {result}")
    for value, result in (
        (-400, "8139018f"), (1250, "811904e2"), (-401, "81f6"), (1251, "81f6"), (HIGHEST, "81f6"),
        (LOWEST, "81f6"), (None, "81f6"), (0, "8100"),
    ):  # fmt: skip
        board(1, value)
        reads(0, 1, f"2.05 payload {result}")
    board(2, True, 10, 1)
    reads(0, 2, "2.05 payload 83f5f601")
    board(2, None, 9, 2)
    reads(0, 2, "2.05 payload 83f609f6")
    board(2, False, None, 33)
    reads(0, 2, "2.05 payload 83f4f6f6")
    board(3, "abc", b"12")
    reads(0, 3, "2.05 payload 8263616263423132")
    board(3, "abcd", b"")
    reads(0, 3, "2.05 payload 82f640")
    board(3, "", b"123")
    reads(0, 3, "2.05 payload 8260f6")
    FILE.comment("Too few values, exactly so many, and one more than anybody has asked for.")
    for given, result in (([1, 2, 3], "84010203f6"), ([1, 2, 3, 4], "8401020304"), ([1, 2, 3, 10], "84010203f6")):
        board(5, *given)
        reads(0, 5, f"2.05 payload {result}")
    board(1, 1, 2)
    reads(0, 1, "2.05 payload 8101")
    outcome("done", 10, "")
    invokes(0, 4, [], "2.04 payload 82f660 invoke 4 -")
    outcome("done")
    invokes(0, 4, [], "2.04 payload 82f6f6 invoke 4 -")


HEATER = {1: shown(2, TRUTH, access=7, tier=2), 2: done(65_536, integer(0, 9), tier=3),
          3: shown(65_536, TRUTH, access=2, tier=1)}  # fmt: skip


def proofs():
    story("A command of tier 2 or 3 has to prove that it is new")
    node(HEATER)
    writes(5000, 1, [True], stale("0000000000001388"))
    FILE.comment("The Head sends the value back, and then the command counts.")
    writes(5040, 1, [True], "2.04 write 1 81f5", proof=bytes.fromhex("0000000000001388"))
    invokes(5050, 2, [9], stale("00000000000013ba"))
    invokes(5090, 2, [9], "2.04 invoke 2 8109", proof=bytes.fromhex("00000000000013ba"))
    FILE.comment("Tier 1 needs no proof, and a wrong one does no harm. To read needs none either.")
    writes(5100, 3, [True], "2.04 write 3 81f5")
    writes(5100, 3, [True], "2.04 write 3 81f5", proof=bytes(8))
    reads(5100, 1, "2.05 payload 81f6")
    FILE.comment("A command that is wrong hears of that first.")
    writes(5100, 1, [1], refused("type"))

    story("A proof is good for ten seconds, and not for one millisecond more")
    node(HEATER)
    given = bytes.fromhex("0000000000001388")  # at 5,000
    FILE.comment("It can be used right away, but not before it was given out.")
    writes(4999, 1, [False], stale("0000000000001387"), proof=given)
    writes(5000, 1, [False], "2.04 write 1 81f4", proof=given)
    FILE.comment("Another size, or one byte that is different.")
    for proof in (
        b"", given[1:], given + b"\0", b"\0" + given, given[:4], given + given,
        b"\x80" + given[1:], given[:3] + b"\x01" + given[4:], given[:4] + b"\x01" + given[5:],
    ):  # fmt: skip
        writes(5001, 1, [False], stale("0000000000001389"), proof=proof)
    FILE.comment("Only the first option counts.")
    both = [(coap.ECHO, given), (coap.ECHO, bytes([1, *bytes(7)]))]
    asked = request(coap.PUT, *of(1), payload=b"\x81\xf4", behind=both)
    serve(5001, asked, "2.04 write 1 81f4")
    asked = asked._replace(options=(*asked.options[:2], *both[::-1]))
    serve(5001, asked, stale("0000000000001389"))
    FILE.comment("The last moment, and the one after it.")
    writes(15_000, 1, [False], "2.04 write 1 81f4", proof=given)
    writes(15_001, 1, [False], stale("0000000000003a99"), proof=given)

    story("The number that a node draws at its start is in the value")
    random = 0xFEDC_BA98_7654_3210
    node(HEATER, random=random)
    writes(0, 1, [True], stale("fedcba9876543210"))
    writes(1, 1, [True], stale("fedcba9876543211"))
    writes(10_000, 1, [True], "2.04 write 1 81f5", proof=random.to_bytes(8, "big"))
    writes(10_001, 1, [True], stale("fedcba9876541501"), proof=random.to_bytes(8, "big"))
    FILE.comment("The node is started again, and draws another one. The old value is worth nothing.")
    node(HEATER, random=1)
    writes(10_000, 1, [True], stale("0000000000002711"), proof=random.to_bytes(8, "big"))
    FILE.comment("Every bit of the number is a 1, so every bit of the time is turned over.")
    node(HEATER, random=2**64 - 1)
    writes(0, 1, [True], stale("ffffffffffffffff"))
    writes(1, 1, [True], stale("fffffffffffffffe"))
    writes(10_000, 1, [True], "2.04 write 1 81f5", proof=b"\xff" * 8)
    writes(10_001, 1, [True], stale("ffffffffffffd8ee"), proof=b"\xff" * 8)
    FILE.comment("The clock may begin anywhere, also shortly before its highest number.")
    node(HEATER, random=1)
    writes(2**64 - 10_001, 1, [True], stale("ffffffffffffd8ee"))
    late = bytes.fromhex("ffffffffffffd8ee")
    writes(2**64 - 1, 1, [True], "2.04 write 1 81f5", proof=late)


def following():
    story("A temperature is followed: once a second at most, for a change of 0.2 degrees")
    node(SIMULATED)
    board(1, 215)
    polls(0, "idle")
    follows(1000, 1, "2.05 6:- 14:3c payload 8118d7 follows 1")
    polls(1000, "wait 61000")
    FILE.comment("A smaller change is not reported, also if it lasts.")
    board(1, 216)
    polls(1500, "wait 61000")
    polls(9000, "wait 61000")
    FILE.comment("0.2 degrees since the last report, and the pause was over long ago.")
    board(1, 217)
    polls(9000, "report 1 2.05 6:- 14:3c payload 8118d9")
    polls(9000, "wait 69000")
    FILE.comment("The next change has to wait for the end of the pause.")
    board(1, 230)
    polls(9001, "wait 10000")
    polls(9999, "wait 10000")
    FILE.comment("What is reported then is how it is at that moment.")
    board(1, 212)
    polls(10_000, "report 1 2.05 6:- 14:3c payload 8118d4")
    FILE.comment("It was another value for a while, and is back before the pause is over.")
    board(1, 240)
    polls(10_500, "wait 11000")
    board(1, 212)
    polls(11_000, "wait 70000")
    FILE.comment("Nothing has changed, but the last report does not hold any longer.")
    polls(69_999, "wait 70000")
    polls(70_000, "report 1 2.05 6:- 14:3c payload 8118d4")
    polls(70_000, "wait 130000")
    FILE.comment("The sensor does not respond any more, and then it does again.")
    board(1, None)
    polls(71_000, "report 1 2.05 6:- 14:3c payload 81f6")
    polls(80_000, "wait 131000")
    board(1, 212)
    polls(80_000, "report 1 2.05 6:- 14:3c payload 8118d4")
    FILE.comment("A plain GET in between changes nothing about the reports.")
    board(1, 220)
    reads(80_001, 1, "2.05 payload 8118dc")
    polls(80_002, "wait 81000")
    FILE.comment("Nobody follows it any more.")
    says("unfollow n 1")
    polls(81_000, "idle")
    FILE.comment("Somebody begins to follow it again.")
    follows(90_000, 1, "2.05 6:- 14:3c payload 8118dc follows 1")
    polls(90_000, "wait 150000")

    story("What changes by the step, up and down, with one integer among other values")
    node({1: shown(65_536, TRUTH, integer(LOWEST, HIGHEST), choice(1, 2), report=(100, 10, 5))})
    board(1, True, 0, 1)
    follows(0, 1, "2.05 6:- 14:0a payload 83f50001 follows 1")
    for at, value, result in (
        (1000, 4, "wait 10000"), (1000, -4, "wait 10000"),
        (1000, 5, "report 1 2.05 6:- 14:0a payload 83f50501"),
        (2000, 1, "wait 11000"), (2000, 0, "report 1 2.05 6:- 14:0a payload 83f50001"),
        (3000, HIGHEST, "report 1 2.05 6:- 14:0a payload 83f51b7fffffffffffffff01"),
        (4000, LOWEST, "report 1 2.05 6:- 14:0a payload 83f53b7fffffffffffffff01"),
        (5000, LOWEST + 4, "wait 14000"),
        (5000, LOWEST + 5, "report 1 2.05 6:- 14:0a payload 83f53b7ffffffffffffffa01"),
        (6000, -1, "report 1 2.05 6:- 14:0a payload 83f52001"),
        (7000, 3, "wait 16000"), (7000, 4, "report 1 2.05 6:- 14:0a payload 83f50401"),
    ):  # fmt: skip
        board(1, True, value, 1)
        polls(at, result)
    FILE.comment("For the others every change counts.")
    board(1, False, 4, 1)
    polls(8000, "report 1 2.05 6:- 14:0a payload 83f40401")
    board(1, False, 4, 2)
    polls(9000, "report 1 2.05 6:- 14:0a payload 83f40402")
    board(1, False, None, 2)
    polls(10_000, "report 1 2.05 6:- 14:0a payload 83f4f602")
    board(1, None, None, 2)
    polls(11_000, "report 1 2.05 6:- 14:0a payload 83f6f602")
    board(1, None, None, None)
    polls(12_000, "report 1 2.05 6:- 14:0a payload 83f6f6f6")
    polls(13_000, "wait 22000")

    story("Four values, as many as there can be. Each of them counts")
    four = [integer(0, 9), choice(0, 31), TRUTH, integer(-9, 0)]
    node({1: shown(65_536, *four, report=(100, 10, 2))})
    now = [0, 0, False, 0]
    board(1, *now)
    follows(0, 1, "2.05 6:- 14:0a payload 840000f400 follows 1")
    for at, place, value, payload in (
        (1000, 3, -2, "840000f421"), (2000, 2, True, "840000f521"),
        (3000, 1, 31, "8400181ff521"), (4000, 0, 2, "8402181ff521"),
        (5000, 3, None, "8402181ff5f6"), (6000, 0, None, "84f6181ff5f6"),
        (7000, 3, 0, "84f6181ff500"),
    ):  # fmt: skip
        now[place] = value
        board(1, *now)
        polls(at, f"report 1 2.05 6:- 14:0a payload {payload}")
        polls(at, f"wait {at + 10_000}")

    story("The largest step there is")
    node({1: shown(65_536, integer(LOWEST, HIGHEST), report=(100, 10, HIGHEST))})
    board(1, 0)
    follows(0, 1, "2.05 6:- 14:0a payload 8100 follows 1")
    board(1, HIGHEST - 1)
    polls(1000, "wait 10000")
    board(1, HIGHEST)
    polls(1000, "report 1 2.05 6:- 14:0a payload 811b7fffffffffffffff")
    board(1, 1)
    polls(2000, "wait 11000")
    board(1, 0)
    polls(2000, "report 1 2.05 6:- 14:0a payload 8100")

    story("Several things are followed. The one whose last report is the oldest goes first")
    slow = shown(65_536, TRUTH, report=(5000, 10))
    node({3: SWITCH, 5: slow, 9: SWITCH})
    for number in (3, 5, 9):
        board(number, False)
    follows(0, 9, "2.05 6:- 14:3c payload 81f4 follows 9")
    follows(10, 5, "2.05 6:- 14:0a payload 81f4 follows 5")
    follows(20, 3, "2.05 6:- 14:3c payload 81f4 follows 3")
    polls(20, "wait 10010")
    for number in (3, 5, 9):
        board(number, True)
    FILE.comment("9 from 100 on, 3 from 120 on, 5 from 5,010 on.")
    polls(99, "wait 100")
    polls(6000, "report 9 2.05 6:- 14:3c payload 81f5")
    polls(6000, "report 5 2.05 6:- 14:0a payload 81f5")
    polls(6000, "report 3 2.05 6:- 14:3c payload 81f5")
    polls(6000, "wait 16000")
    FILE.comment("If they are equally old, the lowest number goes first.")
    for number in (3, 9):
        board(number, False)
    polls(6100, "report 3 2.05 6:- 14:3c payload 81f4")
    polls(6100, "report 9 2.05 6:- 14:3c payload 81f4")
    FILE.comment("A report had to wait. When its turn comes, it says how things are by then.")
    turn(6150, 9, "report 9 2.05 6:- 14:3c payload 81f4")
    board(9, True)
    turn(6160, 9, "report 9 2.05 6:- 14:3c payload 81f5")
    polls(6160, "wait 16000")
    FILE.comment("After that there is a pause again.")
    board(9, False)
    polls(6160, "wait 6260")
    polls(6260, "report 9 2.05 6:- 14:3c payload 81f4")
    FILE.comment("One could not go out. It is due again a second later, or sooner if something changes.")
    says("report-at n 3 7260")
    polls(6260, "wait 7260")
    polls(7260, "report 3 2.05 6:- 14:3c payload 81f4")
    says("report-at n 3 8260")
    board(3, True)
    polls(7260, "wait 7360")
    polls(7360, "report 3 2.05 6:- 14:3c payload 81f5")
    polls(7360, "wait 16000")
    FILE.comment("A later time than that of the next report changes nothing.")
    says("report-at n 5 99999")
    polls(7360, "wait 16000")
    FILE.comment("If nobody follows it, it is not reported either.")
    says("unfollow n 5")
    says("report-at n 5 7361")
    polls(7361, "wait 66260")
    turn(7361, 5, "idle")


def who_follows():
    story("Who asks to follow: the first Observe option is a 0 in at most three bytes")
    node(SIMULATED)
    board(1, 0)
    for value in ("", "00", "0000", "000000"):
        reads(0, 1, "2.05 6:- 14:3c payload 8100 follows 1", before=[(6, bytes.fromhex(value))])
        says("unfollow n 1")
    for value in ("01", "0001", "02", "000100", "010000", "00000000", "000000000000"):
        reads(0, 1, "2.05 payload 8100", before=[(6, bytes.fromhex(value))])
    polls(0, "idle")
    reads(0, 1, "2.05 payload 8100", before=[(6, b"\x01"), (6, b"")])
    reads(0, 1, "2.05 6:- 14:3c payload 8100 follows 1", before=[(6, b""), (6, b"\x01")])

    story("What cannot be followed is read, and there may be no room")
    node({1: shown(65_536, TRUTH, access=1), 2: SWITCH, 3: VALUES[7], 4: done(65_536)})
    board(2, True)
    follows(0, 1, "2.05 payload 81f6")
    polls(0, "idle")
    follows(0, 2, "2.05 payload 81f5", command="no-room")
    polls(0, "idle")
    FILE.comment("One that takes the place of an older one needs no room.")
    follows(0, 2, "2.05 6:- 14:3c payload 81f5 follows 2")
    follows(1000, 2, "2.05 6:- 14:3c payload 81f5 follows 2", command="no-room")
    polls(1000, "wait 61000")
    says("unfollow n 2")
    follows(1000, 2, "2.05 payload 81f5", command="no-room")
    polls(1000, "idle")
    follows(0, 3, refused("method"))
    FILE.comment("Only a GET can follow.")
    asked = request(coap.PUT, *of(2), payload=b"\x81\xf5", before=FOLLOWING)
    serve(0, asked, "2.04 write 2 81f5")
    asked = request(coap.POST, *of(4), before=FOLLOWING)
    serve(0, asked, "2.04 invoke 4 -")
    serve(0, request(coap.GET, "d", before=FOLLOWING), f"2.05 payload {NODES['n'].descriptor.data.hex()}")
    polls(1000, "idle")

    story("How long a report holds is a number in as few bytes as it needs")
    for holds, value in ((10, "0a"), (255, "ff"), (256, "0100"), (3600, "0e10")):
        node({1: shown(65_536, TRUTH, report=(100, holds))})
        follows(0, 1, f"2.05 6:- 14:{value} payload 81f6 follows 1")
        polls(0, f"wait {1000 * holds}")


def events():
    story("A button: how often it was pressed, how many seconds ago, and for how long")
    node({1: STICK[1], 2: happens(65_536, report=(100, 60))})
    reads(0, 1, "2.05 payload 8100")
    reads(0, 2, "2.05 payload 8100")
    happened(500, 1, 1)
    reads(500, 1, "2.05 payload 83010001")
    FILE.comment("The seconds are rounded down.")
    for at, state in ((1499, "83010001"), (1500, "83010101"), (24_499, "83011701"), (24_500, "8301181801")):
        reads(at, 1, f"2.05 payload {state}")
    FILE.comment("The first answer of a follow tells of it, too.")
    follows(30_000, 1, "2.05 6:- 14:0e10 payload 8301181d01 follows 1")
    polls(30_000, "wait 3630000")
    FILE.comment("Another press is a reason for a report.")
    polls(30_040, "wait 3630000")
    happened(30_050, 1, 2)
    polls(30_099, "wait 30100")
    polls(30_100, "report 1 2.05 6:- 14:0e10 payload 83020002")
    FILE.comment("Two presses within the pause: the count shows both.")
    happened(30_120, 1, 2)
    happened(30_150, 1, 1)
    polls(30_150, "wait 30200")
    polls(30_200, "report 1 2.05 6:- 14:0e10 payload 83040001")
    FILE.comment("The same once more is still a change.")
    happened(34_000, 1, 1)
    polls(34_000, "report 1 2.05 6:- 14:0e10 payload 83050001")
    polls(34_000, "wait 3634000")
    FILE.comment("That it gets older is none.")
    polls(40_000, "wait 3634000")
    polls(3_634_000, "report 1 2.05 6:- 14:0e10 payload 8305190e1001")
    FILE.comment("An event without values has only the two numbers. Nobody follows it.")
    happened(3_635_000, 2)
    reads(3_636_000, 2, "2.05 payload 820101")
    for _ in range(23):
        happened(3_636_000, 2)
    reads(3_636_000, 2, "2.05 payload 82181800")
    FILE.comment("After a restart the count begins again.")
    node({1: STICK[1], 2: happens(65_536, report=(100, 60))})
    reads(0, 2, "2.05 payload 8100")

    story("A press that nobody hears of until the last report has held: it is an hour old by then")
    node({1: STICK[1]})
    follows(0, 1, "2.05 6:- 14:0e10 payload 8100 follows 1")
    happened(1000, 1, 1)
    polls(1000, "report 1 2.05 6:- 14:0e10 payload 83010001")
    FILE.comment("This report gets lost, and somebody acknowledges it all the same.")
    polls(1000, "wait 3601000")
    polls(3_601_000, "report 1 2.05 6:- 14:0e10 payload 8301190e1001")

    story("An infrared code has three values, and the board may not know one")
    node({8: STICK[8], 9: happens(65_536, *CODE, TRUTH)})
    happened(0, 8, 1, 0x0440, 0x3003)
    reads(0, 8, "2.05 payload 85010001190440193003")
    happened(1000, 8, 1, None, 65_536)
    reads(2000, 8, "2.05 payload 85020101f6f6")
    happened(2000, 8)
    reads(2000, 8, "2.05 payload 850300f6f6f6")
    happened(2000, 9, 1, 2, 3, True)
    reads(2000, 9, "2.05 payload 860100010203f5")


def in_blocks():
    story("The descriptor is asked for in blocks")
    node(SIMULATED)
    data, mark = NODES["n"].descriptor.data, NODES["n"].descriptor.hash[:8].hex()
    assert len(data) == 114
    for asked, given, part in (
        ("", "08", data[:16]), ("06", "06", data), ("02", "0a", data[:64]), ("12", "12", data[64:]),
        ("70", "70", data[112:]), ("13", None, None), ("80", None, None), ("08", "08", data[:16]),
        ("21", "29", data[64:96]), ("0e", "06", data),
    ):  # fmt: skip
        ask_block = request(coap.GET, "d", behind=[(23, bytes.fromhex(asked))])
        if part is None:
            serve(0, ask_block, refused("no-such-block"))
        else:
            serve(0, ask_block, f"2.05 4:{mark} 23:{given} payload {part.hex()}")
    for value, reason in (("07", "block-size"), ("00000000", "block-length"), ("0f", "block-size")):
        serve(0, request(coap.GET, "d", behind=[(23, bytes.fromhex(value))]), refused(reason))
    FILE.comment("A second option of this kind is one that the node does not know.")
    for second in (b"\x06", b"\x16", b"\x07"):
        serve(0, request(coap.GET, "d", behind=[(23, b"\x06"), (23, second)]), refused("bad-option"))

    story("A descriptor of more than 1,024 bytes always comes in blocks")
    wide = shown(65_536, *4 * [integer(LOWEST, HIGHEST)], access=1)
    node({number: wide for number in range(1, 12)})
    data, mark = NODES["n"].descriptor.data, NODES["n"].descriptor.hash[:8].hex()
    assert 1024 < len(data) < 2048
    first = f"2.05 4:{mark} 23:0e payload {data[:1024].hex()}"
    serve(0, request(coap.GET, "d"), first)
    serve(0, request(coap.GET, "d", behind=[(23, b"\x06")]), first)
    rest = f"2.05 4:{mark} 23:16 payload {data[1024:].hex()}"
    serve(0, request(coap.GET, "d", behind=[(23, b"\x16")]), rest)
    serve(0, request(coap.GET, "d", behind=[(23, b"\x26")]), refused("no-such-block"))


def what_was_missing():
    story("What a node refuses, check by check: the options of a request for the descriptor")
    node(SIMULATED)
    for number in (1, 5, 15, 17, 27, 35, 39, 2049):
        before = [(number, b"\x06")] if number < coap.URI_PATH else []
        behind = [(number, b"\x06")] if number > coap.URI_PATH else []
        serve(0, request(coap.GET, "d", before=before, behind=behind), refused("bad-option"))
    serve(0, request(coap.GET, "d", 1, behind=[(23, b"\x06")]), refused("bad-option"))
    FILE.comment("Here the payload of a GET does not count either.")
    data = NODES["n"].descriptor.data.hex()
    serve(0, request(coap.GET, "d", payload=b"\xff"), f"2.05 payload {data}")

    story("The method comes before the form of the payload")
    node({1: VALUES[1], 2: done(65_536, TRUTH), 3: happens(65_536)})
    writes(0, 2, [], refused("method"), payload=b"\xff")
    invokes(0, 1, [], refused("method"), payload=b"\x80")
    for method in (coap.PUT, coap.POST, 31):
        commands(0, method, 3, [], refused("method"), payload=b"\xff")
    reads(0, 3, "2.05 payload 8100", payload=b"\xff")

    story("Whether a command has to prove that it is new depends on its tier, and not on its kind")
    node({
        1: shown(65_536, TRUTH, access=2, tier=3), 2: shown(65_536, TRUTH, access=2, tier=2),
        3: done(65_536, tier=3), 4: done(65_536, tier=2),
        5: shown(65_536, TRUTH, access=2, tier=1), 6: done(65_536, tier=1),
    })  # fmt: skip
    old = bytes(8)  # at 0
    for number in (1, 2):
        writes(5, number, [True], stale("0000000000000005"))
        writes(5, number, [True], f"2.04 write {number} 81f5", proof=old)
        writes(10_001, number, [True], stale("0000000000002711"), proof=old)
    for number in (3, 4):
        invokes(5, number, [], stale("0000000000000005"))
        invokes(5, number, [], f"2.04 invoke {number} -", proof=old)
        invokes(10_001, number, [], stale("0000000000002711"), proof=old)
    writes(10_001, 5, [True], "2.04 write 5 81f5")
    invokes(10_001, 6, [], "2.04 invoke 6 -")

    story("Events without a value and with three are followed: only the count is a reason")
    node({1: happens(65_536, report=(100, 60)), 8: STICK[8]})
    follows(0, 1, "2.05 6:- 14:3c payload 8100 follows 1")
    follows(0, 8, "2.05 6:- 14:0e10 payload 8100 follows 8")
    happened(1000, 1)
    polls(1000, "report 1 2.05 6:- 14:3c payload 820100")
    happened(2000, 8, 1, 0x0440, 0x3003)
    polls(2000, "report 8 2.05 6:- 14:0e10 payload 85010001190440193003")
    polls(9000, "wait 61000")
    FILE.comment("The same code once more.")
    happened(9500, 8, 1, 0x0440, 0x3003)
    polls(9500, "report 8 2.05 6:- 14:0e10 payload 85020001190440193003")
    polls(20_000, "wait 61000")

    story("A report that could not go out is due again soon, also if the pause is longer")
    node({1: shown(65_536, TRUTH, report=(5000, 60))})
    board(1, False)
    follows(0, 1, "2.05 6:- 14:3c payload 81f4 follows 1")
    says("report-at n 1 1000")
    board(1, True)
    polls(0, "wait 1000")
    polls(1000, "report 1 2.05 6:- 14:3c payload 81f5")


def the_stick():
    story("The M5StickS3 of Phase 1")
    node(STICK, STICK_FACTS, random=7)
    data = NODES["n"].descriptor.data
    serve(0, request(coap.GET, "d"), f"2.05 payload {data.hex()}")
    writes(1, 3, ["Hello"], "2.04 write 3 816548656c6c6f")
    writes(2, 4, [40], "2.04 write 4 811828")
    board(5, 12, -35, 981)
    reads(3, 5, "2.05 payload 830c38221903d5")
    FILE.comment("To send an infrared code can switch on a heater, so it is of tier 2.")
    code = [1, 0x0440, 0x3003]
    invokes(4, 7, code, stale("0000000000000003"))
    invokes(9, 7, code, "2.04 invoke 7 8301190440193003", proof=(3).to_bytes(8, "big"))


def make():
    FILE.clear()
    phase_0()
    asked_wrongly()
    values()
    order_of_checks()
    boards()
    proofs()
    following()
    who_follows()
    events()
    in_blocks()
    the_stick()
    what_was_missing()
    FILE.section("The number of cases above.")
    return FILE.text()
