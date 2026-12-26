# SPDX-License-Identifier: MIT OR Apache-2.0
"""Makes 02-edhoc.txt: handshakes message by message, chapter 2, sections 3.1 to 3.5.

In the stories n is the node that begins and h the Head. In the first two they are i and r, as in
the documents that these come from. Messages are in hexadecimal, and everything else in bytes.
"""

import copy

from cases.chance import Chance
from cases.vector_file import VectorFile, flipped, from_hex, in_hex
from model import cbor, edhoc, p256
from model.refusals import Refused

FILE = VectorFile("""
Test vectors for EDHOC with a pre-shared key: chapter 2 of the specification, section 3.
README.md in this folder explains the notation. The cases form stories. The first one is
that of draft-ietf-lake-edhoc-psk-11, Appendix B. All secrets here are published on purpose
and must never be used.

The last line gives the number of cases.
""")


class Nodes:
    """Carries out the lines of a story, in the notation of README.md."""

    # What a node has done last before a line, and what it has done after it.
    ORDER = {
        "message-2": ("begin", "message-2"),
        "answer-2": ("message-2", "answer-2"),
        "message-4": ("answer-2", "is over"),
        "answer-1": ("message-1", "answer-1"),
        "message-3": ("answer-1", "answer-1"),
        "accept-3": ("answer-1", "accept-3"),
        "answer-3": ("accept-3", "is over"),
        "export": ("is over", "is over"),
    }

    def __init__(self):
        self.clear()

    def clear(self):
        self.sides, self.last = {}, {}

    def answer(self, line):
        command, name, *words = line.split(" ")
        try:
            if command in ("begin", "message-1"):
                side = edhoc.Initiator() if command == "begin" else edhoc.Responder()
                result = self.carry_out(side, command, words)
                self.sides[name], self.last[name] = side, command
            else:
                before, after = self.ORDER[command]
                assert self.last[name] == before, "this is not the time for it"
                result = self.carry_out(self.sides[name], command, words)
                self.last[name] = after
        except Refused as refusal:
            return f"refused {refusal}"
        return result

    @staticmethod
    def carry_out(side, command, words):
        if command == "export":
            return in_hex(side.export(int(words[0]), from_hex(words[1]), int(words[2])))
        data = map(from_hex, words)
        if command == "begin":
            return in_hex(side.begin(*data))
        if command == "message-1":
            return f"wants {in_hex(side.receive_1(*data))}"
        if command == "answer-1":
            return in_hex(side.answer_1(*data))
        if command == "message-2":
            return f"wants {in_hex(side.receive_2(*data))}"
        if command == "answer-2":
            return in_hex(side.answer_2(*data))
        if command == "message-3":
            return f"names {in_hex(side.receive_3(*data))}"
        if command == "accept-3":
            side.accept_3(*data)
            return "ok"
        if command == "answer-3":
            return in_hex(side.answer_3())
        if command == "message-4":
            side.receive_4(*data)
            return "ok"
        raise ValueError(command)


NODES = Nodes()
RANDOM = Chance()
private_key = RANDOM.private_key


# One line of the file each

BY_CHANCE = "nobody can say this by hand, because the content is garbled"


def do(line, stated=None):
    """What is stated is the result, or the name of a refusal. Bytes need not be stated."""
    result = NODES.answer(line)
    if stated == BY_CHANCE:
        stated = result
    elif stated and not is_result(stated):
        stated = f"refused {stated}"
    return FILE.case(line, result, stated)


def is_result(stated):
    is_bytes = all(letter in "0123456789abcdef" for letter in stated)
    return is_bytes or stated == "ok" or stated.startswith(("wants ", "names "))


def story(title):
    FILE.blank()
    FILE.story(title)
    NODES.clear()


def begins(node, own_id, key, stated=None):
    return do(f"begin {node} {in_hex(own_id)} {in_hex(key)}", stated)


def receives(node, number, message, stated):
    """The node receives the message with this number. An accepted one names an ID or a key."""
    return do(f"message-{number} {node} {message}", stated)


def answers_1(node, own_id, key, stated=None):
    return do(f"answer-1 {node} {in_hex(own_id)} {in_hex(key)}", stated)


def answers_2(node, name, key, credential_i, credential_r, stated=None):
    words = " ".join(map(in_hex, (name, key, credential_i, credential_r)))
    return do(f"answer-2 {node} {words}", stated)


def tries_key(node, name, key, credential_i, credential_r, stated="ok"):
    """The node finds out whether message 3 was made with this shared key."""
    words = " ".join(map(in_hex, (name, key, credential_i, credential_r)))
    do(f"accept-3 {node} {words}", stated)


def answers_3(node):
    return do(f"answer-3 {node}")


def exports(node, label, size, context=b"", stated=None):
    do(f"export {node} {label} {in_hex(context)} {size}", stated)


# What the two share in Nona's own stories


def credential(name):
    return cbor.write({2: name, 8: {1: {1: 4, 2: bytes.fromhex("2f81")}}})


KEY, NAME = bytes(range(0x60, 0x80)), bytes.fromhex("2f81")
NODE, HEAD = credential("kitchen"), credential("head-1")
SHARED = NAME, KEY, NODE, HEAD
NODE_ID, HEAD_ID = b"\x9c", bytes.fromhex("d1e7")


def handshake(node_id=NODE_ID, head_id=HEAD_ID, name=NAME, up_to=4):
    """A handshake up to this message. Returns the messages."""
    shared = name, KEY, NODE, HEAD
    message_1 = begins("n", node_id, private_key())
    receives("h", 1, message_1, f"wants {in_hex(node_id)}")
    if up_to == 1:
        return (message_1,)
    message_2 = answers_1("h", head_id, private_key())
    if up_to == 2:
        return message_1, message_2
    receives("n", 2, message_2, f"wants {in_hex(head_id)}")
    message_3 = answers_2("n", *shared)
    if up_to == 3:
        return message_1, message_2, message_3
    receives("h", 3, message_3, f"names {in_hex(name)}")
    tries_key("h", *shared)
    message_4 = answers_3("h")
    receives("n", 4, message_4, "ok")
    return message_1, message_2, message_3, message_4


def strangers_2(message_1, plaintext):
    """Message 2 as anybody can make it who has seen message 1."""
    stranger = edhoc.Responder()
    stranger.receive_1(bytes.fromhex(message_1))
    return stranger.message_2(private_key(), plaintext).hex()


def strangers_3(plaintext):
    """Message 3 as anybody can make it who has answered message 1 in the place of the Head."""
    return cbor.write(edhoc.xor(plaintext, NODES.sides["h"].stream_3(len(plaintext)))).hex()


def string(data):
    """The encoding of a byte string."""
    return cbor.write(data).hex()


def padding(size):
    """External authorization data with label 0, which nobody has to understand."""
    return (cbor.write(0) + cbor.write(bytes(size))).hex()


# The stories


def of_the_draft():
    story("the draft, Appendix B: a whole handshake, and the next shared key with its name")
    x = from_hex("09972dfef1eaab926ec96e8005fed29f70ffbf4e361c3a061a7acdb5170c10e5")
    y = from_hex("1e1c8f2df1aa7110b39f33ba5ea8dccf31411eb33d4f9a094cf65192d335a7a3")
    key = from_hex("50930ff462a77a3540cf546325dea214")
    key_in_cose = {1: {1: 4, 2: b"\x10", -1: key}}
    credentials = [cbor.write({2: name, 8: key_in_cose}) for name in ("initiator", "responder")]
    message_1 = "040258207ec68102940602aab548539bf42a35992d957249eb7f1888406d178a04c912db0a"
    message_2 = "5821ed156a6243e0afec9efbaabce8429d5ad5e4e1c432f76a6ede8f79247bb97d83e9"
    begins("i", b"\x0a", x, message_1)
    receives("r", 1, message_1, "wants 0a")
    answers_1("r", b"\x05", y, message_2)
    receives("i", 2, message_2, "wants 05")
    message_3 = answers_2("i", b"\x10", key, *credentials, "4a13adae6352d3ac5b8593")
    receives("r", 3, message_3, "names 10")
    tries_key("r", b"\x10", key, *credentials)
    message_4 = answers_3("r")
    assert message_4 == "488add93db404859f9"
    receives("i", 4, message_4, "ok")
    for node in "ir":
        next_key = "e87f51f53e3dd57195fe5ce5f3ed038abcc5ca6bf00f3a1c4a9bfc614ae87a0a"
        exports(node, 2, 32, stated=next_key)
        exports(node, 3, 2, stated="f38c")
    FILE.section("The Master Secret and the Master Salt for OSCORE. The draft does not state them.")
    for node in "ir":
        exports(node, 0, 16)
        exports(node, 1, 8)


def of_rfc_9529():
    story("RFC 9529, sections 3.1 and 4: messages that another method sends, or nobody should")
    g_x = "5820741a13d7ba048fbb615e94386aa3b61bea5b3d8f65f32620b749bee8d278efa9"

    def receives_1(message, stated):
        receives("r", 1, message.replace(" ", ""), stated)

    receives_1("03 06 5820 3171b1f1c0b8b0b6d1a7c6d3a7a7a7a7", "malformed")
    receives_1(f"03 02 {g_x} 0e", "method")
    receives_1(f"03 82061802 {g_x} 0e", "malformed")
    receives_1(f"03 820602 {g_x} 0e", "method")
    FILE.section("""
A message as an array, and its parts in an array or a string that they do not need
""")
    receives_1(f"84 03 02 {g_x} 0e", "malformed")
    receives_1(f"03 02 {g_x} 410e", "malformed")
    receives_1(f"03 8102 {g_x} 0e", "malformed")
    text = cbor.write(" air speed of a unladen swallow ").hex()
    receives_1(f"03 02 {text} 0e", "malformed")
    FILE.section("Numbers and arrays that are not in their shortest form")
    receives_1(f"190003 02 {g_x} 0e", "malformed")
    receives_1(f"03 9f0602ff {g_x} 0e", "malformed")
    FILE.section("""
The same with method 4 where the method would decide first: a key of the wrong size for the
suite, one above the prime, one without a point, one with its zero left out
""")
    receives_1(f"04 82021818 {g_x} 0e", "suite")
    above = "5820ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"
    no_point = "5820a04e73601df544a70ba7ea1e57030f7d4b4eb7f673924e58d54ca77a5e7d4d4a"
    one_byte_less = "d9697725d23a688b12d1c7e0108a08c9f71a85a09c20814976ab21122248fc"
    receives_1(f"04 02 {above} 0e", "bad-key")
    receives_1(f"04 02 {no_point} 0e", "bad-key")
    receives_1(f"04 02 581f{one_byte_less} 0e", "bad-key")
    receives_1(f"04 02 582000{one_byte_less} 0e", "wants 0e")
    receives_1(f"04 820602 {g_x} 0e", "wants 0e")


def as_nona_does_it():
    story("as Nona does it: a key of 32 bytes, names of two bytes, IDs of one and of two")
    messages = handshake()
    for node in "nh":
        for label, size in ((0, 16), (1, 8), (2, 32), (3, 2)):
            exports(node, label, size)
    assert [len(message) // 2 for message in messages] == [38, 37, 13, 9]
    FILE.section("Other labels, contexts and sizes. None of them gives away another.")
    exports("n", 0, 32)
    exports("n", 32768, 16, b"\x00")
    exports("n", 65535, 1, b"\xab" * 32)
    exports("n", 23, 255)
    exports("n", 24, 256)

    story("IDs that are small integers in the messages, and their neighbours that are not")
    for node_id, head_id in (
        ("00", "17"), ("17", "20"), ("20", "37"), ("37", "18"), ("18", "1f"), ("1f", "38"),
        ("38", "ff"), ("40", "00"), ("", "0000"), ("0000", ""),
        ("00000000000000", "ffffffffffffff"),
    ):  # fmt: skip
        message_1, *_ = handshake(bytes.fromhex(node_id), bytes.fromhex(head_id), up_to=3)
        is_integer = node_id in ("00", "17", "20", "37")
        size = "" if is_integer else f"{0x40 + len(node_id) // 2:02x}"
        assert message_1[72:] == size + node_id  # behind the method, the suite and the public key

    story("names of keys in all sizes")
    for name in ("00", "17", "18", "20", "37", "38", "", "0102030405060708", "aa" * 24, "55" * 115):
        handshake(name=bytes.fromhex(name))
    _, message_2 = handshake(up_to=2)
    receives("n", 2, message_2, "wants d1e7")
    for size in (116, 300):
        answers_2("n", b"\x55" * size, KEY, NODE, HEAD, "bad-parameter")
    answers_2("n", *SHARED)


def ids_that_nobody_can_have():
    story("IDs that nobody can have")
    longest = bytes(range(1, 8))
    begins("n", bytes(range(1, 9)), private_key(), "bad-parameter")
    g_x = p256.public_key(private_key()).hex()
    receives("h", 1, f"04025820{g_x}480102030405060708", "bad-id")
    receives("h", 1, f"04025820{g_x}4701020304050607", "wants 01020304050607")
    answers_1("h", longest, private_key(), "bad-parameter")
    answers_1("h", bytes(range(1, 9)), private_key(), "bad-parameter")
    answers_1("h", bytes(range(1, 7)), private_key())
    FILE.section("The other node claims the ID of this one, and then takes another")
    message_1 = begins("n", b"\x07", private_key())
    receives("h", 1, message_1, "wants 07")
    answers_1("h", b"\x07", private_key(), "bad-parameter")
    for other_id, stated in (
        (b"\x07", "bad-id"),
        (bytes(8), "bad-id"),
        (bytes(7), "wants 00000000000000"),
    ):
        receives("n", 2, strangers_2(message_1, edhoc.write_short(other_id)), stated)

    story("random bytes that make no key: nothing has happened, and others will do")
    order = p256.ORDER.to_bytes(p256.SIZE, "big")
    for no_key in (bytes(32), order, b"\xff" * 32, b"\x01\x02"):
        begins("n", NODE_ID, no_key, "failed")
    message_1 = begins("n", NODE_ID, private_key())
    receives("h", 1, message_1, "wants 9c")
    for no_key in (bytes(32), b"\x01" * 31):
        answers_1("h", HEAD_ID, no_key, "failed")
    answers_1("h", HEAD_ID, private_key())
    return g_x


def forms_of_message_1(g_x):
    """The public key is the one from the story before."""
    key = f"5820{g_x}"

    def receives_1(message, stated):
        receives("h", 1, message.replace(" ", "") or "-", stated)

    story("message 1 in all the forms that it must not have")
    for message, stated in (
        ("", "malformed"), ("04", "malformed"), ("04 02", "malformed"),
        (f"04 02 {key}", "malformed"), (f"04 02 {key[:-2]}", "malformed"),
        (f"04 02 {key} 18", "malformed"), (f"04 02 {key} 1818", "malformed"),
        (f"04 02 {key} 3818", "malformed"), (f"04 02 {key} 4100", "malformed"),
        (f"04 02 {key} 4137", "malformed"), (f"04 02 {key} 4138", "wants 38"),
        (f"04 02 {key} 37", "wants 37"), (f"04 02 {key} 6161", "malformed"),
        (f"04 02 {key} f5", "malformed"), (f"04 02 {key} 8107", "malformed"),
        (f"f5 02 {key} 07", "malformed"), (f"4104 02 {key} 07", "malformed"),
        (f"04 f6 {key} 07", "malformed"), (f"04 4102 {key} 07", "malformed"),
        (f"04 a102 {key} 07", "malformed"), (f"04 80 {key} 07", "malformed"),
        (f"04 8202f5 {key} 07", "malformed"), (f"04 82028102 {key} 07", "malformed"),
        (f"04 02 a0 {key} 07", "malformed"), (f"f5 04 02 {key} 07", "malformed"),
    ):  # fmt: skip
        receives_1(message, stated)
    for method in (
        "00", "01", "02", "03", "05", "17", "20", "23", "1903e8", "3b7fffffffffffffff",
    ):  # fmt: skip
        receives_1(f"{method} 02 {key} 07", "method")
    FILE.section(
        "A list of suites names those that the other node would have preferred, and the chosen one "
        "last"
    )
    for suites in ("00", "03", "21", "820202", "820203", "83020302", "83020202"):
        receives_1(f"04 {suites} {key} 07", "suite")
    for suites in ("820302", "8437361a7fffffff02", "83000602", "8f" + "06" * 14 + "02"):
        receives_1(f"04 {suites} {key} 07", "wants 07")
    FILE.section("Keys that are none, and one that is too long")
    prime = p256.PRIME.to_bytes(p256.SIZE, "big")
    prime_and_5 = (p256.PRIME + 5).to_bytes(p256.SIZE, "big")
    one = (1).to_bytes(p256.SIZE, "big")
    for no_key in (bytes(31), bytes(33), b"", b"\xff" * 32, prime, prime_and_5, one):
        receives_1(f"04 02 {string(no_key)} 07", "bad-key")
    receives_1(f"04 02 {string(bytes(32))} 07", "wants 07")
    FILE.section("Several things are wrong. The first check decides.")
    no_key, no_id, critical = "5820" + "ff" * 32, "480102030405060708", "20"
    receives_1(f"03 03 {no_key} {no_id}", "method")
    receives_1(f"04 03 {no_key} {no_id}", "suite")
    receives_1(f"04 02 {no_key} {no_id} {critical}", "bad-key")
    receives_1(f"04 02 {key} {no_id} {critical}", "bad-id")

    story("external authorization data in message 1: skipped, critical, or in the wrong form")
    front = f"04 02 {key} 07"
    for data in ("00", "0040", "0041ff00", "1819", "0142abcd024101", "19ffff"):
        receives_1(f"{front} {data}", "wants 07")
    for data, stated in (
        ("20", "critical"),
        ("2040", "critical"),
        ("0020", "critical"),
        ("004120", "wants 07"),
        ("00403940004101", "critical"),
    ):
        receives_1(f"{front} {data}", stated)
    for data in ("40", "004040", "006161", "00f5", "a0", "0080"):
        receives_1(f"{front} {data}", "malformed")
    FILE.section("A message of 160 bytes, and one of 161")
    longest = f"{front} {padding(160 - 37 - 3)}"
    receives_1(longest, "wants 07")
    receives_1(f"{front} {padding(161 - 37 - 3)}", "too-long")
    receives_1("00" * 161, "too-long")
    receives_1(longest, "wants 07")
    answers_1("h", HEAD_ID, private_key())


def forms_of_message_2():
    def receives_2(message, stated):
        """If n accepts the message, it begins once more in the same way, for the next one."""
        result = receives("n", 2, message, stated)
        if result.startswith("wants "):
            begins("n", NODE_ID, NODES.sides["n"].private_key)

    story("message 2 in all the forms that it must not have. The right one still gets through.")
    message_1, good = handshake(up_to=2)
    both = bytes.fromhex(good)[2:]
    public_key, ciphertext = both[:32], both[32:]
    for message in (
        "-", "00", "40", good + "00", good + good, "81" + good, string(public_key),
        string(public_key[:-1]), good[:-2], "78" + good[2:],
    ):  # fmt: skip
        receives_2(message, "malformed")
    receives_2(string(b"\xff" * 32 + ciphertext), "bad-key")
    receives_2(string(bytes(31) + b"\x01" + ciphertext), "bad-key")
    receives_2(string(bytes(158)), "bad-content")
    receives_2(string(bytes(159)), "too-long")
    for content in ("4105", "6161", "f5", "1818", "0540", "05f6", "056161", "ff", "8105", "058100"):
        receives_2(strangers_2(message_1, bytes.fromhex(content)), "bad-content")
    for content, stated in (
        ("0520", "critical"),
        ("050020", "critical"),
        ("0502423132", "wants 05"),
        ("0500", "wants 05"),
        ("419c", "bad-id"),
        ("419c20", "bad-id"),
    ):
        receives_2(strangers_2(message_1, bytes.fromhex(content)), stated)
    FILE.section("130 bytes with what the ID and the padding need, which is the most, and one more")
    for size, stated in ((126, "wants 05"), (127, "too-long")):
        content = bytes.fromhex("05" + padding(size - 4))
        receives_2(strangers_2(message_1, content), stated)
    receives("n", 2, good, "wants d1e7")

    story("one bit changed in message 2: another key, another secret or another ID")
    _, message_2 = handshake(up_to=2)
    for place, bits in ((2, 0x01), (17, 0x80), (33, 0x01), (34, 0x01), (36, 0x40)):
        receives_2(flipped(bytes.fromhex(message_2), place, bits).hex(), BY_CHANCE)
    receives("n", 2, message_2, "wants d1e7")


def longest_credential(size):
    return cbor.write(bytes(size - 2))


def forms_of_message_3():
    story("message 3 in all the forms that it must not have. The right one still gets through.")
    _, _, good = handshake(up_to=3)
    for message in ("-", "0d", good + "00", good[:-2], "6c" + good[2:]):
        receives("h", 3, message, "malformed")
    receives("h", 3, "40", "bad-content")
    receives("h", 3, string(bytes(126)), "bad-content")
    receives("h", 3, string(bytes(127)), "too-long")
    tag = string(b"\x11" * 8)
    for content in (
        "422f81", tag, f"422f81{tag}00", f"422f81{tag}{tag}", f"a104422f81{tag}", f"4110{tag}",
        f"1818{tag}", f"f5{tag}", f"6161{tag}", "422f8100", "422f8160", f"8210{tag}",
    ):  # fmt: skip
        receives("h", 3, strangers_3(bytes.fromhex(content)), "bad-content")
    for content, name in ((f"10{tag}", "10"), (f"40{tag}", "-"), ("422f8140", "2f81")):
        receives("h", 3, strangers_3(bytes.fromhex(content)), f"names {name}")
    FILE.section("The ciphertext in the last one is shorter than its tag")
    tries_key("h", *SHARED, "not-authentic")
    receives("h", 3, strangers_3(bytes.fromhex(f"422f81{tag}")), "names 2f81")
    tries_key("h", *SHARED, "not-authentic")
    receives("h", 3, good, "names 2f81")
    FILE.section("Another key, another node, the two nodes exchanged, or a key of another name")
    another = credential("kitchen-2")
    tries_key("h", NAME, flipped(KEY, 31), NODE, HEAD, "not-authentic")
    tries_key("h", NAME, KEY + b"\x00", NODE, HEAD, "not-authentic")
    tries_key("h", NAME, KEY, another, HEAD, "not-authentic")
    tries_key("h", NAME, KEY, NODE, another, "not-authentic")
    tries_key("h", NAME, KEY, HEAD, NODE, "not-authentic")
    tries_key("h", b"\x2f\x80", KEY, NODE, HEAD, "unknown-key")
    FILE.section(
        "Two equal credentials, one that is too long or not in the strict form, and a key that is "
        "too short"
    )
    tries_key("h", NAME, KEY, NODE, NODE, "bad-parameter")
    tries_key("h", NAME, KEY, NODE, longest_credential(129), "bad-parameter")
    tries_key("h", NAME, KEY, longest_credential(129), HEAD, "bad-parameter")
    tries_key("h", NAME, KEY, longest_credential(128), HEAD, "not-authentic")
    for no_credential in (b"", b"\x18\x00", b"\x01\x02", b"\xff"):
        tries_key("h", NAME, KEY, no_credential, HEAD, "bad-parameter")
    tries_key("h", NAME, b"\x60" * 15, NODE, HEAD, "bad-parameter")
    tries_key("h", NAME, b"\x60" * 16, NODE, HEAD, "not-authentic")
    tries_key("h", *SHARED)
    receives("n", 4, answers_3("h"), "ok")

    story("the longest credentials and the shortest key")
    key, node, head = b"\x77" * 16, longest_credential(128), cbor.write(b"\x01" * 126)
    message_1 = begins("n", NODE_ID, private_key())
    receives("h", 1, message_1, "wants 9c")
    receives("n", 2, answers_1("h", HEAD_ID, private_key()), "wants d1e7")
    answers_2("n", NAME, b"\x77" * 15, node, head, "bad-parameter")
    answers_2("n", NAME, key, node, node, "bad-parameter")
    answers_2("n", NAME, key, node, longest_credential(129), "bad-parameter")
    receives("h", 3, answers_2("n", NAME, key, node, head), "names 2f81")
    tries_key("h", NAME, key, node, head)
    receives("n", 4, answers_3("h"), "ok")
    exports("n", 2, 32)
    exports("h", 2, 32)

    story("one bit changed in message 3")
    _, _, message_3 = handshake(up_to=3)
    for place in (1, 2, 3, 4, 5, 12):
        changed = flipped(bytes.fromhex(message_3), place).hex()
        if receives("h", 3, changed, BY_CHANCE) == "names 2f81":
            tries_key("h", *SHARED, "not-authentic")
    receives("h", 3, message_3, "names 2f81")
    tries_key("h", *SHARED)


def data_in_messages():
    FILE.section(
        "What the other node says in messages 3 and 4 is protected, and it can say more than Nona "
        "does"
    )
    for data, stated in (
        ("00", "ok"), ("0041ff184040", "ok"), ("20", "critical"), ("0020", "critical"),
        ("40", "bad-content"), ("004040", "bad-content"), ("006161", "bad-content"),
        ("18", "bad-content"),
    ):  # fmt: skip
        story(f"message 3 with {data} in it")
        _, message_2 = handshake(up_to=2)
        receives("n", 2, message_2, "wants d1e7")
        without = answers_2("n", *SHARED)
        # Another implementation in the place of n.
        with_data = copy.copy(NODES.sides["n"]).answer_2(*SHARED, bytes.fromhex(data)).hex()
        receives("h", 3, with_data, "names 2f81")
        tries_key("h", *SHARED, stated)
        if stated != "ok":
            receives("h", 3, without, "names 2f81")
            tries_key("h", *SHARED)
        # The node n does not know of the data, so the two have not said the same.
        receives("n", 4, answers_3("h"), "not-authentic" if stated == "ok" else "ok")

    for data, stated in (
        ("00", "ok"), ("0041ff184040", "ok"), (padding(115), "ok"), (padding(116), "too-long"),
        ("20", "critical"), ("0020", "critical"), ("40", "bad-content"), ("6161", "bad-content"),
        ("18", "bad-content"),
    ):  # fmt: skip
        story(f"message 4 with {data[:16]}{' and more' if len(data) > 16 else ''} in it")
        _, _, message_3 = handshake(up_to=3)
        receives("h", 3, message_3, "names 2f81")
        tries_key("h", *SHARED)
        with_data = copy.copy(NODES.sides["h"]).answer_3(bytes.fromhex(data)).hex()
        receives("n", 4, with_data, stated)
        if stated != "ok":
            receives("n", 4, answers_3("h"), "ok")

    story("message 2 with data in it, up to the end")
    handshake(up_to=1)
    head = copy.copy(NODES.sides["h"])  # another implementation
    data = bytes.fromhex("0041ff02")
    receives("n", 2, head.answer_1(HEAD_ID, private_key(), data).hex(), "wants d1e7")
    message_3 = answers_2("n", *SHARED)
    head.receive_3(bytes.fromhex(message_3))
    head.accept_3(*SHARED)
    receives("n", 4, head.answer_3().hex(), "ok")
    exports("n", 2, 32)


def message_4_and_the_rest():
    story("message 4 in all the forms that it must not have. The right one still gets through.")
    _, _, message_3 = handshake(up_to=3)
    receives("h", 3, message_3, "names 2f81")
    tries_key("h", *SHARED)
    good = answers_3("h")
    changed = [flipped(bytes.fromhex(good), *place).hex() for place in ((1, 0x01), (8, 0x80))]
    for message, stated in (
        ("-", "malformed"), ("40", "not-authentic"), ("4711223344556677", "not-authentic"),
        (good + "00", "malformed"), (good[:-2], "malformed"), ("f5", "malformed"),
        ("68" + "61" * 8, "malformed"), (string(bytes(126)), "not-authentic"),
        (string(bytes(127)), "too-long"), (changed[0], "not-authentic"),
        (changed[1], "not-authentic"), (message_3, "not-authentic"),
    ):  # fmt: skip
        receives("n", 4, message, stated)
    receives("n", 4, good, "ok")

    story("messages of another handshake between the same two nodes")
    _, old_2, old_3 = handshake(up_to=3)
    receives("h", 3, old_3, "names 2f81")
    tries_key("h", *SHARED)
    old_4 = answers_3("h")
    _, message_2 = handshake(up_to=2)
    if receives("n", 2, old_2, BY_CHANCE).startswith("wants "):
        begins("n", NODE_ID, NODES.sides["n"].private_key)
    receives("n", 2, message_2, "wants d1e7")
    message_3 = answers_2("n", *SHARED)
    receives("h", 3, old_3, BY_CHANCE)
    receives("n", 4, old_4, "not-authentic")
    receives("h", 3, message_3, "names 2f81")
    tries_key("h", *SHARED)
    receives("n", 4, answers_3("h"), "ok")

    story("two keys with the same name: the first one does not fit, the second one does")
    _, _, message_3 = handshake(up_to=3)
    receives("h", 3, message_3, "names 2f81")
    tries_key("h", NAME, b"\xaa" * 32, credential("cellar"), HEAD, "not-authentic")
    tries_key("h", *SHARED)
    receives("n", 4, answers_3("h"), "ok")

    story(
        "the longest name together with the longest credentials: this is all that can be "
        "authenticated"
    )
    shared = b"\x55" * 115, KEY, longest_credential(128), cbor.write(b"\x01" * 126)
    message_1 = begins("n", NODE_ID, private_key())
    receives("h", 1, message_1, "wants 9c")
    receives("n", 2, answers_1("h", HEAD_ID, private_key()), "wants d1e7")
    receives("h", 3, answers_2("n", *shared), f"names {in_hex(shared[0])}")
    tries_key("h", *shared)
    receives("n", 4, answers_3("h"), "ok")
    exports("n", 0, 16)
    exports("h", 0, 16)


def make():
    FILE.clear()
    RANDOM.seed("nona edhoc")
    of_the_draft()
    of_rfc_9529()
    as_nona_does_it()
    g_x = ids_that_nobody_can_have()
    forms_of_message_1(g_x)
    forms_of_message_2()
    forms_of_message_3()
    data_in_messages()
    message_4_and_the_rest()
    FILE.section("The number of cases above.")
    return FILE.text()
