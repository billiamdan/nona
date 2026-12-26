# SPDX-License-Identifier: MIT OR Apache-2.0
"""Makes 00-encoding.txt: the strict form of CBOR, chapter 0, section 1."""

from cases import published
from cases.vector_file import VectorFile, from_hex
from model import cbor
from model.refusals import Refused

FILE = VectorFile("""
Test vectors for the strict form: chapter 0 of the specification, section 1.
README.md in this folder explains the notation. One case per line:

  item BYTES is VALUE            one item with this value
  item BYTES refused NAME        not an item in the strict form, for this reason
  sequence BYTES is VALUES       a sequence of these items
  sequence BYTES refused NAME    not a sequence of items in the strict form

The last line gives the number of cases, so that a reader notices a lost one.
""")


def notation(value):
    """A value in diagnostic notation, always written the same way (README.md)."""
    if value is None or isinstance(value, bool):
        return {None: "null", True: "true", False: "false"}[value]
    if isinstance(value, bytes):
        return f"h'{value.hex()}'"
    if isinstance(value, str):
        return '"' + "".join(map(letter, value)) + '"'
    if isinstance(value, list):
        return "[" + ", ".join(map(notation, value)) + "]"
    if isinstance(value, dict):
        entries = (f"{notation(key)}: {notation(entry)}" for key, entry in value.items())
        return "{" + ", ".join(entries) + "}"
    return str(value)


def letter(character):
    if character in '"\\':
        return "\\" + character
    if 0x20 <= ord(character) <= 0x7E:
        return character
    pairs = character.encode("utf-16-be")
    return "".join(f"\\u{pairs[at : at + 2].hex()}" for at in range(0, len(pairs), 2))


def answer(kind, data):
    """What a reader has to report. A writer has to come back to the same bytes."""
    try:
        values = [cbor.read_item(data)] if kind == "item" else cbor.read_sequence(data)
    except Refused as refusal:
        return f"refused {refusal}"
    assert b"".join(map(cbor.write, values)) == data
    return ("is " + ", ".join(map(notation, values))).rstrip()


def case(kind, data, stated):
    """Adds a case, unless it is there already. Some examples are in more than one document."""
    data = data.replace(" ", "")
    if (kind, data) in KNOWN:
        return
    KNOWN.add((kind, data))
    FILE.case(f"{kind} {data or '-'}", answer(kind, from_hex(data)), stated, joined_by=" ")


KNOWN = set()


def item(data, value):
    case("item", data, f"is {value}")


def refused(name, *messages):
    for data in messages:
        case("item", data, f"refused {name}")


def sequence(data, stated):
    case("sequence", data, stated)


def of_rfc_8949():
    FILE.section("RFC 8949, Appendix A: every example. Those outside the strict form are refused.")
    examples = published.read("rfc8949.txt")
    too_large = {
        "1bffffffffffffffff": "range",
        "3bffffffffffffffff": "range",
        "c249010000000000000000": "not-allowed",
        "c349010000000000000000": "not-allowed",
    }
    for kind, data, *value in examples:
        if kind != "good":
            continue
        value = " ".join(value)
        # The notation of the RFC shows what the strict form does not have: floating-point
        # numbers, tags and simple values, and an indefinite length.
        is_outside = any(sign in value for sign in (".", "(", "_", "NaN", "Infinity", "undefined"))
        if is_outside or data in too_large:
            refused(too_large.get(data, "not-allowed"), data)
        else:
            item(data, value)
    FILE.section("RFC 8949, Appendix F: every example of malformed data.")
    # These end too soon. All others come to a byte that begins no item in the strict form. "a1ff"
    # and "a20000ff" do so, too, but before that there is not enough left for what they announce.
    truncated = """
        18 19 1a 1b 1901 1a0102 1b01020304050607 38 58 78 98 9a01ff00 b8
        41 61 5affffffff00 5bffffffffffffffff010203 7affffffff00 7b7fffffffffffffff010203
        81 818181818181818181 8200 a1 a20102 a100 a2000000 a1ff a20000ff
    """.split()
    for kind, data, *_ in examples:
        if kind == "malformed":
            refused("truncated" if data in truncated else "not-allowed", data)


def of_the_draft():
    FILE.section("""
draft-ietf-cbor-serialization-13, Appendix K: one value in every encoding that CBOR allows.
Only the deterministic one is accepted.
""")
    values = {
        "zero": "0", "three": "3", "minus_twenty_five": "-25", "byte_string": "h'010203'",
        "text_string": '"hi there"', "array": "[1, 2, 3]", "true": "true",
        "map_strings": '{"abc": 1, "def": 2, "ghi": 3}',
    }  # fmt: skip
    longer_integers = ("18", "19", "1a", "1b", "38", "39", "3a", "3b")
    for example, kind, data in published.read("draft-ietf-cbor-serialization-13.txt"):
        if kind == "deterministic" and example in values:
            item(data, values[example])
        elif data == "3bffffffffffffffff":
            refused("range", data)
        elif data.startswith(longer_integers):
            refused("not-shortest", data)
        elif data.startswith("a3"):
            refused("key-order", data)
        else:  # floating-point numbers, tags, and an indefinite length
            refused("not-allowed", data)


def of_other_standards():
    FILE.section("OSCORE: the structures of RFC 8613, Appendix C.")
    item("8540f60a634b657910", "[h'', null, 10, \"Key\", 16]")
    item("854101f60a634b657910", "[h'01', null, 10, \"Key\", 16]")
    item("8540f60a6249560d", "[h'', null, 10, \"IV\", 13]")
    item("854100f60a634b657910", "[h'00', null, 10, \"Key\", 16]")
    for associated in ("8501810a40411440", "8501810a4100411440"):
        asker = "h''" if associated[8:10] == "40" else "h'00'"
        item(associated, f"[1, [10], {asker}, h'14', h'']")
        size = f"{0x40 + len(associated) // 2:02x}"
        item(f"8368456e63727970743040{size}{associated}", f"[\"Encrypt0\", h'', h'{associated}']")

    FILE.section("EDHOC: messages and credentials of draft-ietf-lake-edhoc-psk-11, Appendix B.")
    public_key = "7ec68102940602aab548539bf42a35992d957249eb7f1888406d178a04c912db"
    message_2 = "ed156a6243e0afec9efbaabce8429d5ad5e4e1c432f76a6ede8f79247bb97d83e9"
    sequence(f"0402 5820{public_key} 0a", f"is 4, 2, h'{public_key}', 10")
    sequence(f"5821 {message_2}", f"is h'{message_2}'")
    sequence("4a 13adae6352d3ac5b8593", "is h'13adae6352d3ac5b8593'")
    sequence("48 8add93db404859f9", "is h'8add93db404859f9'")
    sequence("10 48 7f34496f3f69c288", "is 16, h'7f34496f3f69c288'")
    key = "50930ff462a77a3540cf546325dea214"
    for name in ("initiator", "responder"):
        data = f"a2 0269{name.encode().hex()} 08a101a3 0104 024110 2050{key}"
        item(data, f"{{2: \"{name}\", 8: {{1: {{1: 4, 2: h'10', -1: h'{key}'}}}}}}")

    FILE.section(
        "CWT: RFC 8392, Appendix A. The claims are in the strict form. The key is not, because -1 "
        "stands before 1,\nand neither is the signed token, because it begins with a tag."
    )
    claims = (
        "a70175636f61703a2f2f61732e6578616d706c652e636f6d02656572696b77037818636f61703a2f2f6c69"
        "6768742e6578616d706c652e636f6d041a5612aeb0051a5610d9f0061a5610d9f007420b71"
    )
    key = "a42050231f4c4d4d3051fdc2ec0a3851d5b3830104024c53796d6d6574726963313238030a"
    signature = (
        "5427c1ff28d23fbad1f29c4c7c6a555e601d6fa29f9179bc3d7438bacaca5acd08c8d4d4f96131680c429a01"
        "f85951ecee743a52b9b63632c57209120e1c9e30"
    )
    issuer, audience = '1: "coap://as.example.com"', '3: "coap://light.example.com"'
    times = "4: 1444064944, 5: 1443944944, 6: 1443944944"
    item(claims, f"{{{issuer}, 2: \"erikw\", {audience}, {times}, 7: h'0b71'}}")
    refused("key-order", key)
    protected = "43a10126a104524173796d6d657472696345434453413235365850"
    refused("not-allowed", "d284" + protected + claims + "5840" + signature)


def integers():
    FILE.section("Integers: each side of every change of length, and the two ends of the range.")
    for data, value in (
        ("17", 23), ("1818", 24), ("18ff", 2**8 - 1), ("190100", 2**8), ("19ffff", 2**16 - 1),
        ("1a00010000", 2**16), ("1affffffff", 2**32 - 1), ("1b0000000100000000", 2**32),
        ("1b7fffffffffffffff", 2**63 - 1), ("37", -24), ("3818", -25), ("38ff", -(2**8)),
        ("390100", -(2**8) - 1), ("39ffff", -(2**16)), ("3a00010000", -(2**16) - 1),
        ("3affffffff", -(2**32)), ("3b0000000100000000", -(2**32) - 1),
        ("3b7fffffffffffffff", -(2**63)),
    ):  # fmt: skip
        item(data, value)
    refused("range", "1b8000000000000000", "3b8000000000000000")
    refused("not-shortest", "1817", "1900ff", "1a0000ffff", "1b00000000ffffffff")
    refused("not-shortest", "3817", "3900ff", "3a0000ffff", "3b00000000ffffffff")


def lengths():
    FILE.section("Lengths and counts follow the same rule.")

    def some(size):
        return bytes(number % 256 for number in range(size)).hex()

    def text(size):
        return "abcdefghijklmnopqrstuvwxyz"[:size]

    def entries(count):
        return "".join(f"{key:02x}f6" for key in range(count))

    for front, size in (("57", 23), ("5818", 24)):
        item(front + some(size), f"h'{some(size)}'")
    refused("not-shortest", "5817" + some(23), "580100")
    for front, size in (("58ff", 255), ("590100", 256)):
        item(front + some(size), f"h'{some(size)}'")
    refused("not-shortest", "5900ff" + some(255))
    for front, size in (("77", 23), ("7818", 24)):
        item(front + text(size).encode().hex(), f'"{text(size)}"')
    refused("not-shortest", "7817" + text(23).encode().hex())
    for front, count in (("97", 23), ("9818", 24)):
        item(front + "00" * count, "[" + ", ".join(["0"] * count) + "]")
    refused("not-shortest", "9817" + "00" * 23)
    for front, count in (("b7", 23), ("b818", 24)):
        item(front + entries(count), "{" + ", ".join(f"{key}: null" for key in range(count)) + "}")
    refused("not-shortest", "b817" + entries(23), "b800")

    FILE.section("Announcements that the rest of the message cannot hold.")
    refused(
        "truncated", "4201", "6261", "5b7fffffffffffffff", "5bffffffffffffffff",
        "7bffffffffffffffff", "9bffffffffffffffff", "bb7fffffffffffffff", "bb8000000000000000",
        "bbffffffffffffffff", "8200", "a100", "a2000001", "821c", "a11c",
    )  # fmt: skip
    FILE.section(
        "The same with counts that seem to fit when only 32 bits of them are kept, or when they "
        "are doubled."
    )
    refused(
        "truncated", "5b0000000100000000", "7b0000000100000000", "9b0000000100000000",
        "bb0000000100000000", "5b000000010000000161", "7b000000010000000161",
        "9b000000010000000100", "bb00000001000000010000", "bb80000000000000010000",
        "bb800000000000000000000000",
    )  # fmt: skip


def texts_and_maps():
    FILE.section("""
The example of RFC 8949, section 4.2.1, as far as its keys are permitted here, and the same keys
in the older order of section 4.2.3, shorter ones first. Some libraries still use that one.
""")
    item("a5 0a00 186400 2000 617a00 62616100", '{10: 0, 100: 0, -1: 0, "z": 0, "aa": 0}')
    refused("key-order", "a5 0a00 2000 186400 617a00 62616100")

    FILE.section("Text must be valid UTF-8.")
    for data, text in (
        ("6100", r"\u0000"), ("617f", r"\u007f"), ("62c280", r"\u0080"), ("62dfbf", r"\u07ff"),
        ("63e0a080", r"\u0800"), ("63ed9fbf", r"\ud7ff"), ("63ee8080", r"\ue000"),
        ("63efbfbf", r"\uffff"), ("64f0908080", r"\ud800\udc00"),
        ("64f48fbfbf", r"\udbff\udfff"), ("626162", "ab"),
    ):  # fmt: skip
        item(data, f'"{text}"')
    refused(
        "text", "6180", "61bf", "61c3", "61ff", "62c080", "62c1bf", "62c328", "62c3c3", "62e282",
        "63e08080", "63e09fbf", "63eda080", "63edbfbf", "63e28261", "63f09f98", "64f0808080",
        "64f08fbfbf", "64f4908080", "64f5808080", "64f09f9861",
    )  # fmt: skip
    refused("truncated", "62c3")

    FILE.section("Maps: ascending keys, compared as encoded bytes, each at most once.")
    item("a2 0000 181800", "{0: 0, 24: 0}")
    item("a2 181800 2000", "{24: 0, -1: 0}")
    item("a2 0000 2000", "{0: 0, -1: 0}")
    item("a2 2000 616100", '{-1: 0, "a": 0}')
    item("a2 616200 62616100", '{"b": 0, "aa": 0}')
    item("a2 1b7fffffffffffffff00 2000", "{9223372036854775807: 0, -1: 0}")
    item("a2 00a10500 0100", "{0: {5: 0}, 1: 0}")
    item("a2 00a10100 01a10000", "{0: {1: 0}, 1: {0: 0}}")
    refused("key-order", "a2 0100 0000", "a2 0100 0100", "a2 2000 0000", "a2 2000 181800")
    refused("key-order", "a2 2100 2000", "a2 616100 0000", "a2 616100 616100")
    refused("key-order", "a2 62616100 616200", "a2 616200 616100")
    refused("key-order", "a2 3b7fffffffffffffff00 0000", "a1 00 a201000000")
    refused("key-order", "a2 01a10000 0000", "a2 0000 00 1c")
    refused("key-type", "a1 4100 00", "a1 80 00", "a1 a0 00", "a1 f4 00", "a1 f6 00", "a1 81 1c")
    refused("not-allowed", "a1 f90000 00", "a1 c100 00", "a1 f7 00")
    refused("not-shortest", "a1 1817 00")
    refused("text", "a1 61ff 00")
    refused("not-shortest", "a2 0000 1800 00")


def nesting():
    FILE.section(
        "Nesting: 16 levels of arrays and maps, not 17. An empty array counts, a byte string does "
        "not."
    )
    item("81" * 16 + "00", "[" * 16 + "0" + "]" * 16)
    item("81" * 15 + "80", "[" * 16 + "]" * 16)
    item("a100" * 16 + "00", "{0: " * 16 + "0" + "}" * 16)
    item("81a100" * 8 + "4181", "[{0: " * 8 + "h'81'" + "}]" * 8)
    refused("too-deep", "81" * 17 + "00", "81" * 16 + "80", "81" * 16 + "98")
    refused("too-deep", "a100" * 17 + "00", "81a100" * 8 + "80")
    refused("not-allowed", "81" * 16 + "1c")
    refused("key-type", "a100" * 15 + "a18000")


def outside_the_strict_form():
    FILE.section("Not in the strict form.")
    refused(
        "not-allowed", "5f4100ff", "7f6100ff", "9f00ff", "bf0000ff", "ff", "c000", "d81800", "e0",
        "f3", "f7", "f820", "f90000", "fa00000000", "fb0000000000000000", "81f7", "a100f7",
    )  # fmt: skip


def one_item_and_many():
    FILE.section("One item is one item.")
    refused("truncated", "")
    refused("trailing", "0000", "001c", "8000", "f6f6")

    FILE.section("Sequences: any number of items, none included, and each starts again at level 1.")
    sequence("", "is")
    sequence("00", "is 0")
    sequence("01 820203 6161 f6", 'is 1, [2, 3], "a", null')
    deepest = "[" * 16 + "0" + "]" * 16
    sequence(("81" * 16 + "00") * 2, f"is {deepest}, {deepest}")
    sequence("0118", "refused truncated")
    sequence("011c", "refused not-allowed")
    sequence("0100 1817", "refused not-shortest")
    sequence("00" + "81" * 17 + "00", "refused too-deep")
    sequence("a2 0100 0000 00", "refused key-order")


def make():
    FILE.clear()
    KNOWN.clear()
    of_rfc_8949()
    of_the_draft()
    of_other_standards()
    integers()
    lengths()
    texts_and_maps()
    nesting()
    outside_the_strict_form()
    one_item_and_many()
    FILE.section("The number of cases above.")
    return FILE.text()
