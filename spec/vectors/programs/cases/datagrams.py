# SPDX-License-Identifier: MIT OR Apache-2.0
"""Makes 02-datagrams.txt: messages of CoAP with their header, chapter 2, section 2.1."""

from cases.coap import shown
from cases.vector_file import VectorFile, in_hex
from model import coap
from model.refusals import Unreadable

FILE = VectorFile("""
Test vectors for CoAP datagrams: chapter 2 of the specification, sections 2.1
and 1.9. README.md in this folder explains the notation. One case per line:

  datagram BYTES = is TYPE ID TOKEN CODE OPTIONS PAYLOAD     what it holds
  datagram BYTES = unreadable NAME                           it is not a message, for this reason

TYPE is con, non, ack or rst. ID is the message ID in hexadecimal. A writer must
reproduce every readable datagram from what it holds. The last line gives the
number of cases.
""")
TYPES = ("con", "non", "ack", "rst")
CON, NON, ACK, RST = range(4)


def described(data):
    """What the datagram holds, in the notation of README.md."""
    datagram = coap.read_datagram(data)
    assert coap.write_datagram(datagram) == data
    kind, number, token, message = datagram
    return f"{TYPES[kind]} {number:04x} {in_hex(token)} {shown(message)}"


def reads(data, stated):
    encoded = bytes.fromhex(data)
    try:
        result = f"is {described(encoded)}"
    except Unreadable as reason:
        result = f"unreadable {reason}"
    FILE.case(f"datagram {in_hex(encoded)}", result, stated)


def is_none(reason, *datagrams):
    for data in datagrams:
        reads(data, f"unreadable {reason}")


def in_ascii(text):
    return text.encode("ascii").hex()


def of_rfc_7252():
    FILE.comment("The messages of RFC 7252, Appendix A, Figures 16 to 23.")
    path, value = in_ascii("temperature"), in_ascii("22.3 C")
    reads(f"40017d34 bb{path}", f"is con 7d34 - 0.01 11:{path}")
    reads(f"60457d34 ff{value}", f"is ack 7d34 - 2.05 payload {value}")
    reads(f"41017d35 20 bb{path}", f"is con 7d35 20 0.01 11:{path}")
    reads(f"61457d35 20 ff{value}", f"is ack 7d35 20 2.05 payload {value}")
    reads(f"41017d36 31 bb{path}", f"is con 7d36 31 0.01 11:{path}")
    reads(f"61457d37 42 ff{value}", f"is ack 7d37 42 2.05 payload {value}")
    reads("60007d38", "is ack 7d38 - 0.00")
    reads(f"4145ad7b 53 ff{value}", f"is con ad7b 53 2.05 payload {value}")
    reads("6000ad7b", "is ack ad7b - 0.00")
    reads("7000ad7c", "is rst ad7c - 0.00")
    reads(f"51017d40 75 bb{path}", f"is non 7d40 75 0.01 11:{path}")
    reads(f"5145ad7d 75 ff{value}", f"is non ad7d 75 2.05 payload {value}")
    reads("5184952a 86", "is non 952a 86 4.04")


def of_rfc_7641_and_8613():
    FILE.section(
        "The messages of RFC 7641, Appendix A.1, Figures 3 to 6: Observe is option 6, Max-Age 14, "
        "ETag 4."
    )
    path, etag = in_ascii("temperature"), in_ascii("xyzzy")
    for data, stated, value in (
        (f"41011633 4a 60 5b{path}", f"con 1633 4a 0.01 6:- 11:{path}", None),
        ("61451633 4a 6109 810f", "ack 1633 4a 2.05 6:09 14:0f", "18.5 Cel"),
        ("51457b50 4a 6110 810f", "non 7b50 4a 2.05 6:10 14:0f", "19.2 Cel"),
        (f"61451634 b2 45{etag} 212c 810f", f"ack 1634 b2 2.05 4:{etag} 6:2c 14:0f", "19.7 Cel"),
        (f"41011635 f9 45{etag} 20 5b{path}", f"con 1635 f9 0.01 4:{etag} 6:- 11:{path}", None),
        (f"5143aa0c f9 45{etag} 2151 810f", f"non aa0c f9 2.03 4:{etag} 6:51 14:0f", None),
        ("4145aa0f f9 615b 810f", "con aa0f f9 2.05 6:5b 14:0f", "19.3 Cel"),
        ("7000aa0f", "rst aa0f - 0.00", None),
    ):
        if value:
            data += f"ff{in_ascii(value)}"
            stated += f" payload {in_ascii(value)}"
        reads(data, f"is {stated}")

    FILE.section("A message from RFC 8613, Appendix C.4, whole.")
    reads(
        "44025d1f 00003974 396c6f63616c686f7374 620914 ff 612f1092f1776f1c1668b3825e",
        "is con 5d1f 00003974 0.02 3:6c6f63616c686f7374 9:0914 payload 612f1092f1776f1c1668b3825e",
    )


def tokens_and_versions():
    FILE.section("The token has 0 to 8 bytes.")
    reads("40010000", "is con 0000 - 0.01")
    reads("48010001 0001020304050607", "is con 0001 0001020304050607 0.01")
    reads("44010001 ffffffff", "is con 0001 ffffffff 0.01")
    reads("41010001 ff ffff", "is con 0001 ff 0.01 payload ff")
    is_none("token-size", *(f"4{size:x}010001" + "00" * 15 for size in (9, 13, 15)))
    FILE.section("The version is 1.")
    is_none("version", "00010001", "80010001", "c0010001")


def types_and_codes():
    FILE.section("The type and the code have to go together.")

    def every_type(code, allowed):
        for kind, name in enumerate(TYPES):
            stated = f"is {name} 1234 - {code >> 5}.{code & 31:02}"
            fits = kind in allowed
            reads(f"{0x40 | kind << 4:02x}{code:02x}1234", stated if fits else "unreadable type")

    for request in (0x01, 0x1F):
        every_type(request, (CON, NON))
    for answer in (0x41, 0x5F, 0x80, 0x9F, 0xA0, 0xBF):
        every_type(answer, (CON, NON, ACK))
    every_type(0x00, (CON, ACK, RST))
    FILE.comment("The classes 1, 3, 6 and 7 are not in use.")
    for code in (0x20, 0x3F, 0x60, 0x7F, 0xC0, 0xDF, 0xE0, 0xE1, 0xFF):
        every_type(code, ())


def broken_datagrams():
    FILE.section("An empty message is four bytes long.")
    is_none("not-empty", "4000123400", "60001234ff", "7000123410", "4100123400")
    is_none("not-empty", "6800123400010203040506 07")
    FILE.section("Datagrams that end too early.")
    is_none("truncated", "", "40", "4001", "400112", "41010001", "4801000100010203040506", "4801")
    is_none("truncated", "4101 0001", "40010001 b4 74656d", "4001 0001 d0")
    FILE.section("Options and payload are read as in 02-coap.txt.")
    is_none("reserved", "40010001 f0")
    is_none("number", "40010001 e0ffff")
    is_none("empty-payload", "40010001 ff")
    reads("41010001 ff", "is con 0001 ff 0.01")
    is_none("empty-payload", "41010001 ffff", "60450001 ff")

    FILE.section("More than one thing is wrong: the first one in the table decides.")
    is_none("truncated", "00", "8f")
    is_none("version", "8f010001")
    is_none("token-size", "49e10001")
    is_none("truncated", "41e10001", "51000001")
    is_none("type", "5100000100", "50000001 00", "70010001 f0", "61010001 00 ff")
    is_none("not-empty", "40000001 f0")
    FILE.comment("Three bytes are no header, whatever the version is.")
    is_none("truncated", "000100", "8f0100", "c00100")

    FILE.section("A datagram has at most 1,152 bytes.")
    longest = "40450001ff" + "07" * 1147
    reads(longest, f"is con 0001 - 2.05 payload {'07' * 1147}")
    is_none("too-long", longest + "07", "00" + "07" * 1152)


def make():
    FILE.clear()
    FILE.blank()
    of_rfc_7252()
    of_rfc_7641_and_8613()
    tokens_and_versions()
    types_and_codes()
    broken_datagrams()
    FILE.section("The number of cases above.")
    return FILE.text()
