# SPDX-License-Identifier: MIT OR Apache-2.0
"""Makes 02-coap.txt: messages of CoAP without their header, chapter 2, sections 1.2 and 1.9."""

from cases.vector_file import VectorFile, from_hex, in_hex
from model import coap
from model.refusals import Unreadable

FILE = VectorFile("""
Test vectors for CoAP messages without their transport header: chapter 2 of
the specification, sections 1.2 and 1.9. README.md in this folder explains the
notation. One case per line:

  message BYTES = is CODE OPTIONS PAYLOAD     what the message holds
  message BYTES = unreadable NAME             it is not a message, for this reason

A writer must reproduce every readable message from what it holds. The last
line gives the number of cases.
""")


def shown(message):
    """What a message holds: its code, each option, and the payload if there is one."""
    words = [f"{message.code >> 5}.{message.code & 31:02}"]
    words += [f"{number}:{in_hex(value)}" for number, value in message.options]
    if message.payload:
        words += ["payload", message.payload.hex()]
    return " ".join(words)


def reads(data, stated):
    encoded = from_hex(data)
    try:
        message = coap.read_message(encoded)
        assert coap.write_message(message) == encoded
        result = f"is {shown(message)}"
    except Unreadable as reason:
        result = f"unreadable {reason}"
    FILE.case(f"message {data}", result, stated)


def is_none(reason, *messages):
    for data in messages:
        reads(data, f"unreadable {reason}")


def some(size):
    """So many bytes, none of which is ff."""
    return bytes(number % 251 for number in range(size)).hex()


def from_the_standards():
    FILE.section("Messages from RFC 7252, Appendix A, and RFC 8613, Appendix C.")
    reads("01bb74656d7065726174757265", "is 0.01 11:74656d7065726174757265")
    reads("45ff32322e332043", "is 2.05 payload 32322e332043")
    reads("01396c6f63616c686f737483747631", "is 0.01 3:6c6f63616c686f7374 11:747631")
    reads("01b3747631", "is 0.01 11:747631")
    reads("45ff48656c6c6f20576f726c6421", "is 2.05 payload 48656c6c6f20576f726c6421")
    reads(
        "02396c6f63616c686f7374620914ff612f1092f1776f1c1668b3825e",
        "is 0.02 3:6c6f63616c686f7374 9:0914 payload 612f1092f1776f1c1668b3825e",
    )


def codes():
    FILE.section("The code is one byte. Whether it makes sense is not a question of reading.")
    for data, code in (
        ("00", "0.00"),
        ("1f", "0.31"),
        ("44", "2.04"),
        ("a5", "5.05"),
        ("ff", "7.31"),
    ):
        reads(data, f"is {code}")
    is_none("truncated", "-")


def option_numbers():
    FILE.section("Option numbers: the difference to the option before, in one, two or three bytes.")
    reads("0110", "is 0.01 1:-")
    reads("01c0", "is 0.01 12:-")
    reads("01d000", "is 0.01 13:-")
    reads("01d0ff", "is 0.01 268:-")
    reads("01e00000", "is 0.01 269:-")
    reads("01e0fef2", "is 0.01 65535:-")
    reads("0100", "is 0.01 0:-")
    reads("01b0000000", "is 0.01 11:- 11:- 11:- 11:-")
    reads("011010d000e00000", "is 0.01 1:- 2:- 15:- 284:-")
    reads("01e0fef200", "is 0.01 65535:- 65535:-")

    FILE.section("Numbers above 65535.")
    is_none("number", "01e0fef3", "01e0ffff", "01e0fef210", "01e0fef2d000", "0110e0fef2")


def option_sizes():
    FILE.section("Lengths, in one, two or three bytes.")
    reads("0111aa", "is 0.01 1:aa")
    reads("011c" + some(12), f"is 0.01 1:{some(12)}")
    reads("011d00" + some(13), f"is 0.01 1:{some(13)}")
    reads("011dff" + some(268), f"is 0.01 1:{some(268)}")
    reads("011e0000" + some(269), f"is 0.01 1:{some(269)}")
    reads("011e0001" + some(270), f"is 0.01 1:{some(270)}")
    reads("01dd0000" + some(13), f"is 0.01 13:{some(13)}")
    reads("01de000000" + some(269), f"is 0.01 13:{some(269)}")
    reads("01ed000000" + some(13), f"is 0.01 269:{some(13)}")


def payloads():
    FILE.section("The payload. Behind the marker every byte is allowed.")
    reads("02ff00", "is 0.02 payload 00")
    reads("02ffff", "is 0.02 payload ff")
    reads("0210ffffff", "is 0.02 1:- payload ffff")
    reads("0211ffff01", "is 0.02 1:ff payload 01")
    is_none("empty-payload", "02ff", "0210ff")


def broken_messages():
    FILE.section("15 is reserved in both halves of the first byte of an option.")
    is_none("reserved", "01f0", "01f1", "01fe", "010f", "011f", "01ef", "01f000", "01101f00")

    FILE.section("Messages that end too early.")
    is_none("truncated", "01d0", "01e0", "01e000", "010d", "010e", "010e00", "0111", "0112aa")
    is_none("truncated", "011d00" + some(12), "011e0000" + some(268), "011effff", "01dd00")
    is_none("truncated", "01ee0000", "01ee000000", "0110d0")

    FILE.section("More than one thing is wrong: the first one from the left decides.")
    is_none("reserved", "01ef", "01fd")
    is_none("number", "01e2ffff", "01edffff")
    reads("0112aaf0", "is 0.01 1:aaf0")
    is_none("truncated", "0113aaf0")
    is_none("reserved", "01f0ff")
    FILE.comment("This number would be too large, but the message ends before all of it is there.")
    is_none("truncated", "01e0fef2d0", "01e0fef2e0", "01e0fef2e0ff")


def make():
    FILE.clear()
    from_the_standards()
    codes()
    option_numbers()
    option_sizes()
    payloads()
    broken_messages()
    FILE.section("The number of cases above.")
    return FILE.text()
