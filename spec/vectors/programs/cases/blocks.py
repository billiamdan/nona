# SPDX-License-Identifier: MIT OR Apache-2.0
"""Makes 02-blocks.txt: large bodies, chapter 2, section 2.8."""

from cases.vector_file import VectorFile, in_hex, or_none
from model import blocks
from model.refusals import Refused

FILE = VectorFile("""
Test vectors for large bodies: chapter 2 of the specification, section 2.8.
README.md in this folder explains the notation.

  block VALUE = is NUMBER MORE SIZE as VALUE what the value of a Block option says,
                                             and how that is written
  cut TOTAL LARGEST ASKED = VALUE BEGIN SIZE the part of a body to be sent
  after SENT CONFIRMED = VALUE               the part that comes next
  body NAME LIMIT = ok                       a node begins to put a body together
  put NAME VALUE MARK SIZE = at BEGIN        and gets a block of it, maybe the last one

Any of them can also end in "refused NAME". The last line gives the number of
cases, which is every line with a "=" except in comments.
""")
BODIES = {}


def answer(line):
    """What comes out of a line of the notation."""
    try:
        return carry_out(*line.split(" "))
    except Refused as refusal:
        return f"refused {refusal}"


def carry_out(command, *words):
    if command == "block":
        block = blocks.read_block(or_none(words[0]))
        more = "more" if block.has_more else "last"
        return f"is {block.number} {more} {block.size} as {in_hex(blocks.write_block(block))}"
    if command == "cut":
        total, largest = map(int, words[:2])
        block, begin, size = blocks.cut(total, largest, block_or_none(words[2]))
        value = "none" if block is None else in_hex(blocks.write_block(block))
        return f"{value} {begin} {size}"
    if command == "after":
        return in_hex(blocks.write_block(blocks.after(*map(block_or_none, words))))
    if command == "body":
        BODIES[words[0]] = blocks.Body(int(words[1]))
        return "ok"
    if command == "put":
        name, value, mark, size = words
        begin, is_last = BODIES[name].put(block_or_none(value), or_none(mark), int(size))
        return f"at {begin} complete" if is_last else f"at {begin}"
    raise ValueError(command)


def block_or_none(word):
    value = or_none(word)
    return None if value is None else blocks.read_block(value)


# One line of the file each


def says(value, stated, shortest=None):
    """What the value of the option says. In its shortest form it can be another one."""
    FILE.case(f"block {value}", answer(f"block {value}"), f"is {stated} as {shortest or value}")


def is_refused(reason, *lines):
    for line in lines:
        FILE.case(line, answer(line), f"refused {reason}")


def cuts(total, largest, asked, stated):
    line = f"cut {total} {largest} {asked}"
    FILE.case(line, answer(line), stated)


def after(sent, confirmed, stated):
    line = f"after {sent} {confirmed}"
    FILE.case(line, answer(line), stated)


def story(title):
    FILE.story(title)
    BODIES.clear()


def begins(limit, name="b"):
    line = f"body {name} {limit}"
    FILE.case(line, answer(line), "ok")


def puts(value, size, stated, mark="none", name="b"):
    """The body gets a block with this value of the option and so many bytes."""
    line = f"put {name} {value} {mark} {size}"
    FILE.case(line, answer(line), stated)


# The cases


def values():
    FILE.comment(
        "The value of the option: the number of the block, whether more follow, and the size."
    )
    for value, stated in (
        ("-", "0 last 16"), ("01", "0 last 32"), ("06", "0 last 1024"), ("08", "0 more 16"),
        ("0e", "0 more 1024"), ("10", "1 last 16"), ("f6", "15 last 1024"), ("0100", "16 last 16"),
        ("8000", "2048 last 16"), ("fffe", "4095 more 1024"), ("010000", "4096 last 16"),
        ("01800c", "6144 more 256"), ("fffffe", "1048575 more 1024"),
    ):  # fmt: skip
        says(value, stated)
    FILE.comment("Zeros in front are read, and not written.")
    says("00", "0 last 16", shortest="-")
    says("000000", "0 last 16", shortest="-")
    says("00000e", "0 more 1024", shortest="0e")
    says("000100", "16 last 16", shortest="0100")
    FILE.comment("The size 7 is not allowed, and neither is a value of more than three bytes.")
    is_refused("block-size", "block 07", "block 0f", "block 17", "block 0107", "block ffffff")
    is_refused("block-length", "block 00000000", "block 00000007", "block 01000000")


def of_rfc_7959():
    FILE.section("RFC 7959, Figure 2: the server chooses a size of 128 for a body of 300 bytes.")
    cuts(300, 128, "none", "0b 0 128")
    says("0b", "0 more 128")
    cuts(300, 128, "13", "1b 128 128")
    says("1b", "1 more 128")
    cuts(300, 128, "23", "23 256 44")
    says("23", "2 last 128")
    FILE.comment("Figure 3: the client wants 64 from the beginning. The body has 340 bytes.")
    cuts(340, 128, "02", "0a 0 64")
    cuts(340, 128, "12", "1a 64 64")
    cuts(340, 128, "42", "4a 256 64")
    cuts(340, 128, "52", "52 320 20")
    FILE.comment(
        "Figure 4: the client wants 64 only after the first block, so it has two of these already."
    )
    cuts(340, 128, "none", "0b 0 128")
    cuts(340, 128, "22", "2a 128 64")
    cuts(340, 128, "32", "3a 192 64")
    FILE.comment("Figure 7: a body of 300 bytes goes to the server in blocks of 128.")
    cuts(300, 128, "none", "0b 0 128")
    after("0b", "0b", "13")
    cuts(300, 128, "13", "1b 128 128")
    after("1b", "1b", "23")
    cuts(300, 128, "23", "23 256 44")
    FILE.comment(
        "Figure 9: the server prefers 32, so the next block after the first 128 bytes is number 4."
    )
    cuts(200, 128, "none", "0b 0 128")
    after("0b", "09", "41")
    cuts(200, 128, "41", "49 128 32")
    after("49", "49", "51")
    cuts(200, 128, "51", "59 160 32")
    after("59", "59", "61")
    cuts(200, 128, "61", "61 192 8")


def cutting():
    FILE.section("A body that fits needs no option, unless the other node has asked with one.")
    cuts(0, 64, "none", "none 0 0")
    cuts(64, 64, "none", "none 0 64")
    cuts(65, 64, "none", "0a 0 64")
    cuts(0, 64, "02", "02 0 0")
    cuts(64, 64, "02", "02 0 64")
    cuts(16, 1024, "06", "06 0 16")
    FILE.comment(
        "The block is never larger than either of the two wants. The number then counts in smaller "
        "blocks."
    )
    cuts(1000, 32, "06", "09 0 32")
    cuts(3000, 32, "16", "0209 1024 32")
    cuts(100, 1024, "-", "08 0 16")
    cuts(100, 1024, "60", "60 96 4")
    FILE.comment("The bit that says whether more follow means nothing in a request for a part.")
    cuts(100, 1024, "18", "18 16 16")
    FILE.comment("What begins at the end or behind it does not exist, except for the first block.")
    is_refused("no-such-block", "cut 64 32 21", "cut 64 32 31", "cut 0 32 11")
    cuts(65, 32, "21", "21 64 1")
    FILE.comment(
        "A number has 20 bits. The last block that can be asked for, and one that cannot be named "
        "any more."
    )
    cuts(20000000, 16, "fffff0", "fffff8 16777200 16")
    is_refused("no-such-block", "cut 2000000000 16 fffff6")
    is_refused("no-such-block", "after fffffe fffffe", "after fffff8 fffff8")
    after("ffffe8", "ffffe8", "fffff0")
    FILE.comment(
        "The next one goes on with the smaller size of the two, and never with a larger one."
    )
    after("0e", "08", "0400")
    after("0e", "0e", "16")
    after("08", "0e", "10")
    after("1a", "18", "80")
    FILE.comment("An answer about another block.")
    is_refused("other-block", "after 0b 1b", "after 1b 0b", "after 1b 41")


def putting_together():
    FILE.blank()
    story("Three blocks make a body")
    begins(1000)
    puts("0b", 128, "at 0")
    puts("1b", 128, "at 128")
    puts("23", 44, "at 256 complete")
    FILE.comment("Nothing follows a complete body, and the first block begins another one.")
    puts("33", 10, "refused incomplete")
    puts("23", 44, "refused incomplete")
    puts("0b", 128, "at 0")
    story("A body without the option, or in one block")
    begins(1000)
    puts("none", 700, "at 0 complete")
    puts("none", 0, "at 0 complete")
    puts("06", 700, "at 0 complete")
    puts("02", 0, "at 0 complete")
    story("The last block can be full, or empty")
    begins(1000)
    puts("08", 16, "at 0")
    puts("10", 16, "at 16 complete")
    puts("08", 16, "at 0")
    puts("10", 0, "at 16 complete")
    story("A block is missing, or comes twice, or comes first")
    begins(1000)
    puts("18", 16, "refused incomplete")
    puts("08", 16, "at 0")
    puts("28", 16, "refused incomplete")
    FILE.comment("A refused block changes nothing.")
    puts("18", 16, "at 16")
    puts("18", 16, "refused incomplete")
    puts("28", 16, "at 32")
    FILE.comment("The first block once more: the sender has begun again.")
    puts("08", 16, "at 0")
    puts("28", 16, "refused incomplete")
    puts("10", 7, "at 16 complete")
    story("The size of the blocks becomes smaller on the way")
    begins(1000)
    puts("0b", 128, "at 0")
    puts("49", 32, "at 128")
    puts("51", 5, "at 160 complete")
    puts("0b", 128, "at 0")
    puts("19", 32, "refused incomplete")
    puts("39", 32, "refused incomplete")


def wrong_blocks():
    story("The payload does not have the size that the option states")
    begins(1000)
    puts("08", 15, "refused block-payload")
    puts("08", 17, "refused block-payload")
    puts("08", 0, "refused block-payload")
    puts("00", 17, "refused block-payload")
    puts("08", 16, "at 0")
    puts("10", 17, "refused block-payload")
    puts("18", 15, "refused block-payload")
    puts("10", 16, "at 16 complete")
    story("The option itself is wrong")
    begins(1000)
    puts("0f", 16, "refused block-size")
    puts("00000008", 16, "refused block-length")


def marks_and_limits():
    story("Blocks with different marks belong to different bodies")
    begins(1000)
    puts("08", 16, "at 0", mark="a1")
    for other in ("a2", "none", "a1a1", "-"):
        puts("18", 16, "refused incomplete", mark=other)
    puts("18", 16, "at 16", mark="a1")
    puts("20", 1, "at 32 complete", mark="a1")
    FILE.comment("No mark is not the same as an empty one.")
    puts("08", 16, "at 0")
    puts("18", 16, "refused incomplete", mark="-")
    puts("08", 16, "at 0", mark="-")
    puts("18", 16, "refused incomplete")
    puts("10", 16, "at 16 complete", mark="-")
    FILE.comment("The longest mark has 8 bytes.")
    puts("08", 16, "at 0", mark="0102030405060708")
    puts("18", 16, "refused incomplete", mark="0102030405060709")
    puts("10", 16, "at 16 complete", mark="0102030405060708")
    FILE.comment("A longer one does not count.")
    puts("08", 16, "at 0", mark="010203040506070809")
    puts("10", 16, "at 16 complete")
    story("The body becomes too large")
    begins(40)
    puts("08", 16, "at 0")
    puts("18", 16, "at 16")
    puts("28", 16, "refused too-large")
    puts("20", 9, "refused too-large")
    puts("20", 8, "at 32 complete")
    puts("none", 41, "refused too-large")
    puts("0a", 64, "refused too-large")
    puts("none", 40, "at 0 complete")
    begins(0, name="c")
    puts("none", 0, "at 0 complete", name="c")
    puts("none", 1, "refused too-large", name="c")
    story("The order of the checks")
    begins(40)
    puts("00000007", 99, "refused block-length")
    puts("1f", 99, "refused block-size")
    puts("18", 99, "refused block-payload")
    puts("5a", 64, "refused incomplete")
    story("The last block of the largest body that can be expressed")
    begins(4294967295)
    puts("fffffe", 1024, "refused incomplete")
    puts("fffff6", 1024, "refused incomplete")


def after_the_last_block():
    story("Nothing follows the last block, also if the next one would begin at the right place")
    begins(1000)
    puts("08", 16, "at 0")
    puts("10", 16, "at 16 complete")
    puts("20", 16, "refused incomplete")
    puts("28", 16, "refused incomplete")
    FILE.comment("The same after a body in a single block.")
    puts("00", 16, "at 0 complete")
    puts("10", 16, "refused incomplete")


def make():
    FILE.clear()
    FILE.blank()
    values()
    of_rfc_7959()
    cutting()
    putting_together()
    wrong_blocks()
    marks_and_limits()
    after_the_last_block()
    FILE.section("The number of cases above.")
    return FILE.text()
