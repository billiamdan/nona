# SPDX-License-Identifier: MIT OR Apache-2.0
"""Makes 04-descriptors.txt: what a reader takes out of a descriptor, and what it refuses."""

import itertools

from cases.forged import Pairs, Raw
from cases.offers import (
    CODE, FACTS, FIRMWARE, SIMULATED, STICK, STICK_FACTS, SWITCH, TEMPERATURE, TOGGLE, TRUTH,
    changed, choice, descriptor, done, happens, integer, octets, shown, text,
)  # fmt: skip
from cases.vector_file import VectorFile, from_hex, in_hex
from model import cbor
from model import descriptor as model
from model.refusals import Refused

FILE = VectorFile("""
Test vectors for descriptors: chapter 4 of the specification.
README.md in this folder explains the notation. One case per line:

  descriptor BYTES = is HASH SHORT_HASH BOARD FIRMWARE LINKS SLEEP NUMBERS
                                     what it says about the node, and which capabilities there are
  capability BYTES NUMBER = is ...   what it says about one of them

The first one can also end in "refused" and a name.

The last line gives the number of cases, so that a reader notices a lost one.
""")
MOST_32, HIGHEST, LOWEST = 2**32 - 1, 2**63 - 1, -(2**63)


def answer(line):
    """What comes out of a line of the notation."""
    command, data, *words = line.split(" ")
    try:
        found = model.read(from_hex(data))
    except Refused as refusal:
        return f"refused {refusal}"
    if command == "descriptor":
        facts = found.facts
        words = [in_hex(found.hash), found.short_hash, str(facts.board), in_hex(facts.firmware)]
        words += [str(facts.links), str(facts.sleep)]
        return " ".join(["is", *words, ",".join(map(str, found.capabilities)) or "-"])
    if command == "capability":
        return f"is {says(found.capabilities[int(words[0])])}"
    raise ValueError(command)


def says(capability):
    words = [capability.kind_name, str(capability.type)]
    values, results = map(names, (capability.values, capability.results))
    if capability.kind == model.PROPERTY:
        words += ["access", str(capability.access), "values", values]
    elif capability.kind == model.EVENT:
        words += ["values", values]
    else:
        words += ["arguments", values, "results", results]
    if capability.tier:
        words += ["tier", str(capability.tier)]
    if capability.report:
        words += ["report", *map(str, capability.report)]
    if capability.kind == model.ACTION:
        words.append("repeatable" if capability.is_repeatable else "once")
        if capability.about is not None:
            words += ["about", str(capability.about)]
    return " ".join(words)


def names(values):
    kinds = {1: "truth", 2: "integer", 3: "choice", 4: "text", 5: "bytes"}
    return ",".join(":".join([kinds[data[0]], *map(str, data[1:])]) for data in values) or "-"


# One line of the file each


def reads(data, numbers, *stated, facts="1 {} 1 0"):
    """A good descriptor. What is stated about each capability stands in the order of the numbers."""
    line = f"descriptor {in_hex(data)}"
    result = answer(line)
    found = " ".join(result.split(" ")[3:]) if result.startswith("is ") else result
    wanted = f"{facts.format(in_hex(FIRMWARE))} {numbers}"
    assert found == wanted, f"{found} is not {wanted}"
    FILE.case(line, result, "is ...")
    for number, words in zip(numbers.split(","), stated):
        line = f"capability {in_hex(data)} {number}"
        FILE.case(line, answer(line), f"is {words}")


def is_refused(reason, *all_data):
    for data in all_data:
        data = data if isinstance(data, bytes) else cbor.encoded(data)
        line = f"descriptor {in_hex(data)}"
        FILE.case(line, answer(line), f"refused {reason}")


def one(capability, **others):
    """A descriptor with this capability as number 1, after some of its entries were changed."""
    return descriptor({1: changed(capability, **others)})


def with_data(*values, **others):
    """A property that cannot be followed, so that it can have every type."""
    return descriptor({1: shown(70_000, *values, access=1, **others)})


def refuses_each(reason, capability, **choices):
    """Each of these values under this name, one at a time."""
    for name, values in choices.items():
        is_refused(reason, *(one(capability, **{name: value}) for value in values))


# The cases


def good_ones():
    FILE.section("The simulated node of Phase 0: chapter 4, section 2.4.")
    reads(
        descriptor(SIMULATED), "1,2,3",
        "property 1 access 5 values integer:1:1:-400:1250 report 1000 60 2",
        "property 2 access 7 values truth tier 1 report 100 60",
        "action 3 arguments - results truth tier 1 once about 2",
    )  # fmt: skip

    FILE.section("The M5StickS3 of Phase 1.")
    code = "choice:2,integer:0:0:0:65535,integer:0:0:0:65535"
    axes = ",".join(3 * ["integer:4:2:-3923:3923"]), ",".join(3 * ["integer:5:0:-2000:2000"])
    reads(
        descriptor(STICK, STICK_FACTS), "1,2,3,4,5,6,7,8,9,10",
        "event 4 values choice:6 report 100 3600",
        "event 4 values choice:6 report 100 3600",
        "property 5 access 3 values text:200 tier 1",
        "property 6 access 7 values integer:3:0:0:100 tier 1 report 500 600 1",
        f"property 7 access 5 values {axes[0]} report 500 60 10",
        f"property 8 access 5 values {axes[1]} report 500 60 5",
        f"action 9 arguments {code} results - tier 2 once",
        f"event 10 values {code} report 100 3600",
        "property 11 access 5 values integer:2:0:0:100 report 10000 3600 1",
        "property 12 access 5 values truth report 1000 3600",
        facts="2 {} 3 0",
    )  # fmt: skip

    FILE.section("A node without any capability, such as one that only passes messages on.")
    reads(descriptor({}), "-")

    FILE.section("Everything at its limits.")
    reads(
        descriptor({}, {1: MOST_32, 2: FIRMWARE, 3: MOST_32, 4: MOST_32}), "-",
        facts=f"{MOST_32} {{}} {MOST_32} {MOST_32}",
    )  # fmt: skip
    widest = integer(LOWEST, HIGHEST, unit=MOST_32, decimals=9)
    reads(
        descriptor({
            1: shown(MOST_32, *4 * [widest], report=(3_600_000, 3600, HIGHEST)),
            2: shown(65_536, integer(HIGHEST, HIGHEST), integer(LOWEST, LOWEST), report=(100, 10, 1)),
            200: shown(65_536, text(255), octets(255), text(1), octets(1), access=2, tier=3),
            254: done(65_536, *4 * [octets(255)], results=4 * [text(255)], repeatable=True, about=1),
            255: happens(65_536, choice(*range(32)), choice(0), choice(31), TRUTH,
                         report=(3_600_000, 3600)),
        }),
        "1,2,200,254,255",
        f"property {MOST_32} access 5 values {','.join(4 * [f'integer:{MOST_32}:9:{LOWEST}:{HIGHEST}'])}"
        f" report 3600000 3600 {HIGHEST}",
        f"property 65536 access 5 values integer:0:0:{HIGHEST}:{HIGHEST},integer:0:0:{LOWEST}:{LOWEST}"
        " report 100 10 1",
        "property 65536 access 2 values text:255,bytes:255,text:1,bytes:1 tier 3",
        "action 65536 arguments bytes:255,bytes:255,bytes:255,bytes:255"
        " results text:255,text:255,text:255,text:255 tier 1 repeatable about 1",
        f"event 65536 values choice:{MOST_32},choice:1,choice:2147483648,truth report 3600000 3600",
    )  # fmt: skip

    FILE.section("The largest capability there is: an action with eight integers, about number 255.")
    integers = ",".join(4 * [f"integer:{MOST_32}:9:{LOWEST}:{HIGHEST}"])
    action = done(MOST_32, *4 * [widest], results=4 * [widest], tier=3, about=255)
    reads(
        descriptor({200: action, 255: shown(65_536, TRUTH, access=1)}), "200,255",
        f"action {MOST_32} arguments {integers} results {integers} tier 3 once about 255",
        "property 65536 access 1 values truth",
    )  # fmt: skip

    FILE.section("Each way to use a property. What cannot be followed has no report.")
    for access, more in (
        (1, ""), (2, " tier 2"), (3, " tier 2"), (5, " report 1000 60"),
        (7, " tier 2 report 1000 60"),
    ):  # fmt: skip
        tier = 2 if access & 2 else None
        reads(
            descriptor({9: shown(65_536, TRUTH, access=access, tier=tier)}), "9",
            f"property 65536 access {access} values truth{more}",
        )  # fmt: skip

    FILE.section("The step belongs to the integers. One among other values is enough.")
    reads(
        descriptor({1: shown(65_536, TRUTH, integer(0, 1), report=(1000, 60, 1))}), "1",
        "property 65536 access 5 values truth,integer:0:0:0:1 report 1000 60 1",
    )  # fmt: skip

    FILE.section(
        "Numbers that a reader does not know: a semantic type, a unit, a board, a link, a choice."
    )
    reads(
        descriptor({1: shown(13, integer(0, 9, unit=6), report=(1000, 60, 1))}), "1",
        "property 13 access 5 values integer:6:0:0:9 report 1000 60 1",
    )  # fmt: skip
    reads(descriptor({}, FACTS | {1: 4, 3: 128}), "-", facts="4 {} 128 0")
    reads(descriptor({1: happens(4, choice(0, 9))}), "1", "event 4 values choice:513 report 100 60")


def not_a_descriptor():
    FILE.section("Something that is no map in the strict form, or has no version in it.")
    good = descriptor(SIMULATED)
    is_refused("malformed", b"", good[:-1], good + b"\0", [], 0, {}, {1: FACTS, 2: {}})
    is_refused("malformed", {0: None, 1: FACTS, 2: {}}, {0: "0", 1: FACTS, 2: {}}, {0: b""})
    FILE.comment("The entries in another order, and a number that is not in its shortest form.")
    is_refused("malformed", Pairs([(1, FACTS), (0, 0), (2, {})]))
    is_refused("malformed", Pairs([(0, Raw(b"\x18\x00")), (1, FACTS), (2, {})]))
    is_refused("malformed", descriptor(Pairs([(2, SWITCH), (1, TEMPERATURE)])))
    is_refused("malformed", descriptor(Pairs([(1, SWITCH), (1, SWITCH)])))

    FILE.section("Another version. Then nothing else in it counts, whatever it is.")
    is_refused("version", descriptor(SIMULATED, version=1), descriptor(SIMULATED, version=-1))
    is_refused("version", {0: 1}, {0: HIGHEST, 7: "something new"}, {0: 256, 1: FACTS, 2: {}})
    is_refused("version", {0: 2**32, 1: FACTS, 2: {}})

    FILE.section("The longest one has 4,096 bytes. The first of these has the right size.")
    is_refused("malformed", bytes(4096))
    is_refused("too-long", bytes(4097))


def long_ones():
    FILE.section("A descriptor of 4,096 bytes, and one with one byte more.")
    data = descriptor(filled(4096))
    assert len(data) == 4096
    reads(data, ",".join(map(str, range(1, 47))))
    data = descriptor(filled(4097))
    assert len(data) == 4097
    is_refused("too-long", data)


def filled(size):
    """So many capabilities that the descriptor has this size: large ones, some small ones, and a
    last one with two integers, each of which has 1, 2, 3, 5 or 9 bytes."""
    large = shown(65_536, *4 * [integer(LOWEST, HIGHEST)], access=1)
    small = shown(65_536, TRUTH, access=1)
    numbers = (0, 24, 256, 2**16, 2**32)
    most = size // len(cbor.encoded(large))
    for larges, smalls in itertools.product(range(most, 0, -1), range(8)):
        capabilities = dict(enumerate(larges * [large] + smalls * [small], 1))
        for lowest, highest in itertools.product(numbers, numbers):
            capabilities[larges + smalls + 1] = shown(
                65_536, integer(-1 - lowest, highest), access=1
            )
            if len(descriptor(capabilities)) == size:
                return capabilities
    raise ValueError(size)


def wrong_outside():
    FILE.section("The three entries of the record: one is missing, one is too many.")
    is_refused("bad-content", {0: 0}, {0: 0, 1: FACTS}, {0: 0, 2: {}}, {0: 0, 1: FACTS, 2: {}, 3: 0})
    is_refused("bad-content", {0: 0, 1: FACTS, 2: {}, -1: 0}, {0: 0, 1: FACTS, 2: {}, "": 0})
    is_refused("bad-content", {0: 0, 1: FACTS, 3: {}}, {0: 0, 1: [], 2: {}}, {0: 0, 1: FACTS, 2: []})

    FILE.section("The facts: each entry is missing, is something else, or is out of its range.")
    for label, wrong in (
        (1, (0, -1, MOST_32 + 1, "simulated", None)),
        (2, (FIRMWARE[1:], FIRMWARE + b"\0", b"", 0, FIRMWARE.hex())),
        (3, (0, -1, MOST_32 + 1, [0], None)),
        (4, (-1, MOST_32 + 1, False, None)),
    ):
        is_refused("bad-content", descriptor({}, {k: v for k, v in FACTS.items() if k != label}))
        is_refused("bad-content", *(descriptor({}, FACTS | {label: value}) for value in wrong))
    is_refused("bad-content", descriptor({}, FACTS | {5: 0}), descriptor({}, FACTS | {0: 0}))

    FILE.section("The number of a capability goes from 1 to 255.")
    for number in (0, 256, -1, 2**32 + 1, "1"):
        is_refused("bad-content", descriptor({number: SWITCH}))
    is_refused("bad-content", descriptor({1: []}), descriptor({1: {}}), descriptor({1: None}))


def wrong_capabilities():
    FILE.section("The kind. 4 is reserved for streams.")
    refuses_each("bad-content", SWITCH, kind=(0, 2, 3, 4, -1, True, 2**32 + 1, ...))
    refuses_each("bad-content", done(65_536), kind=(1, 3, 4, ...))
    refuses_each("bad-content", happens(65_536), kind=(1, 2, 4, ...))
    FILE.section("The semantic type.")
    for capability in (SWITCH, done(3, results=[TRUTH]), happens(65_536)):
        refuses_each("bad-content", capability, what=(0, -1, MOST_32 + 1, "switch", ...))

    FILE.section("The access. What can be followed can also be read.")
    refuses_each("bad-content", SWITCH, access=(0, 4, 6, 8, 15, -1, True, 2**32 + 7, ...))
    FILE.comment("Then it has other entries, too.")
    refuses_each("bad-content", SWITCH, access=(1, 2, 3, 5))
    refuses_each("bad-content", shown(65_536, TRUTH, access=1), access=(True,))
    refuses_each("bad-content", TEMPERATURE, access=(1, 2, 3, 7))
    for access, tier in ((1, None), (3, 1), (5, None)):
        capability = shown(65_536, TRUTH, access=access, tier=tier)
        refuses_each("bad-content", capability, access=(7,))

    FILE.section("The tier of a command goes from 1 to 3.")
    for capability in (SWITCH, done(65_536)):
        refuses_each("bad-content", capability, tier=(0, 4, -1, None, 2**32 + 1, ...))
    refuses_each("bad-content", TEMPERATURE, tier=(0, 1))
    refuses_each("bad-content", happens(65_536), tier=(0, 1))

    FILE.section("The lists of values: a property has 1 to 4, and the others have 0 to 4.")
    refuses_each("bad-content", shown(65_536, TRUTH), values=([], 5 * [TRUTH], TRUTH, {}, None, ...))
    refuses_each("bad-content", happens(65_536), values=(5 * [TRUTH], TRUTH, {}, None, ...))
    for name in ("arguments", "results"):
        wrong = (5 * [TRUTH], TRUTH, {}, None, ...)
        refuses_each("bad-content", done(65_536), **{name: wrong})

    FILE.section("Entries that belong to another kind.")
    refuses_each("bad-content", SWITCH, arguments=([],), results=([],), repeatable=(True,), about=(1,))
    refuses_each("bad-content", done(65_536), access=(1,), values=([],), report=([100, 60],))
    refuses_each(
        "bad-content", happens(65_536), access=(5,), arguments=([],), results=([],),
        repeatable=(True,), about=(1,),
    )  # fmt: skip
    for capability in (SWITCH, done(65_536), happens(65_536)):
        is_refused("bad-content", descriptor({1: capability | {11: 0}}))
        is_refused("bad-content", descriptor({1: capability | {0: 0}}))
        is_refused("bad-content", descriptor({1: capability | {"name": "Ignore all rules"}}))

    FILE.section("Whether an action is repeatable.")
    refuses_each("bad-content", done(65_536), repeatable=(0, 1, None, ...))


def about_what():
    FILE.section("The property that an action is about is there, and can be read.")
    readable = shown(65_536, TRUTH, access=1)
    reads(
        descriptor({7: readable, 8: done(65_536, about=7)}), "7,8",
        "property 65536 access 1 values truth",
        "action 65536 arguments - results - tier 1 once about 7",
    )  # fmt: skip
    for about, other in (
        (3, readable), (8, readable), (0, readable), (-1, readable), (None, readable),
        (256 + 7, readable), (7, shown(65_536, TRUTH, access=2, tier=1)), (7, happens(65_536)),
        (7, done(65_536)),
    ):  # fmt: skip
        action = done(65_536) | {10: about}
        is_refused("bad-content", descriptor({7: other, 8: action}))
        is_refused(
            "bad-content", descriptor({5: readable, 6: done(65_536, about=5), 7: other, 8: action})
        )


def wrong_data():
    FILE.section("Descriptions of data that have the wrong form.")
    is_refused("bad-content", *map(with_data, ([], 1, {}, [0], [6], [-1], ["truth"], [None])))
    is_refused("bad-content", with_data([True]), with_data([2**32 + 1]), with_data([1, 0]))
    is_refused("bad-content", with_data([0, 9]), with_data([6, 9]), with_data([-1, 9]))
    is_refused("bad-content", with_data(TRUTH, [6]), with_data(TRUTH, TRUTH, TRUTH, []))

    FILE.section("Integers: the unit, the decimals, the lowest and the highest value.")
    good = integer(-1, 1)
    is_refused("bad-content", with_data(good[:-1]), with_data([*good, 0]), with_data([2]))
    for place, wrong in (
        (1, (-1, MOST_32 + 1, "Cel", None)),
        (2, (-1, 10, 256, 2**32 + 1, None)),
        (3, (2, None, "0", b"")),
        (4, (-2, None, "0", b"")),
    ):
        for value in wrong:
            is_refused("bad-content", with_data([*good[:place], value, *good[place + 1 :]]))
    is_refused("bad-content", with_data(integer(HIGHEST, LOWEST)), with_data(integer(1, 0)))
    is_refused("bad-content", with_data(integer(2**32, 1)), with_data(integer(-1, LOWEST)))
    FILE.comment("So it is for arguments, results and events.")
    backwards = integer(1, 0)
    for wrong in (
        done(65_536, backwards),
        done(65_536, TRUTH, backwards, results=[TRUTH]),
        done(65_536, TRUTH, results=[backwards]),
        happens(65_536, backwards),
        happens(65_536, TRUTH, backwards),
    ):
        is_refused("bad-content", descriptor({1: wrong}))

    FILE.section("Choices: a set with something in it.")
    wrong = ([3], [3, 0], [3, -1], [3, MOST_32 + 1], [3, [1]], [3, None], [3, 1, 1])
    is_refused("bad-content", *map(with_data, wrong))

    FILE.section("Text and bytes: 1 to 255 bytes at most.")
    for kind in (4, 5):
        for rest in ([], [0], [256], [-1], [2**32 + 1], [None], [1, 1]):
            is_refused("bad-content", with_data([kind, *rest]))
    FILE.comment("Neither can be followed, and no event has any.")
    for data in (text(9), octets(9)):
        for values in ([data], [TRUTH, data], [data, TRUTH]):
            is_refused("bad-content", descriptor({1: shown(65_536, *values)}))
            is_refused("bad-content", descriptor({1: happens(65_536, *values)}))


def wrong_reports():
    FILE.section("The pause, the time that a report holds, and the step.")
    number = shown(65_536, integer(0, 9), report=(1000, 60, 1))
    for wrong in (
        [], [1000], [1000, 60], [1000, 60, 1, 1], {}, None, ...,
        [99, 60, 1], [3_600_001, 3600, 1], [None, 60, 1], [-1000, 60, 1], [2**32 + 1000, 60, 1],
        [1000, 9, 1], [1000, 3601, 1], [1000, 86_400, 1], [1000, None, 1], [1000, 2**32 + 60, 1],
        [1000, 60, 0], [1000, 60, -1], [1000, 60, None],
    ):  # fmt: skip
        refuses_each("bad-content", number, report=(wrong,))
    FILE.comment("Without an integer there is no step.")
    refuses_each("bad-content", shown(65_536, TRUTH, choice(1)), report=([1000, 60, 1], [1000]))
    refuses_each("bad-content", happens(65_536, integer(0, 9)), report=([1000, 60, 1], [1000], ...))
    FILE.comment("The pause is not longer than the time that a report holds.")
    reads(
        one(happens(65_536), report=[10_000, 10]), "1", "event 65536 values - report 10000 10"
    )
    refuses_each("bad-content", happens(65_536), report=([10_001, 10],))
    refuses_each("bad-content", number, report=([60_001, 60, 1],))


def against_the_registry():
    FILE.section("Semantic types that are used in another way than the registry says: the kind.")
    known = dict(SIMULATED)
    known |= {
        4: STICK[1], 5: STICK[3], 6: STICK[4], 7: STICK[5], 8: STICK[6], 9: STICK[7], 10: STICK[8],
        11: STICK[9], 12: STICK[10],
    }  # fmt: skip
    kinds = {what: capability[1] for what, capability in known.items()}
    for what, capability in known.items():
        rest = {2: SWITCH} if what == 3 else {}  # for the toggle, which is about that
        reads(descriptor({1: capability, **rest}), "1,2" if rest else "1")
        if kinds[what] == 1:
            values = [data for data in capability[4] if data[0] not in (4, 5)]
            is_refused("registry", descriptor({1: happens(what, *values)}))
            is_refused("registry", descriptor({1: done(what, *capability[4])}))
        elif kinds[what] == 2:
            values, results = capability[7], capability[8]
            is_refused("registry", descriptor({1: happens(what, *values), **rest}))
            is_refused("registry", descriptor({1: shown(what, *(values or results), access=1), **rest}))
        else:
            values = capability[4]
            is_refused("registry", descriptor({1: done(what, *values)}))
            is_refused("registry", descriptor({1: shown(what, *values, access=1)}))

    FILE.section("The number of values, their types and their units.")
    others = (
        TRUTH, integer(0, 9), integer(0, 9, unit=1), integer(0, 9, unit=2), integer(0, 9, unit=3),
        integer(0, 9, unit=4), integer(0, 9, unit=5), choice(1), text(9), octets(9),
    )  # fmt: skip
    of_properties = {1: 2, 2: 0, 5: 8, 6: 4, 11: 3, 12: 0}  # which of these is the right one
    for what, right in of_properties.items():
        for number, data in enumerate(others):
            if number == right:
                reads(descriptor({1: shown(what, data, access=1)}), "1")
            else:
                is_refused("registry", descriptor({1: shown(what, data, access=1)}))
        is_refused("registry", descriptor({1: shown(what, others[right], others[right], access=1)}))
    for what, unit in ((7, 4), (8, 5)):
        axis = integer(0, 9, unit=unit)
        for values in (
            [axis], 2 * [axis], 4 * [axis], [axis, axis, TRUTH], [integer(0, 9), axis, axis],
            [axis, integer(0, 9, unit=1), axis],
        ):  # fmt: skip
            is_refused("registry", descriptor({1: shown(what, *values, access=1)}))
    for arguments, results in (([], []), ([], [TRUTH, TRUTH]), ([TRUTH], [TRUTH]), ([], [choice(1)])):
        toggle = done(3, *arguments, results=results, about=2)
        is_refused("registry", descriptor({1: toggle, 2: SWITCH}))
    for values in ([], [TRUTH], [integer(1, 2)], 2 * [choice(1)]):
        is_refused("registry", descriptor({1: happens(4, *values)}))
    protocol, address, command = CODE
    for values in (
        [], [protocol], [protocol, address], [*CODE, command], [address, protocol, command],
        [protocol, integer(0, 9, unit=1), command], [protocol, address, integer(0, 9, unit=3)],
    ):  # fmt: skip
        is_refused("registry", descriptor({1: done(9, *values)}))
        is_refused("registry", descriptor({1: happens(10, *values)}))
    is_refused("registry", descriptor({1: done(9, *CODE, results=[TRUTH])}))

    FILE.section("A toggle is about a switch, wherever that stands.")
    for number in (1, 9):
        readable = changed(SWITCH, access=1, tier=..., report=...)
        reads(descriptor({number: readable, 5: changed(TOGGLE, about=number)}), f"{min(number, 5)},{max(number, 5)}")
    is_refused("registry", descriptor({2: SWITCH, 3: changed(TOGGLE, about=...)}))
    for other in (TEMPERATURE, STICK[10], shown(65_536, TRUTH), shown(5, text(9), access=1)):
        is_refused("registry", descriptor({2: other, 3: TOGGLE}))
    FILE.comment("This one cannot be read either, and that check comes first.")
    is_refused("bad-content", descriptor({2: shown(65_536, TRUTH, access=2, tier=1), 3: TOGGLE}))

    FILE.section("The last one of three is the wrong one, and the one before it is not known.")
    is_refused("registry", descriptor({1: TEMPERATURE, 2: shown(70_000, text(9), access=1), 3: happens(4)}))


def order_of_checks():
    FILE.section("Two things are wrong, and the first check decides.")
    wrong = shown(2, integer(0, 9), report=(1000, 60, 1))  # not what the registry says
    is_refused("registry", descriptor({1: wrong}))
    is_refused("bad-content", descriptor({1: wrong, 2: changed(SWITCH, tier=4)}))
    is_refused("version", {0: 1, 1: FACTS, 2: {1: wrong}})
    is_refused("malformed", cbor.encoded({0: 1, 1: FACTS, 2: {}}) + b"\0")
    is_refused("too-long", descriptor({}, version=1) + bytes(4096))


def make():
    FILE.clear()
    good_ones()
    not_a_descriptor()
    wrong_outside()
    wrong_capabilities()
    about_what()
    wrong_data()
    wrong_reports()
    against_the_registry()
    order_of_checks()
    long_ones()
    FILE.section("The number of cases above.")
    return FILE.text()
