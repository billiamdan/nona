# SPDX-License-Identifier: MIT OR Apache-2.0
"""Makes 05-joining.txt: how a node joins over the cable, and how it is reset, chapter 5.

What a side refuses, and what a message says, is stated here. Of a message that is made, the parts
are put together once more from cases/forged.py, as in cases/making.py.
"""

from cases import published
from cases.credentials import SIGNS_TEN_TIMES, TEN
from cases.descriptors import filled
from cases.forged import (
    ES256, HEAD, LEASE, MORE_RECORDS, NODE, OFF_CURVE, OTHER_HEAD, OTHER_NODE, OTHER_RECORDS,
    OTHER_ROOT, OWN, RECORDS, ROOT, SECOND_ROOT, Pairs, Raw, about_node, claims, client, covered,
    digest, head, many, node, other_signature, realm_of, record, renamed, root_of, signature_of,
    tagged,
)  # fmt: skip
from cases.offers import SIMULATED, STICK, STICK_FACTS, descriptor, done, shown, text
from cases.vector_file import VectorFile, flipped, from_hex, in_hex
from model import aes_ccm, cbor, credential, ecdsa, hkdf, joining, p256, seal
from model.refusals import Refused

FILE = VectorFile("""
Test vectors for joining over the cable: chapter 5 of the specification.
README.md in this folder explains the notation. One case per line:

  line SIDE BYTES = RESULT ...                     what a side makes of all that has arrived
  write SIDE MESSAGE = BYTES                       how it writes one line
  digits ID = DIGITS                               what the display and the screen show
  here MESSAGE = is STAGE KEY NEEDS                the answer to the first question
  question HEAD NUMBER = MESSAGE                   the second question
  proof KEY HEAD NUMBER MESSAGE = is HASH FRESH DIGEST     the answer to it
  admission ROOT HEAD CREDENTIAL NAME KEY ADDRESS NETWORK = ADMISSION
  check-admission ID NEEDS ADMISSION = is HEAD NAME KEY ADDRESS NETWORK
  seal FRESH DIGEST RANDOM NONCE ADMISSION = MESSAGE       the third question
  open RANDOM DIGEST MESSAGE = is ADMISSION
  stored MESSAGE = yes                             the answer to it

And in the stories at the end:

  node NODE KEY DESCRIPTOR NEEDS = ok              a new node
  draws NODE RANDOM = ok                           the next fresh private key that it draws
  ask NODE MESSAGE = MESSAGE                       it gets a question
  network NODE STAGE = ok                          its try to get into the network has ended
  shaken-hands NODE = ok                           the key from its first handshake is stored
  starts NODE = ok                                 it has lost its power, and has it again
  unreadable NODE PART = ok                        it cannot read this part of its storage any more
  fails NODE PART = ok                             this part of it fails for now
  works NODE = ok                                  everything works again
  reset NODE KEY = ok                              it was reset by hand
  head HEAD KEY ROOT CREDENTIAL ADDRESS = ok       a Head that knows no node
  admit HEAD KEY TAGS RANDOM NAME KEY NETWORK = ADMISSION  its owner has agreed
  message-3 HEAD ID NAME KEY NAME KEY = ok         it has stored the next key of this node
  first-message HEAD ID = ok                       it has accepted the first message after that
  withdraw HEAD ID = ok

The keys and the passwords are published here on purpose and must never be used for anything real.
The last line gives the number of cases, so that a reader notices a lost one.
""")

# What a side listens for, and what it writes.
HEARS = {"node": joining.ASK, "computer": joining.ANSWER}
WRITES = {"node": joining.ANSWER, "computer": joining.ASK}
NODES, HEADS = {}, {}


def answer(line):
    """What comes out of a line of the notation."""
    try:
        return carry_out(*line.split(" "))
    except Refused as refusal:
        return f"refused {refusal}"


def carry_out(command, *words):
    if command in STEPS:
        return STEPS[command](*words)
    if command == "line":
        side, data = words
        found = joining.read_lines(HEARS[side], from_hex(data))
        words = [str(one) if isinstance(one, Refused) else in_hex(one) for one in found]
        return " ".join(words) or "-"
    if command == "write":
        side, message = words
        return in_hex(joining.write_line(WRITES[side], from_hex(message)))
    if command == "digits":
        return joining.digits(from_hex(words[0]))
    if command == "here":
        message = from_hex(words[0])
        try:
            stage, key, needs = joining.read_here(message)
        except Refused as refusal:
            if str(refusal) == "version":
                return f"version {joining.version_in(message)}"
            raise
        return f"is {stage} {in_hex(key or b'')} {needs}"
    if command == "question":
        return in_hex(joining.write_question(*map(from_hex, words)))
    if command == "proof":
        *known, message = map(from_hex, words)
        reason = joining.reason_in(joining.PROVE, message)
        if reason is not None:
            return f"reason {reason}"
        offer, fresh_key, of_payload = joining.check_proof(*known, message)
        return " ".join(["is", *map(in_hex, (digest(offer), fresh_key, of_payload))])
    if command == "admission":
        *parts, network = words
        made = joining.Admission(*map(from_hex, parts), network_in(network))
        return in_hex(joining.write_admission(made))
    if command == "check-admission":
        name, needs, message = words
        admission = joining.read_admission(from_hex(message))
        found = joining.check_admission(from_hex(name), int(needs), admission)
        _, _, _, key_name, key, address, network = admission
        return " ".join(
            ["is", *map(in_hex, (found.name, key_name, key, address)), as_network(network)]
        )
    if command == "seal":
        fresh_key, of_payload, *words = map(from_hex, words)
        proven = joining.Proven(b"", fresh_key, of_payload)
        return in_hex(joining.write_sealed(proven, *words))
    if command == "open":
        private_key, of_payload, message = map(from_hex, words)
        opened = seal.unseal(private_key, of_payload, joining.read_sealed(message))
        return f"is {in_hex(opened)}"
    if command == "stored":
        message = from_hex(words[0])
        reason = joining.reason_in(joining.ADMIT, message)
        if reason is None and message != joining.STORED:
            raise Refused("malformed")
        return "yes" if reason is None else f"reason {reason}"
    raise ValueError(command)


def network_in(word):
    return None if word == "none" else tuple(map(from_hex, word.split(":")))


def as_network(network):
    return "none" if network is None else ":".join(map(in_hex, network))


# The lines of the stories


def new_node(name, key, offer, needs):
    NODES[name] = joining.Node(from_hex(key), from_hex(offer), int(needs))


def draws(name, random):
    NODES[name].random = from_hex(random)


def asked(name, message):
    reply = NODES[name].answer(from_hex(message))
    return "nothing" if reply is None else in_hex(reply)


def tried_the_network(name, stage):
    NODES[name].last_try = int(stage)


def shaken_hands(name):
    NODES[name].has_shaken_hands = True


def unreadable(name, part):
    assert part in ("key", "admission", "next-key", "session")
    NODES[name].unreadable.add(part)


# What a node can no longer do. With "report" its storage writes, and says that it has failed.
PARTS = {"cryptography": "cryptography_works", "storage": "writes", "report": "says_so"}


def fails(name, part):
    setattr(NODES[name], PARTS[part], False)


def works(name):
    for part in PARTS.values():
        setattr(NODES[name], part, True)


def new_head(name, key, root, own, address):
    HEADS[name] = joining.Head(*map(from_hex, (key, root, own, address)))


def admits(name, key, tags, random, key_name, first, network):
    tags = [] if tags == "-" else tags.split(",")
    first_key = from_hex(key_name), from_hex(first)
    made = HEADS[name].admits(from_hex(key), tags, from_hex(random), first_key, network_in(network))
    return in_hex(made)


def accepts_message_3(name, node_id, *words):
    used, used_key, following, following_key = map(from_hex, words)
    HEADS[name].accepts_message_3(from_hex(node_id), (used, used_key), (following, following_key))


STEPS = {
    "node": new_node,
    "draws": draws,
    "ask": asked,
    "network": tried_the_network,
    "shaken-hands": shaken_hands,
    "starts": lambda name: NODES[name].starts(),
    "unreadable": unreadable,
    "fails": fails,
    "works": works,
    "reset": lambda name, key: NODES[name].is_reset(from_hex(key)),
    "head": new_head,
    "admit": admits,
    "message-3": accepts_message_3,
    "first-message": lambda name, node_id: HEADS[name].accepts_first_message(from_hex(node_id)),
    "withdraw": lambda name, node_id: HEADS[name].withdraws(from_hex(node_id)),
}
STEPS = {
    command: (lambda step: lambda *words: step(*words) or "ok")(step)
    for command, step in STEPS.items()
}


# One line of the file each


def does(command, *words, stated="ok"):
    """What is stated is bytes, or words."""
    words = [in_hex(word) if isinstance(word, bytes) else str(word) for word in words]
    line = " ".join([command, *words])
    return FILE.case(line, answer(line), in_hex(stated) if isinstance(stated, bytes) else stated)


def hears(side, arrived, *stated):
    words = [in_hex(one) if isinstance(one, bytes) else one for one in stated]
    does("line", side, arrived, stated=" ".join(words) or "-")


def says_who(message, stated):
    data = message if isinstance(message, bytes) else cbor.encoded(message)
    does("here", data, stated=stated)


def proves(message, stated, pair=NODE, asks=HEAD, number=None):
    """The Head has asked with this number, and the key was in the answer before."""
    key = pair if isinstance(pair, bytes) else pair.encoded_key
    does("proof", key, asks.name, number or NUMBER, message, stated=stated)


def may_join(message, stated, pair=NODE, needs=1):
    does("check-admission", pair.name, needs, message, stated=stated)


# The parts of the messages. The numbers are those of 05-joining.cddl.

OFFER = descriptor(STICK, STICK_FACTS)
SIMPLE_OFFER = descriptor(SIMULATED)
NUMBER, OTHER_NUMBER = digest(b"a number"), digest(b"another number")
# The private halves of the fresh key of the node, and of the one-time key of the computer.
FRESH, ONCE = digest(b"a fresh private key"), digest(b"a one-time private key")
FRESH_KEY, NONCE = p256.public_key(FRESH), digest(b"a nonce")[:13]
HEADER = cbor.write({16: joining.KIND})
ENTRIES = {"number": 1, "node": 2, "hash": 3, "head": 4, "fresh": 5}
# What stands in every sealed message: {1: 10} and {1: -25}. Then the context from which its key is
# derived, and what stands in front of the digest in what is authenticated.
CONTENT, RECIPIENT = from_hex("a1010a"), from_hex("a1013818")
KDF_CONTEXT = from_hex("840a83f6f6f683f6f6f682188044a1013818")
IN_FRONT_OF_THE_DIGEST = from_hex("8367456e637279707443a1010a5820")
FIRST_KEY = b"\x5a\x01", digest(b"a first key")
# These addresses are for examples only (RFC 5737 and RFC 3849).
ADDRESS = bytes([192, 0, 2, 20, 0x16, 0x34])
ADDRESS_6 = bytes.fromhex("20010db8000000000000000000000014" + "1634")
WIFI = b"a network for tests", b"never used at home"
MISTYPED = b"a network for tests", b"never used at hone"


def other_key(message, signature):
    """Another public key to which this signature of the node belongs as well, as it stands in a
    record. Anybody can compute it (SEC 1, section 4.1.6). Nobody knows its private key."""
    r, s = signature[:32], ecdsa.number_of(signature[32:])
    found = []
    x, y = p256.point_with(r)
    for point in ((x, y), (x, p256.PRIME - y)):
        sum_of_both = p256.add(
            p256.multiply(s, point),
            p256.multiply(-ecdsa.digest_number(message) % p256.ORDER, p256.BASE),
        )
        inverse = pow(ecdsa.number_of(r), -1, p256.ORDER)
        found.append(ecdsa.write_point(p256.multiply(inverse, sum_of_both)))
    assert all(ecdsa.is_right(key, message, signature) for key in found)
    found.remove(NODE.public)
    return cbor.write(credential.write_key(*found))


def line_of(mark, message, check=None):
    """A line without its ends, letter by letter."""
    check = digest(message)[:4] if check is None else check
    return mark + b" " + message.hex().encode() + b" " + check.hex().encode()


def asks(message):
    return line_of(b"nona-ask", message)


def replies(message):
    return line_of(b"nona-answer", message)


def here(stage=0, keys=(NODE.encoded_key,), needs=1, version=0):
    return [0, version, stage, list(keys), needs]


def agreement(pair=NODE, offer=OFFER, **others):
    """What a proof says: whoever has this key joins this Head with this offer."""
    entries = {1: NUMBER, 2: pair.name, 3: digest(offer), 4: HEAD.name, 5: FRESH_KEY}
    others = {ENTRIES.get(name, name): value for name, value in others.items()}
    return {label: value for label, value in (entries | others).items() if value is not ...}


def is_proven(pair=NODE, offer=OFFER, **others):
    """What the computer learns from a good proof."""
    content = agreement(pair, offer, **others)
    words = digest(offer), content[ENTRIES["fresh"]], digest(cbor.write(content))
    return " ".join(["is", *map(in_hex, words)])


def proof(content=None, by=(NODE,), offer=OFFER, header=HEADER, **others):
    made = record(agreement() if content is None else content, *by, header=header, **others)
    return cbor.encoded([1, offer, [made]])


def admission(root=None, by=None, own=None, first=FIRST_KEY, address=ADDRESS, network=WIFI):
    """The credential of the Head is called by here, because head() makes one."""
    parts = root_of(ROOT) if root is None else root, head() if by is None else by
    parts += (node() if own is None else own,)
    settings = None if network is None else [1, *network]
    return cbor.encoded([*parts, [0, *first], address, settings])


def is_admitted(by=HEAD, address=ADDRESS, network=WIFI):
    words = map(in_hex, (by.name, *FIRST_KEY, address))
    return " ".join(["is", *words, as_network(network)])


OF_PAYLOAD = digest(cbor.write(agreement()))
# The public key of this one begins with a zero.
BEGINS_AS_0 = digest(b"a private key 9")
BEGINS_WITH_0 = p256.public_key(BEGINS_AS_0)
assert BEGINS_WITH_0[0] == 0
# No point of the curve has the first two as its x. The others are not below the prime: itself, one
# whose remainder would do, and the highest one.
NO_KEYS = [
    number.to_bytes(32, "big")
    for number in (1, p256.PRIME - 1, p256.PRIME, p256.PRIME + 5, 2**256 - 1)
]
assert not any(map(p256.point_with, NO_KEYS))


def sealed(text, fresh_key=FRESH_KEY, of_payload=OF_PAYLOAD, once=ONCE, nonce=NONCE):
    """What goes out for a node that has this fresh key, and has signed a payload with this digest."""
    secret = p256.shared_secret(once, fresh_key)
    key = hkdf.expand(hkdf.extract(b"", secret), KDF_CONTEXT, aes_ccm.KEY_SIZE)
    text = aes_ccm.seal(key, nonce, IN_FRONT_OF_THE_DIGEST + of_payload, text)
    recipient = [RECIPIENT, {-1: one_time_key(p256.public_key(once))}, b""]
    return [2, [CONTENT, {5: nonce}, text, [recipient]]]


def one_time_key(x):
    return {1: 2, -1: 1, -2: x, -3: False}


def seals(text, fresh_key=FRESH_KEY, of_payload=OF_PAYLOAD, once=ONCE, nonce=NONCE):
    message = cbor.encoded(sealed(text, fresh_key, of_payload, once, nonce))
    does("seal", fresh_key, of_payload, once, nonce, text, stated=message)
    return message


def opens(message, stated, private_key=FRESH, of_payload=OF_PAYLOAD):
    """Stated is what was sealed, or why the node refuses it."""
    data = message if isinstance(message, bytes) else cbor.encoded(message)
    stated = f"is {in_hex(stated)}" if isinstance(stated, bytes) else stated
    does("open", private_key, of_payload, data, stated=stated)


# The cases


def lines():
    FILE.section("How a line is written, with an end in front of it and one behind it.")
    who = cbor.write([0])
    for side, mark, message in (
        ("computer", b"nona-ask", who),
        ("node", b"nona-answer", cbor.write(here())),
        ("node", b"nona-answer", cbor.write([2])),
    ):
        does("write", side, message, stated=b"\n" + line_of(mark, message) + b"\n")

    FILE.section(
        "How lines are read. Each has one result, apart from empty ones and a last one that"
    )
    FILE.comment("has no end yet.")
    one, two = asks(who), asks(cbor.write([1, HEAD.name, NUMBER]))
    hears("node", b"\n" + one + b"\n", who)
    for end in (b"\n", b"\r", b"\r\n", b"\n\r", b"\n\n\n"):
        hears("node", one + end + two + end, who, from_hex(two.split()[1].decode()))
    hears("node", b"")
    hears("node", b"\n\r\n\n")
    hears("node", one)
    hears("node", one + b"\n" + two[:-1], who)
    hears("computer", b"\n" + replies(cbor.write([2])) + b"\n", cbor.write([2]))

    FILE.comment("What a boot loader says, and what a side has written itself.")
    boot = b"ESP-ROM:esp32s3-20210327\r\nBuild:Mar 27 2021\r\nrst:0x1 (POWERON),boot:0x8\r\n"
    hears("computer", boot + b"\n" + replies(who) + b"\n", "foreign", "foreign", "foreign", who)
    hears("computer", b"\n" + one + b"\n\n" + replies(who) + b"\n", "foreign", who)
    hears("node", b"\n" + replies(who) + b"\n\n" + one + b"\n", "foreign", who)
    hears("node", b"\x00\xff\x1b[2J\n" + one + b"\n", "foreign", who)
    FILE.comment("The mark has to stand at the beginning, and to be the whole word.")
    for wrong in (b" " + one, b"nona-ask", b"nona-ask\t8100 9037f92b", b"NONA-ASK 8100 9037f92b",
                  b"nona-asks 8100 9037f92b", b"nona-as 8100 9037f92b", b"nona-answer 8100 9037f92b",
                  b"\x00" + one):  # fmt: skip
        hears("node", wrong + b"\n", "foreign")

    FILE.comment(
        "A line that has lost its end. The next one hangs on to the rest, and both are lost."
    )
    hears("node", two[:60] + one + b"\n", "garbled")
    FILE.comment("If there is an end in front of each line, only the first one is lost.")
    hears("node", b"\n" + two[:60] + b"\n" + one + b"\n", "garbled", who)
    FILE.comment("A line that has lost something in the middle: one digit, two, or sixty-four.")
    for size in (1, 2, 64):
        hears("node", two[:20] + two[20 + size :] + b"\n", "garbled")
    FILE.comment("One digit is another one, in the message and in the check.")
    hears("node", b"nona-ask 8101 9037f92b\n", "garbled")
    hears("node", b"nona-ask 8100 9037f92a\n", "garbled")
    FILE.comment("The check of the first two bytes only, and one with more or fewer digits.")
    for check in (b"9037", b"9037f9", b"9037f92", b"9037f92be", b"9037f92be4"):
        hears("node", b"nona-ask 8100 " + check + b"\n", "garbled")
    FILE.comment("Other digits, other spaces, something missing, and something that is too much.")
    for wrong in (b"nona-ask 8100 9037F92B", b"nona-ask 810g 9037f92b", b"nona-ask 810 9037f92b",
                  b"nona-ask  8100 9037f92b", b"nona-ask 8100  9037f92b", b"nona-ask 8100 9037f92b ",
                  b"nona-ask 8100\t9037f92b", b"nona-ask 81 00 9037f92b", b"nona-ask 81009037f92b",
                  b"nona-ask 8100", b"nona-ask 8100 ", b"nona-ask ", b"nona-ask  9037f92b",
                  b"nona-ask 0x8100 9037f92b", b"nona-ask 8100 9037f92b 9037f92b",
                  b"nona-ask 8100 9037f92b\x00"):  # fmt: skip
        hears("node", wrong + b"\n", "garbled")
    FILE.comment("Large digits in the message, and an odd number of digits. The check would be right.")
    large, one_digit_less = line_of(b"nona-ask", b"\xf6"), line_of(b"nona-ask", b"\x08\x10")
    hears("node", large + b"\n", b"\xf6")
    hears("node", large.replace(b"f6", b"F6", 1) + b"\n", "garbled")
    hears("node", one_digit_less.replace(b"0810", b"810") + b"\n", "garbled")
    hears("node", one.replace(b"8100", b"81000") + b"\n", "garbled")
    hears("node", line_of(b"nona-ask", b"\x81").replace(b"81", b"810", 1) + b"\n", "garbled")
    FILE.comment("No message at all, with the check that belongs to it.")
    hears("node", line_of(b"nona-ask", b"") + b"\n", "garbled")
    FILE.comment(
        "The check of a message that is none is right, too. What it holds is another matter."
    )
    hears("node", asks(b"\xff") + b"\n", b"\xff")

    FILE.comment("9,000 characters, and then one more. The line after that is read again.")
    longest = bytes((joining.LONGEST_LINE - len(b"nona-ask  01234567")) // 2)
    assert len(asks(longest)) == joining.LONGEST_LINE
    hears("node", asks(longest) + b"\n", longest)
    hears("node", asks(longest) + b"0\n" + one + b"\n", "too-long", who)
    hears("node", asks(longest)[:-1] + b"\n" + one + b"\n", "garbled", who)
    FILE.comment(
        "With the other mark the longest whole line has 8,999. One byte more makes it 9,001."
    )
    longest = longest[:-2]
    assert len(replies(longest)) == joining.LONGEST_LINE - 1
    hears("computer", replies(longest) + b"\n", longest)
    hears("computer", replies(longest + b"\0") + b"\n", "too-long")
    FILE.comment("The length comes first, also if the mark is another one.")
    hears("node", b"y" * 9000 + b"\n", "foreign")
    hears("node", b"y" * 9001 + b"\r" + one + b"\r", "too-long", who)


def longest_messages():
    FILE.section("The longest messages fit into a line: a proof with a descriptor of 4,096 bytes,")
    FILE.comment("and an admission with a credential of 1,024 bytes, or with ten root keys.")
    offer = descriptor(filled(4096))
    message = proof(agreement(offer=offer), offer=offer)
    does("write", "node", message, stated=b"\n" + replies(message) + b"\n")
    proves(message, is_proven(offer=offer))
    longest = {"address": ADDRESS_6, "network": (b"n" * 32, b"p" * 64)}
    own = node(by=TEN, tags=tagged("2" * 29, "0" + "b" * 31, "1" + "b" * 31))
    assert len(own) == credential.MOST_BYTES
    realm = realm_of(*TEN)
    for text in (
        admission(by=SIGNS_TEN_TIMES, own=own, **longest),
        admission(root_of(*TEN), head(by=TEN, realm=realm), node(realm=realm), **longest),
    ):
        may_join(text, is_admitted(**longest))
        message = seals(text)
        does("write", "computer", message, stated=b"\n" + asks(message) + b"\n")
        opens(message, text)


def who_is_there():
    FILE.section("The first 16 digits of an ID.")
    for pair in (NODE, HEAD):
        name = pair.name.hex()
        does("digits", pair.name, stated=" ".join(name[at : at + 4] for at in range(0, 16, 4)))

    FILE.section("The answer to the first question.")
    key = in_hex(NODE.encoded_key)
    for stage in range(7):
        says_who(here(stage), f"is {stage} {key} 1")
    says_who(here(needs=0), f"is 0 {key} 0")
    FILE.comment("Only a node that is damaged may have no key.")
    says_who(here(6, keys=()), "is 6 - 1")
    for stage in range(6):
        says_who(here(stage, keys=()), "refused bad-content")

    FILE.comment("Another version. Whatever stands behind the number is of no interest.")
    for version in (1, 23, 24, 2**32, 2**63 - 1, -1, -(2**63)):
        says_who(here(version=version), f"version {version}")
    for rest in ([], [None], ["anything", {1: 2}], [0, [NODE.encoded_key], 1, 1]):
        says_who([0, 1, *rest], "version 1")
    FILE.comment("No answer to this question in any version.")
    for wrong in ([], [0], [1, 0], [-1, 0], [0, None], [0, "0"], [0, [0]], [False, 0],
                  [0, False], {0: 0}, 0, None, b"", [[0, 0]]):  # fmt: skip
        says_who(wrong, "refused malformed")
    good = cbor.write(here())
    longer, without_end = b"\x98\x05" + good[1:], b"\x9f" + good[1:] + b"\xff"
    for wrong in (b"", good + b"\0", good[:-1], longer, without_end):
        says_who(wrong, "refused malformed")
    FILE.comment("This version, with something missing, something too much, or something wrong.")
    entry = NODE.encoded_key
    for wrong in (
        here()[:4], [*here(), 0], here(7), here(-1), here("0"), here(None), here(needs=2),
        here(needs=-1), here(needs=True), here(needs=None), here(keys=(entry, entry)),
        here(keys=(entry, OTHER_NODE.encoded_key)), here(6, keys=(entry, entry)),
        here(keys=(NODE.key,)), here(keys=(b"",)), here(keys=(NODE.public,)),
        here(keys=(entry + b"\0",)), here(keys=(cbor.write({**NODE.key, 3: ES256}),)),
        here(keys=(None,)), [0, 0, 0, entry, 1],
    ):  # fmt: skip
        says_who(wrong, "refused bad-content")
    says_who(here(keys=(cbor.write(OFF_CURVE),)), "refused bad-key")
    says_who(here(6, keys=(cbor.write(OFF_CURVE),)), "refused bad-key")


def who_are_you_really():
    FILE.section("The second question.")
    for pair, number in ((HEAD, NUMBER), (OTHER_HEAD, OTHER_NUMBER), (HEAD, bytes(32))):
        stated = cbor.write([1, pair.name, number])
        does("question", pair.name, number, stated=stated)

    FILE.section("The answer to it, and what the computer learns from that: the hash of the")
    FILE.comment("descriptor, the fresh key of the node, and the digest of what it has signed.")
    proves(proof(), is_proven())
    simple = proof(agreement(offer=SIMPLE_OFFER), offer=SIMPLE_OFFER)
    proves(simple, is_proven(offer=SIMPLE_OFFER))
    theirs = proof(agreement(OTHER_NODE), [OTHER_NODE])
    proves(theirs, is_proven(OTHER_NODE), pair=OTHER_NODE)
    FILE.comment("The second signature that fits the same record. Anybody can compute it.")
    content = cbor.write(agreement())
    other = other_signature(signature_of(NODE, covered(content, HEADER)))
    proves(proof(content, signatures=[[OWN, {}, other]]), is_proven())
    FILE.comment("A fresh key that is small, or begins with a zero.")
    for fresh_key in (bytes(32), BEGINS_WITH_0):
        proves(proof(agreement(fresh=fresh_key)), is_proven(fresh=fresh_key))

    FILE.comment(
        "A node that cannot do it says why. An unknown reason is a number like all others."
    )
    for reason in (12, 19, 20, 1, 65535):
        proves(cbor.write([1, reason]), f"reason {reason}")
    for wrong in (
        [1, 0], [1, 65536], [1, -12], [1, None], [2, 12], [0, 12], [1, 12, 12], [1], [1, [12]],
    ):  # fmt: skip
        proves(cbor.write(wrong), "refused malformed")

    FILE.comment("Something else than an answer to this question.")
    _, offer, proofs = cbor.read_item(proof())
    for wrong in (
        [1, offer], [1, offer, proofs, 0], [2, offer, proofs], [0, offer, proofs],
        [1, offer, []], [1, offer, proofs * 2], [1, offer, proofs[0]], [1, offer, [None]],
        [1, None, proofs], [1, cbor.read_item(offer), proofs],
        [1, offer, [cbor.read_item(proofs[0])]], {1: offer}, [True, offer, proofs],
    ):  # fmt: skip
        proves(cbor.write(wrong), "refused malformed")
    proves(proof() + b"\0", "refused malformed")
    proves(proof()[:-1], "refused malformed")
    proves(b"", "refused malformed")

    FILE.comment("The record does not have the form of a signed one.")
    signed = [[OWN, {}, signature_of(NODE, covered(content, HEADER))]]
    for wrong in (
        proof(signatures=[]), proof(unprotected={1: -9}), proof(header=b""),
        proof(header=cbor.write({})), proof(header=cbor.write({16: 1})),
        proof(header=cbor.write({1: -9, 16: joining.KIND})),
        proof(signatures=[[OWN, {4: NODE.name}, signed[0][2]]]),
        cbor.write([1, OFFER, [cbor.write([HEADER, {}, content, signed, None])]]),
        cbor.write([1, OFFER, [cbor.write([HEADER, {}, agreement(), signed])]]),
        cbor.write([1, OFFER, [b""]]),
    ):  # fmt: skip
        proves(wrong, "refused malformed")

    FILE.comment("A record of another kind, signed by the node itself.")
    almost = f"{joining.KIND}2", "application/x.nona.Joining"
    for kind in (credential.KIND, LEASE, "", *almost):
        proves(proof(header=cbor.write({16: kind})), "refused kind")

    FILE.comment("The form of the record comes before the kind, and the kind before the payload.")
    other_kind = cbor.write({16: credential.KIND})
    proves(proof(header=other_kind, signatures=[]), "refused malformed")
    proves(proof(b"\xff", header=other_kind), "refused kind")

    FILE.comment("A payload with an entry missing, one too many, or one of another form.")
    for name in ENTRIES:
        proves(proof(agreement(**{name: ...})), "refused bad-content")
        for wrong in (None, b"", bytes(31), bytes(33), 1, "x" * 32):
            proves(proof(agreement(**{name: wrong})), "refused bad-content")
    for wrong in (
        agreement() | {6: b""}, agreement() | {0: 0}, [*agreement().values()], {}, None,
        renamed(agreement(), {5: 6}), Pairs(reversed(agreement().items())),
        Raw(cbor.write(agreement()) + b"\0"), Raw(b""),
    ):  # fmt: skip
        proves(proof(cbor.encoded(wrong)), "refused bad-content")

    FILE.comment(
        "Signed for another number: the one before this, or one that somebody has foreseen."
    )
    proves(proof(agreement(number=OTHER_NUMBER)), "refused other-number")
    proves(proof(), "refused other-number", number=OTHER_NUMBER)
    for near in (flipped(NUMBER, 0, 0x80), flipped(NUMBER, 31)):
        proves(proof(agreement(number=near)), "refused other-number")
    FILE.comment("Signed for another Head, which has asked with the same number.")
    proves(proof(agreement(head=OTHER_HEAD.name)), "refused other-head")
    proves(proof(), "refused other-head", asks=OTHER_HEAD)
    for near in (flipped(HEAD.name, 0, 0x80), flipped(HEAD.name, 31)):
        proves(proof(agreement(head=near)), "refused other-head")
    FILE.comment(
        "A device shows the key of another node, with a record of its own or one of that node."
    )
    proves(proof(agreement(OTHER_NODE), [OTHER_NODE]), "refused other-node")
    proves(proof(agreement(NODE), [OTHER_NODE]), "refused not-authentic")
    proves(proof(), "refused other-node", pair=OTHER_NODE)
    for near in (flipped(NODE.name, 0, 0x80), flipped(NODE.name, 31)):
        proves(proof(agreement(node=near)), "refused other-node")
    FILE.comment("It shows the key of the Head itself.")
    proves(proof(agreement(HEAD), [NODE]), "refused not-authentic", pair=HEAD)
    FILE.comment("It shows another key to which the signature of the node belongs as well.")
    signature = signature_of(NODE, covered(content, HEADER))
    second = other_key(covered(content, HEADER), signature)
    proves(proof(content, signatures=[[OWN, {}, signature]]), "refused other-node", pair=second)
    FILE.comment("Somebody has put another descriptor beside the record.")
    proves(proof(offer=SIMPLE_OFFER), "refused other-descriptor")
    proves(proof(offer=flipped(OFFER, len(OFFER) - 1)), "refused other-descriptor")
    proves(proof(offer=b""), "refused other-descriptor")
    for near in (flipped(digest(OFFER), 0, 0x80), flipped(digest(OFFER), 31)):
        proves(proof(agreement(hash=near)), "refused other-descriptor")

    FILE.comment("There has to be one signature, by this key, over exactly this record.")
    proves(proof(by=[NODE, NODE]), "refused signatures")
    proves(proof(by=[NODE, RECORDS]), "refused signatures")
    proves(proof(own=cbor.write({1: ES256})), "refused signatures")
    for wrong in (
        proof(by=[RECORDS]), proof(context="Signature1"), proof(external=b"\0"),
        proof(content, signatures=[[OWN, {}, signature_of(NODE, covered(content))]]),
        proof(content, signatures=[[OWN, {}, b""]]),
        proof(content, signatures=[[OWN, {}, signed[0][2] + b"\0"]]),
        proof(content, signatures=[[OWN, {}, bytes(64)]]),
        *(proof(content, signatures=[[OWN, {}, flipped(signed[0][2], n)]]) for n in (0, 31, 32, 63)),
    ):  # fmt: skip
        proves(wrong, "refused not-authentic")

    FILE.comment("The fresh key is none: no point has this x, or it is not below the prime.")
    for wrong in NO_KEYS:
        proves(proof(agreement(fresh=wrong)), "refused bad-key")

    FILE.comment(
        "The node has signed for a descriptor that the Head refuses (chapter 4, section 4)."
    )
    for offer, name in (
        (b"", "malformed"),
        (b"\xa0", "malformed"),
        (descriptor(SIMULATED, version=1), "version"),
        (descriptor({0: SIMULATED[1]}), "bad-content"),
        (descriptor({1: shown(5, text(0), access=3, tier=1)}), "bad-content"),
        (descriptor({3: done(3, about=None)}), "registry"),
        (bytes(4097), "too-long"),
    ):
        proves(proof(agreement(offer=offer), offer=offer), f"refused {name}")

    FILE.comment("Two things are wrong. The first check that fails decides.")
    everything = {"number": OTHER_NUMBER, "head": OTHER_HEAD.name, "node": OTHER_NODE.name}
    everything["fresh"] = NO_KEYS[0]
    wrong = proof(agreement(**everything), [RECORDS, RECORDS], offer=b"")
    for name in ("number", "head", "node"):
        stated = {"number": "other-number", "head": "other-head", "node": "other-node"}[name]
        proves(wrong, f"refused {stated}")
        del everything[name]
        wrong = proof(agreement(**everything), [RECORDS, RECORDS], offer=b"")
    proves(wrong, "refused other-descriptor")
    content = agreement(offer=b"", **everything)
    proves(proof(content, [RECORDS, RECORDS], offer=b""), "refused signatures")
    proves(proof(content, [RECORDS], offer=b""), "refused not-authentic")
    proves(proof(content, offer=b""), "refused bad-key")
    proves(proof(agreement(offer=b""), offer=b""), "refused malformed")


def admissions():
    FILE.section("The admission, as the Head writes it.")
    parts = root_of(ROOT), head(), node()
    for address, network in ((ADDRESS, WIFI), (ADDRESS_6, None), (ADDRESS, (b"n" * 32, b"p" * 64)),
                             (ADDRESS, (b"open", b""))):  # fmt: skip
        words = [*parts, *FIRST_KEY, address, as_network(network)]
        does("admission", *words, stated=admission(address=address, network=network))

    FILE.section("What the node makes of it.")
    may_join(admission(), is_admitted())
    may_join(admission(address=ADDRESS_6), is_admitted(address=ADDRESS_6))
    may_join(admission(network=None), is_admitted(network=None), needs=0)
    for network in ((b"n", b""), (b"n" * 32, b"p" * 64), (b"\x00\xff", b"\x00")):
        may_join(admission(network=network), is_admitted(network=network))
    FILE.comment("Tags, the highest and the lowest epoch, two root keys, and a Head with two keys for")
    FILE.comment("records.")
    may_join(admission(own=node(tags=tagged("light", "kitchen"))), is_admitted())
    for epoch in (2**32 - 1, 0):
        may_join(admission(by=head(epoch=epoch)), is_admitted())
    both = realm_of(ROOT, SECOND_ROOT)
    roots = ROOT, SECOND_ROOT
    two_roots = admission(root_of(*roots), head(by=roots, realm=both), node(realm=both))
    may_join(two_roots, is_admitted())
    keys = [RECORDS.key, MORE_RECORDS.key]
    may_join(admission(by=head(keys=keys), own=node(by=(RECORDS, MORE_RECORDS))), is_admitted())
    FILE.comment("Another realm and another Head, for a node that belongs to none.")
    realm = realm_of(OTHER_ROOT)
    other = admission(
        root_of(OTHER_ROOT),
        head(OTHER_HEAD, (OTHER_ROOT,), realm=realm, keys=[OTHER_RECORDS.key]),
        node(by=(OTHER_RECORDS,), realm=realm, signer=OTHER_HEAD.name),
    )
    may_join(other, is_admitted(OTHER_HEAD))

    FILE.comment("It does not have the right form.")
    whole = cbor.read_item(admission())
    for place, *wrong in (
        (0, None, "", [ROOT.key]),
        (1, None, cbor.read_item(head())),
        (2, None, {}),
        (3, None, [], [0, *FIRST_KEY, 0], [0, FIRST_KEY[0]], [1, *FIRST_KEY], [None, *FIRST_KEY],
         [0, b"\x5a", FIRST_KEY[1]], [0, b"\x5a\x01\x02", FIRST_KEY[1]], [0, b"", FIRST_KEY[1]],
         [0, FIRST_KEY[0], bytes(31)], [0, FIRST_KEY[0], bytes(33)], [0, FIRST_KEY[0], None]),
        (4, None, b"", bytes(4), bytes(5), bytes(7), bytes(16), bytes(17), bytes(19), "192.0.2.20"),
        (5, False, [], [1], [1, b"n"], [1, b"n", b"p", b""], [0, b"n", b"p"], [2, b"n", b"p"],
         [1, b"", b"p"], [1, b"n" * 33, b"p"], [1, b"n", b"p" * 65], [1, "n", b"p"], [1, b"n", "p"],
         [1, b"n", None]),
    ):  # fmt: skip
        for value in wrong:
            parts = [*whole[:place], value, *whole[place + 1 :]]
            may_join(cbor.encoded(parts), "refused malformed")
    for wrong in (whole[:5], [*whole, None], [2, *whole], [2, whole], {}, None, [2]):
        may_join(cbor.encoded(wrong), "refused malformed")
    may_join(admission() + b"\0", "refused malformed")
    may_join(admission()[:-1], "refused malformed")
    may_join(b"", "refused malformed")

    FILE.comment("The root and the credentials: a few of the refusals of chapter 1.")
    for wrong, name in (
        (admission(root=b"\x80"), "malformed"),
        (admission(root=root_of(*many(14))), "too-long"),
        (admission(root=cbor.write([OFF_CURVE])), "bad-key"),
        (admission(root=root_of(OTHER_ROOT)), "other-realm"),
        (admission(by=node()), "role"),
        (admission(by=head(by=(OTHER_ROOT,))), "not-authentic"),
        (admission(by=b"\x80"), "malformed"),
        (admission(own=head()), "role"),
        (admission(own=node(by=(OTHER_RECORDS,))), "not-authentic"),
        (admission(own=node(signer=OTHER_HEAD.name)), "other-signer"),
        (admission(own=node(realm=realm)), "other-realm"),
        (admission(own=b""), "malformed"),
        (admission(own=b"\x80"), "malformed"),
    ):
        may_join(wrong, f"refused {name}")
    FILE.comment("A node has no clock, so nobody can make a Client of it.")
    may_join(admission(own=client(NODE)), "refused no-clock")

    FILE.comment("It is for another node.")
    may_join(admission(own=node(OTHER_NODE)), "refused other-node")
    may_join(admission(), "refused other-node", pair=OTHER_NODE)
    FILE.comment("The settings are not those that the node needs.")
    may_join(admission(network=None), "refused network")
    may_join(admission(), "refused network", needs=0)
    FILE.comment("Two things are wrong. The first check that fails decides.")
    for wrong, name in (
        (admission(root=b"\x80", address=bytes(5)), "malformed"),
        (admission(root=cbor.write([OFF_CURVE]), address=bytes(5)), "malformed"),
        (admission(root=cbor.write([OFF_CURVE]), by=b""), "bad-key"),
        (admission(by=head(by=(OTHER_ROOT,)), own=b""), "not-authentic"),
        (admission(own=node(by=(OTHER_RECORDS,)), network=None), "not-authentic"),
        (admission(own=node(OTHER_NODE), network=None), "other-node"),
    ):
        may_join(wrong, f"refused {name}")



def the_seal():
    the_published_examples()
    FILE.section("How an admission is sealed for a node, and how the node opens it.")
    text = admission()
    for some in (text, admission(network=None)):
        opens(seals(some), some)
    FILE.comment("For other proofs, with other one-time keys and other nonces.")
    for fresh, once in ((ONCE, FRESH), (FRESH, BEGINS_AS_0), (BEGINS_AS_0, ONCE)):
        words = p256.public_key(fresh), digest(fresh), once, digest(once)[:13]
        opens(seals(text, *words), text, fresh, digest(fresh))
    FILE.comment("The shared secret begins with a zero.")
    once = digest(b"a private key 1110")
    assert p256.shared_secret(once, FRESH_KEY)[0] == 0
    opens(seals(text, FRESH_KEY, OF_PAYLOAD, once), text)
    FILE.comment("Two private keys have the same x. They make the same message, and both open it.")
    message = seals(text, FRESH_KEY, OF_PAYLOAD, other_half(ONCE))
    assert message == cbor.encoded(sealed(text))
    opens(message, text, other_half(FRESH))
    FILE.comment("Sizes around the block of the cipher, nothing at all, and the largest one.")
    for size in (0, 1, 15, 16, 17, 4088):
        some = bytes(place % 251 for place in range(size))
        opens(seals(some), some)

    FILE.section("What a node cannot open. Here the text is a short one, and no admission.")
    text = b"what is sealed here"
    message = sealed(text)
    opens(message, text)
    FILE.comment("It is for another proof, one with another key or one with the same key.")
    opens(message, "refused not-authentic", ONCE)
    for near in (bytes(32), flipped(OF_PAYLOAD, 0, 0x80), flipped(OF_PAYLOAD, 31)):
        opens(message, "refused not-authentic", of_payload=near)
    FILE.comment("The nonce, the text or its tag has another bit, or a byte more or less.")
    _, (_, _, ciphertext, recipients) = message
    for wrong in (flipped(NONCE, 0, 0x80), flipped(NONCE, 12)):
        opens([2, [CONTENT, {5: wrong}, ciphertext, recipients]], "refused not-authentic")
    last = len(ciphertext) - 1
    for wrong in (flipped(ciphertext, 0, 0x80), flipped(ciphertext, last - 8),
                  flipped(ciphertext, last - 7, 0x80), flipped(ciphertext, last), ciphertext[:-1],
                  ciphertext[1:], ciphertext + b"\0", bytes(8)):  # fmt: skip
        opens([2, [CONTENT, {5: NONCE}, wrong, recipients]], "refused not-authentic")
    FILE.comment("The one-time key is another one, or none.")
    for x in (FRESH_KEY, bytes(32), (5).to_bytes(32, "big")):
        opens(with_key(message, one_time_key(x)), "refused not-authentic")
    for x in NO_KEYS:
        opens(with_key(message, one_time_key(x)), "refused bad-key")

    FILE.comment("It does not have the right form: one part after the other.")
    right, key = message[1], one_time_key(p256.public_key(ONCE))
    for place, *wrong in (
        (0, None, b"", b"\xa0", {1: 10}, b"\xa1\x01\x18\x0a",
         *map(cbor.write, ({1: 1}, {1: 11}, {1: -25}, {1: 10, 5: NONCE}))),
        (1, None, {}, {5: NONCE[1:]}, {5: NONCE + b"\0"}, {5: None}, {6: NONCE}, {5: NONCE, 6: b""},
         {4: b"", 5: NONCE}, {1: 10, 5: NONCE}, cbor.write({5: NONCE})),
        (2, None, b"", bytes(7), bytes(4097), "x" * 27, [ciphertext]),
        (3, None, [], recipients * 2, recipients[0], {}),
    ):  # fmt: skip
        for value in wrong:
            parts = [*right[:place], value, *right[place + 1 :]]
            opens([2, parts], "refused malformed")
    for place, *wrong in (
        (0, None, b"", b"\xa0", {1: -25}, b"\xa1\x01\x39\x00\x18",
         *map(cbor.write, ({1: -26}, {1: -27}, {1: -29}, {1: -6}, {1: -25, 4: b""}))),
        (1, None, {}, {-1: None}, {-2: key}, {4: b"", -1: key}, {1: -25, -1: key},
         cbor.write({-1: key})),
        (2, None, b"\0", ""),
    ):  # fmt: skip
        for value in wrong:
            one = [*recipients[0][:place], value, *recipients[0][place + 1 :]]
            opens([2, [*right[:3], [one]]], "refused malformed")
    for one in (recipients[0][:2], [*recipients[0], []]):
        opens([2, [*right[:3], [one]]], "refused malformed")
    x = key[-2]
    for wrong in (
        {**key, 1: 1}, {**key, 1: 3}, {**key, 1: True}, {**key, -1: 0}, {**key, -1: 2},
        {**key, -1: True}, {**key, -2: x[1:]}, {**key, -2: x + b"\0"}, {**key, -2: None},
        {**key, -3: True}, {**key, -3: 0}, {**key, -3: None}, {**key, -3: bytes(32)},
        {1: 2, -1: 1, -2: x}, {1: 2, 2: b"", -1: 1, -2: x, -3: False},
        {1: 2, 3: -25, -1: 1, -2: x, -3: False}, {**key, -4: b""}, [*key.values()], cbor.write(key),
        Pairs(reversed(key.items())),
    ):  # fmt: skip
        opens(with_key(message, wrong), "refused malformed")
    FILE.comment("The whole message is another one, among them an admission that is not sealed.")
    whole, clear = cbor.encoded(message), cbor.read_item(admission())
    for wrong in (
        [2], [2, None], [2, {}], [2, []], [2, right[:3]], [2, [*right, None]], [1, right],
        [None, right], [True, right], [2, right, None], right, whole[:-1], whole + b"\0", b"",
        b"\x82\x02\xd8\x60" + cbor.encoded(right), clear, [2, *clear], [2, clear], [2, admission()],
    ):  # fmt: skip
        opens(wrong, "refused malformed")
    FILE.comment("The form comes before the key, and the key before the text.")
    bad = with_key(message, one_time_key(NO_KEYS[0]))
    opens([2, [*bad[1][:2], bytes(7), bad[1][3]]], "refused malformed")
    opens([2, [*bad[1][:2], bytes(8), bad[1][3]]], "refused bad-key")


def the_published_examples():
    """Three keys that the COSE working group has derived with this method, each for another use. No
    line of the file shows that, because no side would hand out a key."""
    for name, *words, secret, key in published.read("cose-wg-ecdh-es.txt"):
        private_key, ephemeral, context = map(from_hex, words)
        algorithm, _, _, (bits, recipient) = cbor.read_item(context)
        assert context == seal.kdf_context(algorithm, bits // 8, recipient), name
        assert p256.shared_secret(private_key, ephemeral).hex() == secret, name
        assert seal.derive(private_key, ephemeral, context, bits // 8).hex() == key, name


def other_half(private_key):
    """The private key with the other y."""
    return (p256.ORDER - int.from_bytes(private_key, "big")).to_bytes(32, "big")


def with_key(message, key):
    """The same with something else in the place of the one-time key."""
    _, (*parts, [[header, _, nothing]]) = message
    return [2, [*parts, [[header, {-1: key}, nothing]]]]


def answers():
    FILE.section("The answer to an admission.")
    does("stored", cbor.write([2]), stated="yes")
    for reason in (12, 19, 20, 21, 65535):
        does("stored", cbor.write([2, reason]), stated=f"reason {reason}")
    for wrong in (
        [1], [0], [], [2, 0], [2, 65536], [2, None], [2, 12, 0], [1, 12], [2, [12]], 2, {},
    ):  # fmt: skip
        does("stored", cbor.write(wrong), stated="refused malformed")
    does("stored", b"", stated="refused malformed")
    does("stored", cbor.write([2]) + b"\0", stated="refused malformed")


# The stories


def story(title):
    FILE.blank()
    FILE.story(title)


class Table:
    """A node n, and a Head h at the other end of its cable."""

    def __init__(self, pair=NODE, offer=OFFER, needs=1):
        self.pair, self.offer, self.needs, self.tries = pair, offer, needs, 0
        does("node", "n", pair.private_key, offer, needs)
        does("head", "h", RECORDS.private_key, root_of(ROOT), head(), ADDRESS)

    def stands(self, stage, keys=None):
        """The first question."""
        keys = [self.pair.encoded_key] if keys is None else keys
        does("ask", "n", cbor.write([0]), stated=cbor.write(here(stage, keys, self.needs)))

    def signs(self, asks=HEAD, number=None, fresh=None):
        """The second question, with a new number, and the answer to it with a fresh key."""
        self.tries += 1
        number = number or digest(b"number %d" % self.tries)
        fresh = fresh or digest(b"fresh %d" % self.tries)
        question = cbor.write([1, asks.name, number])
        does("question", asks.name, number, stated=question)
        does("draws", "n", fresh)
        # Without additional random bytes, as the library of a node signs.
        about = {"number": number, "head": asks.name, "fresh": p256.public_key(fresh)}
        content = cbor.write(agreement(self.pair, self.offer, **about))
        signed = [[OWN, {}, ecdsa.sign(self.pair.private_key, covered(content, HEADER))]]
        made = cbor.write([1, self.offer, [record(content, header=HEADER, signatures=signed)]])
        does("ask", "n", question, stated=made)
        proven = is_proven(self.pair, self.offer, **about)
        proves(made, proven, pair=self.pair, asks=asks, number=number)
        self.proven = p256.public_key(fresh), digest(content)

    def seals(self, text):
        """To the fresh key of the last proof, each time with another one-time key and nonce."""
        self.sealed = getattr(self, "sealed", 0) + 1
        once, nonce = (digest(b"%s %d" % (word, self.sealed)) for word in (b"once", b"nonce"))
        return seals(text, *self.proven, once, nonce[:13])

    def admits(self, network, first=FIRST_KEY, drawn=None, tags="-"):
        """The owner agrees. Drawn is what the Head would take for a first key if it had none."""
        random = digest(b"random %d" % self.tries)
        groups = {} if tags == "-" else tagged(*tags.split(","))
        content = cbor.write(claims(self.pair, about_node(tags=groups)))
        signature = ecdsa.sign(RECORDS.private_key, covered(content), random)
        own = record(content, signatures=[[OWN, {}, signature]])
        made = admission(own=own, first=first, network=network)
        words = [self.pair.encoded_key, tags, random, *(drawn or first), as_network(network)]
        does("admit", "h", *words, stated=made)
        return self.seals(made)

    def is_refused(self, name):
        words = [self.pair.encoded_key, "-", bytes(32), *LATER_KEY, as_network(WIFI)]
        does("admit", "h", *words, stated=f"refused {name}")

    def stores(self, message):
        does("ask", "n", message, stated=cbor.write([2]))

    def says_no(self, message, reason):
        does("ask", "n", message, stated=cbor.write([2, reason]))

    def joins(self, network, **others):
        """A whole try."""
        self.signs()
        message = self.admits(network, **others)
        self.stores(message)
        return message

    def refuses(self, text, reason=20):
        """Whoever asks seals this to the newest key."""
        self.signs()
        self.says_no(self.seals(text), reason)

    def ignores(self, message):
        does("ask", "n", message, stated="nothing")

    def gives_no_proof(self, reason, drawn=None):
        if drawn:
            does("draws", "n", drawn)
        does("ask", "n", cbor.write([1, HEAD.name, NUMBER]), stated=cbor.write([1, reason]))


NEXT_KEY, LATER_KEY = ((name, digest(name)) for name in (b"\x77\x02", b"\x31\x03"))


def message_3(pair=NODE, used=FIRST_KEY, following=NEXT_KEY):
    does("message-3", "h", pair.name, *used, *following)


def a_node_joins():
    story("A node joins")
    it = Table()
    it.stands(0)
    it.signs()
    made = it.admits(WIFI)
    it.stores(made)
    does("stored", cbor.write([2]), stated="yes")
    it.stands(1)
    does("network", "n", 4)
    it.stands(4)
    FILE.comment("The first handshake in the network. The node is at home.")
    message_3()
    does("shaken-hands", "n")
    does("first-message", "h", NODE.name)
    it.stands(5)
    FILE.comment("From now on the cable changes nothing, not even with the same admission.")
    it.gives_no_proof(19)
    it.ignores(made)
    it.is_refused("joined")
    does("starts", "n")
    it.stands(5)
    it.ignores(made)
    FILE.comment("Something wrong gets no answer either.")
    for wrong in (sealed(b""), sealed(b"")[1], admission(), made[:-1], [2], [1, HEAD.name],
                  [1, None, NUMBER], b""):  # fmt: skip
        it.ignores(wrong if isinstance(wrong, bytes) else cbor.encoded(wrong))
    FILE.comment("For none of that it needs its cryptography.")
    does("fails", "n", "cryptography")
    it.gives_no_proof(19)
    it.ignores(made)


def a_mistyped_password():
    story("The password is mistyped, and one more try helps")
    it = Table()
    old = it.joins(MISTYPED)
    it.stands(1)
    does("network", "n", 3)
    it.stands(3)
    FILE.comment("The Head gives the same first key again, whatever it has drawn meanwhile.")
    it.signs()
    made = it.admits(WIFI, drawn=LATER_KEY)
    FILE.comment("The node tries its network again while the owner types. Its fresh key stays.")
    does("network", "n", 2)
    it.stores(made)
    it.stands(1)
    FILE.comment("The old admission arrives again. The node cannot open it, and nothing changes.")
    it.says_no(old, 21)
    it.stands(1)
    does("network", "n", 4)
    FILE.comment("Message 4 gets lost. The Head has two keys now, and the node has the first one.")
    message_3()
    it.stands(4)
    it.joins(WIFI, drawn=LATER_KEY)
    FILE.comment("The node comes with the first key again, and this time it gets message 4.")
    message_3(following=LATER_KEY)
    it.signs()
    made = it.admits(WIFI, drawn=NEXT_KEY)
    does("shaken-hands", "n")
    it.stands(5)
    FILE.comment(
        "The Head has not heard from it since, and has given the first key. The node takes none."
    )
    it.ignores(made)
    does("first-message", "h", NODE.name)
    it.is_refused("joined")


def the_newest_proof():
    story("An admission belongs to one proof")
    it = Table()
    FILE.comment("Nobody has asked for a proof yet, so the node has no fresh key.")
    it.proven = FRESH_KEY, OF_PAYLOAD
    it.says_no(it.seals(admission()), 21)
    it.signs()
    old = it.admits(WIFI)
    FILE.comment("The node is asked once more, and has another key from then on.")
    it.signs()
    newest = it.seals(admission())
    it.says_no(old, 21)
    FILE.comment("That has used up the newest key as well.")
    it.says_no(newest, 21)
    it.stands(0)
    FILE.comment("So the computer begins again, and the owner need not agree once more.")
    made = it.joins(WIFI, drawn=LATER_KEY)
    FILE.comment("The same line arrives twice.")
    it.says_no(made, 21)
    it.stands(1)

    story("The same question arrives twice, and each proof has a fresh key of its own")
    it = Table()
    it.signs(number=NUMBER)
    made = it.admits(WIFI)
    it.signs(number=NUMBER)
    it.says_no(made, 21)

    story("The fresh public key begins with a zero")
    it = Table()
    it.signs(fresh=BEGINS_AS_0)
    it.stores(it.admits(WIFI))

    story("The random bytes are no private key, and one more try helps")
    it = Table()
    it.signs()
    made = it.seals(admission())
    for drawn in (bytes(32), p256.ORDER.to_bytes(32, "big")):
        it.gives_no_proof(12, drawn)
    it.says_no(made, 21)
    it.joins(WIFI)

    story("Another Head asks before the admission arrives")
    it = Table()
    it.signs()
    made = it.admits(WIFI)
    it.signs(OTHER_HEAD)
    it.says_no(made, 21)

    story("The node signs, and its power fails before the admission arrives")
    it = Table()
    it.signs()
    made = it.admits(WIFI)
    does("starts", "n")
    it.says_no(made, 21)
    it.joins(WIFI, drawn=LATER_KEY)

    story("The key is used up by every admission that has the right form, whatever comes of it")
    it = Table()
    for wrong, reason in ((admission(own=node(OTHER_NODE)), 20), (b"", 20), (b"\xff", 20)):
        it.refuses(wrong, reason)
        it.says_no(it.seals(admission()), 21)
    FILE.comment("The one-time key is none, and then the tag is wrong.")
    for change in (lambda it: with_key(it, one_time_key(NO_KEYS[0])), with_another_tag):
        it.signs()
        made = it.seals(admission())
        it.says_no(cbor.encoded(change(cbor.read_item(made))), 21)
        it.says_no(made, 21)
    FILE.comment("A proof that came to nothing leaves no key either.")
    it.signs()
    made = it.seals(admission())
    does("fails", "n", "cryptography")
    it.gives_no_proof(12)
    does("works", "n")
    it.says_no(made, 21)
    it.stands(0)

    story("What does not have the right form does not use it up")
    it = Table()
    it.signs()
    made = it.admits(WIFI)
    it.stands(0)
    parts = cbor.read_item(made)
    for wrong in (made[:-1], made + b"\0", [2], [2, None], [2, [*parts[1], None]],
                  with_key(parts, {}), admission(), [1, HEAD.name], [1, HEAD.name, NUMBER[1:]],
                  [0, 0]):  # fmt: skip
        it.ignores(wrong if isinstance(wrong, bytes) else cbor.encoded(wrong))
    it.stores(made)


def with_another_tag(message):
    _, (content, header, text, recipients) = message
    return [2, [content, header, flipped(text, len(text) - 1), recipients]]


def stages():
    story("How things stand with a node in the network, and what it takes at each stage")
    it = Table()
    it.joins(WIFI, tags="kitchen,light")
    for stage in (4, 2, 3, 4, 3, 2):
        does("network", "n", stage)
        it.stands(stage)
    FILE.comment("An admission that is refused changes nothing.")
    it.refuses(admission(own=node(OTHER_NODE)))
    it.refuses(admission(root=b"\x80"))
    it.stands(2)
    for stage in (2, 3, 4):
        does("network", "n", stage)
        it.joins(WIFI, drawn=LATER_KEY)
        it.stands(1)


def whatever_came_before():
    story("What a node got before does not count for another admission")
    it = Table()
    FILE.comment("A higher epoch of the same realm.")
    for epoch in (9, 8):
        it.signs()
        it.stores(it.seals(admission(by=head(epoch=epoch))))


def the_same_name():
    story("The next key happens to have the name of the first one, and is another key all the same")
    it = Table()
    it.joins(WIFI)
    following = FIRST_KEY[0], digest(b"another key with this name")
    message_3(following=following)
    it.joins(WIFI, drawn=LATER_KEY)
    message_3(following=following)
    does("shaken-hands", "n")
    does("first-message", "h", NODE.name)
    it.is_refused("joined")


def joined_in_another_way():
    story("The first message in the network gets lost, and the node comes with the next key")
    it = Table()
    it.joins(WIFI)
    message_3()
    does("shaken-hands", "n")
    message_3(used=NEXT_KEY, following=LATER_KEY)
    FILE.comment("So the Head knows that the node has stored its first handshake.")
    it.is_refused("joined")
    it.stands(5)


def losses():
    story("The power fails when everything is stored, and the answer gets lost")
    it = Table()
    does("starts", "n")
    it.stands(0)
    it.joins(WIFI)
    does("starts", "n")
    it.stands(1)
    FILE.comment("The computer has not got the answer, and begins again.")
    it.joins(WIFI, drawn=LATER_KEY)
    FILE.comment("How the last try in the network has ended is not stored.")
    does("network", "n", 2)
    it.stands(2)
    does("starts", "n")
    it.stands(1)


def failures():
    story("The cryptography or the storage of the node fails, and one more try helps")
    it = Table()
    does("fails", "n", "cryptography")
    it.stands(0)
    it.gives_no_proof(12)
    does("works", "n")
    it.signs()
    made = it.admits(MISTYPED)
    does("fails", "n", "cryptography")
    it.ignores(made[:-1])
    it.says_no(made, 12)
    it.stands(0)
    FILE.comment("Its fresh key is gone. To find that out it needs no cryptography.")
    it.says_no(made, 21)
    does("works", "n")
    FILE.comment("Without it the node does not know either whether the one-time key is one.")
    it.signs()
    made = with_key(cbor.read_item(it.seals(admission())), one_time_key(NO_KEYS[0]))
    does("fails", "n", "cryptography")
    it.says_no(cbor.encoded(made), 12)
    does("works", "n")
    FILE.comment("What is wrong with an admission counts before the storage is asked.")
    does("fails", "n", "storage")
    it.refuses(admission(own=node(OTHER_NODE)))
    it.stands(0)
    it.signs()
    made = it.admits(MISTYPED, drawn=LATER_KEY)
    it.says_no(made, 12)
    FILE.comment("The node goes on as after a start, and does not show its key before it is sure of it.")
    it.stands(6, keys=())
    it.gives_no_proof(19)
    it.ignores(made)
    does("works", "n")
    it.stands(0)
    it.joins(MISTYPED, drawn=LATER_KEY)
    does("network", "n", 3)
    FILE.comment("If the cryptography fails now, nothing changes.")
    it.signs()
    made = it.seals(admission())
    does("fails", "n", "cryptography")
    it.says_no(made, 12)
    it.stands(3)
    does("works", "n")
    FILE.comment("If the storage fails, the node has what it had before, and tries the network again.")
    it.signs()
    made = it.admits(WIFI, drawn=LATER_KEY)
    does("fails", "n", "storage")
    it.says_no(made, 12)
    it.stands(6)
    does("works", "n")
    it.stands(1)

    story("The storage says that it has failed, and the admission is there all the same")
    it = Table()
    it.signs()
    made = it.admits(WIFI)
    does("fails", "n", "report")
    it.says_no(made, 12)
    it.stands(6)
    does("works", "n")
    it.stands(1)
    FILE.comment("The same line once more. It has used up the fresh key.")
    it.says_no(made, 21)
    it.joins(WIFI, drawn=LATER_KEY)

    story("After a start the node writes once more what it has stored last, and that has to work")
    it = Table()
    does("fails", "n", "storage")
    it.stands(0)
    does("starts", "n")
    it.stands(6, keys=())
    it.gives_no_proof(19)
    does("works", "n")
    it.stands(0)
    made = it.joins(WIFI)
    does("network", "n", 4)
    message_3()
    for stage, part in ((1, "storage"), (5, "report")):
        if stage == 5:
            does("shaken-hands", "n")
        does("fails", "n", part)
        does("starts", "n")
        it.stands(6)
        it.ignores(made)
        does("works", "n")
        it.stands(stage)


def theirs():
    """An admission of another Head, for another realm."""
    realm = realm_of(OTHER_ROOT)
    return admission(
        root_of(OTHER_ROOT),
        head(OTHER_HEAD, (OTHER_ROOT,), realm=realm, keys=[OTHER_RECORDS.key]),
        node(by=(OTHER_RECORDS,), realm=realm, signer=OTHER_HEAD.name),
        first=LATER_KEY,
    )


def another_head():
    story("Another Head has admitted the node, and no handshake came of it")
    it = Table()
    it.signs(OTHER_HEAD)
    it.stores(it.seals(theirs()))
    does("network", "n", 4)
    it.joins(WIFI)
    it.stands(1)

    story("Somebody gives the node an admission of their own, and it joins them")
    it = Table()
    it.signs()
    ours = it.admits(WIFI)
    FILE.comment("They have seen the proof as well, and seal theirs to the same key.")
    it.stores(it.seals(theirs()))
    it.says_no(ours, 21)
    does("network", "n", 4)
    it.stands(4)
    does("shaken-hands", "n")
    it.stands(5)
    FILE.comment("The Head has only the first key. So the computer knows that the node is not at home.")
    it.ignores(it.admits(WIFI, drawn=NEXT_KEY))
    it.gives_no_proof(19)
    does("reset", "n", OTHER_NODE.private_key)
    it.pair = OTHER_NODE
    it.joins(WIFI, first=NEXT_KEY)


def what_a_node_refuses():
    story("What a node does not take")
    it = Table()
    it.refuses(admission(own=node(OTHER_NODE)))
    it.refuses(admission(own=client(NODE)))
    it.refuses(admission(network=None))
    it.refuses(admission(root=root_of(OTHER_ROOT)))
    FILE.comment("The form of the admission is right, and what is packed in it is not.")
    it.refuses(admission(root=b"\x80"))
    it.refuses(admission(by=b"\xff"))
    it.refuses(admission(own=b""))
    FILE.comment("The form is wrong, or what is sealed is a whole question.")
    it.refuses(admission(address=bytes(5)))
    it.refuses(cbor.encoded([2, *cbor.read_item(admission())]))
    it.refuses(cbor.encoded([2, cbor.read_item(admission())]))
    it.stands(0)
    FILE.comment("What is no question gets no answer.")
    for wrong in ([], [3], [-1], [0, 0], [False], [1], [1, HEAD.name], [1, HEAD.name, NUMBER, 0],
                  [1, HEAD.name, NUMBER[1:]], [1, HEAD.name[1:], NUMBER], [1, None, NUMBER], [2], [2, 0],
                  [0, HEAD.name, NUMBER], [2, HEAD.name, NUMBER], [True, HEAD.name, NUMBER],
                  [0, 0, 0, [NODE.encoded_key], 1], "0", {0: 0}, None):  # fmt: skip
        does("ask", "n", cbor.write(wrong), stated="nothing")
    for wrong in (b"", b"\xff", b"\x81\x00\x00", b"\x98\x01\x00", b"\x81\x18\x00", admission(),
                  cbor.encoded([2, *cbor.read_item(admission())])):  # fmt: skip
        does("ask", "n", wrong, stated="nothing")
    it.stands(0)


def a_reset():
    story("A reset makes another node of it")
    it = Table()
    it.joins(WIFI)
    does("network", "n", 4)
    message_3()
    does("shaken-hands", "n")
    does("first-message", "h", NODE.name)
    does("reset", "n", OTHER_NODE.private_key)
    it.pair = OTHER_NODE
    it.stands(0)
    FILE.comment("An admission for the node that is gone.")
    it.refuses(admission())
    it.joins(WIFI, first=LATER_KEY)

    story("A node that was withdrawn has to be reset")
    it = Table()
    it.joins(WIFI)
    message_3()
    does("shaken-hands", "n")
    does("first-message", "h", NODE.name)
    it.is_refused("joined")
    does("withdraw", "h", NODE.name)
    it.is_refused("withdrawn")
    does("reset", "n", OTHER_NODE.private_key)
    it.pair = OTHER_NODE
    it.joins(WIFI, first=LATER_KEY)

    story("The node signs, and is reset before the admission arrives")
    it = Table()
    it.signs()
    made = it.admits(WIFI)
    does("reset", "n", OTHER_NODE.private_key)
    it.says_no(made, 21)


def damages():
    story("A node cannot read its admission any more, and only a reset helps")
    it = Table()
    made = it.joins(WIFI)
    does("unreadable", "n", "admission")
    it.stands(6)
    it.gives_no_proof(19)
    it.ignores(made)
    does("starts", "n")
    it.stands(6)
    does("reset", "n", OTHER_NODE.private_key)
    it.pair = OTHER_NODE
    it.stands(0)

    story("It cannot read its private key any more")
    it = Table()
    does("unreadable", "n", "key")
    it.stands(6, keys=())
    it.gives_no_proof(19)
    FILE.comment("It does not make another one before it is reset.")
    does("starts", "n")
    it.stands(6, keys=())
    does("reset", "n", OTHER_NODE.private_key)
    it.pair = OTHER_NODE
    it.stands(0)

    story("It cannot read the key from its handshake any more, and must not go back to the first one")
    it = Table()
    made = it.joins(WIFI)
    message_3()
    does("shaken-hands", "n")
    does("unreadable", "n", "next-key")
    does("starts", "n")
    it.stands(6)
    it.ignores(made)

    story("It cannot read only its session any more, and makes another handshake. That is no damage")
    it = Table()
    it.joins(WIFI)
    message_3()
    does("shaken-hands", "n")
    does("unreadable", "n", "session")
    does("starts", "n")
    it.stands(5)
    FILE.comment("Without its admission it does not know its realm any more, and that is one.")
    does("unreadable", "n", "admission")
    it.stands(6)


def a_node_without_settings():
    story("The simulated node needs no settings, and is in its network from the beginning")
    it = Table(OTHER_NODE, SIMPLE_OFFER, needs=0)
    it.stands(0)
    it.refuses(admission(own=node(OTHER_NODE)))
    it.joins(None)
    it.stands(4)
    does("starts", "n")
    it.stands(4)
    message_3(OTHER_NODE)
    does("shaken-hands", "n")
    does("first-message", "h", OTHER_NODE.name)
    it.stands(5)


def make():
    FILE.clear()
    lines()
    longest_messages()
    who_is_there()
    who_are_you_really()
    admissions()
    the_seal()
    answers()
    a_node_joins()
    a_mistyped_password()
    the_newest_proof()
    stages()
    whatever_came_before()
    the_same_name()
    joined_in_another_way()
    losses()
    failures()
    another_head()
    what_a_node_refuses()
    a_reset()
    damages()
    a_node_without_settings()
    FILE.section("The number of cases above.")
    return FILE.text()
