#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Plays an attacker in the network between a Head and its nodes.

    python3 attacker.py search RECORDING [WORD ...] [--pieces-of PATH]
    python3 attacker.py replay RECORDING --head ADDRESS:PORT --node ADDRESS:PORT
    python3 attacker.py relay RECORDING --head ADDRESS:PORT

A RECORDING is a file of tcpdump. Whoever may listen to the network makes one like this.
tcpdump does not write everything at once, so wait two seconds before you press Ctrl-C:

    sudo tcpdump -i en0 -U -w recording.pcap udp port 5683

In a Wi-Fi a computer does not see what two others say to each other, unless it has opened the
network itself.

search  says what the datagrams to and from the Head look like from outside, and whether somebody
        can read one of the words in them. A word that begins with 0x is bytes in hexadecimal. With
        --pieces-of it also looks for any eight bytes in a row of a file, or of all files in a
        folder, such as those with the keys. Bring the recording to the keys for that, and never the
        keys to the recording. Then it puts all of that into open datagrams, as if nobody had
        protected it, and has to find it there. Otherwise its search is worth nothing.
        It looks into everything that stands in the recording, whatever it is. Exits with 0 if
        nothing can be read, with 1 if something can, and with 2 if the recording is damaged, or if
        there is no datagram to or from the Head in it.

replay  sends every datagram once more: to the Head what went to the Head, and to this node what
        went to a node. First in order, then backwards, then mixed, and then with one changed bit
        in each. It says what comes back. Whether something has happened, you see at the node and
        with nona log. Do it again right after somebody has started the node or the Head anew.
        Exits with 1 if the Head has not answered anything, because then probably nothing has
        arrived.

relay   makes a recording without listening, for somebody who has no right to that, such as CI. It
        stands between the two, passes on everything at once and as it is, and writes it down. It
        needs a node that was told with --head to look for its Head here, and that has had no
        session before. Any other one asks first where it has heard its Head last. If the two are
        on other computers, --at says where this listens. Whenever you press Enter, it does the same
        as replay, but from the two addresses that the Head and the node take for each other.

WHAT IT DOES NOT DO. It holds nothing back, so nothing arrives late for the first time. It makes up
no message, and only changes single bits of some that it has seen. It poses as nobody: it does not
forge the address of a sender, and does not answer in the name of the Head or of a node. And it
does not flood anybody. docs/threat-model.md says what comes of all that.

Use it only in a network of your own. It is a single file, and needs only Python 3.9 or later.
"""

import argparse
import collections
import pathlib
import random
import socket
import struct
import sys
import threading
import time

PORT = 5683  # where a Head listens if nobody says otherwise
PIECE = 8  # so many bytes in a row are enough to recognise something
SHORTEST = 4  # anything shorter stands everywhere by chance
LONGEST = 2000  # no datagram of Nona has more bytes
LARGEST = 262_144  # tcpdump never writes down more of a packet
RATE = 500  # datagrams in a second at most, so that nobody has to drop one
QUIET = 0.3  # after so many seconds without an answer there will be none


class Mistake(Exception):
    """Something that has to be put right by whoever has started this."""


def say(line):
    print(line, flush=True)


# The recording

Datagram = collections.namedtuple("Datagram", "source target content")

# So many bytes stand in front of the IP packet, by the kind of the link. The numbers are those of
# https://www.tcpdump.org/linktypes.html.
LINKS = {0: 4, 1: 14, 12: 0, 14: 0, 101: 0, 108: 4, 113: 16, 276: 20}
ETHERNET, ONLY_IP = 1, 101
# The first bytes say in which order the others are, and whether the times have more digits.
ORDERS = {
    b"\xd4\xc3\xb2\xa1": "<",
    b"\x4d\x3c\xb2\xa1": "<",
    b"\xa1\xb2\xc3\xd4": ">",
    b"\xa1\xb2\x3c\x4d": ">",
}


def datagram_in(packet, port):
    """The datagram in an IP packet, or None if there is something else or only a part of one."""
    if len(packet) < 20 or packet[0] >> 4 != 4 or packet[9] != socket.IPPROTO_UDP:
        return None
    if int.from_bytes(packet[6:8], "big") & 0x3FFF:
        return None
    udp = packet[(packet[0] & 15) * 4 :]
    if len(udp) < 8:
        return None
    source, target, size = struct.unpack("!HHH", udp[:6])
    if len(packet) < int.from_bytes(packet[2:4], "big") and port in (source, target):
        raise Mistake("the recording has only the beginning of some datagrams. Leave out -s")
    addresses = [socket.inet_ntoa(packet[at : at + 4]) for at in (12, 16)]
    return Datagram((addresses[0], source), (addresses[1], target), udp[8:size])


def packets_in(path):
    """Every IP packet in the file, or None if it ends in the middle of one."""
    try:
        content = pathlib.Path(path).read_bytes()
    except OSError as error:
        raise Mistake(f"{path}: {error.strerror}") from error
    if content[:4] == b"\x0a\x0d\x0d\x0a":
        raise Mistake(f"{path} is in the newer form. This makes the older one: "
                      f"editcap -F pcap {path} NEW")
    order = ORDERS.get(content[:4])
    if order is None or len(content) < 24:
        raise Mistake(f"{path} is no recording of tcpdump, or there is nothing in it yet")
    (link,) = struct.unpack(order + "I", content[20:24])
    link &= 0xFFFF
    if link not in LINKS:
        raise Mistake(f"{path} is from a kind of link that this does not know ({link})")
    packets, at = [], 24
    while at < len(content):
        if at + 16 > len(content):
            return None
        (size,) = struct.unpack(order + "I", content[at + 8 : at + 12])
        if size > LARGEST:
            raise Mistake(f"{path} is damaged. Nobody can tell what stands behind byte {at}")
        frame = content[at + 16 : at + 16 + size]
        at += 16 + size
        if len(frame) < size:
            return None
        begin = LINKS[link]
        # The numbers of virtual networks can stand in between.
        while link == ETHERNET and frame[begin - 2 : begin] in (b"\x81\x00", b"\x88\xa8"):
            begin += 4
        packets.append(frame[begin:])
    return packets


def read_recording(path, port):
    """Every packet in the file, and every datagram to this port or from it, in the order in which
    they were recorded."""
    packets = packets_in(path)
    for _ in range(20):
        if packets is not None:
            break
        time.sleep(0.05)  # somebody may still be writing the last one
        packets = packets_in(path)
    else:
        raise Mistake(f"{path} ends in the middle of a packet. Is it damaged?")
    datagrams = [datagram_in(packet, port) for packet in packets]
    datagrams = [it for it in datagrams if it and port in (it.source[1], it.target[1])]
    if not datagrams:
        raise Mistake(f"{path} has no datagram to the port {port} or from it. If the Head has "
                      "another one, say so with --port")
    return packets, datagrams


class Recorder:
    """Writes a file as tcpdump would, so that other programs can read it, too."""

    def __init__(self, path):
        try:
            self.file = open(path, "wb")
        except OSError as error:
            raise Mistake(f"{path}: {error.strerror}") from error
        self.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, ONLY_IP))

    def write(self, content):
        self.file.write(content)
        self.file.flush()  # somebody may read it at any time

    def add(self, datagram):
        (source, from_port), (target, to_port), content = datagram
        udp = struct.pack("!HHHH", from_port, to_port, 8 + len(content), 0) + content
        ends = socket.inet_aton(source) + socket.inet_aton(target)
        size = 20 + len(udp)
        parts = struct.unpack("!10H", struct.pack("!BBHIBBH", 69, 0, size, 0, 64, 17, 0) + ends)
        rest = sum(parts) % 0xFFFF
        packet = struct.pack("!BBHIBBH", 69, 0, size, 0, 64, 17, 0xFFFF - rest) + ends + udp
        now = time.time_ns() // 1000
        self.write(struct.pack("<IIII", now // 10**6, now % 10**6, size, size) + packet)


# What somebody sees who has no key

KINDS = ("protected", "of a handshake", "empty", "open")


def take_number(content, at, half):
    """A number in the head of an option, and where the next thing begins (RFC 7252, 3.1)."""
    if half == 13:
        return content[at] + 13, at + 1
    if half == 14:
        return content[at] * 256 + content[at + 1] + 269, at + 2
    return half, at


def options_in(content):
    """The options of a message, each with its number."""
    at, number, options = 4 + (content[0] & 15), 0, []
    while at < len(content) and content[at] != 0xFF:
        halves = content[at]
        step, at = take_number(content, at + 1, halves >> 4)
        size, at = take_number(content, at, halves & 15)
        number += step
        options.append((number, content[at : at + size]))
        at += size
    return options


def looks(content):
    """What a datagram looks like from outside (spec/02-session.md, sections 1.1, 2.3 and 3.7)."""
    try:
        if content[0] >> 6 != 1:
            return "open"
        code, options = content[1], options_in(content)
    except IndexError:
        return "open"
    if code == 0:
        return "empty" if len(content) == 4 else "open"
    if any(number == 9 for number, _ in options):  # OSCORE
        return "protected"
    path = [value for number, value in options if number == 11]
    # An answer to a handshake says so in its format, and has no other option.
    if path == [b".well-known", b"edhoc"] or options == [(12, b"\x40")]:
        return "of a handshake"
    return "open"


def open_datagram(content):
    """How this would look if nobody protected it: in a request that writes it somewhere."""
    return b"\x44\x03\x00\x01" + b"1234" + b"\xb4open" + b"\xff" + content


def pieces_of(content):
    return (content[at : at + PIECE] for at in range(len(content) - PIECE + 1))


def readable(things, contents):
    """Which of these things somebody can read there: a short one as a whole, and eight bytes in a
    row of a longer one, because that can travel in parts."""
    wanted = {piece for _, thing in things for piece in pieces_of(thing)}
    found = {piece for content in contents for piece in pieces_of(content) if piece in wanted}

    def is_there(thing):
        if len(thing) < PIECE:
            return any(thing in content for content in contents)
        return any(piece in found for piece in pieces_of(thing))

    return [name for name, thing in things if is_there(thing)]


def read_word(word):
    try:
        thing = bytes.fromhex(word[2:]) if word.startswith("0x") else word.encode()
    except ValueError:
        raise Mistake(f"{word} is not in hexadecimal") from None
    if len(thing) < SHORTEST:
        raise Mistake(f"{word} is too short. So few bytes stand everywhere by chance")
    return word, thing


def files_at(path):
    """Every file there, with its name. Nona replaces files while it runs. So one that was there a
    moment ago can be gone, and then this looks once more."""
    place = pathlib.Path(path)
    for _ in range(1000):
        try:
            files = [place] if place.is_file() else [it for it in place.rglob("*") if it.is_file()]
            named = [(str(it), it.read_bytes()) for it in sorted(files)]
        except FileNotFoundError:
            time.sleep(0.001)
            continue
        except OSError as error:
            raise Mistake(f"{error.filename}: {error.strerror}") from error
        named = [(name, content) for name, content in named if len(content) >= SHORTEST]
        if named:
            return named
        break
    raise Mistake(f"there is no file to look for at {path}")


def search(arguments):
    packets, datagrams = read_recording(arguments.recording, arguments.port)
    contents = [it.content for it in datagrams]
    things = [read_word(word) for word in arguments.words]
    for path in arguments.pieces_of:
        things += files_at(path)

    say(f"{len(contents)} datagrams with {sum(map(len, contents))} bytes, between")
    pairs = collections.Counter(tuple(sorted((it.source, it.target))) for it in datagrams)
    for (one, other), count in sorted(pairs.items()):
        say(f"  {name_of(one)} and {name_of(other)}: {count}")
    kinds = collections.Counter(looks(it) for it in contents)
    say("From outside they are " + ", ".join(f"{kinds[kind]} {kind}" for kind in KINDS))
    if len(packets) > len(datagrams):
        say(f"There are {len(packets) - len(datagrams)} other packets. This looks for the words in "
            "them, too, but does not know what they are")
    if kinds["open"]:
        say(f"ANYBODY CAN READ {kinds['open']} OF THEM AS A WHOLE, because they are not protected")

    # The same search has to find all of it if nobody protects it.
    in_the_open = [open_datagram(thing[:1024]) for _, thing in things]
    missed = {name for name, _ in things} - set(readable(things, in_the_open))
    if missed or any(looks(it) != "open" for it in in_the_open):
        raise Mistake(f"this search is worth nothing, it does not find {sorted(missed)}")
    found = readable(things, packets)
    for name in found:
        say(f"ANYBODY CAN READ THIS: {name}")
    if things:
        say(f"{len(found)} of {len(things)} things can be read in the recording, "
            f"and {len(things)} of {len(things)} in open datagrams")
    return 1 if found or kinds["open"] else 0


# Sending it again


def changed(content, chance):
    """The same with another bit."""
    if not content:
        return content
    at, bit = chance.randrange(len(content)), chance.randrange(8)
    return content[:at] + bytes([content[at] ^ 1 << bit]) + content[at + 1 :]


def ways(taken, rounds, chance):
    """In which order everything goes out, and what is different about it."""
    yield "in order", taken
    yield "backwards", taken[::-1]
    mixed = taken * 3
    chance.shuffle(mixed)
    yield "mixed, each three times", mixed
    yield f"with a changed bit in each, {rounds} times", [
        (goes_to_head, changed(content, chance))
        for _ in range(rounds)
        for goes_to_head, content in taken
    ]


def what_came(arrived, before):
    """How many answers there were, and what somebody without a key can say about them."""
    kinds = collections.Counter("as before" if it in before else looks(it) for it in arrived)
    details = ", ".join(f"{count} {kind}" for kind, count in sorted(kinds.items()))
    return f"{len(arrived)} ({details})" if details else "0"


def send_again(taken, send, arrived, arguments):
    """Sends all of this in every way, and returns whether the Head has answered something. Each
    part of taken says whether it goes to the Head. send returns why it has not gone out, or None.
    Whatever comes back gets into the two lists of arrived: from the node, and from the Head."""
    seed = random.randrange(2**32) if arguments.seed is None else arguments.seed
    taken = list(dict.fromkeys(taken))  # one that was recorded twice is the same datagram
    say(f"Everything once more: {len(taken)} datagrams (--seed {seed})")
    before = {content for _, content in taken}
    sent, back, failures = [0, 0], [0, 0], []
    for way, datagrams in ways(taken, arguments.rounds, random.Random(seed)):
        for some in arrived:
            some.clear()
        begun = time.monotonic()
        for count, (goes_to_head, content) in enumerate(datagrams):
            ahead = count / RATE - (time.monotonic() - begun)
            if ahead > 0.01:
                time.sleep(ahead)
            failure = send(goes_to_head, content)
            sent[goes_to_head] += failure is None
            failures += [failure] if failure else []
        count = -1
        while count != sum(map(len, arrived)):
            count = sum(map(len, arrived))
            time.sleep(QUIET)
        to_head = sum(goes_to_head for goes_to_head, _ in datagrams)
        back = [count + len(some) for count, some in zip(back, arrived)]
        from_node, from_head = (what_came(list(some), before) for some in arrived)
        say(f"  {way}: {to_head} to the Head, {len(datagrams) - to_head} to the node. "
            f"Back from the Head {from_head}, from the node {from_node}")
    if failures:
        say(f"{len(failures)} COULD NOT BE SENT: {failures[0]}")
    if not back[1]:
        say("THE HEAD HAS NOT ANSWERED ANYTHING. Has it got any of this? Look at --head")
    if not back[0]:
        say("Nothing came back from the node. That can be right. If it is the simulated one, type "
            "count there before this and after it")
    say(f"That was everything: {sent[1]} to the Head and {sent[0]} to the node. "
        f"Back came {back[1]} from the Head and {back[0]} from the node")
    return back[1] > 0


def replay(arguments):
    _, datagrams = read_recording(arguments.recording, arguments.port or arguments.head[1])
    port = arguments.port or arguments.head[1]
    taken = [(it.target[1] == port, it.content) for it in datagrams]
    own = listen_at(("0.0.0.0", 0))
    arrived = [], []

    def collect():
        while True:
            content, sender = receive(own)
            if sender in (arguments.node, arguments.head):
                arrived[sender == arguments.head].append(content)

    def send(goes_to_head, content):
        return send_to(own, content, arguments.head if goes_to_head else arguments.node)

    threading.Thread(target=collect, daemon=True).start()
    return 0 if send_again(taken, send, arrived, arguments) else 1


def relay(arguments):
    head = arguments.head
    # The node finds its Head at the first one, and the Head its node at the second one.
    near, far = listen_at(arguments.at), listen_at((arguments.at[0], 0))
    recorder, taken, arrived = Recorder(arguments.recording), [], ([], [])
    node, one_at_a_time = [None], threading.Lock()

    def send(goes_to_head, content):
        if goes_to_head:
            return send_to(far, content, head)
        return send_to(near, content, node[0]) if node[0] else "no node has come here yet"

    def pass_on(own, goes_to_head):
        while True:
            content, sender = receive(own)
            if not goes_to_head and sender != head:
                continue
            with one_at_a_time:
                if goes_to_head:
                    node[0] = sender  # it has another port after every start
                ends = (sender, head) if goes_to_head else (head, node[0] or near.getsockname())
                recorder.add(Datagram(*ends, content))
                taken.append((goes_to_head, content))
                arrived[not goes_to_head].append(content)
            send(goes_to_head, content)

    for own, goes_to_head in ((near, True), (far, False)):
        threading.Thread(target=pass_on, args=(own, goes_to_head), daemon=True).start()
    say(f"The node finds its Head at {name_of(near.getsockname())}")
    say("Press Enter to send everything again, and Ctrl-C to end this")
    for _ in sys.stdin:
        if taken:
            send_again(list(taken), send, arrived, arguments)
        else:
            say("Nothing has come through here yet. A node that has had a session asks first where "
                "it has heard its Head last")
    threading.Event().wait()


# The network


def name_of(address):
    return f"{address[0]}:{address[1]}"


def read_address(text, least=1):
    """An address of IPv4 and a port, such as 192.0.2.7:5683."""
    address, _, port = text.rpartition(":")
    try:
        if least <= int(port) < 65536:
            # Another function of the library reads 010 as 8, and that would be another computer.
            packed = socket.inet_pton(socket.AF_INET, address)
            return socket.inet_ntop(socket.AF_INET, packed), int(port)
    except (OSError, ValueError):
        pass
    raise argparse.ArgumentTypeError(f"{text} is no address with a port, such as 192.0.2.7:5683")


def read_own_address(text):
    """The same, and with the port 0 the system chooses one."""
    return read_address(text, 0)


def send_to(own, content, target):
    """Returns why it has not gone out, or None if it has."""
    try:
        own.sendto(content, target)
    except OSError as error:
        return f"{name_of(target)}: {error.strerror}"
    return None


def listen_at(address):
    own = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        own.bind(address)
    except OSError as error:
        raise Mistake(f"cannot listen at {name_of(address)}: {error.strerror}") from error
    return own


def receive(own):
    while True:
        try:
            return own.recvfrom(LONGEST)
        except OSError:
            time.sleep(0.01)  # the system can say that an earlier datagram has found nobody


def read_arguments():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
        usage="attacker.py search|replay|relay RECORDING ..., see --help")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    for command in (search, replay, relay):
        one = commands.add_parser(command.__name__)
        one.set_defaults(run=command)
        one.add_argument("recording", metavar="RECORDING")
        if command is search:
            one.add_argument("words", metavar="WORD", nargs="*")
            one.add_argument("--pieces-of", metavar="PATH", action="append", default=[])
            one.add_argument("--port", type=int, default=PORT, help="of the Head (%(default)s)")
            continue
        one.add_argument("--head", metavar="ADDRESS:PORT", type=read_address, required=True)
        if command is replay:
            one.add_argument("--node", metavar="ADDRESS:PORT", type=read_address, required=True)
            one.add_argument("--port", type=int, help="of the Head when this was recorded")
        else:
            one.add_argument("--at", metavar="ADDRESS:PORT", type=read_own_address,
                             default=("127.0.0.1", 0), help="where the node finds this")
        one.add_argument("--rounds", type=int, default=3, help="with changed bits (%(default)s)")
        one.add_argument("--seed", type=int, help="the same choices as the last time")
    arguments, more = parser.parse_known_args()
    if more and (arguments.command != "search" or any(it.startswith("-") for it in more)):
        parser.error(f"what is {' '.join(more)}?")
    if more:
        arguments.words += more  # words can also stand behind an option
    return arguments


def main():
    arguments = read_arguments()
    try:
        return arguments.run(arguments)
    except Mistake as mistake:
        print(f"attacker.py: {mistake}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
