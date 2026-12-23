# SPDX-License-Identifier: MIT OR Apache-2.0
"""Lets Nona talk to OSCORE implementations by other people.

The two implementations of Nona come from the same hands and could share a
mistake. Here one of them, the C side, is a node that talks to a node by
someone else, and each has to understand the other. The Rust side gives the
same bytes as the C side, which crates/nona-oscore/tests/both_sides.rs checks.

- aiocoap, in Python (MIT, https://github.com/chrysn/aiocoap), is called
  directly, for many random contexts: requests and answers in both directions,
  answers with and without a number of their own, notifications, restarts of
  either node, messages that were changed on the way, and messages that arrive
  twice.
- libcoap, in C (BSD-2-Clause, https://github.com/obgm/libcoap), comes with a
  client and a server. Both talk to Nona over UDP on this machine.

This runs by hand, not in CI, because neither is a dependency of Nona. Build
the C core first:

    cmake -S firmware/core -B build/firmware-core && cmake --build build/firmware-core

For aiocoap:

    pip install 'aiocoap[oscore]==0.4.18'
    python3 firmware/core/tests/oscore_outside.py

For libcoap, which needs a TLS library for its cryptography, in a folder outside
this repository:

    git clone https://github.com/obgm/libcoap && cd libcoap && git checkout 4c912647
    cmake -B build -DENABLE_OSCORE=ON -DENABLE_DOCS=OFF -DENABLE_TESTS=OFF && cmake --build build
    python3 <repository>/firmware/core/tests/oscore_outside.py --libcoap build
"""

import argparse
import multiprocessing
import pathlib
import random
import socket
import subprocess
import sys
import tempfile
import time

try:
    import aiocoap
    from aiocoap import oscore
    from aiocoap.message import Direction
except ImportError:  # not needed to talk to libcoap
    aiocoap = None

ROOT = pathlib.Path(__file__).resolve().parents[3]
JUDGE = ROOT / "build/firmware-core/session_judge"

GET, PUT, CHANGED, CONTENT, UNAUTHORIZED = 0x01, 0x03, 0x44, 0x45, 0x81
URI_HOST, OBSERVE, OSCORE, URI_PATH, ECHO = 3, 6, 9, 11, 252
FOLLOW, STOP = b"", b"\x01"


# CoAP messages, as Nona sees them: a code, options and a payload


def write(code, options, payload=b""):
    encoded, last = bytearray([code]), 0
    for number, value in sorted(options, key=lambda option: option[0]):
        halves, extended = [], b""
        for amount in (number - last, len(value)):
            if amount < 13:
                halves.append(amount)
            elif amount < 269:
                halves.append(13)
                extended += bytes([amount - 13])
            else:
                halves.append(14)
                extended += (amount - 269).to_bytes(2, "big")
        encoded += bytes([halves[0] << 4 | halves[1]]) + extended + value
        last = number
    return bytes(encoded) + (b"\xff" + payload if payload else b"")


def read(encoded):
    code, rest, number, options = encoded[0], encoded[1:], 0, []
    while rest and rest[0] != 0xFF:
        amounts, first, rest = [], rest[0], rest[1:]
        for half in (first >> 4, first & 15):
            size = max(half - 12, 0)
            amounts.append(half if size == 0 else int.from_bytes(rest[:size], "big") + (13, 269)[size - 1])
            rest = rest[size:]
        number += amounts[0]
        options.append((number, rest[: amounts[1]]))
        rest = rest[amounts[1] :]
    return code, options, rest[1:]


class Refused(Exception):
    """A node does not accept a message."""


class Nona:
    """A node that runs on the C side of Nona."""

    def __init__(self):
        self.judge = subprocess.Popen(
            [JUDGE], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1
        )
        self.accepted = 0

    def start(self, secret, salt, id_context, own_id, other_id, number):
        words = [secret, salt, id_context, own_id, other_id]
        words = ["none" if word is None else word.hex() or "-" for word in words]
        assert self._ask("context n", *words, number) == "ok"
        assert self._ask("stored n", self._ask("reserve n", 5000)) == "ok"

    def protect_request(self, slot, content, outer=b""):
        return bytes.fromhex(self._ask("protect-request n", slot, content.hex(), outer.hex() or "-"))

    def verify_request(self, slot, message):
        return self._accepted("verify-request n", slot, message)

    def protect_response(self, slot, content):
        return bytes.fromhex(self._ask("protect-response n", slot, content.hex()))

    def challenge(self, slot):
        return bytes.fromhex(self._ask("challenge n", slot))

    def verify_response(self, slot, message):
        return self._accepted("verify-response n", slot, message)

    def _accepted(self, command, slot, message):
        result = self._ask(command, slot, message.hex()).split(" ")
        if result[0] == "refused":
            raise Refused(result[1])
        if result[0] == "unproven":
            return None
        assert result[0] == "accepted", result
        self.accepted += 1
        return bytes.fromhex(result[1])

    def _ask(self, *words):
        print(*words, file=self.judge.stdin, flush=True)
        return self.judge.stdout.readline().strip()


# aiocoap


def context_of_aiocoap(secret, salt, id_context, own_id, other_id, number, states_sender):
    """The other node. It was restarted if it does not begin with the number 0."""

    class Context(oscore.CanProtect, oscore.CanUnprotect, oscore.SecurityContextUtils):
        def __init__(self):
            self.alg_aead = oscore.algorithms["AES-CCM-16-64-128"]
            self.hashfun = oscore.hashfunctions["sha256"]
            self.id_context, self.sender_id, self.recipient_id = id_context, own_id, other_id
            self.derive_keys(salt, secret)
            self.sender_sequence_number = number
            self.recipient_replay_window = oscore.ReplayWindow(32, lambda: None)
            self.echo_recovery = None
            if number == 0:
                self.recipient_replay_window.initialize_empty()
            else:
                self.echo_recovery = number.to_bytes(12, "big")
            self.responses_send_kid = states_sender

        def post_seqnoincrease(self):
            pass

        def _post_decrypt_checks(self, aad, plaintext, protected_message, request_id):
            self.content = plaintext

    return Context()


class Aiocoap:
    """A node that runs on aiocoap."""

    def start(self, *parameters):
        self.context = context_of_aiocoap(*parameters)
        self.sent, self.received, self.challenges = {}, {}, {}

    def protect_request(self, slot, content, outer=b""):
        message = self._message(content, Direction.OUTGOING)
        for number, value in read(b"\0" + outer)[1]:
            assert number == URI_HOST
            message.opt.uri_host = value.decode()
        protected, self.sent[slot] = self.context.protect(message)
        return self._bytes(protected)

    def verify_request(self, slot, message):
        try:
            understood, self.received[slot] = self.context.unprotect(
                self._message(message, Direction.INCOMING)
            )
        except oscore.ReplayErrorWithEcho as error:
            self.challenges[slot] = error
            return None
        except oscore.ProtectionInvalid as error:
            raise Refused(str(error)) from error
        return self._content(understood)

    def protect_response(self, slot, content):
        message = self._message(content, Direction.OUTGOING)
        return self._bytes(self.context.protect(message, self.received[slot])[0])

    def challenge(self, slot):
        return self._bytes(self.challenges[slot].to_message())

    def verify_response(self, slot, message):
        try:
            understood, _ = self.context.unprotect(
                self._message(message, Direction.INCOMING), self.sent[slot]
            )
        except oscore.ProtectionInvalid as error:
            raise Refused(str(error)) from error
        return self._content(understood)

    def _content(self, understood):
        """What it decrypted. aiocoap itself changes the Observe option afterwards."""
        code, _, payload = read(self.context.content)
        assert (understood.code, understood.payload) == (code, payload)
        return self.context.content

    @staticmethod
    def _message(encoded, direction):
        message = aiocoap.Message(code=encoded[0])
        message.payload = message.opt.decode(encoded[1:])
        message.direction = direction
        return message

    @staticmethod
    def _bytes(message):
        payload = b"\xff" + message.payload if message.payload else b""
        return bytes([message.code]) + message.opt.encode() + payload


def random_text(r):
    return "".join(r.choice("abcxyz-/ü→") for _ in range(r.randrange(9))).encode()


def random_integer(r):
    return r.randbytes(r.randrange(3)).lstrip(b"\0")


def random_options(r, kinds):
    options = []
    for number, make, most in kinds:
        options += [(number, make(r)) for _ in range(max(0, r.randrange(-3, most + 1)))]
    return options


def random_payload(r):
    """With the options, never more than Nona's limit of 4,088 bytes."""
    size = r.choice([0, r.randrange(30), r.randrange(30), r.randrange(300), r.randrange(3400)])
    return r.randbytes(size)


def some_bytes(least, most):
    return lambda r: r.randbytes(r.randint(least, most))


IN_ANY = [(4, some_bytes(1, 8), 1), (12, random_integer, 1), (60, random_integer, 1),
          (2049, some_bytes(0, 300), 1), (65000, some_bytes(0, 20), 2)]
IN_REQUESTS = IN_ANY + [(1, some_bytes(0, 8), 3), (5, some_bytes(0, 0), 1), (11, random_text, 4),
                        (15, random_text, 3), (17, random_integer, 1), (292, some_bytes(0, 8), 1)]
IN_RESPONSES = IN_ANY + [(8, random_text, 3), (14, random_integer, 1), (20, random_text, 2)]


def random_request(r):
    options = random_options(r, IN_REQUESTS)
    options += r.choice([[], [], [(OBSERVE, FOLLOW)], [(OBSERVE, STOP)]])
    outer = r.choice([[], [(URI_HOST, r.choice([b"head", b"living-room.example"]))]])
    return write(r.randint(1, 7), options, random_payload(r)), write(0, outer)[1:]


def random_responses(r, request):
    """One answer, or a few notifications and perhaps an end."""
    codes = [0x41, CHANGED, CONTENT, 0x80, 0x84, 0xA0]
    follows = (OBSERVE, FOLLOW) in read(request)[1]
    responses = [
        write(CONTENT, random_options(r, IN_RESPONSES) + [(OBSERVE, b"")], random_payload(r))
        for _ in range(r.randrange(5) if follows else 0)
    ]
    if not follows or r.random() < 0.5:
        responses.append(write(r.choice(codes), random_options(r, IN_RESPONSES), random_payload(r)))
    return responses


def change(r, message):
    """Turns one bit round, in the ciphertext or in the number."""
    code, options, sealed = read(message)
    value = dict(options)[OSCORE]
    if value and value[0] & 7 and r.random() < 0.3:
        digits = value[0] & 7
        changed = bytearray(value)
        changed[r.randint(1, digits)] ^= 1 << r.randrange(8)
        options = [(n, bytes(changed) if n == OSCORE else v) for n, v in options]
    else:
        changed = bytearray(sealed)
        changed[r.randrange(len(changed))] ^= 1 << r.randrange(8)
        sealed = bytes(changed)
    return write(code, options, sealed)


def must_refuse(verify, slot, message):
    try:
        content = verify(slot, message)
    except Refused:
        return
    raise AssertionError(f"accepted {content!r} from {message.hex()}")


def exchange(r, slot, asker, answerer):
    """A request and its answers. Returns whether there was a challenge in between."""
    request, outer = random_request(r)
    message = asker.protect_request(slot, request, outer)
    if r.random() < 0.2:
        must_refuse(answerer.verify_request, slot, change(r, message))
    content = answerer.verify_request(slot, message)
    challenged = content is None
    if challenged:  # the node has been restarted, and wants proof
        code, options, _ = read(asker.verify_response(slot, answerer.challenge(slot)))
        assert code == UNAUTHORIZED and [number for number, _ in options] == [ECHO]
        code, others, payload = read(request)
        request = write(code, others + options, payload)
        message = asker.protect_request(slot, request, outer)
        content = answerer.verify_request(slot, message)
    assert content == request, (request.hex(), content)
    must_refuse(answerer.verify_request, slot + 1, message)

    for response in random_responses(r, request):
        message = answerer.protect_response(slot, response)
        if r.random() < 0.2:
            must_refuse(asker.verify_response, slot, change(r, message))
        assert asker.verify_response(slot, message) == response
    return challenged


def talk_to_aiocoap(seed, stories):
    nona, other = Nona(), Aiocoap()
    exchanges = challenges = 0
    for story in range(stories):
        r = random.Random(f"{seed} {story}")
        while True:
            own_id, other_id = (r.randbytes(r.randrange(8)) for _ in range(2))
            if own_id != other_id:
                break
        id_context = r.choice([None, None, r.randbytes(r.randrange(33))])
        shared = r.randbytes(r.randint(16, 40)), r.randbytes(r.randrange(20)), id_context
        nona.start(*shared, own_id, other_id, r.choice([0, 0, 1, 250, 65530, 1000000]))
        number = r.choice([0, 0, 1, 250, 65530, 2**24 - 5, 2**32 - 5])
        other.start(*shared, other_id, own_id, number, r.random() < 0.3)
        try:
            for step in range(10):
                pair = (nona, other) if r.random() < 0.5 else (other, nona)
                challenges += exchange(r, 2 * (step % 5), *pair)
                exchanges += 1
        except Exception as error:
            raise AssertionError(f"in the story {seed} {story}") from error
    return exchanges, challenges


# libcoap


def configure(folder, name, secret, salt, id_context, own_id, other_id):
    """Writes the files that tell a program of libcoap about its context."""
    lines = [f'master_secret,hex,"{secret.hex()}"', f'master_salt,hex,"{salt.hex()}"']
    lines += [f'sender_id,hex,"{own_id.hex()}"', f'recipient_id,hex,"{other_id.hex()}"']
    if id_context is not None:
        lines.append(f'id_context,hex,"{id_context.hex()}"')
    path = pathlib.Path(folder) / name
    path.write_text("\n".join(lines) + "\n")
    return f"{path},{path}.number"


CONFIRMABLE, NOT_CONFIRMABLE, ACKNOWLEDGEMENT = 0, 1, 2


def pack(kind, token, number, message):
    """The header of CoAP over UDP (RFC 7252, section 3), which OSCORE does not see."""
    head = bytes([0x40 | kind << 4 | len(token), message[0]])
    return head + number.to_bytes(2, "big") + token + message[1:]


def unpack(packet):
    size = packet[0] & 15
    number = int.from_bytes(packet[2:4], "big")
    return packet[0] >> 4 & 3, packet[4 : 4 + size], number, packet[1:2] + packet[4 + size :]


def answer_client(nona, programs, setup, words, answer, notifications=()):
    """Starts the client of libcoap, with Nona as its server.

    Returns the requests that arrived, the number of challenges, and what the
    client printed.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
        udp.settimeout(0.05)
        uri = f"coap://127.0.0.1:{udp.getsockname()[1]}/temperature"
        client = subprocess.Popen(
            [programs / "coap-client", "-E", setup, "-w", "-B", "10", *words, uri],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        requests, challenges, number = [], 0, 1000
        while client.poll() is None:
            try:
                packet, address = udp.recvfrom(9000)
            except TimeoutError:
                continue
            _, token, message_id, message = unpack(packet)
            if message[0] == 0:
                continue  # an empty message only acknowledges something
            content = nona.verify_request(1, message)
            if content is None:
                challenges += 1
                udp.sendto(pack(ACKNOWLEDGEMENT, token, message_id, nona.challenge(1)), address)
                continue
            requests.append(content)
            follows = (OBSERVE, FOLLOW) in read(content)[1]
            kind = ACKNOWLEDGEMENT
            for response in notifications if follows else [answer]:
                packet = pack(kind, token, message_id, nona.protect_response(1, response))
                udp.sendto(packet, address)
                number += 1
                kind, message_id = NOT_CONFIRMABLE, number
        return requests, challenges, client.stdout.read()


def paths(content):
    return [value for number, value in read(content)[1] if number == URI_PATH]


def talk_to_client(nona, programs, folder, r, shared, own_id, other_id, number):
    """libcoap asks, and Nona answers."""
    setup = configure(folder, "client", *shared, other_id, own_id)
    nona.start(*shared, own_id, other_id, number)

    answer = r.randbytes(20).hex().encode()
    requests, challenges, printed = answer_client(
        nona, programs, setup, ["-m", "get"], write(CONTENT, [], answer)
    )
    assert challenges == (number > 0), (challenges, printed)
    assert [read(request)[0] for request in requests] == [GET], (requests, printed)
    assert paths(requests[0]) == [b"temperature"] and answer in printed, (requests, printed)

    text = r.randbytes(200).hex().encode()
    requests, challenges, printed = answer_client(
        nona, programs, setup, ["-m", "put", "-e", text.decode()], write(CHANGED, [])
    )
    assert challenges == 0 and len(requests) == 1, (requests, printed)
    assert read(requests[0])[0] == PUT and read(requests[0])[2] == text, requests

    answers = [r.randbytes(20).hex().encode() for _ in range(4)]
    notifications = [write(CONTENT, [(OBSERVE, b"")], answer) for answer in answers]
    requests, challenges, printed = answer_client(
        nona, programs, setup, ["-m", "get", "-s", "1"], write(CONTENT, [], b"end"), notifications
    )
    observes = [dict(read(request)[1]).get(OBSERVE) for request in requests]
    assert observes == [FOLLOW, STOP], (observes, printed)
    assert all(answer in printed for answer in answers), printed


def talk_to_server(nona, programs, folder, r, shared, own_id, other_id, number):
    """Nona asks, and libcoap answers. Its server wants proof after every start."""
    setup = configure(folder, "server", *shared, other_id, own_id)
    nona.start(*shared, own_id, other_id, number)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
        port = udp.getsockname()[1]
    server = subprocess.Popen(
        [programs / "coap-server", "-A", "127.0.0.1", "-p", str(port), "-E", setup],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    count = 0

    def ask(content, slot=1, token=b"\x01\x02"):
        nonlocal count
        count += 1
        message = nona.protect_request(slot, content)
        for _ in range(50):  # until the server is there
            udp.send(pack(CONFIRMABLE, token, count, message))
            try:
                return message, unpack(udp.recv(9000))[3]
            except TimeoutError:
                continue
            except ConnectionRefusedError:
                time.sleep(0.1)
        raise AssertionError("the server does not answer")

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.connect(("127.0.0.1", port))
            udp.settimeout(0.2)
            _, answer = ask(write(GET, []))
            code, options, _ = read(nona.verify_response(1, answer))
            assert code == UNAUTHORIZED and [n for n, _ in options] == [ECHO], (code, options)
            request, answer = ask(write(GET, options))
            code, _, payload = read(nona.verify_response(1, answer))
            assert code == CONTENT and payload, (code, payload)

            # The same request once more is refused, without protection.
            count += 1
            udp.send(pack(CONFIRMABLE, b"\x03", count, request))
            code, options, _ = read(unpack(udp.recv(9000))[3])
            assert code == UNAUTHORIZED and OSCORE not in dict(options), (code, options)

            text, where = r.randbytes(150).hex().encode(), [(URI_PATH, b"example_data")]
            _, answer = ask(write(PUT, where, text), slot=2)
            assert read(nona.verify_response(2, answer))[0] in (CHANGED, 0x41)
            _, answer = ask(write(GET, where), slot=3)
            assert read(nona.verify_response(3, answer))[2] == text

            # Its clock tells the time every second.
            clock = [(URI_PATH, b"time")]
            _, answer = ask(write(GET, [(OBSERVE, FOLLOW)] + clock), slot=4)
            udp.settimeout(3)
            for _ in range(2):
                assert OBSERVE in dict(read(nona.verify_response(4, answer))[1])
                kind, _, message_id, answer = unpack(udp.recv(9000))
                if kind == CONFIRMABLE:
                    udp.send(pack(ACKNOWLEDGEMENT, b"", message_id, b"\0"))
    finally:
        server.terminate()
        server.wait()


def talk_to_libcoap(programs, seed, stories):
    nona = Nona()
    for story in range(stories):
        r = random.Random(f"{seed} {story}")
        ids = r.sample([b"", b"\x01", b"\x02", b"head", b"node-17"], 2)
        shared = r.randbytes(16), r.randbytes(8), r.choice([None, r.randbytes(8)])
        with tempfile.TemporaryDirectory() as folder:
            for talk in (talk_to_client, talk_to_server):
                number = r.choice([0, 250, 65530])
                talk(nona, programs, folder, r, shared, *ids, number)
    return nona.accepted


def main():
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0])
    parser.add_argument("--stories", type=int, help="how many; each has a context of its own")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--libcoap", type=pathlib.Path, help="the folder with its programs")
    arguments = parser.parse_args()
    if not arguments.libcoap and aiocoap is None:
        sys.exit("aiocoap is not installed; see the notes at the top of this file")

    processes = max(1, (multiprocessing.cpu_count() or 2) // 2)
    stories = arguments.stories or (5 if arguments.libcoap else 500) * processes
    share = [stories // processes + (i < stories % processes) for i in range(processes)]
    with multiprocessing.get_context("spawn").Pool(processes) as pool:
        if arguments.libcoap:
            work = [(arguments.libcoap, f"{arguments.seed} {i}", n) for i, n in enumerate(share)]
            accepted = sum(pool.starmap(talk_to_libcoap, work))
            print(f"libcoap and Nona understood each other in {2 * stories} contexts,")
            print(f"where Nona accepted {accepted} messages")
        else:
            work = [(f"{arguments.seed} {i}", n) for i, n in enumerate(share)]
            results = pool.starmap(talk_to_aiocoap, work)
            exchanges, challenges = (sum(column) for column in zip(*results))
            print(f"aiocoap and Nona understood each other: {exchanges} exchanges in {stories} contexts,")
            print(f"{challenges} of them with a challenge")


if __name__ == "__main__":
    main()
