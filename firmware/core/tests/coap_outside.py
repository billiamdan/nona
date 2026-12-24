# SPDX-License-Identifier: MIT OR Apache-2.0
"""Lets Nona's nodes talk to the programs of libcoap over UDP on this machine.

The two implementations of Nona come from the same hands and could share a
mistake. Here each of them, the C side and the Rust side, is a node on the network
that asks and answers, protected with OSCORE under a key that is set by hand. The
partner is libcoap (BSD-2-Clause, https://github.com/obgm/libcoap), which comes with
a client and a server:

- its client reads a property of a Nona node and follows it, adds to a counter,
  writes and reads a large text in blocks, waits for a slow answer, sends a request
  that is not confirmable, and asks a node that has just been restarted;
- its server is asked for the same things by a Nona node.

In half of the conversations libcoap loses some of the datagrams that it sends, or of
those that it receives, so that both have to repeat themselves. In the end the C side
and the Rust side talk to each other in the same way.

This runs by hand, not in CI, because libcoap is not a dependency of Nona. Build the
two nodes first:

    cmake -S firmware/core -B build/firmware-core && cmake --build build/firmware-core
    cargo build -p nona-peer --example coap_node

And libcoap, which needs a TLS library for its cryptography, in a folder outside this
repository:

    git clone https://github.com/obgm/libcoap && cd libcoap && git checkout 4c912647
    cmake -B build -DENABLE_OSCORE=ON -DENABLE_DOCS=OFF -DENABLE_TESTS=OFF && cmake --build build
    python3 <repository>/firmware/core/tests/coap_outside.py --libcoap build
"""

import argparse
import contextlib
import os
import pathlib
import queue
import random
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

ROOT = pathlib.Path(__file__).resolve().parents[3]
SIDES = {
    "C": ROOT / "build/firmware-core/coap_node",
    "Rust": ROOT / "target/debug/examples/coap_node",
}
SIZES = [16, 32, 64, 128, 256, 512, 1024]
PATIENCE = 100  # seconds, with which every request ends one way or the other
PORTS, PORTS_LOCK = iter(range(20000 + os.getpid() % 10000, 32768)), threading.Lock()


def losses(r, count):
    """Tells a program of libcoap which datagrams to lose. They all go in one direction, and
    there are never two in a row. So the first repetition always arrives, and the longest
    pause is known: three seconds.
    """
    numbers = [r.randint(1, 3)]
    while len(numbers) < count:
        numbers.append(numbers[-1] + r.randint(2, 6))
    return [r.choice(["-l", "-D"]), ",".join(map(str, numbers))]


def random_text(r, loses=False):
    """A text and two sizes of blocks for it. Every lost block costs some seconds, so there
    are only a few of them if any are to be lost.

    It has no spaces and line ends, because of the way in which the nodes are told.
    """
    size = r.choice([700, 1500] if loses else [0, 1, 700, 5900])
    text = "".join(r.choice("abcdefgh0123456789") for _ in range(size))
    return text, *r.choices(SIZES[-2:] if loses else SIZES, k=2)


class Context:
    """A key and two IDs, as both kinds of programs want to have them."""

    def __init__(self, r, folder, nona_asks):
        self.secret, self.salt = r.randbytes(16), r.randbytes(8)
        self.nona, self.other = r.sample([b"\x01", b"\x02", b"head", b"node-17"], 2)
        # Whoever asks puts the ID of the other one into its tokens, and it has to fit in there.
        if nona_asks and len(self.other) > 5:
            self.nona, self.other = self.other, self.nona
        self.folder = pathlib.Path(folder)

    def of_nona(self, is_other=False):
        ids = (self.other, self.nona) if is_other else (self.nona, self.other)
        return [part.hex() for part in (self.secret, self.salt, *ids)]

    def of_libcoap(self):
        path = self.folder / "libcoap.conf"
        lines = {"master_secret": self.secret, "master_salt": self.salt}
        lines |= {"sender_id": self.other, "recipient_id": self.nona}
        path.write_text("".join(f'{name},hex,"{part.hex()}"\n' for name, part in lines.items()))
        return f"{path},{path}.number"


class Node:
    """A Nona node in a process of its own."""

    def __init__(self, side, context, port=0, other=None, name="nona", tokens="any"):
        words = context.of_nona(is_other=name == "other")
        words += [context.folder / f"{name}.number", tokens, port] + ([other] if other else [])
        self.start = [SIDES[side], *map(str, words)]
        self.launch()

    def launch(self):
        self.process = subprocess.Popen(
            self.start, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1
        )
        self.lines = queue.Queue()
        threading.Thread(
            target=self._listen, args=[self.process.stdout, self.lines], daemon=True
        ).start()
        self.port = int(self.expect(r"ready (\d+)")[1])

    @staticmethod
    def _listen(pipe, lines):
        for line in pipe:
            lines.put(line.rstrip("\n"))
        lines.put("the node has ended")

    def tell(self, line):
        print(line, file=self.process.stdin, flush=True)

    def expect(self, pattern, but_first=r"news .*"):
        """The next line, apart from news, has to be this."""
        while True:
            line = self.lines.get(timeout=PATIENCE)
            match = re.fullmatch(pattern, line)
            if match:
                return match
            assert re.fullmatch(but_first, line), f"{line!r} instead of {pattern}"

    def ask(self, line, pattern):
        self.tell(line)
        return self.expect(pattern)

    def cut_the_power(self):
        """And give it back. The node finds its number, and nothing else."""
        self.stop()
        self.start[7] = str(self.port)
        self.launch()

    def stop(self):
        self.process.kill()
        self.process.wait()


def libcoap_asks(programs, side, r, context, loses):
    """The client of libcoap, and a Nona node as its server."""
    node = Node(side, context)
    setup = context.of_libcoap()

    def client(path, *words):
        command = [programs / "coap-client", "-E", setup, "-B", str(PATIENCE), "-w"]
        command += losses(r, 1) if loses else []
        command += [*words, f"coap://127.0.0.1:{node.port}/{path}"]
        done = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=2 * PATIENCE,
        )
        return done.stdout

    def values(printed):
        return [float(value) for value in re.findall(r"^(\d\d\.\d\d)$", printed, re.MULTILINE)]

    try:
        assert len(values(client("temperature"))) == 1
        for start in range(1 if loses else 2):
            # A temperature that rises all the time, and never goes back.
            followed = values(client("temperature", "-s", "6" if loses else "2"))
            assert len(followed) >= 10, followed
            assert followed == sorted(set(followed)), followed
            for count in range(1, 4):
                printed = client("count", "-m", "post")
                assert re.search(rf"^{count}$", printed, re.MULTILINE), (count, printed)
            assert re.search("^3$", client("count"), re.MULTILINE)

            text, *sizes = random_text(r, loses)
            (context.folder / "text").write_text(text)
            client("text", "-m", "put", "-b", str(sizes[0]), "-f", context.folder / "text")
            whole = context.folder / f"whole{start}"
            client("text", "-b", str(sizes[1]), "-o", whole)
            # The option -w puts line ends into the file. The text has none.
            assert (whole.read_text().replace("\n", "") if text else "") == text

            assert "at last" in client("slow")
            if not loses:
                assert len(values(client("temperature", "-N"))) == 1
            assert "4.04" in client("nothing") and "4.05" in client("temperature", "-m", "put")
            node.cut_the_power()
    finally:
        node.stop()


def free_port():
    """A port that nobody else gets by chance: the system only hands out higher ones."""
    with PORTS_LOCK:
        for port in PORTS:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                with contextlib.suppress(OSError):
                    udp.bind(("127.0.0.1", port))
                    return port


@contextlib.contextmanager
def server_of_libcoap(programs, context, port, lost):
    command = [programs / "coap-server", "-A", "127.0.0.1", "-p", str(port)]
    command += ["-E", context.of_libcoap(), *lost]
    server = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    try:
        yield
    finally:
        server.terminate()
        server.wait()


def libcoap_answers(programs, side, r, context, loses):
    """The server of libcoap, and a Nona node as its client."""
    port = free_port()
    node = Node(side, context, other=port)
    try:
        for _ in range(2):
            # It wants proof after every start, with an Echo option of its own kind.
            lost = losses(r, 5) if loses else []
            with server_of_libcoap(programs, context, port, lost):
                node.ask("get .well-known/core", r"2\.05 <.*")
                text, *sizes = random_text(r, loses)
                text = text or "x"  # libcoap takes an empty one for none at all
                node.ask(f"save example_data {sizes[0]} {text}", r"2\.0[14] ")
                node.ask(f"load example_data {sizes[1]}", rf"2\.05 {text}")

                # Its clock changes every second.
                follow = node.ask("follow time", r"follow (\d+) 2\.05 .+ \d\d:\d\d:\d\d")[1]
                times = [
                    node.expect(rf"news {follow} 2\.05 (.+)", but_first="$")[1]
                    for _ in range(2)
                ]
                assert len(set(times)) == 2, times
                node.tell(f"forget {follow}")

                node.ask("get async?1", r"2\.05 done")
                node.ask("get nothing", r"4\.04 .*")
            node.cut_the_power()
    finally:
        node.stop()


def nona_talks_to_itself(sides, r, context):
    """One side asks, and the other one answers."""
    server = Node(sides[1], context, name="other", tokens="known")
    node = Node(sides[0], context, other=server.port, tokens="known")
    try:
        for _ in range(2):
            node.ask("get temperature", r"2\.05 \d\d\.\d\d")
            follow = node.ask("follow temperature", r"follow (\d+) 2\.05 \d\d\.\d\d")[1]
            news = [node.expect(rf"news {follow} 2\.05 (.+)")[1] for _ in range(3)]
            assert news == sorted(set(news)), news
            node.tell(f"forget {follow}")
            for count in range(1, 4):
                node.ask("post count", rf"2\.04 {count}")
            text, *sizes = random_text(r)
            node.ask(f"save text {sizes[0]} {text}", r"2\.04 ")
            node.ask(f"load text {sizes[1]}", rf"2\.05 {text}")
            node.ask("get slow", r"2\.05 at last")
            node.ask("get nothing", r"4\.04 ")

            # After a restart of the server, the first request is a harmless one. The node
            # repeats it by itself, with the proof.
            server.cut_the_power()
            node.ask("get count", r"2\.05 0")
            # And one that is not. What came of it is unknown, so the node says that.
            server.cut_the_power()
            node.ask("post count", "restarted")
            node.ask("get count", r"2\.05 0")
            node.cut_the_power()
            server.cut_the_power()
            node.ask("get count", r"2\.05 0")
    finally:
        node.stop()
        server.stop()


def converse(kind, seed, *arguments):
    """One conversation, in a folder of its own. Returns what went wrong."""
    r = random.Random(f"{kind.__name__} {seed}")
    with tempfile.TemporaryDirectory() as folder:
        context = Context(r, folder, nona_asks=kind is not libcoap_asks)
        try:
            if kind is nona_talks_to_itself:
                kind(*arguments, r, context)
            else:
                programs, side, loses = arguments
                kind(programs, side, r, context, loses)
        except (AssertionError, queue.Empty, subprocess.TimeoutExpired) as error:
            return f"{kind.__name__}, {arguments[-2:]}, seed {seed!r}: {error!r}"[:600]
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0])
    parser.add_argument("--libcoap", type=pathlib.Path, required=True, help="the folder with its programs")
    parser.add_argument("--conversations", type=int, default=4, help="of each kind")
    parser.add_argument("--seed", type=int, default=1)
    arguments = parser.parse_args()
    programs = arguments.libcoap.resolve()
    for program in (programs / "coap-client", programs / "coap-server", *SIDES.values()):
        if not program.exists():
            sys.exit(f"{program} is missing; see the notes at the top of this file")

    work = []
    for i in range(arguments.conversations):
        seed = f"{arguments.seed} {i}"
        for side in SIDES:
            for kind in (libcoap_asks, libcoap_answers):
                work.append((kind, seed, programs, side, i % 2 == 1))
        for sides in (("C", "Rust"), ("Rust", "C")):
            work.append((nona_talks_to_itself, seed, sides))
    began = time.monotonic()
    with ThreadPoolExecutor(24) as pool:
        wrong = [result for result in pool.map(lambda task: converse(*task), work) if result]
    print(*wrong, sep="\n", end="\n" if wrong else "")
    print(f"{len(work) - len(wrong)} of {len(work)} conversations went well", end=" ")
    print(f"({time.monotonic() - began:.0f} s)")
    sys.exit(1 if wrong else 0)


if __name__ == "__main__":
    main()
