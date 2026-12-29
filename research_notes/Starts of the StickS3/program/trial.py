# SPDX-License-Identifier: MIT OR Apache-2.0
"""The computer's side of the trial of the StickS3. It restarts the stick in several ways and writes down what comes back.

    trial.py board                       prints a mark of the board at the port, for TRIAL_BOARD
    trial.py write IMAGE                 writes an image (on, off) and starts it
    trial.py ask "COMMAND"...            sends commands of main/trial.c and prints the answers, for example "watch 0",
                                         "registers" (of the power chip), "look" (at the USB part of the chip) or
                                         "battery" (stops the chip ten seconds after the cable is out)
    trial.py starts WAY COUNT            WAY is self, system, power, usb, or write, which takes the two images in turn
    trial.py storm COUNT FROM TO         resets over USB, each FROM to TO milliseconds after the one before
    trial.py calibrations BATCHES ROUNDS [CURE]   the second calibration over and over, without any reset
                                         CURE is what is tried first if the port dies: 1 unplug, 2 reset of the USB part,
                                         3 calibration, 4 restart of the digital part, 5 esp_restart
    trial.py idle SECONDS                closes the port for so long. Does the computer go on with its signal?
    trial.py rescue HOW SECONDS          stops the chip on purpose. Does the watchdog of the power chip bring it back?
                                         HOW is 0 (stands still), 1 (its main clock is off as well) or 2 (deep sleep),
                                         SECONDS is 1 to 255. With 0 the stick does not come back by itself
    trial.py again SECONDS               does that watchdog stay on after it has struck?
    trial.py last_words COUNT            how long does the chip live after the power chip was told to restart it?
    trial.py tears COUNT [control]       the supply goes while the program works on the flash
    trial.py ports COUNT                 opens and closes the port in six ways
    trial.py lines COUNT SIZE            long lines in both directions, of up to 16,000 characters
    trial.py foreign COUNT               what the ROM, the boot loader and ESP-IDF write into the port at a start
    trial.py quiet SECONDS               asks every ten seconds whether it is still the same start. The program talks to
                                         the power chip only once, at the beginning, to switch its watchdog off
    trial.py save                        reads the log of the stick into starts.bin, beats.bin and looks.bin

TRIAL_PORT names the port, TRIAL_BUILDS the folder with the images, TRIAL_RESULTS the folder for the results, and
TRIAL_BOARD the only board that may be written. It needs macOS and the Python of ESP-IDF, and the computer has to stay
awake: it sends no signal while it sleeps, and that looks like a dead port. Exit code 3: the stick is silent and nothing
has helped, or in quiet, an answer was missing or it was started again. Then note everything before you touch it. Exit
code 4: another board, or none. A test that is broken off leaves the watchdog of the power chip on.
"""
import fcntl, hashlib, json, os, pathlib, random, re, select, struct, subprocess, sys, termios, time

BUILDS, RESULTS = pathlib.Path(os.environ.get("TRIAL_BUILDS", "build")), pathlib.Path(os.environ.get("TRIAL_RESULTS", "."))
PORT = os.environ.get("TRIAL_PORT")
RTS, TIOCMSET = 4, 0x8004746D
CURES = ["nothing", "unplug", "reset of the USB part", "calibration", "restart of the digital part", "esp_restart"]


def clean(text):
    """Takes out addresses and unique numbers."""
    text = re.sub(r"(?i)\b([0-9a-f]{2}[:-]){5,7}[0-9a-f]{2}\b", "<address>", text)
    return re.sub(r"/dev/cu\.usbmodem\S*", "PORT", text)


def note(**what):
    """One line for each event, written at once."""
    what = {"at": time.strftime("%Y-%m-%d %H:%M:%S"), **what}
    with open(RESULTS / "events.jsonl", "a") as f:
        f.write(json.dumps(what) + "\n")
    return what


def rest(ms):
    end = time.monotonic() + ms / 1000
    while time.monotonic() < end:
        if end - time.monotonic() > 0.003:
            time.sleep(0.001)


class Stick:
    def __init__(self):
        self.fd, self.rest, self.node, self.asked = None, b"", None, random.randrange(1, 10**6)

    def node_now(self):
        """The file of the port. It is another one after the stick has left the bus and come back."""
        try:
            return os.stat(PORT).st_ino
        except OSError:
            return None

    def open(self, seconds=15):
        """Opens the port and leaves both control lines as macOS sets them. That does not reset the chip."""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            try:
                fd = os.open(PORT, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
            except OSError:
                time.sleep(0.02)
                continue
            try:
                a = termios.tcgetattr(fd)
                a[0] = a[1] = a[3] = 0
                a[2] |= termios.CS8 | termios.CREAD | termios.CLOCAL
                termios.tcsetattr(fd, termios.TCSANOW, a)
                fcntl.ioctl(fd, termios.TIOCEXCL)  # a second program at the port would spoil the count
            except (OSError, termios.error):
                os.close(fd)
                continue
            self.fd, self.rest, self.node = fd, b"", self.node_now()
            return self
        return None

    def close(self):
        if self.fd is not None:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = None

    def reset(self, hold_ms=0):
        """RTS without DTR resets the chip. Both bits go in one request."""
        fcntl.ioctl(self.fd, TIOCMSET, struct.pack("I", RTS))
        rest(hold_ms)
        fcntl.ioctl(self.fd, TIOCMSET, struct.pack("I", 0))

    def send(self, text, seconds=10):
        data, end = text.encode() + b"\n", time.monotonic() + seconds
        while data:
            if time.monotonic() > end:
                raise OSError("the stick takes nothing")
            if select.select([], [self.fd], [], 0.2)[1]:
                try:
                    data = data[os.write(self.fd, data):]
                except BlockingIOError:
                    pass

    def read(self, seconds):
        """The lines that arrive within this time."""
        end = time.monotonic() + seconds
        while True:
            while b"\n" in self.rest:
                line, self.rest = self.rest.split(b"\n", 1)
                yield line.decode("utf-8", "replace").strip()
            left = end - time.monotonic()
            if left <= 0:
                return
            if select.select([self.fd], [], [], left)[0]:
                try:
                    part = os.read(self.fd, 65536)
                except BlockingIOError:
                    continue
                if not part:
                    raise OSError("the port is gone")
                self.rest += part

    def ask(self, command, word=None, seconds=5):
        """Sends a command and waits for the line that begins with a word."""
        self.send(command)
        for line in self.read(seconds):
            if line.startswith(word or command.split()[0]):
                return line
        return None

    def hello(self, seconds=2):
        """Each question has a number of its own, because an old answer can lie in the port for a long time."""
        self.asked += 1
        line = self.ask(f"hello {self.asked}", f"hello id={self.asked} ", seconds)
        return {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", line)} if line else None

    def set_up(self, cure, watch):
        """What the program tries if the port dies, and after how many seconds the power chip steps in."""
        return self.ask(f"cure {cure}") and self.ask(f"watch {watch}") and self.ask("feed")

    def wait_for_start(self, after, since, limit=15):
        """Waits until a start with a higher number answers. Opens the port again as often as it goes away."""
        end = time.monotonic() + limit
        while time.monotonic() < end:
            try:
                if self.fd is None and not self.open(max(0.1, end - time.monotonic())):
                    break
                said = self.hello(0.3)
                if said and said["number"] > after:
                    said["from_command_ms"] = round((time.monotonic() - since) * 1000 - said["up"])
                    return said
            except OSError:
                self.close()
                time.sleep(0.02)
        return None


def begin():
    stick = Stick().open() or sys.exit("There is no port, or another program has it.")
    return stick, stick.hello() or sys.exit("The stick does not answer.")


def ask_over_usb(seconds=5):
    """Does the USB part of the chip answer at all? Asks for its descriptor, as OpenOCD does, and resets nothing."""
    try:
        done = subprocess.run(["openocd", "-f", "interface/esp_usb_jtag.cfg", "-c", "adapter speed 4000", "-c", "init", "-c", "exit"],
                              capture_output=True, text=True, timeout=seconds)
        said = clean(done.stderr)
        return "answers" if said.count("tap/device found") == 2 else "NO: " + " / ".join(
            line for line in said.splitlines() if re.search("rror|could not|not find|Unable|fail", line))[:300]
    except subprocess.TimeoutExpired:
        return f"NO: nothing within {seconds} s"


def silent(stick, about, limit):
    """The stick does not answer. Notes everything first, touches no control line, and waits for help."""
    if about["number"] > 8192 and stick.fd is not None and stick.hello():
        stick.set_up(0, 0)
        sys.exit("The log of the stick is full after 8,192 starts, so it cannot count any more. Erase it and begin anew.")
    since = time.monotonic()  # and not since the command
    note(event="silent", number=about["number"], port_there=stick.node_now() == stick.node, asked_over_usb=ask_over_usb())
    said = stick.wait_for_start(about["number"], since, limit)
    note(event="back by itself" if said else "STILL SILENT", after_s=round(time.monotonic() - since, 1), said=said)
    if not said:
        print("STILL SILENT. Note everything before you touch it.", flush=True)
        sys.exit(3)
    return said


def board():
    """A mark of the board at the port, made from its serial number. The name of the port says only in which socket of
    the computer it is, so another board can have the same. Keep the mark to yourself: whoever has it can find the serial
    number by trying all of them."""
    out = subprocess.run(["ioreg", "-r", "-c", "IOUSBHostDevice", "-l", "-w0"], capture_output=True, text=True).stdout
    before, found, _ = out.partition(f'"{PORT}"')
    device = before[before.rfind("<class IOUSBHostDevice"):]  # the one with the port. A hub or another board can stand before it
    serial = re.search(r'"(?:USB Serial Number|kUSBSerialNumberString)" = "([^"]+)"', device)
    return hashlib.sha256(serial[1].encode()).hexdigest()[:16] if found and serial else None


def write(image):
    """All three files, with a reset before and after, as flashing tools do it. Never to another board than the one that
    TRIAL_BOARD names, if it names one."""
    known, here = os.environ.get("TRIAL_BOARD"), board()
    if known and here != known:
        print("There is no board at the port." if here is None else "This is another board. Nothing was written.", flush=True)
        sys.exit(4)
    done = subprocess.run([sys.executable, "-m", "esptool", "--chip", "esp32s3", "-p", PORT, "-b", "460800", "--before", "default-reset",
                           "--after", "hard-reset", "write-flash", "@flash_args"], cwd=BUILDS / image, capture_output=True, text=True)
    return done.returncode, clean(done.stdout + done.stderr)


def open_as_on_27_december():
    """The listener of that day. It clears DTR first and RTS second, so the chip sees a reset."""
    import serial
    line = serial.Serial()
    line.port, line.baudrate, line.timeout = PORT, 115200, 1
    line.dtr = line.rts = False
    line.open()
    return line


def cure_of(said):
    """What was tried last before the port came back, by the account of the stick."""
    kind, ms = divmod(said["helped"], 1000)
    return f"unplugged for {ms} ms, try {said['tries']}" if kind == 1 else CURES[kind]


def starts(way, count):
    """Restarts the stick in one way and waits for it each time. If the port dies, the program itself pulls the cable
    after three seconds, and in the end the power chip helps. After a cut in the supply the program has forgotten that it
    should, so there a dead port shows by its silence. A silence can also be a start that never reached the program, or a
    command that got lost, so it is counted by itself."""
    if way not in ("self", "system", "power", "usb", "write"):
        sys.exit("WAY is self, system, power, usb or write.")
    stick, about = begin()
    stick.set_up(1, 60)
    tally = {}
    for i in range(count):
        since, extra = time.monotonic(), {}
        try:
            if way in ("self", "system", "power"):
                stick.send(way)
            elif way == "usb":
                stick.reset(200)  # as esptool does
            elif way == "write":
                stick.close()
                image = ("on", "off")[i % 2]
                code, said = write(image)
                since, extra = time.monotonic(), {"wrote": image, "esptool": code}
                if code:
                    extra["esptool_said"] = said[-300:]
                try:
                    listener = open_as_on_27_december()
                    rest(50)
                    listener.close()
                except OSError as e:
                    extra["listener"] = str(e)[:80]
        except OSError:
            pass
        said = stick.wait_for_start(about["number"], since)
        was_silent = not said
        said = said or silent(stick, about, 90)
        if said["from_command_ms"] > 1000:  # the unplugging can restart the chip, and it knows that only after 0.3 seconds
            time.sleep(0.5)
            said = {**said, **{k: v for k, v in patiently(stick.hello, stick).items() if k in ("deaths", "tries", "helped")}}
        died = said["deaths"] > 0  # by the account of the stick, however long it took
        note(event="start", way=way, starts=said["number"] - about["number"], port_died=died, silent=was_silent, **extra, **said)
        of = tally.setdefault("on" if said["image"] else "off", [0, 0, 0, 0])
        of[0] += 1
        of[1] += died
        of[2] += said["number"] - about["number"]
        of[3] += was_silent and not died
        about = said
        stick.set_up(1, 60)
    stick.set_up(0, 0)
    print(f"{way}: " + ", ".join(f"image {k}: {n} times ({s} starts), the port died {d} times, nobody answered for 15 seconds {q} times" for k, (n, d, s, q) in sorted(tally.items())), flush=True)


def storm(count, first_ms, last_ms):
    """A batch lasts two seconds at the most. So a port that dies in it is still dead when it ends."""
    stick, about = begin()
    stick.set_up(1, 25)
    done, deaths, helped, first = 0, 0, {}, about["number"]
    while done < count:
        since, batch = time.monotonic(), min(25, count - done, max(1, int(2000 / (last_ms + 1))))
        for _ in range(batch):
            stick.reset()
            rest(random.uniform(first_ms, last_ms))
        done += batch
        said = stick.wait_for_start(about["number"], since) or silent(stick, about, 60)
        died = said["deaths"] > 0 or said["reason"] == 1
        if died:
            by = "the power chip" if said["reason"] == 1 else cure_of(said)
            deaths, helped[by] = deaths + 1, helped.get(by, 0) + 1
        note(event="storm", image=said["image"], resets=batch, from_ms=first_ms, to_ms=last_ms, port_died=died, **{k: said[k] for k in ("number", "reason", "deaths", "tries", "helped")})
        about = said
        stick.set_up(1, 25)
    stick.set_up(0, 0)
    print(f"storm, image {'on' if about['image'] else 'off'}, {first_ms:g} to {last_ms:g} ms: {done} resets, {about['number'] - first} starts that reached the program, the port died {deaths} times {helped or ''}", flush=True)


def calibrations(batches, rounds, cure=1):
    """The clock of the USB part stops for a moment with each calibration. Does the port live through it, and if not,
    does CURE help? 1: unplug, 2: reset of the USB part, 3: calibration, 4: restart of the digital part, 5: esp_restart.
    If it does not, the program unplugs three seconds later. A port that comes back without any of this has not died."""
    stick, about = begin()
    stick.set_up(cure, 30)
    deaths, helped, made = 0, {}, 0
    for _ in range(batches):
        since, node = time.monotonic(), stick.node
        try:
            made += rounds if stick.ask(f"calibrate {rounds}") else 0
            rest(rounds * 1.5 + 60)
        except OSError:
            stick.close()
        said = stick.wait_for_start(-1, since, 60) or silent(stick, about, 60)
        if said["number"] != about["number"] and said["reason"] != 1:
            time.sleep(0.6)  # the program has restarted itself. Now it knows whether that has helped
            said = stick.wait_for_start(-1, since, 60) or silent(stick, about, 60)
        by_power = said["number"] != about["number"] and said["reason"] == 1
        new = said["deaths"] - (about["deaths"] if said["number"] == about["number"] else 0)
        if by_power or new:
            by = "the power chip" if by_power else cure_of(said)
            deaths, helped[by] = deaths + max(new, 1), helped.get(by, 0) + 1
        note(event="calibrations", rounds=rounds, cure=cure, new_deaths=new, by_power=by_power, port_left=stick.node != node, **{k: said[k] for k in ("number", "reason", "deaths", "tries", "helped")})
        about = said
        stick.set_up(cure, 30)
    stick.set_up(0, 0)
    print(f"calibrations: {made} in batches of {rounds}, the port died {deaths} times; tried first: {CURES[cure]}; what helped: {helped}", flush=True)


def idle(seconds):
    """Nobody has the port open for a while. Does the computer go on with its signal, or would the program unplug itself?"""
    stick, about = begin()
    stick.set_up(1, 0)
    stick.close()
    time.sleep(seconds)
    said = patiently(stick.hello, stick)
    print(note(event="idle", seconds=seconds, unplugged=said["deaths"] - about["deaths"], same_start=said["number"] == about["number"]), flush=True)
    stick.set_up(0, 0)


def rescue(how, seconds):
    stick, about = begin()
    stick.set_up(0, seconds)
    since = time.monotonic()
    stick.send(f"stop {how}")
    time.sleep(1)
    port_there, over_usb = stick.node_now() == stick.node, ask_over_usb()
    said = stick.wait_for_start(about["number"], since, seconds + 30)
    after = round(said["from_command_ms"] / 1000, 2) if said else None
    note(event="rescue", how=how, watch=seconds, port_there=port_there, asked_over_usb=over_usb, back_after_s=after, said=said)
    print(f"stopped ({how}), watchdog {seconds} s: back after {after} s, reason {said and said['reason']}; meanwhile port there: {port_there}, over USB: {over_usb}", flush=True)
    if not said:
        sys.exit(3)
    stick.set_up(0, 0)


def again(seconds):
    stick, about = begin()
    stick.set_up(0, seconds)
    begun, seen = time.monotonic(), []
    while time.monotonic() < begun + 5 * seconds:
        try:
            said = (stick.fd is not None or stick.open(1)) and stick.hello(0.5)
            if said and (not seen or seen[-1][0] != said["number"]):
                seen.append((said["number"], round(time.monotonic() - begun, 1)))
        except OSError:
            stick.close()
        time.sleep(0.1)
    patiently(lambda: stick.ask("watch 0"), stick)
    print(note(event="again", watch=seconds, first=about["number"], starts=seen), flush=True)


def patiently(what, stick):
    """The power chip may be cutting the supply at this very moment."""
    for _ in range(40):
        try:
            said = (stick.fd is not None or stick.open(1)) and what()
            if said:
                return said
        except OSError:
            stick.close()
    sys.exit("The stick does not answer.")


def dump(stick, at, size):
    stick.send(f"dump {at} {size}")
    out = []
    for line in stick.read(30):
        if line == "dumped" and len(out) * 256 == size:
            return b"".join(out)
        if len(line) == 512:
            out.append(bytes.fromhex(line))
    sys.exit("The log did not arrive as a whole.")


SCRATCH = 0x280000


def last_words(count):
    """The power chip is told to restart the chip. How often can the program still write the time into the flash?"""
    stick, words, four_bytes, half = Stick().open() or sys.exit("There is no port, or another program has it."), [], [], 0
    stick.set_up(0, 0)
    for _ in range(count):
        about = stick.hello()
        four_bytes.append(int(stick.ask("clean", seconds=20).split()[1]))
        since = time.monotonic()
        stick.send("last words")
        said = stick.wait_for_start(about["number"], since) or silent(stick, about, 60)
        stamps = struct.unpack("<1024I", dump(stick, SCRATCH, 0x1000))
        words.append([s for s in stamps if s != 0xffffffff])
        while words[-1] and words[-1][-1] > (words[-1][-2] if len(words[-1]) > 1 else 0) + 5000:
            half += bool(words[-1].pop())
        note(event="last words", words=words[-1][:20], four_bytes_us=four_bytes[-1], **{k: said[k] for k in ("reason", "rtc", "kept_ram")})
    print(f"last words, {count} times: {[len(w) for w in words]} words written after the command, at {[w for w in words if w][:5]} us, and {half} half words; to write four bytes takes {min(four_bytes)} to {max(four_bytes)} us", flush=True)


def tears(count, control):
    """The supply goes while the program erases 64 KB of flash and writes them again, without a pause. In which state are
    the 256 pages afterwards? The driver writes 64 bytes at a time, so a page that is filled in part is whole all the
    same. Torn is a page with anything else in it. As a control the same with a reset over USB, which leaves the supply on."""
    stick, torn, seen = Stick().open() or sys.exit("There is no port, or another program has it."), 0, []
    in_part = {b"U" * k + b"\xff" * (256 - k) for k in (64, 128, 192)}
    for _ in range(count):
        patiently(lambda: stick.set_up(0, 0), stick)
        about, since = patiently(stick.hello, stick), time.monotonic()
        stick.send(f"work {0 if control else 4}")
        if control:
            rest(random.uniform(1000, 2000))
            stick.reset()
        said = stick.wait_for_start(about["number"], since) or silent(stick, about, 60)
        patiently(lambda: stick.set_up(0, 0), stick)
        raw = dump(stick, SCRATCH, 0x10000)
        pages = [raw[at:at + 256] for at in range(0, 0x10000, 256)]
        written, erased, part = pages.count(b"U" * 256), pages.count(b"\xff" * 256), sum(p in in_part for p in pages)
        odd = [p for p in pages if p not in in_part and p not in (b"U" * 256, b"\xff" * 256)]
        torn += bool(odd)
        seen.append((written, erased, part, len(odd)))
        note(event="tear", control=control, reason=said["reason"], written=written, erased=erased, in_part=part, torn=len(odd),
             ones_percent=round(int.from_bytes(raw, "little").bit_count() / 5242.88, 2), example=odd[0].hex() if odd else None)
    print(f"tears{', control over USB' if control else ''}: {torn} of {count} left torn pages; pages (written, erased, filled in part, torn): {seen}", flush=True)


def ports(count):
    import serial

    def held(line):
        time.sleep(0.02)
        line.close()

    def plain():
        fd = os.open(PORT, os.O_RDWR | os.O_NOCTTY)
        time.sleep(0.02)
        os.close(fd)

    def stty_beside():
        subprocess.run(["stty", "-f", PORT, "raw", "-echo"], check=True)

    def stty_on_the_open_file():
        fd = os.open(PORT, os.O_RDWR | os.O_NOCTTY)
        subprocess.run(["stty", "raw", "-echo"], stdin=fd, check=True)
        os.close(fd)

    def pyserial(): held(serial.Serial(PORT, 115200, timeout=0))
    def pyserial_exclusive(): held(serial.Serial(PORT, 115200, timeout=0, exclusive=True))
    def pyserial_lines_off_before(): held(open_as_on_27_december())

    stick, _ = begin()
    stick.set_up(1, 0)  # no watchdog, because nobody feeds it while the port is closed
    for way in (plain, stty_beside, stty_on_the_open_file, pyserial, pyserial_exclusive, pyserial_lines_off_before):
        before = patiently(stick.hello, stick)
        stick.close()
        for _ in range(count):
            way()
            time.sleep(0.12)
        after = patiently(stick.hello, stick)
        print(note(event="ports", way=way.__name__, count=count, starts=after["number"] - before["number"]), flush=True)
    stick.set_up(0, 0)
    stick.close()
    # Does a setting outlive the closing, and does a lock keep others out?
    def kind(fd): return "waits for whole lines" if termios.tcgetattr(fd)[3] & termios.ICANON else "raw"
    fd = os.open(PORT, os.O_RDWR | os.O_NOCTTY)
    seen = {"opened anew": kind(fd)}
    subprocess.run(["stty", "icanon"], stdin=fd, check=True)
    seen["after stty icanon on the open file"] = kind(fd)
    os.close(fd)
    fd = os.open(PORT, os.O_RDWR | os.O_NOCTTY)
    seen["closed and opened anew"] = kind(fd)
    fcntl.ioctl(fd, termios.TIOCEXCL)
    try:
        os.close(os.open(PORT, os.O_RDWR | os.O_NOCTTY))
        seen["a second opening of a locked port"] = "works"
    except OSError as e:
        seen["a second opening of a locked port"] = e.strerror
    os.close(fd)
    print(note(event="settings", **seen))


def follow(x):
    x = (x ^ x << 13) & 0xffffffff
    x ^= x >> 17
    return (x ^ x << 5) & 0xffffffff


def made_from(seed, n):
    out = []
    for _ in range(n):
        seed = follow(seed)
        out.append("0123456789abcdef"[seed >> 28])
    return "".join(out)


def lines(count, size):
    """With receive buffers of several sizes, and a program that is busy for a while after a line has begun."""
    stick, _ = begin()
    for buffer, busy in ((16384, 0), (4096, 0), (1024, 0), (256, 0), (16384, 200), (4096, 200), (256, 200)):
        stick.ask("busy 0"), stick.ask(f"buffer {buffer}"), stick.ask(f"busy {busy}")
        rounds, good, had, since = max(1, count // 10) if busy else count, 0, [], time.monotonic()
        for _ in range(rounds):
            seed = random.randrange(1, 2**32)
            answer = stick.ask(f"check {seed:08x} {made_from(seed, size)}", "checked", 3) or "checked 0 of 0"
            right, of = map(int, re.findall(r"\d+", answer))
            good += right == of == size
            had.append(of)
        ms = round(1000 * (time.monotonic() - since) / rounds)
        stick.send(""), stick.ask("busy 0")  # the empty line ends what is left of a broken one
        print(note(event="lines to the stick", size=size, buffer=buffer, busy_ms=busy, count=rounds, whole=good, ms_each=ms, sizes=sorted(set(had))), flush=True)
    stick.ask("buffer 16384")
    good, since = 0, time.monotonic()
    for _ in range(count):
        seed = random.randrange(1, 2**32)
        good += stick.ask(f"make {seed} {size}", "made", 5) == "made " + made_from(seed, size)
    print(note(event="lines from the stick", size=size, count=count, whole=good, ms_each=round(1000 * (time.monotonic() - since) / count)), flush=True)


def foreign(count):
    stick = Stick().open() or sys.exit("There is no port, or another program has it.")
    for way in ("self", "system", "power"):
        sizes, first = [], set()
        for _ in range(count):
            about, since, text = stick.hello(), time.monotonic(), b""
            stick.send(way)
            while b"start id=" not in text and time.monotonic() < since + 5:
                try:
                    if stick.fd is None:
                        stick.open(2)
                    text += os.read(stick.fd, 65536)
                except BlockingIOError:
                    time.sleep(0.001)
                except OSError:
                    stick.close()
            before = text.split(b"start id=")[0].replace(b"power 1\n", b"")
            sizes.append((len(before), before.count(b"\n")))
            first.add(before.strip().split(b"\n")[0][:60].decode("latin1"))
            stick.wait_for_start(about["number"], since)
        print(note(event="foreign text", way=way, bytes_and_lines=sizes, begins_with=sorted(first)), flush=True)


def quiet(seconds):
    stick, first = begin()
    stick.set_up(0, 0)
    note(event="quiet begins", **first)
    end, heard, said = time.monotonic() + seconds, 0, first
    while time.monotonic() < end:
        time.sleep(10)
        try:
            said = stick.hello()
        except OSError:
            said = None
        if not said or said["number"] != first["number"]:
            print(note(event="quiet was broken", said=said, asked_over_usb=ask_over_usb()), flush=True)
            sys.exit(3)
        heard += 1
    note(event="quiet ends", heard=heard, **said)
    print(f"quiet: {heard} answers in {seconds} s, all from the same start; the chip's own clock has run for {said['rtc'] + said['up']} ms", flush=True)


def save():
    stick, _ = begin()
    for name, begin_at, most, entry in (("starts", 0, 0x200000, 256), ("beats", 0x200000, 0x80000, 16), ("looks", 0x290000, 0x40000, 256)):
        out = b""
        while len(out) < most and out[-entry:][:4] != b"\xff" * 4:
            out += dump(stick, begin_at + len(out), 0x1000)
        (RESULTS / f"{name}.bin").write_bytes(out)
        print(name, len(out), "bytes")


if __name__ == "__main__":
    what, more = (sys.argv + ["help"])[1], sys.argv[2:]
    if not PORT:
        print(__doc__)
        sys.exit("TRIAL_PORT has to name the port.")
    if what == "board": print(board())
    elif what == "write":
        code, said = write(more[0])
        print(said[-400:] if code else Stick().open().wait_for_start(0, time.monotonic()))
    elif what == "ask":
        for command, stick in ((c, Stick()) for c in more):
            if command.split()[0] in ("self", "system", "power", "last", "work"):
                sys.exit("No answer comes to this command. The tests starts, last_words and tears use it.")
            patiently(stick.hello, stick)  # half a line can lie in the stick after a test that was broken off, and would swallow the command
            print(patiently(lambda: stick.ask(command, (command.split()[0], "what?", "made "), 20), stick))
            stick.close()
    elif what == "starts": starts(more[0], int(more[1]))
    elif what == "storm": storm(int(more[0]), float(more[1]), float(more[2]))
    elif what == "calibrations": calibrations(*map(int, more))
    elif what == "idle": idle(int(more[0]))
    elif what == "rescue": rescue(int(more[0]), int(more[1]))
    elif what == "again": again(int(more[0]))
    elif what == "last_words": last_words(int(more[0]))
    elif what == "tears": tears(int(more[0]), "control" in more)
    elif what == "ports": ports(int(more[0]))
    elif what == "lines": lines(int(more[0]), int(more[1]))
    elif what == "foreign": foreign(int(more[0]))
    elif what == "quiet": quiet(int(more[0]))
    elif what == "save": save()
    else: print(__doc__)
