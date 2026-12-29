# SPDX-License-Identifier: MIT OR Apache-2.0
"""Does a built program contain anything that can write a fuse of the ESP32-S3? Only reads the files.

    fuses.py PREFIX_OF_THE_TOOLS BUILD_FOLDER...       the prefix here: xtensa-esp32s3-elf-

1. Functions of the program itself whose names say that they write fuses.
2. The ROM has such functions as well, and the linker lists their names in every program. So: is one of their addresses
   used anywhere in the code, or does it stand anywhere in the image that goes to the chip? The machine code of the ROM
   was searched for functions that get to the writing of a fuse. All that a program can call by name are known here.
3. Does the code store anything into the registers of the fuse controller? And do the addresses of the registers that
   start a writing (data, configuration, command) stand anywhere among the constants?

The disassembler also turns constants into instructions, which then mean nothing. A place that some instruction loads as a
constant (l32r) is therefore no code. How many such places were left out is printed."""
import pathlib, re, struct, subprocess, sys
WRITES = re.compile(r"efuse.*(write|burn|program|pgm|batch|protect|set_|update)|efuse_utility_(burn|apply)|ets_secure_boot_(revoke|verify)", re.I)
BASE, END = 0x60007000, 0x60008000
STARTS_WRITING = [*range(0x60007000, 0x6000702C, 4), 0x600071CC, 0x600071D4]  # PGM_DATA0 to CHECK_VALUE2, CONF, CMD
tool, good = sys.argv[1], True
def run(what, *more): return subprocess.run([tool + what, *map(str, more)], capture_output=True, text=True, check=True).stdout
for build in map(pathlib.Path, sys.argv[2:]):
    for elf, image in ((build / "trial.elf", build / "trial.bin"), (build / "bootloader/bootloader.elf", build / "bootloader/bootloader.bin")):
        own, rom = [], {}
        for line in run("nm", elf).splitlines():
            *address, kind, name = line.split()
            if WRITES.search(name): own.append(name) if kind not in "Aa" else rom.update({int(address[0], 16): name})
        raw = image.read_bytes()
        words = set(struct.unpack(f"<{len(raw) // 4}I", raw[:len(raw) // 4 * 4]))
        code, function = [], ""
        for line in run("objdump", "-d", "--no-show-raw-insn", elf).splitlines():
            if m := re.match(r"[0-9a-f]+ <(.+)>:", line): function = m[1]
            elif m := re.match(r"\s*([0-9a-f]+):\s+(.*)", line): code.append((int(m[1], 16), function, m[2]))
        load = re.compile(r"l32r\s+(a\d+), ([0-9a-f]+) .*\((?:0x)?([0-9a-f]+)")
        constants = {int(m[2], 16) & ~3 for _, _, text in code if (m := load.match(text))}
        uses, stores, touched, holds, before, left_out = set(), set(), {}, {}, "", 0
        for at, function, text in code:
            if at & ~3 in constants: left_out += 1; continue
            if function != before: holds, before = {}, function
            if m := load.match(text):
                value = int(m[3], 16)
                holds.pop(m[1], None)
                if value in rom: uses.add((function, rom[value]))
                if BASE <= value < END: holds[m[1]] = value; touched.setdefault(hex(value), set()).add(function)
            elif (m := re.match(r"s(?:32|16|8)i(?:\.n)?\s+a\d+, (a\d+), (\d+)", text)) and m[1] in holds: stores.add((function, hex(holds[m[1]] + int(m[2]))))
        in_image = [n for a, n in rom.items() if a in words]
        start = [hex(a) for a in STARTS_WRITING if a in words and a != BASE]
        print(f"{build.name}/{elf.name}: own functions that write fuses: {own or 'none'}; ROM functions that do ({len(rom)}): {sorted(uses) or in_image or 'none is used'}; "
              f"stores into the fuse controller: {sorted(stores) or 'none'}; addresses that start a writing: {start or 'none'}; "
              f"fuse registers that the code reads: {len(touched)} by {len(set().union(*touched.values())) if touched else 0} functions; constants left out: {left_out}")
        good &= not (own or uses or in_image or stores or start)
print("good" if good else "NOT GOOD")
sys.exit(0 if good else 1)
