# Measuring the session layer on an ESP32-S3

A small program for spike S1 ([ADR-0027](../../docs/decisions/0027-post-quantum-sessions.md)): what does a session cost a node in time, stack, heap and flash? It runs the [node core](../core/) and [its port to the borrowed cryptography](../ports/psa/) exactly as they are in this repository, with ML-KEM-768 of mlkem-native beside them. It is no part of the firmware, and CI does not build it. The results are in the [research note](../../research_notes/Session%20layer%20on%20the%20ESP32-S3/measurements.md).

It measures what the processor does. Getting the random numbers that a handshake begins with, writing to the storage, sending and waiting for an answer are not in the numbers. A few random numbers that the library draws for itself during a multiplication are.

**It replaces the program that is on the board.** Save that first, if it is to come back (see below). Nothing here writes to the fuses of the chip. With `quad-flash` (see below) the boot loader sets a bit in the status register of the flash chip that allows four lines, if it is not set yet. Writing the old program back does not undo that. On the StickS3 it was set already.

## What it needs

- ESP-IDF v6.1.1 with the tools for the ESP32-S3, and Ninja
- mlkem-native v2.1.0. CMake fetches it and compares its checksum. Without the internet, unpack that version somewhere and pass `-DMLKEM_NATIVE_DIR=<folder>`
- A board with an ESP32-S3 and 8 MB of flash whose USB port belongs to the chip itself, such as the M5Stack StickS3. For another size of flash, change `sdkconfig.defaults`

## Time, stack and heap

```bash
. <ESP-IDF>/export.sh
cd firmware/measure
idf.py -B build/cost build
idf.py -B build/cost -p <PORT> flash monitor
```

It takes about two minutes, prints the settings of the build and a table for each part, and says "That was all." A minute later it starts again. A line that begins with `FAILED` means that a step did not do what it should. Then the numbers of that part are missing.

**If the stick says nothing at all,** its USB port may have died at the start, while the program runs on. By itself ESP-IDF has a setting on that can do that, `CONFIG_ESP_SYSTEM_BBPLL_RECALIB`. In a [trial](../../research_notes/Starts%20of%20the%20StickS3/trial.md) it happened after 24 of 1,350 restarts with this setting, and after none of 1,350 without it. Pull out the cable and put it in again, or press the power button of the stick once.

| Column | What it is |
|---|---|
| median, shortest, longest | The time of the step in microseconds, counted in cycles of the processor. The caches are as the step before has left them, and interrupts are not switched off |
| cold | The same if nothing is in the caches, as after a long pause: the median of nine. Only code that always lies in the memory of the chip (the heap, for example) does not have to come from the flash |
| stack | How deep the step gets into the stack, itself and whatever it calls: the smallest of five rounds. An interrupt can take 192 bytes more, and every task has 336 of its own |
| heap | The most memory that the step has had from the heap at any moment |
| stays | What this node has on the heap after the step, compared with the beginning of the table |

**The first table is another one.** It shows the first handshake after a start, once and not as a median, and with nothing in the caches. Then the libraries take memory that they never give back, such as places for keys and locks. The other tables do not show that any more. Two locks with 208 bytes are in no table, because ESP-IDF makes them before the program begins.

**What the steps work on is in none of the columns.** It lies in static memory here. The program prints those sizes by themselves: the conversation, its buffers, and the keys of ML-KEM-768.

Every step works on published keys from [spec/vectors](../../spec/vectors/README.md) and, for ML-KEM, on those of mlkem-native. What comes out is checked against published results, or against what went in, so a step that computes something else is noticed. Only a hash and a derivation by themselves are compared with nothing. But the messages of the handshake need both, and those are published. Nobody may use these keys for anything.

## Other conditions

[sdkconfig.defaults](sdkconfig.defaults) has the plain settings: everything compiled for size, 240 MHz, one core, and the rest as ESP-IDF sets it by itself. The files in [variants](variants/) change one thing each. Name them behind the plain settings, and give each combination a folder of its own. These four together are what [ADR-0043](../../docs/decisions/0043-limits-of-the-session-profiles.md) recommends:

```bash
idf.py -B build/recommended -DSDKCONFIG=build/recommended/sdkconfig \
    -DSDKCONFIG_DEFAULTS="sdkconfig.defaults;variants/software-numbers;variants/base-point-table;variants/fast-cryptography;variants/quad-flash" build
```

## Flash and static memory

A program that contains whatever a node calls of the core, and nothing that a Head calls, is compared with one that does not. These programs are not made to run.

```bash
for what in nothing nona-0 nona-1; do
    idf.py -B build/$what -DSDKCONFIG=build/$what/sdkconfig -DWHAT=$what -DWITH_WIFI=ON build
    idf.py -B build/$what size
done
```

With `-DWITH_WIFI=ON` all three contain Wi-Fi and a UDP socket, as a real node has them. Wi-Fi brings most of the cryptography along, so what Nona adds is much less than without it. `nona-1` contains ML-KEM-768 as well: making a key pair and taking an answer, which is what the node that begins needs. `idf.py size-files` shows each file.

To see what the recommended settings cost, build all three with the four files from above as well, and once more with `variants/one-curve` behind them. Without the other curves they cost much less.

## The program that was there before

Reading does not change anything on the board. With 8 MB of flash:

```bash
python -m esptool -p <PORT> read-flash 0 0x800000 ~/before.bin
python -m esptool -p <PORT> verify-flash 0 ~/before.bin
```

This puts it back:

```bash
python -m esptool -p <PORT> write-flash 0 ~/before.bin
```

The file can contain the password of a Wi-Fi network and other private things. So it lies in your home folder here, and never in the repository. If a program of Nona has been in a network with this board, do not save the flash, but erase it ([ADR-0050](../../docs/decisions/0050-the-first-real-node.md)).

## How it is made

| File | What is in it |
|---|---|
| [main/borrowed.c](main/borrowed.c) | The steps for P-256, signatures, ML-KEM-768, the cipher and the hash |
| [main/session.c](main/session.c) | The steps for the handshake and for messages |
| [main/measure.c](main/measure.c) | The clock, the painted stack and the heap. What is measured does not know the chip |
| [main/size.c](main/size.c) | The list of what a node calls |
| [components/nona](components/nona/CMakeLists.txt) | Builds the core and the port with the warnings of the repository as errors |
| [components/mlkem](components/mlkem/CMakeLists.txt) | Builds ML-KEM-768 twice: with its large arrays on the stack, and from the heap |
