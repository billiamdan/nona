# What a session costs on the ESP32-S3

**Date:** 27 December 2026. Evidence for [ADR-0043](../../docs/decisions/0043-limits-of-the-session-profiles.md). The questions are those of spike S1 in [ADR-0027](../../docs/decisions/0027-post-quantum-sessions.md). The times, the memory and the sizes can be measured again with [firmware/measure](../../firmware/measure/README.md), and [raw/](raw/) has the output for the tables below.

## In short

- **Time is no problem.** For a whole handshake of `nona-0` a node computes for 0.26 seconds at 240 MHz with plain settings, and for 0.12 seconds with the recommended ones. Nearly all of that goes into two multiplications on the curve P-256.
- **ML-KEM-768 is quick, and needs much memory for a moment.** Each of its operations takes 5 to 7 ms and up to 18 KB. By its parts, a handshake of `nona-1` takes 11 ms longer than one of `nona-0`. At its peak it needs about 23 KB more than the node between two messages, where `nona-0` needs 6.
- **Everyday messages cost next to nothing.** From a question to the protected answer it is about one millisecond.
- **It fits.** On top of firmware with Wi-Fi, what a node needs of the core and its cryptography adds 51 KB of flash. ML-KEM-768 adds 10 KB more.
- **Four settings of ESP-IDF halve the time of a handshake.** They cost 36 KB of flash in firmware with Wi-Fi, or 11 KB if P-256 is the only curve that is switched on.
- **lakers and libedhoc understand each other,** so both are fit to judge Nona's own code.

## How it was done

| | |
|---|---|
| Board | M5Stack StickS3 with an ESP32-S3-PICO-1, revision 0.2. 8 MB of flash. Its PSRAM was not used |
| Program | The node core and its port as they are in this repository, and ML-KEM-768 of mlkem-native v2.1.0 in portable C |
| Built with | ESP-IDF v6.1.1 (commit `051e4c4e`), GCC 15.2.0, Mbed TLS 4.1.1 |
| Plain settings | Everything compiled for size (`-Os`), and the rest as ESP-IDF sets it by itself. So the hardware of the chip calculates with large numbers, P-256 has no table for its base point, and the flash is read over two lines at 80 MHz |
| Recommended | The same but for four settings: Mbed TLS is compiled for speed (`-O2`), there is a table for the base point, large numbers are calculated by the processor, and the flash is read over four lines |
| Both | 240 MHz unless it says otherwise, one core, 16 KB of cache for instructions and 32 KB for data. By itself ESP-IDF runs at 160 MHz on both cores, and builds everything but Mbed TLS for debugging |

- **Every step works on published keys, and what comes out is checked:** the four messages of the handshake and its keys against [02-edhoc.txt](../../spec/vectors/02-edhoc.txt), ML-KEM-768 against the vectors of mlkem-native, the shared secret of P-256 against [02-cryptography.txt](../../spec/vectors/02-cryptography.txt), and the rest against what went in. Only a hash and a derivation by themselves are compared with nothing, but the handshake needs both. This was the first time that Nona's code ran on a microcontroller, and it gave the right bytes.
- **The times** are medians of 25 to 200 rounds, counted in cycles of the processor. "Cold" is the same step with empty caches, as after a long pause.
- **The stack** is measured with paint: how deep a step gets, itself and whatever it calls. An interrupt can take 192 bytes more, and every task has 336 of its own.
- **The heap** has two columns: the most that a step has at any moment, and what stays after it.
- **Not in any number:** getting the random numbers that a handshake begins with, writing to the storage, sending, and waiting for the other side. A few random numbers that the library draws for itself during a multiplication are in the times.
- **The first lines of each file in [raw/](raw/)** are the settings of that build. The file for 80 MHz has only the parts that the tables need.

Another instance of the assistant checked the program before the first run and found seven mistakes, most of them in how it measured memory. All are corrected. The clock was right from the beginning. A further one compared the tables below with the raw output and the link maps. The recommended build ran three times, and its medians differed by 0.13 % at the most.

## A handshake of `nona-0`, on the side of the node

| Step | Plain settings | Recommended | Cold | Stack | Heap at most | Heap that stays |
|---|---|---|---|---|---|---|
| Begin, and send message 1 | 124 ms | 28.7 ms | 28.8 ms | 2,000 | 816 | 40 |
| Message 2 arrives, send message 3 | 129 ms | 87.5 ms | 87.8 ms | 3,360 | 3,080 | 36 |
| Message 4 arrives, begin the session | 4.66 ms | 3.24 ms | 3.59 ms | 2,784 | 356 | 40 |
| **All together** | **257 ms** | **119 ms** | **120 ms** | | | |

The last four columns are with the recommended settings. The 25 rounds differ from the median by 0.2 % at the most for the whole handshake, and by 0.6 % for a single step. Inside, the four messages of EDHOC take this long:

| Step | Plain settings | Recommended | What takes the time |
|---|---|---|---|
| Make message 1 | 123 ms | 28.5 ms | A key pair |
| Take message 2 | 127 ms | 85.8 ms | The check of the other key, and the shared secret |
| Make message 3 | 2.15 ms | 1.58 ms | Deriving keys |
| Take message 4 | 2.02 ms | 1.31 ms | Deriving keys |
| Take out the secrets of the session and the next shared key | 0.81 ms | 0.57 ms | Deriving keys |

**The first handshake after a start** takes the same time. The library then takes memory that it never gives back, about 2.6 KB together with two locks that ESP-IDF makes before the program begins. The first long hash of `nona-1` adds 0.3 KB. To start that library takes 0.1 ms.

## The parts

| Operation | Plain settings | Recommended | Stack | Heap at most |
|---|---|---|---|---|
| **P-256:** make a key pair | 123 ms | 28.3 ms | 1,520 | 816 |
| Check a key of somebody else: find the point to its x-coordinate | 2.33 ms | 7.75 ms | 2,080 | 984 |
| Refuse one that is no point of the curve | 1.67 ms | 7.29 ms | 1,920 | 984 |
| Compute the shared secret | 123 ms | 77.1 ms | 2,464 | 3,080 |
| **ES256:** sign | 135 ms | 36.0 ms | 1,760 | 1,084 |
| Check a signature, with taking in the public key | 267 ms | 119 ms | 1,824 | 3,496 |
| **ML-KEM-768,** large arrays on the stack: make a key pair | 4.59 ms | 4.59 ms | 13,920 | 0 |
| Answer a public key | 5.35 ms | 5.35 ms | 17,072 | 0 |
| Take the answer | 6.53 ms | 6.53 ms | 18,192 | 0 |
| **The same, large arrays from the heap:** make a key pair | 4.64 ms | 4.64 ms | 3,808 | 10,140 |
| Answer a public key | 5.45 ms | 5.45 ms | 3,824 | 13,264 |
| Take the answer | 6.66 ms | 6.66 ms | 3,824 | 14,388 |
| **AES-CCM:** protect 16 bytes | 0.08 ms | 0.06 ms | 1,264 | 292 |
| Protect 64 bytes | 0.12 ms | 0.10 ms | 1,264 | 292 |
| Protect 1,024 bytes | 0.80 ms | 0.83 ms | 1,264 | 292 |
| **SHA-256:** 64 bytes | 0.03 ms | 0.03 ms | 592 | 120 |
| 1,024 bytes | 0.05 ms | 0.04 ms | 640 | 120 |
| **HKDF:** 32 bytes out of a secret | 0.28 ms | 0.24 ms | 1,264 | 288 |

The last two columns are with the recommended settings. To open a message takes as long as to protect it.

**Small steps depend on the build.** The same code can take twice as long in another build if it takes less than a millisecond, and up to 15 % longer if it takes one to five, because it lies elsewhere in the cache. The large steps do not change.

## What `nona-1` adds

Its code does not exist yet, so this is a sum of measured parts. The node begins every handshake. So it makes the key pair of ML-KEM and takes the answer, and the Head does the third operation.

| | Time | Memory at most, on top of what the node has between two messages |
|---|---|---|
| Message 1: a key pair of ML-KEM, and 1,184 bytes more to hash | 4.6 ms | 13,920 bytes for the calculation, 3,584 for both keys |
| Message 2: take the answer, 1,088 bytes more to hash, and one more derivation for the second secret | 6.8 ms | 18,192 bytes for the calculation, 2,400 for the private key, 1,088 for the ciphertext |
| **Together** | **11 ms more: 131 ms for a handshake, or 269 ms with plain settings** | **22.5 KB, or 23.7 KB if message 1 is still kept to be repeated** |

Both sums for the memory contain 832 bytes for the functions of the handshake that are open at that moment. A reader took them from the compiled code. `nona-0` needs 6.4 KB at its peak, counted in the same way, so `nona-1` needs 16 to 17 KB more than that. While the node waits for message 2 it keeps 3.6 KB more: the private key and message 1.

The calculation needs its 14 to 18 KB for 5 to 7 ms. If the large arrays come from the heap, the stack of the task does not have to be that large for ever, and the time is the same.

## Messages after the handshake

| Step | Plain settings | Recommended | Cold | Stack |
|---|---|---|---|---|
| From a question that arrives to the protected answer | 1.24 ms | 0.90 ms | 1.26 ms | 2,240 |
| From a new value to the protected report | 0.77 ms | 0.54 ms | 0.89 ms | 2,080 |
| Protect a request with 8 bytes, nothing else | 0.34 ms | 0.22 ms | 0.74 ms | 1,776 |
| Check it | 0.32 ms | 0.26 ms | 0.73 ms | 1,712 |
| Protect one with 1,024 bytes | 1.05 ms | 0.98 ms | 1.51 ms | 1,776 |
| Begin with a session from the storage, as after a deep sleep | 1.26 ms | 1.02 ms | 1.34 ms | 1,856 |

Most of this time the processor waits for its own code. The way from a question to its answer does not fit into the cache of 16 KB, so parts of it come from the flash every time. That is why flash over four lines helps here, and why a clock with a third of the speed costs only 43 % more time there.

## Memory

What a node keeps for one Head between two messages, with three things that it offers and room for the longest message that the specification allows:

| | Bytes |
|---|---|
| The conversation, with its security context | 680 |
| Its four buffers for messages that may have to be repeated | 4,560 |
| The state of the handshake | 936 |
| What the node offers | 280 |
| What the two follow of each other, three places | 312 |
| Buffers for what arrives, for the same opened, and for an answer | 3,392 |
| Its descriptor as it is sent, the shared key, and the short credentials of both | about 230 |
| The keys of the session, on the heap | 40 |
| The cryptographic library, on the heap | about 2,600 |
| **Together** | **about 13 KB** |

- **The buffers are 8 KB of that.** A node that only knows short messages can do with a fraction, and refuses longer ones.
- **The stack comes on top.** The most that any run has shown in a handshake is 3,664 bytes. With an interrupt and what every task has, that is 4.2 KB. For everyday messages it is 2.8 KB.
- **During a handshake of `nona-0`** up to 3.1 KB of heap are in use, or 3.8 KB in the first one after a start with plain settings. The check of a signature takes 3.5 KB.
- **Nona's code has no static memory of its own.** Whatever the table lists is handed in by the program of the node, or comes from the heap. The cryptography brings 1.2 KB of static memory, and nothing if Wi-Fi is there anyway.

## Flash

What a node needs on top of a program that does not contain Nona:

| | On top of Wi-Fi | The same, recommended | On top of an empty program |
|---|---|---|---|
| The program without Nona | 700,970 | 733,666 | 117,802 |
| `nona-0` | **+50,988** | +54,384 | +148,964 |
| `nona-1`, which is ML-KEM-768 more | **+61,104** | +64,564 | +158,948 |

Wi-Fi brings most of the cryptography along. Without Wi-Fi, 21 KB of the 149 go away if everything is switched off that Nona does not use ([the settings for that](../../firmware/measure/variants/only-what-nona-uses)). Of the 51 KB, 38 KB are Nona's own:

| Part | Bytes |
|---|---|
| The session: encoding, CoAP, OSCORE, conversation, EDHOC, handshake | 26,578 |
| Credentials | 3,122 |
| What a node offers and how it answers | 5,770 |
| The port to the cryptography | 2,493 |
| Borrowed cryptography that Wi-Fi does not bring, and small things | about 13,000 |

**The recommended settings cost 36 KB more, and most of that is for curves that Nona never uses.** ESP-IDF switches on seven curves that get a table for their base point, and these tables take 22 KB. With P-256 as the only one that is switched on ([one-curve](../../firmware/measure/variants/one-curve)) the recommended settings cost 11 KB: 708,194 bytes without Nona, 54,352 more for `nona-0` and 64,540 for `nona-1`. This was built and not run. Whether every Wi-Fi network can be joined without the other curves was not tried.

## Other settings

Everything at 240 MHz, unless it says otherwise. The raw output has the numbers of the steps that are not here. In the last column differences of up to 15 % are chance.

| Setting | Make a key pair on P-256 | Check a key | The shared secret | **A whole handshake** | ML-KEM-768: take the answer | Check a signature | Answer a question |
|---|---|---|---|---|---|---|---|
| Plain settings | 123 ms | 2.33 ms | 123 ms | 257 ms | 6.53 ms | 267 ms | 1.24 ms |
| Large numbers by the processor | 115 ms | 11.0 ms | 115 ms | 249 ms | 6.53 ms | 251 ms | 1.32 ms |
| SHA-256 by the processor | 123 ms | 2.35 ms | 123 ms | 259 ms | 6.53 ms | 268 ms | 1.25 ms |
| Large numbers by the processor, a table for the base point, only Mbed TLS compiled for speed | 28.7 ms | 8.25 ms | 77.4 ms | 123 ms | 6.53 ms | 120 ms | 1.40 ms |
| **The same, and flash over four lines: recommended** | 28.3 ms | 7.75 ms | 77.1 ms | 119 ms | 6.53 ms | 119 ms | 0.90 ms |
| Recommended, but large numbers by the hardware | 32.3 ms | 1.76 ms | 91.5 ms | 132 ms | 6.53 ms | 138 ms | 0.89 ms |
| **Recommended, at 80 MHz** | 83.6 ms | 21.9 ms | 230 ms | 347 ms | 19.6 ms | 357 ms | 1.29 ms |

- **The hardware for large numbers does not help P-256.** It is made for RSA. With it a multiplication takes 7 % longer than without. In the recommended mix a key pair takes 14 % longer and the shared secret 19 %. Only the check of a key is quicker with it, by 6 to 9 ms.
- **A table for the base point, and Mbed TLS compiled for speed,** together make a key pair four times as fast. The shared secret has no use for the table, and becomes 1.5 times as fast. ESP-IDF leaves the table out by default. It takes 1.4 KB for P-256 alone, and 22 KB for the seven curves that ESP-IDF switches on.
- **If everything is compiled for speed, ML-KEM-768 gets slower,** by 26 to 37 %. To take an answer took 8.33 ms in such a build, and P-256 was no faster than with Mbed TLS alone. The code of ML-KEM-768 grows from 10 to 14 KB that way, and the cache has 16 for everything together. That is probably the reason. Nona's own code gets larger as well, and gains nothing that could be measured. So both should be compiled for size.
- **SHA-256 in hardware is worth it.** It hashes 1,024 bytes in 0.05 ms instead of 0.32. Where keys are derived the inputs are short, and it helps less: to begin with a stored session takes 1.26 ms with it and 1.69 without, and a whole handshake 257 and 259.

## Energy, as an estimate

Nothing here was measured. The datasheet of the ESP32-S3 (version 2.2, table 5-9) gives 51 to 66 mA for one busy core at 240 MHz and 3.3 V, 28 to 43 mA at 80 MHz, and 10 mA more for reading the flash.

- **The computing of one handshake takes 20 to 30 mJ** with the recommended settings, and 44 to 65 mJ with plain settings. The battery of the StickS3 (250 mAh) holds about 3,300 J, which is enough for 100,000 of them.
- **A slow clock does not save energy here.** At 80 MHz the same calculation takes 33 to 60 mJ, because the chip needs more than half of the current for three times as long.
- **Listening costs more.** The receiver for Wi-Fi takes 88 mA or more. The computing of a handshake costs as much as listening for 0.1 seconds, so what counts is how long the radio is on while the node waits for messages 2 and 4.
- **`nona-1` adds about 2 to 3 mJ of computing.** That it sends and receives 2.4 KB and not 92 bytes will weigh more on a slow link.

## lakers and libedhoc with each other

[edhoc_outside.py](../../firmware/core/tests/edhoc_outside.py) lets the two shake hands without Nona, if both folders are named: lakers at commit `86c5075` and libedhoc at `0363bd3`. In 4,000 of 4,000 handshakes both had the same keys in the end, half of them begun by each. With IDs of one byte the four messages have 92 bytes together, as in the draft. In 4,000 more somebody changed a message, or the two did not share the same key or credentials, and none of these succeeded. The keys, names, credentials and IDs were random every time. Additional data in the messages was not tried, and no message with a changed public key, because lakers stops at one that is not on the curve ([audit](../Own%20protocol%20libraries%20and%20post-quantum/library_audit.md)).

## What came out besides

- **The core builds for the chip as it is,** with GCC 15.2 and all warnings of this repository as errors. The [port](../../firmware/ports/psa/crypto.c) needs the setting `-Wno-pedantic` there, because a header of ESP-IDF uses an extension of GCC. Its own code gives no warning.
- **The fuses of this StickS3** are as they came from the factory: no secure boot, no flash encryption, no key in any of the six places, nothing locked. This was read once and nothing was written (spike S6, first of two boards).
- **The board fell silent once,** between two programs. It did not answer over USB any more. Resets over USB did not help, and a press on its power button did. The program that was to start at that moment ran without a fault later. A likely cause was found two days later: a setting of ESP-IDF can kill the USB port at a start, and the program runs on ([trial](../Starts%20of%20the%20StickS3/trial.md)).

## What these numbers do not show

- **One board, one afternoon, at room temperature.** Nobody has tried a second chip.
- **No radio was on.** With Wi-Fi, interrupts and another task share the processor, so a handshake takes longer, and the heap is smaller. How much was not measured.
- **`nona-1` is a sum,** not a measurement.
- **Nothing here says whether a secret can be measured from outside.** Mbed TLS 4.1.1 lacks corrections for that, which version 4.1.2 has ([open question 35](../../docs/open-questions.md#to-find-out)). They may cost time. Whether AES takes the same time for every key on this chip is [open question 64](../../docs/open-questions.md#to-find-out).
