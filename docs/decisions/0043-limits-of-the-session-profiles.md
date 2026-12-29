# ADR-0043: The IETF route holds, and both session profiles get limits from measurements

**Status:** Proposed · **Date:** 2026-12-27 · **Decided by:** proposed by the assistant from the measurements of spike S1; awaits the owner's review

> **Note, 27 December 2026.** [ADR-0049](0049-nothing-rests-on-an-elliptic-curve-alone.md) brings `nona-1` to the beginning of Phase 2, so the limits for it below count from then on. That record also proposes one more run of the measuring program in Phase 1, with the radio on, to see whether the memory for `nona-1` is there.
>
> **Note, 29 December 2026.** [ADR-0050](0050-the-first-real-node.md) proposes that the exit demo of Phase 1 does not wait for open questions 35 and 64, because its realm is thrown away. And CI gets limits of its own for Nona's own C code. Those below count the borrowed cryptography as well.
>
> **Note, 29 December 2026.** CI has limits of its own now, for Nona's own C code alone ([quality bar](../quality-bar.md#the-limits-for-the-chip)). They need no firmware build, and with them step 6 of the session layer is done ([ADR-0050](0050-the-first-real-node.md), point 4). The rows for flash and stack below are not in CI, because they count the borrowed cryptography as well. Point 5 made them a part of step 6, and that is no longer so. They still belong into CI together with a firmware build for the chip, and the proposal is to do that in [Phase 2](../roadmap.md#phase-2-autonomy-and-update).

This answers the three questions of spike S1. If the owner accepts it, its limits take the place of the provisional ones in [ADR-0027](0027-post-quantum-sessions.md). It also gives the measuring program a place in the layout of [ADR-0025](0025-repository-layout.md).

## Context

ADR-0027 set limits before anything had run on a chip. If spike S1 kept them, the route through the IETF standards would hold, and otherwise the fallback was a Noise handshake. The spike ran on 27 December 2026 on the M5Stack StickS3 ([notes](../../research_notes/Session%20layer%20on%20the%20ESP32-S3/measurements.md)). With plain settings, which means that everything is compiled for size and the cryptography is as ESP-IDF sets it up, it gave this:

| Provisional limit | `nona-0`, measured | `nona-1`, added up from its parts |
|---|---|---|
| Under one second of computing | 0.26 s at 240 MHz | 0.27 s |
| 100 KB of code without ML-DSA | 51 KB for the core and its cryptography, on top of firmware with Wi-Fi | 61 KB |
| 16 KB of RAM in normal running | 13 KB, and 4 KB of stack | 13 KB, and 5 KB of stack |
| 24 KB more during a handshake of `nona-1` | | 22.5 to 23.7 KB |

- **They are kept, if the code is counted on top of Wi-Fi and the memory without the stack.** The old limits did not say how to count. With the stack a node needs 17 KB in normal running, or 18 with `nona-1`, which is more than the limit. And on top of an empty program the same code has 149 KB. But normal running and a handshake of `nona-1` together need about 37 KB, and 40 were allowed.
- **lakers and libedhoc,** the two test partners, complete the handshake with each other.
- **Four settings of ESP-IDF halve this time:** `nona-0` takes 0.12 s with them at 240 MHz, and 0.35 s at 80 MHz.

## Decision

1. **The route through the IETF standards holds.** Nothing that was measured asks for the Noise handshake. It stays the fallback only for the reason that ADR-0027 names besides: no proof covers EDHOC with ML-KEM yet.
2. **Both profiles get these limits,** for a node with one Head on an ESP32-S3. ML-DSA is not in them and gets its own when it comes.

   | What | `nona-0` | `nona-1` | Today |
   |---|---|---|---|
   | Computing for one handshake, at the slowest clock that a board uses for it | 0.5 s | 0.5 s | 0.35 and 0.38 s at 80 MHz, 0.12 and 0.13 s at 240 MHz |
   | Flash that a node needs of Nona on top of firmware with Wi-Fi, with the borrowed cryptography | 64 KB | 76 KB | 54 and 65 KB |
   | What stays in memory between two messages, without the stack | 16 KB | 16 KB | 13 KB |
   | Stack of the task that runs the core | 5 KB | 6 KB | 4.2 and about 5.2 KB |
   | More memory, without the stack, as long as a handshake runs or a signature is checked | 4 KB | 20 KB | 3.5 and about 19 KB |

   For `nona-1` the three rows for memory allow 42 KB together, 2 more than ADR-0027.

   **The last column does not contain the program around the core** ([firmware/extension](../../firmware/extension/)), which was written on the same day. It takes about 7 KB more flash and 0.2 KB more stack, and the limits allow that. Between two messages a node keeps 15 KB with it if it offers ten things, as the StickS3 will. By itself the program has room for 16 things and for a descriptor of 1,024 bytes. That makes 16.6 KB, which is over the limit, so a board says how much it needs (`NONA_EXTENSION_PLACES` and `NONA_EXTENSION_DESCRIPTOR_SIZE`). These are sums, and nobody has measured them on the chip yet.

3. **The large arrays of ML-KEM-768 come from the heap,** 14 KB for 7 ms. On the stack, the task would have to keep 18 KB for good, for something that happens about once a day. The core still allocates nothing. The port does it, as the borrowed library does already for P-256. The buffers for the long message 1 and for the ciphertext of message 2, 2.3 KB, are handed to the core by the firmware, which takes them from the heap as well. If the heap has too little at that moment, the handshake fails, and the node begins another one later, as after any other failure.
4. **The ESP-IDF port gets these settings,** and the limits above hold with them:
   - Everything is compiled for size, and only Mbed TLS for speed. Both have to be set, because by itself ESP-IDF builds Mbed TLS for size and the rest for debugging. ML-KEM gets larger and slower if it is compiled for speed. Nona's own code gets larger, and gains nothing that could be measured.
   - The table for the base point of P-256 is on. ESP-IDF leaves it out by default.
   - The processor calculates with large numbers, and not the hardware of the chip. That is made for RSA. With it a handshake takes 132 ms and not 119.
   - The flash is read over four lines, where the board can do that.

   Compared with plain settings a handshake takes 119 ms and not 257, checking a signature 119 and not 267, and an answer to a question 0.90 and not 1.24. In firmware with Wi-Fi the settings cost 36 KB of flash, most of it for tables of six other curves, which ESP-IDF switches on by itself. With P-256 as the only one that is switched on it is 11 KB. Phase 1 has to try whether Wi-Fi can do without the others.
5. **The measuring program lives in [firmware/measure](../../firmware/measure/README.md).** It is no part of the firmware, and CI does not build it, because that would need ESP-IDF. It runs again when a release of ESP-IDF brings another Mbed TLS, and when the code of `nona-1` exists. The rows for flash and stack belong into CI together with the firmware build for the chip (step 6 of the [session layer](../roadmap.md#building-the-session-layer)).

## Alternatives considered

| Option | Why not |
|---|---|
| A Noise handshake | It would throw away the handshake that exists, its proofs and its test partners. It could be quicker: one with a shared key on the curve 25519 takes about 46 ms on an ESP32 ([report](../../reports/Secure%20perimeter%20protocol%20and%20stack%20options.md)). But 0.12 seconds are quick enough |
| Plain settings | They keep the old limit of one second as well. But half the time for a little flash is worth a few lines in a file |
| Everything compiled for speed | It is no faster for P-256, slower for ML-KEM, and larger |
| ML-KEM-512, which needs less memory | ML-KEM-768 fits. The reasons of ADR-0027 for it have not changed |
| One limit for all code, as before | Whether 100 KB are kept depends on what else is in the firmware |
| Limits right above what was measured | Every small change would break one. Most of them leave 12 to 30 per cent. Only the memory for a handshake of `nona-1` leaves no more than 5, because the sizes of ML-KEM are fixed |
| The large arrays of ML-KEM in static memory | 14 KB for good, and nothing else could use them |
| Only the 64 random bytes of the private key of ML-KEM stay between messages 1 and 2 | It saves 2.3 KB while the node waits, and nothing at the peak. It costs another 4.6 ms. Step 7 can still do that |

## Consequences

- **`nona-1` costs a node 11 ms more computing than `nona-0`.** So on Wi-Fi and on cables nothing that was measured speaks against using it for every handshake. On slow links its 2.4 KB on the air decide, as ADR-0027 says.
- **The core does nothing else for up to 0.12 s at a time,** and for up to 0.36 s at 80 MHz. That is how long the check of a signature takes. The longest step of a handshake, with message 2, takes 88 ms with `nona-0` and 94 with `nona-1`, or 0.26 and 0.28 s at 80 MHz. Whatever a board has to do on time, such as a display or infrared, needs a task or an interrupt of its own.
- **The energy of a handshake is not in the computing.** It is as much as listening with Wi-Fi for 0.1 seconds, by an estimate from the datasheet. So what a node on a battery saves, it saves with its radio. For the computing itself the fast clock is the cheaper one: at 80 MHz it takes three times as long and more than 1.5 times the energy.
- **Checking a signature takes as long as a handshake.** A node does that when a Head shows a new credential, and nobody may bring it about as often as they like ([open question 49](../open-questions.md#to-find-out)).
- **Nothing here says whether the time of a calculation gives a key away.** Before a node gets a real key, it has to be clear that AES takes the same time for every key on its chip ([open question 64](../open-questions.md#to-find-out)), and that Mbed TLS has its corrections ([open question 35](../open-questions.md#to-find-out)).
- The numbers are from one board. Another chip, a newer Mbed TLS or the radio beside it will move them.

## Revisit when

A limit is broken. ESP-IDF brings Mbed TLS 4.1.2 or later, whose corrections against side channels may take time. The code of `nona-1` exists. Or a board with another chip arrives.

Evidence: [What a session costs on the ESP32-S3](../../research_notes/Session%20layer%20on%20the%20ESP32-S3/measurements.md), with the raw output and the program to repeat it.
