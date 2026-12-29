# SPDX-License-Identifier: MIT OR Apache-2.0
"""Looks at the first 64 random bytes of every start in the saved log, drawn with the source that the documentation
asks for and without it. It can only find crude faults: a value that comes back, a bit that leans to one side, starts
that resemble each other. It cannot show that nobody could have foreseen the bytes.

    randomness.py starts.bin [REASON]     only the starts with this reason of the reset (1: power on)
"""
import collections, itertools, math, random, struct, sys, zlib

raw, only = open(sys.argv[1], "rb").read(), int(sys.argv[2]) if len(sys.argv) > 2 else None
starts = []
for at in range(0, len(raw), 256):
    e = raw[at:at + 256]
    if e[:4] == b"TZA1" and zlib.crc32(e[:252]) == struct.unpack("<I", e[252:])[0]:
        reason, with_first = e[19], e[20]
        if only is None or reason == only:
            starts.append((with_first, e[24:88], e[88:152]))
print(f"{len(starts)} starts" + (f" with reason {only}" if only else ""))
for name, blocks in (("without the source", [s[1] for s in starts]), ("with the source", [s[2] for s in starts]),
                     ("CONTROL, computed from a running number", [random.Random(i).randbytes(64) for i in range(len(starts))]),
                     ("without, drawn first", [s[1] for s in starts if not s[0]]), ("with, drawn first", [s[2] for s in starts if s[0]])):
    n = len(blocks)
    if n < 20: continue
    everything = b"".join(blocks)
    ones = sum(int.from_bytes(b, "little").bit_count() for b in blocks)
    bits = 512 * n
    # each of the 512 places by itself: how far is the worst from one half?
    worst = 0
    for place in range(512):
        k = sum(b[place >> 3] >> (place & 7) & 1 for b in blocks)
        worst = max(worst, abs(2 * k - n) / math.sqrt(n))
    words = collections.Counter(w for b in blocks for w in struct.unpack("<16I", b))
    again = sum(c - 1 for c in words.values() if c > 1)
    counts = collections.Counter(everything)
    chi = sum((counts[v] - len(everything) / 256) ** 2 for v in range(256)) / (len(everything) / 256)
    near = [(int.from_bytes(a, "little") ^ int.from_bytes(b, "little")).bit_count() for a, b in itertools.pairwise(blocks)]
    print(f"  {name}: ones {100 * ones / bits:.3f} % ({(2 * ones - bits) / math.sqrt(bits):+.1f} sigma), worst of 512 places {worst:.1f} sigma (chance: about 3.1), "
          f"words that came twice {again} (chance: {(16 * n) ** 2 / 2 ** 33:.2f}), bytes chi2 {chi:.0f} (chance: 255 +- 23), "
          f"differing bits between neighbours {min(near)} to {max(near)}, mean {sum(near) / len(near):.1f} (chance: 256), equal blocks {n - len(set(blocks))}")
