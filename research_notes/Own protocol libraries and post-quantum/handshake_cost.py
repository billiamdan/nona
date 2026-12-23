# SPDX-License-Identifier: MIT OR Apache-2.0
"""Handshake size, frames and LoRa airtime per authentication option.

Layouts: RFC 9528; draft-ietf-lake-edhoc-psk-11; draft-ietf-lake-authkem-edhoc-01; draft-ietf-lake-pqsuites-02.
Assumptions: one-byte connection ids and kid credentials, no EAD, one-byte method and suite.
"""
import math

def bstr(n):                      # CBOR byte string holding n bytes
    return n + (1 if n < 24 else 2 if n < 256 else 3)

def m1(pk):                       # METHOD, SUITES_I, G_X or KEM key, C_I
    return 1 + 1 + bstr(pk) + 1

def sig(pk, ct, s, tag):          # method 0: signature both sides
    return [m1(pk), bstr(ct + 1 + 1 + bstr(s)), bstr(1 + bstr(s) + tag)]

def sdh(g, mac, tag):             # method 3: static DH both sides
    return [m1(g), bstr(g + 1 + 1 + bstr(mac)), bstr(1 + bstr(mac) + tag)]

def psk(pk, ct, tag):             # method 4, with message_4
    return [m1(pk), bstr(ct + 1), bstr(1 + bstr(tag)), bstr(tag)]

def kem(pk, ct, mac, tag):        # KEM authentication, five messages
    return [m1(pk), bstr(ct + 1 + 1), bstr(ct + 1 + 1 + tag), bstr(ct + bstr(mac) + tag), bstr(bstr(mac) + tag)]

K512, K768, HYB = (800, 768), (1184, 1088), (1184 + 65, 1088 + 65)
OPTIONS = [
    ("static DH, P-256 (method 3, suite 2)", sdh(32, 8, 8)),
    ("signatures, P-256 (method 0, suite 2)", sig(32, 32, 64, 8)),
    ("PSK + P-256 (method 4, suite 2)", psk(32, 32, 8)),
    ("PSK + ML-KEM-512", psk(*K512, 16)),
    ("PSK + ML-KEM-768 *", psk(*K768, 16)),
    ("PSK + P-256 and ML-KEM-768 hybrid *", psk(*HYB, 16)),
    ("KEM authentication, ML-KEM-512", kem(*K512, 16, 16)),
    ("KEM authentication, ML-KEM-768 *", kem(*K768, 16, 16)),
    ("signatures, ML-KEM-512 and ML-DSA-44", sig(*K512, 2420, 16)),
    ("signatures, ML-KEM-768 and ML-DSA-65 *", sig(*K768, 3309, 16)),
]

def airtime(n, sf, bw=125000, cr=1, pre=8):   # Semtech formula, explicit header, CRC on
    ts = 2 ** sf / bw
    de = 1 if ts > 0.016 else 0
    sym = 8 + max(math.ceil((8 * n - 4 * sf + 28 + 16) / (4 * (sf - 2 * de))) * (cr + 4), 0)
    return (pre + 4.25 + sym) * ts

def lora(total, sf, frame, hdr):
    room, t, k = frame - hdr, 0.0, 0
    while total > 0:
        part = min(room, total); t += airtime(part + hdr, sf); total -= part; k += 1
    return k, t

if __name__ == "__main__":
    # checks against published vectors
    assert OPTIONS[0][1] == [37, 45, 19] and OPTIONS[1][1] == [37, 102, 77], OPTIONS[:2]
    assert OPTIONS[2][1] == [37, 35, 11, 9], OPTIONS[2]
    H = 6     # assumed link and fragment header
    print(f"{'option':42}{'messages':>28}{'total':>7} {'NOW v1':>6} {'v2':>3} | LoRa SF7: frames, s on air; busiest side at 1% | SF9 | SF12 (64-byte frames)")
    for name, m in OPTIONS:
        now1 = sum(math.ceil(x / (250 - H)) for x in m); now2 = sum(math.ceil(x / (1470 - H)) for x in m)
        out = []
        for sf, frame in ((7, 255), (9, 255), (12, 64)):
            per = [lora(x, sf, frame, H) for x in m]
            a = sum(p[1] for p in per[0::2]); b = sum(p[1] for p in per[1::2])
            out.append(f"{sum(p[0] for p in per):3d} fr {a + b:7.1f} s, {max(a, b) * 100 / 60:6.1f} min")
        print(f"{name:42}{'+'.join(map(str, m)):>28}{sum(m):7d} {now1:6d} {now2:3d} | " + " | ".join(out))
    print("* parameter set not in pqsuites-02")
