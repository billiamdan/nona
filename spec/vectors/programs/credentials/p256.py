# SPDX-License-Identifier: MIT OR Apache-2.0
"""ECDSA on the curve P-256 with SHA-256, written out in integers.

This is for test vectors and for nothing else: it is slow, and the time it takes depends on the
private key. The numbers are those of FIPS 186-5 and SEC 2.
"""

import hashlib
import hmac

P = 2**256 - 2**224 + 2**192 + 2**96 - 1
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)


def is_on_curve(point):
    x, y = point
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x - 3 * x + B)) % P == 0


def add(one, other):
    """The sum of two points. None is the point at infinity."""
    if one is None or other is None:
        return one or other
    (x1, y1), (x2, y2) = one, other
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if one == other:
        slope = (3 * x1 * x1 - 3) * pow(2 * y1, -1, P)
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, P)
    x = (slope * slope - x1 - x2) % P
    return x, (slope * (x1 - x) - y1) % P


def times(number, point):
    result = None
    while number:
        if number & 1:
            result = add(result, point)
        point, number = add(point, point), number >> 1
    return result


def number_of(data):
    return int.from_bytes(data, "big")


def encode(point):
    """The form of SEC 1, section 2.3.3, without compression: 04, x and y."""
    return b"\x04" + point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big")


def decode(data):
    """The point, or None if these bytes are no public key in this form."""
    if len(data) != 65 or data[0] != 4:
        return None
    point = number_of(data[1:33]), number_of(data[33:])
    return point if is_on_curve(point) else None


def public_key(secret):
    """The public key that belongs to these 32 bytes, or None if they make no private key."""
    d = number_of(secret)
    return encode(times(d, G)) if len(secret) == 32 and 0 < d < N else None


def digest_number(message):
    return number_of(hashlib.sha256(message).digest())


def one_time_numbers(secret, message, extra):
    """RFC 6979, section 3.2. The extra bytes are the additional data k' of section 3.6."""
    seed = secret + (digest_number(message) % N).to_bytes(32, "big") + extra

    def mac(key, data):
        return hmac.new(key, data, hashlib.sha256).digest()

    key, value = bytes(32), b"\x01" * 32
    for mark in b"\x00\x01":
        key = mac(key, value + bytes([mark]) + seed)
        value = mac(key, value)
    while True:
        value = mac(key, value)
        if 0 < number_of(value) < N:
            yield number_of(value)
        key = mac(key, value + b"\x00")
        value = mac(key, value)


def sign(secret, message, extra=b""):
    """r and s, 32 bytes each."""
    d, z = number_of(secret), digest_number(message)
    for k in one_time_numbers(secret, message, extra):
        r = times(k, G)[0] % N
        s = pow(k, -1, N) * (z + r * d) % N
        if r and s:
            return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify(public, message, signature):
    point = decode(public)
    if point is None or len(signature) != 64:
        return False
    r, s = number_of(signature[:32]), number_of(signature[32:])
    if not (0 < r < N and 0 < s < N):
        return False
    w = pow(s, -1, N)
    found = add(times(digest_number(message) * w % N, G), times(r * w % N, point))
    return found is not None and found[0] % N == r


def other_signature(signature):
    """The second one that is valid for the same message. Anybody can compute it."""
    s = N - number_of(signature[32:])
    return signature[:32] + s.to_bytes(32, "big")
