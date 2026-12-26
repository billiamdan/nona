# SPDX-License-Identifier: MIT OR Apache-2.0
"""The key exchange on the curve P-256: chapter 2, sections 3.1 and 3.3.

The numbers are those of FIPS 186-4, appendix D.1.2.3. A public key is the x-coordinate of a point
in 32 bytes, and a private key a number in 32 bytes. The published cases in cases/cryptography.py
show that this is right.
"""

import functools

SIZE = 32
PRIME = 2**256 - 2**224 + 2**192 + 2**96 - 1
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B  # y^2 = x^3 - 3x + b
ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
BASE = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)


def add(a, b):
    """The sum of two points. None is the point at infinity."""
    if a is None or b is None:
        return a or b
    if a[0] != b[0]:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, PRIME)
    elif a[1] == b[1]:
        slope = (3 * a[0] ** 2 - 3) * pow(2 * a[1], -1, PRIME)
    else:
        return None
    x = (slope**2 - a[0] - b[0]) % PRIME
    return x, (slope * (a[0] - x) - a[1]) % PRIME


@functools.lru_cache(maxsize=16)  # the cases need a few points again and again
def doublings(point):
    """The point times 1, 2, 4, 8 and so on, one for each bit of a number."""
    points = [point]
    while len(points) < 8 * SIZE:
        points.append(add(points[-1], points[-1]))
    return points


def multiply(number, point):
    result = None
    for place, multiple in enumerate(doublings(point)):
        if number >> place & 1:
            result = add(result, multiple)
    return result


def point_with(public_key):
    """A point that has this x-coordinate, or None if these bytes are no public key."""
    x = int.from_bytes(public_key, "big")
    if len(public_key) != SIZE or x >= PRIME:
        return None
    square = (x**3 - 3 * x + B) % PRIME
    y = pow(square, (PRIME + 1) // 4, PRIME)  # the root, if there is one
    return (x, y) if y**2 % PRIME == square else None


def is_private_key(data):
    return len(data) == SIZE and 0 < int.from_bytes(data, "big") < ORDER


def public_key(private_key):
    return multiply(int.from_bytes(private_key, "big"), BASE)[0].to_bytes(SIZE, "big")


def shared_secret(private_key, public):
    """What both ends get out of their own private key and the public key of the other one."""
    point = multiply(int.from_bytes(private_key, "big"), point_with(public))
    return point[0].to_bytes(SIZE, "big")
