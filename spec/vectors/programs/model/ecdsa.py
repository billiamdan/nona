# SPDX-License-Identifier: MIT OR Apache-2.0
"""Signatures on the curve P-256 with SHA-256: chapter 1, section 1.4.

A public key is a point in the form of SEC 1, section 2.3.3, without compression: 04, x and y. A
private key is a number in 32 bytes, and a signature two of them, r and s. The published cases in
cases/signatures.py show that this is right.
"""

import functools
import hashlib
import hmac

from model import p256
from model.p256 import BASE, ORDER, PRIME, SIZE
from model.refusals import Refused


def number_of(data):
    return int.from_bytes(data, "big")


def in_bytes(number):
    return number.to_bytes(SIZE, "big")


def write_point(point):
    return b"\x04" + in_bytes(point[0]) + in_bytes(point[1])


def read_point(data):
    """The point, or None if these bytes are no public key."""
    if len(data) != 1 + 2 * SIZE or data[0] != 4:
        return None
    x, y = number_of(data[1 : 1 + SIZE]), number_of(data[1 + SIZE :])
    is_on_curve = (y**2 - (x**3 - 3 * x + p256.B)) % PRIME == 0
    return (x, y) if x < PRIME and y < PRIME and is_on_curve else None


@functools.cache
def public_key(private_key):
    if not p256.is_private_key(private_key):
        raise Refused("not-a-key")
    return write_point(p256.multiply(number_of(private_key), BASE))


def one_time_numbers(private_key, message, random):
    """RFC 6979, section 3.2. The random bytes are the additional data k' of its section 3.6."""

    def mac(key, data):
        return hmac.new(key, data, hashlib.sha256).digest()

    seed = private_key + in_bytes(digest_number(message) % ORDER) + random
    key, value = bytes(SIZE), b"\x01" * SIZE
    for mark in (b"\x00", b"\x01"):  # steps d and f
        key = mac(key, value + mark + seed)
        value = mac(key, value)
    while True:
        value = mac(key, value)
        if 0 < number_of(value) < ORDER:
            yield number_of(value)
        key = mac(key, value + b"\x00")
        value = mac(key, value)


def digest_number(message):
    return number_of(hashlib.sha256(message).digest())


def sign(private_key, message, random=b""):
    """A signature that belongs to the public key. The signer checks it before it goes out."""
    public = public_key(private_key)
    for number in one_time_numbers(private_key, message, random):
        r = p256.multiply(number, BASE)[0] % ORDER
        s = pow(number, -1, ORDER) * (digest_number(message) + r * number_of(private_key)) % ORDER
        if r and s:
            signature = in_bytes(r) + in_bytes(s)
            assert is_right(public, message, signature)
            return signature


@functools.cache  # the cases show the same credentials again and again
def is_right(public, message, signature):
    """Whether the signature belongs to this message and this public key."""
    if len(signature) != 2 * SIZE:
        return False
    r, s = number_of(signature[:SIZE]), number_of(signature[SIZE:])
    if not (0 < r < ORDER and 0 < s < ORDER):
        return False
    inverse = pow(s, -1, ORDER)
    point = p256.add(
        p256.multiply(digest_number(message) * inverse % ORDER, BASE),
        p256.multiply(r * inverse % ORDER, read_point(public)),
    )
    return point is not None and point[0] % ORDER == r
