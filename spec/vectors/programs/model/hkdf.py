# SPDX-License-Identifier: MIT OR Apache-2.0
"""SHA-256, and HKDF with it (RFC 5869): chapter 2, section 1.1."""

import hashlib
import hmac

HASH_SIZE = 32


def digest(data):
    return hashlib.sha256(data).digest()


def extract(salt, secret):
    """One strong secret out of any other. Without a salt, zeros take its place."""
    return hmac.new(salt or bytes(HASH_SIZE), secret, hashlib.sha256).digest()


def expand(secret, info, size):
    """As many bytes as are needed, for the purpose that the info names."""
    output, block = b"", b""
    while len(output) < size:
        number = len(output) // HASH_SIZE + 1
        block = hmac.new(secret, block + info + bytes([number]), hashlib.sha256).digest()
        output += block
    return output[:size]
