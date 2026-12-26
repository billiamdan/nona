# SPDX-License-Identifier: MIT OR Apache-2.0
"""AES-CCM-16-64-128, the cipher of chapter 2, section 1.1.

AES-128 as in FIPS 197, and around it CCM as in RFC 3610 with a nonce of 13 bytes and a tag of 8.
Python has no AES of its own. A package would be a dependency, only to compute test vectors. The
published cases in cases/cryptography.py show that this one is right.
"""

import functools

from model.refusals import Refused

KEY_SIZE, NONCE_SIZE, TAG_SIZE = 16, 13, 8
BLOCK_SIZE = 16


# AES-128, which CCM needs in one direction only


def _times(a, b):
    """The product of two bytes, as polynomials modulo x^8 + x^4 + x^3 + x + 1."""
    product = 0
    while b:
        if b & 1:
            product ^= a
        a = a << 1 ^ (0x11B if a & 0x80 else 0)
        b >>= 1
    return product


def _make_s_box():
    """For every byte its inverse, whose bits are then mixed (FIPS 197, section 5.1.1)."""
    powers = [1]  # of 3, which are all bytes but 0
    while len(powers) < 255:
        powers.append(_times(powers[-1], 3))
    inverses = {0: 0} | {power: powers[-place % 255] for place, power in enumerate(powers)}
    s_box = []
    for byte in range(256):
        twice = inverses[byte] * 0x101  # so that a shift is a rotation
        s_box.append((twice ^ twice >> 4 ^ twice >> 5 ^ twice >> 6 ^ twice >> 7) & 0xFF ^ 0x63)
    return s_box


S_BOX = _make_s_box()
DOUBLE = [_times(byte, 2) for byte in range(256)]


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


@functools.cache
def _round_keys(key):
    """Eleven keys of 16 bytes out of one (section 5.2)."""
    words, constant = [key[at : at + 4] for at in range(0, KEY_SIZE, 4)], 1
    while len(words) < 44:
        word = words[-1]
        if len(words) % 4 == 0:
            word = bytes(S_BOX[byte] for byte in word[1:] + word[:1])
            word = _xor(word, bytes([constant, 0, 0, 0]))
            constant = DOUBLE[constant]
        words.append(_xor(words[-4], word))
    return [b"".join(words[at : at + 4]) for at in range(0, 44, 4)]


def _encrypt(key, block):
    """One block. Its 16 bytes are four columns of four."""
    round_keys = _round_keys(key)
    state = _xor(block, round_keys[0])
    for number in range(1, 11):
        # Every byte is replaced, and row r moves to the left by r columns.
        state = [S_BOX[state[(place + 4 * (place % 4)) % 16]] for place in range(16)]
        if number < 10:
            state = [byte for at in range(0, 16, 4) for byte in _mix(state[at : at + 4])]
        state = _xor(state, round_keys[number])
    return state


def _mix(column):
    """Multiplies one column by the matrix of section 5.1.3."""
    a, b, c, d = column
    every = a ^ b ^ c ^ d
    return (
        a ^ every ^ DOUBLE[a ^ b],
        b ^ every ^ DOUBLE[b ^ c],
        c ^ every ^ DOUBLE[c ^ d],
        d ^ every ^ DOUBLE[d ^ a],
    )


# CCM


def _padded(data):
    return data + bytes(-len(data) % BLOCK_SIZE)


def _tag(key, nonce, associated, plaintext):
    """The tag before it is encrypted (RFC 3610, section 2.2)."""
    flags = (0x40 if associated else 0) | (TAG_SIZE - 2) // 2 << 3 | 1
    data = bytes([flags]) + nonce + len(plaintext).to_bytes(2, "big")
    if associated:
        data += _padded(len(associated).to_bytes(2, "big") + associated)
    data += _padded(plaintext)
    block = bytes(BLOCK_SIZE)
    for at in range(0, len(data), BLOCK_SIZE):
        block = _encrypt(key, _xor(block, data[at : at + BLOCK_SIZE]))
    return block[:TAG_SIZE]


def _key_stream(key, nonce, size):
    """Bytes for the tag, and as many more as the text has (section 2.3)."""
    blocks = [
        _encrypt(key, b"\x01" + nonce + number.to_bytes(2, "big"))
        for number in range(1 + -(-size // BLOCK_SIZE))
    ]
    return blocks[0][:TAG_SIZE], b"".join(blocks[1:])


def seal(key, nonce, associated, plaintext):
    """The ciphertext and behind it the tag, which covers the associated data as well."""
    assert len(key) == KEY_SIZE and len(nonce) == NONCE_SIZE
    for_tag, for_text = _key_stream(key, nonce, len(plaintext))
    return _xor(plaintext, for_text) + _xor(_tag(key, nonce, associated, plaintext), for_tag)


def unseal(key, nonce, associated, sealed):
    """The plaintext, or a refusal if the tag is not the right one."""
    assert len(key) == KEY_SIZE and len(nonce) == NONCE_SIZE
    if len(sealed) < TAG_SIZE:
        raise Refused("not-authentic")
    ciphertext, tag = sealed[:-TAG_SIZE], sealed[-TAG_SIZE:]
    for_tag, for_text = _key_stream(key, nonce, len(ciphertext))
    plaintext = _xor(ciphertext, for_text)
    if _xor(_tag(key, nonce, associated, plaintext), for_tag) != tag:
        raise Refused("not-authentic")
    return plaintext
