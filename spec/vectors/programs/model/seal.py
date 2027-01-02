# SPDX-License-Identifier: MIT OR Apache-2.0
"""How the computer seals an admission to the fresh key of a node: chapter 5, section 3.4.

This is COSE_Encrypt (RFC 9052, section 5.1) for one receiver, with ECDH-ES and HKDF with SHA-256
(RFC 9053, section 6.3.1). The published cases in cases/joining.py show that the key that comes out
of it is the right one.
"""

from typing import NamedTuple

from model import aes_ccm, cbor, hkdf, p256
from model.forms import is_bytes, is_int, is_map, need

AES_CCM, ECDH_ES = 10, -25  # the numbers of the two methods
NONCE, ONE_TIME_KEY = 5, -1  # what stands in the unprotected headers
CONTENT, RECIPIENT = cbor.write({1: AES_CCM}), cbor.write({1: ECDH_ES})  # the protected ones
LONGEST = 4096  # a ciphertext with its tag, as in chapter 2, section 1.7


class Sealed(NamedTuple):
    nonce: bytes
    one_time_key: bytes  # an x-coordinate
    text: bytes


def kdf_context(algorithm=AES_CCM, size=aes_ccm.KEY_SIZE, recipient=RECIPIENT):
    """Who the two are is not in there. What the node has signed says that."""
    return cbor.write([algorithm, [None] * 3, [None] * 3, [8 * size, recipient]])


def derive(private_key, public_key, context, size):
    secret = p256.shared_secret(private_key, public_key)
    return hkdf.expand(hkdf.extract(b"", secret), context, size)


def key_of(private_key, public_key):
    return derive(private_key, public_key, kdf_context(), aes_ccm.KEY_SIZE)


def associated(digest):
    """What is authenticated with the text. The digest is that of the payload of the proof."""
    return cbor.write(["Encrypt", CONTENT, digest])


def write(fresh_key, digest, private_key, nonce, text):
    """The private key is that of the one-time key pair. It and the nonce are for this text only."""
    key = key_of(private_key, fresh_key)
    sealed = aes_ccm.seal(key, nonce, associated(digest), text)
    assert len(sealed) <= LONGEST
    one_time_key = {1: 2, -1: 1, -2: p256.public_key(private_key), -3: False}
    recipient = [RECIPIENT, {ONE_TIME_KEY: one_time_key}, b""]
    return [CONTENT, {NONCE: nonce}, sealed, [recipient]]


def read(parts):
    """The form of it."""
    need(type(parts) is list and len(parts) == 4, "malformed")
    content, header, text, recipients = parts
    need(content == CONTENT, "malformed")
    need(is_map(header, NONCE) and is_bytes(header[NONCE], aes_ccm.NONCE_SIZE), "malformed")
    need(is_bytes(text) and aes_ccm.TAG_SIZE <= len(text) <= LONGEST, "malformed")
    need(type(recipients) is list and len(recipients) == 1, "malformed")
    need(type(recipients[0]) is list and len(recipients[0]) == 3, "malformed")
    recipient, its_header, nothing = recipients[0]
    need(recipient == RECIPIENT, "malformed")
    need(is_map(its_header, ONE_TIME_KEY) and is_bytes(nothing, 0), "malformed")
    key = its_header[ONE_TIME_KEY]
    need(is_map(key, 1, -1, -2, -3) and is_int(key[1], 2, 2) and is_int(key[-1], 1, 1), "malformed")
    need(is_bytes(key[-2], p256.SIZE) and key[-3] is False, "malformed")
    return Sealed(header[NONCE], key[-2], text)


def unseal(private_key, digest, sealed):
    need(p256.point_with(sealed.one_time_key), "bad-key")
    key = key_of(private_key, sealed.one_time_key)
    return aes_ccm.unseal(key, sealed.nonce, associated(digest), sealed.text)
