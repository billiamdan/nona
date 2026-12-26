# SPDX-License-Identifier: MIT OR Apache-2.0
"""The four messages of a handshake with a shared key: chapter 2, sections 3.1 to 3.5.

The derivations are those of RFC 9528, section 4, and of draft-ietf-lake-edhoc-psk-11, section 4,
whose names stand here, too. The numbers behind the checks are those of the first table in section
3.12. What a refused message leaves is the state before it, and a count of the wrong tags.
"""

from model import aes_ccm, cbor, hkdf, p256
from model.refusals import Refused

METHOD, SUITE = 4, 2
MOST_BESIDES_KEY = 128  # bytes of a message, and also of a credential (section 3.1)
MOST_FAILURES = 2**14  # section 3.8
LONGEST_ID = 7
SHORTEST_KEY = 16

# The labels of the derivations.
KEYSTREAM_2A, K_3, IV_3, SALT_4E3M, PRK_OUT, K_4, IV_4 = 0, 3, 4, 5, 7, 8, 9
PRK_EXPORTER, KEYSTREAM_3A = 10, 12


def derive(secret, label, context, size):
    """EDHOC_KDF."""
    info = cbor.write(label) + cbor.write(context) + cbor.write(size)
    return hkdf.expand(secret, info, size)


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def associated_data(external):
    return cbor.write(["Encrypt0", b"", external])


def write_short(data):
    """An ID or a name, as it stands in a message (section 3.3).

    If it is one byte that is itself the encoding of a small integer, it stands as that integer.
    """
    is_integer = len(data) == 1 and (data[0] < 0x18 or 0x20 <= data[0] < 0x38)
    return data if is_integer else cbor.write(data)


def read_short(item):
    """The bytes of an ID or a name, or None if this item is none."""
    if is_integer(item) and -24 <= item <= 23:
        return cbor.write(item)
    if isinstance(item, bytes) and write_short(item) == cbor.write(item):
        return item
    return None


def is_integer(item):
    return isinstance(item, int) and not isinstance(item, bool)


def read_items(data, refusal):
    try:
        return cbor.read_sequence(data)
    except Refused:
        raise Refused(refusal) from None


def read_string(message):
    """The messages 2, 3 and 4 are one byte string each."""
    items = read_items(message, "malformed")
    if len(items) != 1 or not isinstance(items[0], bytes):
        raise Refused("malformed")  # 2
    return items[0]


def has_critical(items, refusal):
    """Whether something in external authorization data must not be skipped (section 3.12).

    It is a label and maybe a byte string, as often as anybody likes.
    """
    labels, at = [], 0
    while at < len(items):
        if not is_integer(items[at]):
            raise Refused(refusal)
        labels.append(items[at])
        has_value = at + 1 < len(items) and isinstance(items[at + 1], bytes)
        at += 2 if has_value else 1
    return any(label < 0 for label in labels)


def is_credential(data):
    try:
        return len(data) <= MOST_BESIDES_KEY and len(cbor.read_sequence(data)) == 1
    except Refused:
        return False


def are_a_pair(credential_i, credential_r):
    """Whether these can say who the two nodes are (section 3.2)."""
    are_right = is_credential(credential_i) and is_credential(credential_r)
    return are_right and credential_i != credential_r


def check_shared(key, credential_i, credential_r):
    if not are_a_pair(credential_i, credential_r) or len(key) < SHORTEST_KEY:
        raise Refused("bad-parameter")


class Side:
    """What both ends have in common. The one that begins is the Initiator of RFC 9528."""

    def __init__(self):
        self.failures = 0
        self.own_id = self.other_id = None

    def _use_shared_key(self, key):
        """PRK_4e3m, and with it the key and the nonce for the tag in message 3."""
        salt = derive(self.prk_3e2m, SALT_4E3M, self.th_3, hkdf.HASH_SIZE)
        prk_4e3m = hkdf.extract(salt, key)
        return prk_4e3m, (
            derive(prk_4e3m, K_3, self.th_3, aes_ccm.KEY_SIZE),
            derive(prk_4e3m, IV_3, self.th_3, aes_ccm.NONCE_SIZE),
        )

    def _external_3(self, name, credentials):
        """What is authenticated with message 3. The name stands in its short form here, too."""
        return associated_data(write_short(name) + cbor.write(self.th_3) + b"".join(credentials))

    def _hash_4(self, name, data, credentials):
        """TH_4."""
        together = cbor.write(self.th_3) + write_short(name) + data + b"".join(credentials)
        return hkdf.digest(together)

    def _for_message_4(self):
        """The key and the nonce."""
        return (
            derive(self.prk_4e3m, K_4, self.th_4, aes_ccm.KEY_SIZE),
            derive(self.prk_4e3m, IV_4, self.th_4, aes_ccm.NONCE_SIZE),
        )

    def _open(self, key_and_nonce, external, ciphertext):
        if self.failures >= MOST_FAILURES:
            raise Refused("worn-out")  # 9
        try:
            data = aes_ccm.unseal(*key_and_nonce, external, ciphertext)
        except Refused:
            self.failures += 1
            raise  # 10
        if has_critical(read_items(data, "bad-content"), "bad-content"):  # 11
            raise Refused("critical")  # 12
        return data

    def export(self, label, context, size):
        """Something out of a handshake that is over (section 3.5)."""
        prk_out = derive(self.prk_4e3m, PRK_OUT, self.th_4, hkdf.HASH_SIZE)
        prk_exporter = derive(prk_out, PRK_EXPORTER, b"", hkdf.HASH_SIZE)
        return derive(prk_exporter, label, context, size)


class Initiator(Side):
    """The node that begins. The data of its messages is what Nona never sends itself."""

    def begin(self, own_id, private_key, data=b""):
        """Message 1."""
        if len(own_id) > LONGEST_ID:
            raise Refused("bad-parameter")
        if not p256.is_private_key(private_key):
            raise Refused("failed")
        self.own_id, self.private_key = own_id, private_key
        front = cbor.write(METHOD) + cbor.write(SUITE)
        public_key = cbor.write(p256.public_key(private_key))
        message = front + public_key + write_short(own_id) + data
        self.hash_1 = hkdf.digest(message)
        return message

    def receive_2(self, message):
        """Returns the ID that the other node wants to have."""
        if len(message) > p256.SIZE + MOST_BESIDES_KEY:
            raise Refused("too-long")  # 1
        both = read_string(message)  # 2
        public_key, ciphertext = both[: p256.SIZE], both[p256.SIZE :]
        if not ciphertext:
            raise Refused("malformed")  # 2
        if not p256.point_with(public_key):
            raise Refused("bad-key")  # 5
        th_2 = hkdf.digest(cbor.write(public_key) + cbor.write(self.hash_1))
        prk_2e = hkdf.extract(th_2, p256.shared_secret(self.private_key, public_key))
        plaintext = xor(ciphertext, derive(prk_2e, KEYSTREAM_2A, th_2, len(ciphertext)))
        items = read_items(plaintext, "bad-content")  # 6
        other_id = read_short(items[0])
        if other_id is None:
            raise Refused("bad-content")  # 6
        is_critical = has_critical(items[1:], "bad-content")  # 6
        if len(other_id) > LONGEST_ID or other_id == self.own_id:
            raise Refused("bad-id")  # 7
        if is_critical:
            raise Refused("critical")  # 12
        self.other_id, self.prk_3e2m = other_id, prk_2e
        self.th_3 = hkdf.digest(cbor.write(th_2) + plaintext)
        return other_id

    def answer_2(self, name, key, credential_i, credential_r, data=b""):
        """Message 3, with this shared key."""
        check_shared(key, credential_i, credential_r)
        credentials = credential_i, credential_r
        prk_4e3m, key_and_nonce = self._use_shared_key(key)
        sealed = aes_ccm.seal(*key_and_nonce, self._external_3(name, credentials), data)
        plaintext = write_short(name) + cbor.write(sealed)
        stream = derive(self.prk_3e2m, KEYSTREAM_3A, self.th_3, len(plaintext))
        message = cbor.write(xor(plaintext, stream))
        if len(message) > MOST_BESIDES_KEY:
            raise Refused("bad-parameter")
        self.prk_4e3m, self.th_4 = prk_4e3m, self._hash_4(name, data, credentials)
        return message

    def receive_4(self, message):
        if len(message) > MOST_BESIDES_KEY:
            raise Refused("too-long")  # 1
        self._open(self._for_message_4(), associated_data(self.th_4), read_string(message))


class Responder(Side):
    """The node that answers."""

    def receive_1(self, message):
        """Returns the ID that the other node wants to have."""
        if len(message) > p256.SIZE + MOST_BESIDES_KEY:
            raise Refused("too-long")  # 1
        items = read_items(message, "malformed")  # 2
        if len(items) < 4:
            raise Refused("malformed")  # 2
        method, suites, public_key, other_id = *items[:3], read_short(items[3])
        if is_integer(suites):
            suites = [suites]
        elif not isinstance(suites, list) or len(suites) < 2:
            raise Refused("malformed")  # 2
        are_right = is_integer(method) and all(map(is_integer, suites))
        if not are_right or not isinstance(public_key, bytes) or other_id is None:
            raise Refused("malformed")  # 2
        is_critical = has_critical(items[4:], "malformed")  # 2
        if method != METHOD:
            raise Refused("method")  # 3
        if suites[-1] != SUITE or SUITE in suites[:-1]:
            raise Refused("suite")  # 4
        if not p256.point_with(public_key):
            raise Refused("bad-key")  # 5
        if len(other_id) > LONGEST_ID:
            raise Refused("bad-id")  # 7
        if is_critical:
            raise Refused("critical")  # 12
        self.public_key, self.other_id = public_key, other_id
        self.hash_1 = hkdf.digest(message)
        return other_id

    def answer_1(self, own_id, private_key, data=b""):
        """Message 2."""
        if len(own_id) > LONGEST_ID or own_id == self.other_id:
            raise Refused("bad-parameter")
        if not p256.is_private_key(private_key):
            raise Refused("failed")
        self.own_id = own_id
        return self.message_2(private_key, write_short(own_id) + data)

    def message_2(self, private_key, plaintext):
        """Message 2 with this plaintext, even if it is not a right one."""
        public_key = p256.public_key(private_key)
        th_2 = hkdf.digest(cbor.write(public_key) + cbor.write(self.hash_1))
        self.prk_3e2m = hkdf.extract(th_2, p256.shared_secret(private_key, self.public_key))
        self.th_3 = hkdf.digest(cbor.write(th_2) + plaintext)
        stream = derive(self.prk_3e2m, KEYSTREAM_2A, th_2, len(plaintext))
        return cbor.write(public_key + xor(plaintext, stream))

    def receive_3(self, message):
        """Returns the name of the shared key. Only accept_3 finds out whether it is right."""
        if len(message) > MOST_BESIDES_KEY:
            raise Refused("too-long")  # 1
        ciphertext = read_string(message)  # 2
        plaintext = xor(ciphertext, self.stream_3(len(ciphertext)))
        items = read_items(plaintext, "bad-content")  # 6
        if len(items) != 2 or read_short(items[0]) is None or not isinstance(items[1], bytes):
            raise Refused("bad-content")  # 6
        self.name, self.sealed = read_short(items[0]), items[1]
        return self.name

    def stream_3(self, size):
        """What message 3 is encrypted with. Whoever has seen it can change what it says."""
        return derive(self.prk_3e2m, KEYSTREAM_3A, self.th_3, size)

    def accept_3(self, name, key, credential_i, credential_r):
        """Tries this shared key."""
        check_shared(key, credential_i, credential_r)
        credentials = credential_i, credential_r
        if name != self.name:
            raise Refused("unknown-key")  # 8
        prk_4e3m, key_and_nonce = self._use_shared_key(key)
        data = self._open(key_and_nonce, self._external_3(name, credentials), self.sealed)
        self.prk_4e3m, self.th_4 = prk_4e3m, self._hash_4(name, data, credentials)

    def answer_3(self, data=b""):
        """Message 4."""
        sealed = aes_ccm.seal(*self._for_message_4(), associated_data(self.th_4), data)
        return cbor.write(sealed)
