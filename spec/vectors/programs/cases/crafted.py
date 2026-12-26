# SPDX-License-Identifier: MIT OR Apache-2.0
"""Messages that no node of Nona would send. Content and messages are in hexadecimal.

Whoever has the key can protect any content, under any number, and state anything about it. That
is an attacker who has broken into a node, or another implementation that does things differently.
Everybody else can change what is not protected.
"""

from cases.vector_file import flipped
from model import aes_ccm, coap, oscore

# The cases call codes and options by the names that the model gives them. So the numbers are stated
# here once: RFC 7252, sections 12.1 and 12.2, RFC 8132, RFC 7641, RFC 8613 and RFC 9175.
CODES = {
    "EMPTY": 0x00, "GET": 0x01, "POST": 0x02, "PUT": 0x03, "DELETE": 0x04, "FETCH": 0x05,
    "PATCH": 0x06, "IPATCH": 0x07, "CHANGED": 0x44, "CONTENT": 0x45, "BAD_REQUEST": 0x80,
    "UNAUTHORIZED": 0x81, "FORBIDDEN": 0x83, "NOT_FOUND": 0x84,
}  # fmt: skip
OPTIONS = {
    "URI_HOST": 3, "ETAG": 4, "OBSERVE": 6, "URI_PORT": 7, "OSCORE": 9, "URI_PATH": 11,
    "CONTENT_FORMAT": 12, "MAX_AGE": 14, "URI_QUERY": 15, "PROXY_URI": 35, "PROXY_SCHEME": 39,
    "ECHO": 252,
}  # fmt: skip
for name, number in {**CODES, **OPTIONS}.items():
    assert getattr(coap, name) == number, name


def message(code, *options, payload=b""):
    return coap.write_message(coap.Message(code, options, payload)).hex()


def request(context, number, content, option=None, others=(), code=coap.POST):
    """A request under this number. The option is what it states, if that is not the truth."""
    if option is None:
        stated = oscore.Stated(number, context.id_context, context.sender_id)
        option = oscore.write_stated(stated).hex()
    nonce = context.nonce(context.sender_id, number)
    associated = context.associated_data(context.sender_id, number)
    return _protected(context, nonce, associated, content, option, others, code)


def answer(
    context, request_number, content, number=None, option=None, others=(), code=coap.CHANGED
):
    """An answer to the request with this number. It need not have a number of its own."""
    if option is None:
        option = oscore.write_stated(oscore.Stated(number, None, None)).hex()
    if number is None:
        nonce = context.nonce(context.recipient_id, request_number)
    else:
        nonce = context.nonce(context.sender_id, number)
    associated = context.associated_data(context.recipient_id, request_number)
    return _protected(context, nonce, associated, content, option, others, code)


def _protected(context, nonce, associated, content, option, others, code):
    ciphertext = aes_ccm.seal(context.sender_key, nonce, associated, bytes.fromhex(content))
    options = sorted([(coap.OSCORE, bytes.fromhex(option)), *others])
    return message(code, *options, payload=ciphertext)


def altered(datagram, **fields):
    """The same with another type, message ID, token or message."""
    datagram = coap.read_datagram(bytes.fromhex(datagram))
    return coap.write_datagram(datagram._replace(**fields)).hex()


def damaged(datagram):
    """The same with one bit changed in the last byte."""
    return flipped(bytes.fromhex(datagram), -1).hex()
