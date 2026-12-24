/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "nona/coap.h"

#include <string.h>

enum {
    MARKER = 0xff, /* stands between the options and the payload */

    /* An option begins with two halves of a byte. Up to 12 is a value itself. */
    ONE_MORE_BYTE = 13,
    TWO_MORE_BYTES = 14,
    RESERVED = 15
};

/*
 * Replaces a half by the full value if it announces more bytes. Returns false if
 * they are not there.
 */
static bool read_more(nona_bytes bytes, size_t *at, uint32_t *half)
{
    const size_t left = bytes.size - *at;
    if (*half == ONE_MORE_BYTE) {
        if (left < 1) {
            return false;
        }
        *half = 13u + bytes.data[*at];
        *at += 1;
    } else if (*half == TWO_MORE_BYTES) {
        if (left < 2) {
            return false;
        }
        *half = 269u + (uint32_t)(bytes.data[*at] << 8 | bytes.data[*at + 1]);
        *at += 2;
    }
    return true;
}

/*
 * Reads the option that begins at *at, which has to be inside the bytes, and
 * moves *at behind it. Before, option->number is the number of the option before.
 */
static nona_coap_status read_option(nona_bytes bytes, size_t *at, nona_coap_option *option)
{
    const uint8_t first = bytes.data[*at];
    uint32_t difference = first >> 4;
    uint32_t size = first & 0x0f;
    *at += 1;
    if (difference == RESERVED || size == RESERVED) {
        return NONA_COAP_RESERVED;
    }
    if (!read_more(bytes, at, &difference)) {
        return NONA_COAP_TRUNCATED;
    }
    if (difference > (uint32_t)(UINT16_MAX - option->number)) {
        return NONA_COAP_NUMBER;
    }
    if (!read_more(bytes, at, &size) || size > bytes.size - *at) {
        return NONA_COAP_TRUNCATED;
    }
    option->number = (uint16_t)(option->number + difference);
    option->value = (nona_bytes){bytes.data + *at, size};
    *at += size;
    return NONA_COAP_OK;
}

/* Reads the options and the payload, which begin at start, into *message. */
static nona_coap_status read_rest(nona_bytes encoded, size_t start, nona_coap_message *message)
{
    size_t at = start;
    nona_coap_option option = {0};
    while (at < encoded.size && encoded.data[at] != MARKER) {
        const nona_coap_status status = read_option(encoded, &at, &option);
        if (status != NONA_COAP_OK) {
            return status;
        }
    }
    const nona_bytes options = {encoded.data + start, at - start};
    nona_bytes payload = {0};
    if (at < encoded.size) {
        at += 1;
        if (at == encoded.size) {
            return NONA_COAP_EMPTY_PAYLOAD;
        }
        payload = (nona_bytes){encoded.data + at, encoded.size - at};
    }
    message->options = (nona_coap_options){.left = options, .number = 0};
    message->payload = payload;
    return NONA_COAP_OK;
}

nona_coap_status nona_coap_read(nona_bytes encoded, nona_coap_message *message)
{
    *message = (nona_coap_message){0};
    if (encoded.size == 0) {
        return NONA_COAP_TRUNCATED;
    }
    const nona_coap_status status = read_rest(encoded, 1, message);
    if (status == NONA_COAP_OK) {
        message->encoded = encoded;
        message->code = encoded.data[0];
    }
    return status;
}

nona_coap_status nona_coap_read_options(nona_bytes encoded, nona_coap_options *options)
{
    *options = (nona_coap_options){0};
    size_t at = 0;
    nona_coap_option option = {0};
    while (at < encoded.size) {
        const nona_coap_status status = read_option(encoded, &at, &option);
        if (status != NONA_COAP_OK) {
            return status;
        }
    }
    options->left = encoded;
    return NONA_COAP_OK;
}

bool nona_coap_next(nona_coap_options *options, nona_coap_option *option)
{
    size_t at = 0;
    nona_coap_option next = {.number = options->number};
    /* They have been checked, so reading does not fail. */
    if (options->left.size == 0 || read_option(options->left, &at, &next) != NONA_COAP_OK) {
        return false;
    }
    options->left.data += at;
    options->left.size -= at;
    options->number = next.number;
    *option = next;
    return true;
}

size_t nona_coap_find(nona_coap_options options, uint16_t number, nona_bytes *value)
{
    size_t found = 0;
    nona_coap_option option;
    while (nona_coap_next(&options, &option)) {
        if (option.number == number) {
            if (found == 0) {
                *value = option.value;
            }
            found++;
        }
    }
    return found;
}

static bool is_among(uint16_t number, const uint16_t *numbers, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        if (numbers[i] == number) {
            return true;
        }
    }
    return false;
}

uint16_t nona_coap_unknown_critical(nona_coap_options options, const uint16_t *known,
                                    size_t count)
{
    nona_coap_option option;
    while (nona_coap_next(&options, &option)) {
        if (option.number % 2 == 1 && !is_among(option.number, known, count)) {
            return option.number;
        }
    }
    return 0;
}

bool nona_coap_is_request(uint8_t code)
{
    return code >= NONA_COAP_CODE(0, 1) && code <= NONA_COAP_CODE(0, 31);
}

bool nona_coap_is_response(uint8_t code)
{
    const unsigned class = code >> 5;
    return class == 2 || class == 4 || class == 5;
}

void nona_coap_begin(nona_coap_writer *writer, nona_buffer buffer, uint8_t code)
{
    *writer = (nona_coap_writer){.buffer = buffer, .size = 1};
    if (buffer.size > 0) {
        buffer.data[0] = code;
    }
}

/*
 * Returns the place for so many more bytes, or NULL if they do not fit. Once
 * something did not fit, size is past the end of the buffer and stays there, so
 * that a smaller part cannot slip in behind the gap.
 */
static uint8_t *extend(nona_coap_writer *writer, size_t size)
{
    const size_t start = writer->size;
    const bool fits = start <= writer->buffer.size && size <= writer->buffer.size - start;
    writer->size = size <= SIZE_MAX - start ? start + size : SIZE_MAX;
    return fits ? writer->buffer.data + start : NULL;
}

static void put(nona_coap_writer *writer, nona_bytes bytes)
{
    uint8_t *place = extend(writer, bytes.size);
    if (place != NULL && bytes.size > 0) {
        memcpy(place, bytes.data, bytes.size);
    }
}

/* Splits a value into half a byte and up to two more bytes, whose count it returns. */
static size_t split(uint32_t value, uint8_t *half, uint8_t more[2])
{
    if (value < 13) {
        *half = (uint8_t)value;
        return 0;
    }
    if (value < 269) {
        *half = ONE_MORE_BYTE;
        more[0] = (uint8_t)(value - 13);
        return 1;
    }
    *half = TWO_MORE_BYTES;
    more[0] = (uint8_t)((value - 269) >> 8);
    more[1] = (uint8_t)((value - 269) & 0xff);
    return 2;
}

void nona_coap_put_option(nona_coap_writer *writer, uint16_t number, nona_bytes value)
{
    if (writer->closed || number < writer->number || value.size > 269u + UINT16_MAX) {
        writer->impossible = true;
        return;
    }
    uint8_t first[5];
    uint8_t difference;
    uint8_t size;
    size_t used = 1;
    used += split((uint32_t)(number - writer->number), &difference, first + used);
    used += split((uint32_t)value.size, &size, first + used);
    first[0] = (uint8_t)(difference << 4 | size);
    writer->number = number;
    put(writer, (nona_bytes){first, used});
    put(writer, value);
}

uint8_t *nona_coap_put_payload_space(nona_coap_writer *writer, size_t size)
{
    if (writer->closed || size == 0) {
        writer->impossible = true;
        return NULL;
    }
    writer->closed = true;
    static const uint8_t marker[] = {MARKER};
    put(writer, (nona_bytes){marker, sizeof marker});
    return extend(writer, size);
}

void nona_coap_put_payload(nona_coap_writer *writer, nona_bytes payload)
{
    if (payload.size == 0) {
        writer->impossible = writer->impossible || writer->closed;
        writer->closed = true;
        return;
    }
    uint8_t *place = nona_coap_put_payload_space(writer, payload.size);
    if (place != NULL) {
        memcpy(place, payload.data, payload.size);
    }
}

nona_coap_status nona_coap_finish(const nona_coap_writer *writer, nona_coap_message *message)
{
    *message = (nona_coap_message){0};
    if (writer->impossible) {
        return NONA_COAP_IMPOSSIBLE;
    }
    if (writer->size > writer->buffer.size) {
        return NONA_COAP_NO_SPACE;
    }
    return nona_coap_read((nona_bytes){writer->buffer.data, writer->size}, message);
}

/* Datagrams */

enum {
    VERSION = 1,
    HEADER_SIZE = 4 /* version, type and size of the token, code, message ID */
};

/* Whether a message of this type can have this code (section 2.1). */
static bool go_together(nona_coap_type type, uint8_t code)
{
    if (code == NONA_COAP_EMPTY) {
        return type != NONA_COAP_NON;
    }
    if (nona_coap_is_request(code)) {
        return type == NONA_COAP_CON || type == NONA_COAP_NON;
    }
    return nona_coap_is_response(code) && type != NONA_COAP_RST;
}

nona_coap_status nona_coap_read_datagram(nona_bytes encoded, nona_coap_datagram *datagram)
{
    *datagram = (nona_coap_datagram){0};
    if (encoded.size > NONA_COAP_MAX_DATAGRAM_SIZE) {
        return NONA_COAP_TOO_LONG;
    }
    if (encoded.size < HEADER_SIZE) {
        return NONA_COAP_TRUNCATED;
    }
    const uint8_t first = encoded.data[0];
    const uint8_t code = encoded.data[1];
    const nona_coap_type type = (nona_coap_type)(first >> 4 & 3);
    const size_t token_size = first & 0x0f;
    if (first >> 6 != VERSION) {
        return NONA_COAP_VERSION;
    }
    if (token_size > NONA_COAP_MAX_TOKEN_SIZE) {
        return NONA_COAP_TOKEN_SIZE;
    }
    if (token_size > encoded.size - HEADER_SIZE) {
        return NONA_COAP_TRUNCATED;
    }
    if (!go_together(type, code)) {
        return NONA_COAP_TYPE;
    }
    if (code == NONA_COAP_EMPTY && encoded.size > HEADER_SIZE) {
        return NONA_COAP_NOT_EMPTY;
    }
    nona_coap_message message = {.code = code};
    const nona_coap_status status = read_rest(encoded, HEADER_SIZE + token_size, &message);
    if (status == NONA_COAP_OK) {
        *datagram = (nona_coap_datagram){
            .type = type,
            .id = (uint16_t)(encoded.data[2] << 8 | encoded.data[3]),
            .token = {encoded.data + HEADER_SIZE, token_size},
            .message = message,
        };
    }
    return status;
}

static void write_header(uint8_t header[HEADER_SIZE], nona_coap_type type, size_t token_size,
                         uint8_t code, uint16_t id)
{
    header[0] = (uint8_t)(VERSION << 6 | (unsigned)type << 4 | token_size);
    header[1] = code;
    header[2] = (uint8_t)(id >> 8);
    header[3] = (uint8_t)(id & 0xff);
}

nona_bytes nona_coap_put_header(uint8_t *message, size_t size, nona_coap_type type, uint16_t id,
                                nona_bytes token)
{
    /* The last byte in front of the options takes the place of the code. */
    const size_t more = HEADER_SIZE + token.size - 1;
    uint8_t *start = message - more;
    write_header(start, type, token.size, message[0], id);
    if (token.size > 0) {
        memcpy(start + HEADER_SIZE, token.data, token.size);
    }
    return (nona_bytes){start, more + size};
}

void nona_coap_write_empty(uint8_t datagram[NONA_COAP_EMPTY_SIZE], nona_coap_type type,
                           uint16_t id)
{
    write_header(datagram, type, 0, NONA_COAP_EMPTY, id);
}
