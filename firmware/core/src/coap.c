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

nona_coap_status nona_coap_read(nona_bytes encoded, nona_coap_message *message)
{
    *message = (nona_coap_message){0};
    if (encoded.size == 0) {
        return NONA_COAP_TRUNCATED;
    }
    size_t at = 1;
    nona_coap_option option = {0};
    while (at < encoded.size && encoded.data[at] != MARKER) {
        const nona_coap_status status = read_option(encoded, &at, &option);
        if (status != NONA_COAP_OK) {
            return status;
        }
    }
    const nona_bytes options = {encoded.data + 1, at - 1};
    nona_bytes payload = {0};
    if (at < encoded.size) {
        at += 1;
        if (at == encoded.size) {
            return NONA_COAP_EMPTY_PAYLOAD;
        }
        payload = (nona_bytes){encoded.data + at, encoded.size - at};
    }
    *message = (nona_coap_message){
        .encoded = encoded,
        .code = encoded.data[0],
        .options = {.left = options, .number = 0},
        .payload = payload,
    };
    return NONA_COAP_OK;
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
