/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "cbor_support.h"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

#include "nona/cbor.h"

static const char *name_of(nona_cbor_status status)
{
    switch (status) {
    case NONA_CBOR_OK: return "ok";
    case NONA_CBOR_TRUNCATED: return "truncated";
    case NONA_CBOR_NOT_ALLOWED: return "not-allowed";
    case NONA_CBOR_KEY_TYPE: return "key-type";
    case NONA_CBOR_TOO_DEEP: return "too-deep";
    case NONA_CBOR_NOT_SHORTEST: return "not-shortest";
    case NONA_CBOR_RANGE: return "range";
    case NONA_CBOR_TEXT: return "text";
    case NONA_CBOR_KEY_ORDER: return "key-order";
    case NONA_CBOR_TRAILING: return "trailing";
    case NONA_CBOR_NO_SPACE: return "no-space";
    }
    return "unknown";
}

/* Takes one character off the front of text that is known to be valid UTF-8. */
static uint32_t next_character(const char **text, size_t *size)
{
    const uint8_t first = (uint8_t)*(*text)++;
    (*size)--;
    if (first < 0x80) {
        return first;
    }
    unsigned more = first < 0xe0 ? 1 : first < 0xf0 ? 2 : 3;
    uint32_t character = first & (0x3fu >> more);
    for (; more > 0; more--) {
        character = character << 6 | ((uint8_t)*(*text)++ & 0x3f);
        (*size)--;
    }
    return character;
}

static void describe_text(const char *content, size_t size, struct text *text)
{
    text_add(text, "\"");
    while (size > 0) {
        const uint32_t c = next_character(&content, &size);
        char shown[24]; /* two \\u with up to eight digits each, as far as a compiler can tell */
        if (c == '"' || c == '\\') {
            snprintf(shown, sizeof shown, "\\%c", (char)c);
        } else if (c >= 0x20 && c <= 0x7e) {
            snprintf(shown, sizeof shown, "%c", (char)c);
        } else if (c < 0x10000) {
            snprintf(shown, sizeof shown, "\\u%04x", (unsigned)c);
        } else {
            snprintf(shown, sizeof shown, "\\u%04x\\u%04x", (unsigned)(0xd800 + ((c - 0x10000) >> 10)),
                     (unsigned)(0xdc00 + ((c - 0x10000) & 0x3ff)));
        }
        text_add(text, shown);
    }
    text_add(text, "\"");
}

/* Appends the value of an item in words and writes the item again. */
static void describe(nona_cbor_item item, struct text *text, nona_cbor_writer *writer)
{
    int64_t number;
    const uint8_t *bytes;
    const char *characters;
    size_t size;
    bool truth;
    nona_cbor_items content;
    nona_cbor_item inner;

    if (nona_cbor_get_int(item, &number)) {
        char shown[24];
        snprintf(shown, sizeof shown, "%" PRId64, number);
        text_add(text, shown);
        nona_cbor_put_int(writer, number);
    } else if (nona_cbor_get_bytes(item, &bytes, &size)) {
        text_add(text, "h'");
        text_add_hex(text, bytes, size);
        text_add(text, "'");
        nona_cbor_put_bytes(writer, bytes, size);
    } else if (nona_cbor_get_text(item, &characters, &size)) {
        describe_text(characters, size, text);
        nona_cbor_put_text(writer, characters, size);
    } else if (nona_cbor_get_array(item, &content)) {
        size_t count = 0;
        for (nona_cbor_items rest = content; nona_cbor_next(&rest, &inner);) {
            count++;
        }
        nona_cbor_put_array(writer, count);
        text_add(text, "[");
        for (size_t i = 0; nona_cbor_next(&content, &inner); i++) {
            text_add(text, i > 0 ? ", " : "");
            describe(inner, text, writer);
        }
        text_add(text, "]");
    } else if (nona_cbor_get_map(item, &content)) {
        size_t count = 0;
        for (nona_cbor_items rest = content; nona_cbor_next(&rest, &inner);) {
            count++;
        }
        nona_cbor_put_map(writer, count / 2);
        text_add(text, "{");
        for (size_t i = 0; nona_cbor_next(&content, &inner); i++) {
            text_add(text, i == 0 ? "" : i % 2 == 0 ? ", " : ": ");
            describe(inner, text, writer);
        }
        text_add(text, "}");
    } else if (nona_cbor_get_bool(item, &truth)) {
        text_add(text, truth ? "true" : "false");
        nona_cbor_put_bool(writer, truth);
    } else if (nona_cbor_is_null(item)) {
        text_add(text, "null");
        nona_cbor_put_null(writer);
    } else {
        text_add(text, "(an item of no type)");
    }
}

static void judge(bool sequence, const uint8_t *message, size_t size, struct text *verdict)
{
    nona_cbor_item item = {NULL, 0};
    nona_cbor_items items = {NULL, 0};
    const nona_cbor_status status = sequence ? nona_cbor_read_sequence(message, size, &items)
                                             : nona_cbor_read_item(message, size, &item);
    if (status != NONA_CBOR_OK) {
        text_add(verdict, "refused ");
        text_add(verdict, name_of(status));
        return;
    }

    /* Exactly as large as the message, so that the sanitizer sees any overrun. */
    uint8_t *buffer = checked(malloc(size > 0 ? size : 1));
    nona_cbor_writer writer;
    nona_cbor_begin(&writer, buffer, size);
    text_add(verdict, "is ");
    if (sequence) {
        for (size_t i = 0; nona_cbor_next(&items, &item); i++) {
            text_add(verdict, i > 0 ? ", " : "");
            describe(item, verdict, &writer);
        }
    } else {
        describe(item, verdict, &writer);
    }

    nona_cbor_item written = {NULL, 0};
    nona_cbor_items written_items = {NULL, 0};
    const nona_cbor_status finished = sequence ? nona_cbor_finish_sequence(&writer, &written_items)
                                               : nona_cbor_finish(&writer, &written);
    const size_t written_size = sequence ? written_items.size : written.size;
    if (finished != NONA_CBOR_OK || written_size != size ||
        (size > 0 && memcmp(buffer, message, size) != 0)) {
        text_add(verdict, " (but the writer does not reproduce it)");
    }
    free(buffer);
}

const char *judge_line(const char *line, struct text *verdict)
{
    static const char item[] = "item ";
    static const char sequence[] = "sequence ";
    bool is_sequence = false;
    if (strncmp(line, item, strlen(item)) == 0) {
        line += strlen(item);
    } else if (strncmp(line, sequence, strlen(sequence)) == 0) {
        line += strlen(sequence);
        is_sequence = true;
    } else {
        return NULL;
    }
    uint8_t *message;
    size_t size;
    line = read_hex(line, &message, &size);
    if (line != NULL) {
        judge(is_sequence, message, size, verdict);
        free(message);
    }
    return line;
}
