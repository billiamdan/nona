/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * One strict form of CBOR: a reader that refuses everything else, and a
 * writer that cannot hand out anything else.
 *
 * The form is defined in spec/00-conventions.md, section 1. It is the
 * deterministic encoding of RFC 8949, section 4.2.1, for integers, strings,
 * arrays, maps, booleans and null. In it, a value has exactly one encoding.
 *
 * Nothing here allocates memory, copies what it reads or keeps anything
 * between calls. No input can make it read or write out of bounds, run
 * without end or use more than a fixed amount of stack. This file knows
 * nothing about Nona.
 */

#ifndef NONA_CBOR_H
#define NONA_CBOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* How many arrays and maps may stand inside one another. */
#define NONA_CBOR_MAX_LEVELS 16

typedef enum {
    NONA_CBOR_OK = 0,

    /* Why a message is not in the strict form. */
    NONA_CBOR_TRUNCATED,    /* it ends too early or announces more than it can hold */
    NONA_CBOR_NOT_ALLOWED,  /* a tag, a floating-point number, an indefinite length, ... */
    NONA_CBOR_KEY_TYPE,     /* a map key that is neither an integer nor text */
    NONA_CBOR_TOO_DEEP,     /* an array or a map below NONA_CBOR_MAX_LEVELS */
    NONA_CBOR_NOT_SHORTEST, /* an integer, a length or a count that has a shorter form */
    NONA_CBOR_RANGE,        /* an integer that does not fit in int64_t */
    NONA_CBOR_TEXT,         /* text that is not valid UTF-8 */
    NONA_CBOR_KEY_ORDER,    /* a map key that is not greater than the key before it */
    NONA_CBOR_TRAILING,     /* more bytes after the item */

    /* Why a writer could not finish. */
    NONA_CBOR_NO_SPACE /* the buffer is too small */
} nona_cbor_status;

/*
 * Reading. First the whole message is checked, with nona_cbor_read_item or
 * nona_cbor_read_sequence. Only what these two return may be given to the
 * other functions. Everything points into the message, which has to stay
 * where it is.
 */

/* One item that has passed the check: its bytes, as they arrived. */
typedef struct {
    const uint8_t *data;
    size_t size;
} nona_cbor_item;

/*
 * Items in a row that have passed the check: a sequence, or the content of an
 * array or a map. None is left when size is 0.
 */
typedef struct {
    const uint8_t *data;
    size_t size;
} nona_cbor_items;

/* Checks that the message is exactly one item in the strict form. */
nona_cbor_status nona_cbor_read_item(const uint8_t *message, size_t size, nona_cbor_item *item);

/* Checks that the message is a sequence of items (RFC 8742). It may be empty. */
nona_cbor_status nona_cbor_read_sequence(const uint8_t *message, size_t size,
                                         nona_cbor_items *items);

/*
 * Takes the next item. Returns false when none is left. A map gives a key,
 * then its value, then the next key; the keys are in ascending order.
 */
bool nona_cbor_next(nona_cbor_items *items, nona_cbor_item *item);

/*
 * What an item holds. Each function returns false, and changes nothing, when
 * the item is of another type. Text is not terminated by a zero and may
 * contain one.
 */
bool nona_cbor_get_int(nona_cbor_item item, int64_t *value);
bool nona_cbor_get_bytes(nona_cbor_item item, const uint8_t **content, size_t *size);
bool nona_cbor_get_text(nona_cbor_item item, const char **content, size_t *size);
bool nona_cbor_get_array(nona_cbor_item item, nona_cbor_items *content);
bool nona_cbor_get_map(nona_cbor_item item, nona_cbor_items *content);
bool nona_cbor_get_bool(nona_cbor_item item, bool *value);
bool nona_cbor_is_null(nona_cbor_item item);

/*
 * Writing, into a buffer that the caller provides. Each nona_cbor_put
 * function appends one item. After nona_cbor_put_array and nona_cbor_put_map
 * the content follows with further calls; a map takes each key and then its
 * value.
 *
 * Nothing fails on the way. The finish functions say whether everything
 * fitted, and they read the result back, so that a forgotten item or a key
 * out of order is an error here and not at the other end.
 */
typedef struct {
    uint8_t *data;
    size_t capacity;
    size_t size; /* what the items need, which can be more than the capacity */
} nona_cbor_writer;

void nona_cbor_begin(nona_cbor_writer *writer, uint8_t *buffer, size_t capacity);

void nona_cbor_put_int(nona_cbor_writer *writer, int64_t value);
void nona_cbor_put_bytes(nona_cbor_writer *writer, const uint8_t *content, size_t size);
void nona_cbor_put_text(nona_cbor_writer *writer, const char *content, size_t size);
void nona_cbor_put_array(nona_cbor_writer *writer, size_t items);
void nona_cbor_put_map(nona_cbor_writer *writer, size_t entries);
void nona_cbor_put_bool(nona_cbor_writer *writer, bool value);
void nona_cbor_put_null(nona_cbor_writer *writer);
/* Whether these bytes are valid UTF-8. Nothing else can be put in as a text. */
bool nona_cbor_is_text(const char *text, size_t size);
/* An item that has been read or written before, as it is. */
void nona_cbor_put_item(nona_cbor_writer *writer, nona_cbor_item item);

/*
 * Ends a message of exactly one item, or of any number of items. After
 * NONA_CBOR_NO_SPACE, writer->size is the size that would have been enough.
 */
nona_cbor_status nona_cbor_finish(const nona_cbor_writer *writer, nona_cbor_item *item);
nona_cbor_status nona_cbor_finish_sequence(const nona_cbor_writer *writer, nona_cbor_items *items);

#ifdef __cplusplus
}
#endif

#endif /* NONA_CBOR_H */
