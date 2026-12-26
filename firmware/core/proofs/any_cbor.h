/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * Models of src/cbor.c for record.c and credential.c in this folder. Any bytes are read as any
 * items that fit into them, and whatever is written takes any number of bytes that there is room
 * for, or does not fit. What is promised here is proved in cbor.c.
 */

#ifndef NONA_PROOFS_ANY_CBOR_H
#define NONA_PROOFS_ANY_CBOR_H

#include "claims.h"
#include "nona/cbor.h"

/*
 * A message has to be checked as a whole before anything is taken out of it (chapter 0, section
 * 1.3). These are the ones that were found good, and those from which a step begins with a part.
 * Each message of a step has memory of its own, so that the first byte says which one it is.
 */
enum { MOST_CHECKED = 4 };
static const uint8_t *checked[MOST_CHECKED];
static unsigned checked_count; /* a step with a loop in it sets this to 0 at first */

static void is_checked_now(const uint8_t *message)
{
    CLAIM(checked_count < MOST_CHECKED, "there are not more messages in one step");
    checked[checked_count++] = message;
}

static bool is_checked(const uint8_t *part)
{
    return (checked_count > 0 && __CPROVER_same_object(part, checked[0])) ||
           (checked_count > 1 && __CPROVER_same_object(part, checked[1])) ||
           (checked_count > 2 && __CPROVER_same_object(part, checked[2])) ||
           (checked_count > 3 && __CPROVER_same_object(part, checked[3]));
}

static void check_item(nona_cbor_item item)
{
    CLAIM(item.size > 0 && __CPROVER_r_ok(item.data, item.size), "the item is there");
    CLAIM(is_checked(item.data), "its whole message was checked before");
}

static void check_items(nona_cbor_items items)
{
    CLAIM(items.size == 0 || __CPROVER_r_ok(items.data, items.size), "the items are there");
    CLAIM(items.size == 0 || is_checked(items.data), "their whole message was checked before");
}

nona_cbor_status nona_cbor_read_item(const uint8_t *data, size_t size, nona_cbor_item *item)
{
    CLAIM(size == 0 || __CPROVER_r_ok(data, size), "the message is there");
    const bool is_good = nondet_bool() && size > 0;
    if (is_good) {
        is_checked_now(data);
    }
    *item = is_good ? (nona_cbor_item){data, size} : (nona_cbor_item){NULL, 0};
    return is_good ? NONA_CBOR_OK : NONA_CBOR_TRUNCATED;
}

/* How much was left behind the item that was taken last. */
static size_t items_left;

bool nona_cbor_next(nona_cbor_items *items, nona_cbor_item *item)
{
    check_items(*items);
    if (items->size == 0) {
        return false;
    }
    const size_t size = nondet_size();
    ASSUME(size > 0 && size <= items->size);
    *item = (nona_cbor_item){items->data, size};
    items->data += size;
    items->size -= size;
    items_left = items->size;
    return true;
}

/* The two numbers that were read last. */
static int64_t last_int, int_before;

bool nona_cbor_get_int(nona_cbor_item item, int64_t *value)
{
    check_item(item);
    if (nondet_bool()) {
        return false;
    }
    int_before = last_int;
    last_int = *value = nondet_int64();
    return true;
}

static bool last_bool;

bool nona_cbor_get_bool(nona_cbor_item item, bool *value)
{
    check_item(item);
    if (nondet_bool()) {
        return false;
    }
    last_bool = *value = nondet_bool();
    return true;
}

/* The content is the end of the item, behind at least one byte. */
bool nona_cbor_get_bytes(nona_cbor_item item, const uint8_t **content, size_t *size)
{
    check_item(item);
    if (nondet_bool()) {
        return false;
    }
    *size = nondet_size();
    ASSUME(*size < item.size);
    *content = item.data + (item.size - *size);
    return true;
}

bool nona_cbor_get_text(nona_cbor_item item, const char **content, size_t *size)
{
    const uint8_t *bytes;
    if (!nona_cbor_get_bytes(item, &bytes, size)) {
        return false;
    }
    *content = (const char *)bytes;
    return true;
}

bool nona_cbor_get_array(nona_cbor_item item, nona_cbor_items *items)
{
    const uint8_t *bytes;
    size_t size;
    if (!nona_cbor_get_bytes(item, &bytes, &size)) {
        return false;
    }
    *items = (nona_cbor_items){bytes, size};
    return true;
}

/* The size of the map that was opened last. */
static size_t last_map_size;

bool nona_cbor_get_map(nona_cbor_item item, nona_cbor_items *items)
{
    if (!nona_cbor_get_array(item, items)) {
        return false;
    }
    last_map_size = items->size;
    return true;
}

void nona_cbor_begin(nona_cbor_writer *writer, uint8_t *buffer, size_t capacity)
{
    CLAIM(capacity == 0 || __CPROVER_w_ok(buffer, capacity), "the buffer is as large as that");
    *writer = (nona_cbor_writer){.data = buffer, .capacity = capacity, .size = 0};
}

/*
 * Every item takes its content, and up to nine bytes in front of it: one if the number there is
 * below 24, and two below 256.
 */
static void put(nona_cbor_writer *writer, uint64_t number, const void *content, size_t size)
{
    CLAIM(size == 0 || __CPROVER_r_ok(content, size), "what is written is there");
    const size_t head = nondet_size();
    ASSUME(head > 0 && head <= 9 && size <= LARGEST && writer->size <= LARGEST);
    ASSUME((number >= 24 || head == 1) && (number >= 256 || head <= 2));
    writer->size += head + size;
}

void nona_cbor_put_int(nona_cbor_writer *writer, int64_t value)
{
    put(writer, value < 0 ? (uint64_t)(-1 - value) : (uint64_t)value, NULL, 0);
}

void nona_cbor_put_bytes(nona_cbor_writer *writer, const uint8_t *content, size_t size)
{
    put(writer, size, content, size);
}

void nona_cbor_put_text(nona_cbor_writer *writer, const char *content, size_t size)
{
    put(writer, size, content, size);
}

void nona_cbor_put_map(nona_cbor_writer *writer, size_t entries)
{
    put(writer, entries, NULL, 0);
}

nona_cbor_status nona_cbor_finish(const nona_cbor_writer *writer, nona_cbor_item *item)
{
    const bool fits = writer->size <= writer->capacity && nondet_bool();
    *item = fits ? (nona_cbor_item){writer->data, writer->size} : (nona_cbor_item){NULL, 0};
    return fits ? NONA_CBOR_OK : NONA_CBOR_NO_SPACE;
}

/* Any bytes. No bytes can also be without an address, as nona/bytes.h allows. */
static nona_bytes any_bytes_or_none(void)
{
    const nona_bytes bytes = any_bytes();
    return bytes.size == 0 && nondet_bool() ? (nona_bytes){NULL, 0} : bytes;
}

/* Memory of any size with any items in it. */
static nona_cbor_items any_items(void)
{
    const nona_bytes bytes = any_bytes();
    is_checked_now(bytes.data);
    return (nona_cbor_items){bytes.data, bytes.size};
}

static nona_cbor_item any_item(void)
{
    const nona_bytes bytes = any_bytes();
    ASSUME(bytes.size > 0);
    is_checked_now(bytes.data);
    return (nona_cbor_item){bytes.data, bytes.size};
}

/* Whether the second range lies in the first one. */
static bool is_inside(const uint8_t *data, size_t size, const uint8_t *part, size_t part_size)
{
    return part_size <= size && __CPROVER_same_object(data, part) && part >= data &&
           (size_t)(part - data) <= size - part_size;
}

#endif /* NONA_PROOFS_ANY_CBOR_H */
