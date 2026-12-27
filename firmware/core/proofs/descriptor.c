/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The proof that src/descriptor.c writes a descriptor only if the table of the board keeps the rules
 * of spec/04-descriptor.md, section 2, and then all of it: as many entries as it announces, and
 * nothing outside of the buffer. A table can have up to three capabilities here. In which order the
 * entries stand, and under which numbers, is up to the test vectors.
 */

#include "../src/descriptor.c"
#include "any_table.h"

enum { MOST = 3 };

/* The table */

void step_is_data(void)
{
    const nona_data data = nondet_data();
    CLAIM(is_data(&data) == is_good_data(&data), "exactly these descriptions are taken");
    if (is_data(&data) && data.type == NONA_DATA_INTEGER) {
        REACHED("an integer");
    }
}

void step_look_at(void)
{
    const uint8_t count = nondet_byte();
    const nona_data *data = any_list_of(count);
    const struct list list = look_at(data, count);
    CLAIM(list.is_right == are_all(data, count, false),
          "the list is there, each of them is right, and there are not too many");
    if (list.is_right) {
        REACHED("a list");
        CLAIM(list.has_integer == is_integer_among(data, count), "it notices an integer");
        CLAIM(list.has_only_numbers == are_all(data, count, true), "and a text or bytes");
    }
}

void step_is_capability(void)
{
    const nona_capability one = any_capability();
    CLAIM(is_capability(&one) == is_good_capability(&one), "exactly these capabilities are taken");
    if (is_capability(&one)) {
        REACHED("a capability");
    }
}

/* One of them, any one, and what came out when it was looked at. */
static struct {
    const nona_capability *one;
    bool is_right;
    bool are_all_right; /* if this has been taken for granted */
} looked_at;

bool model_is_capability(const nona_capability *one)
{
    CLAIM(__CPROVER_r_ok(one, sizeof *one), "the capability is there");
    const bool is_right = looked_at.are_all_right || nondet_bool();
    if (one == looked_at.one) {
        looked_at.is_right = is_right;
    }
    return is_right;
}

/* Up to three capabilities, any of them. */
static nona_descriptor any_descriptor(void)
{
    nona_descriptor descriptor;
    descriptor.board = nondet_uint32();
    descriptor.links = nondet_uint32();
    descriptor.sleep = nondet_uint32();
    descriptor.count = nondet_size();
    ASSUME(descriptor.count <= MOST);
    descriptor.capabilities =
        (const nona_capability *)any_memory(descriptor.count * sizeof(nona_capability));
    return descriptor;
}

void step_is_table(void)
{
    const nona_descriptor descriptor = any_descriptor();
    const size_t any = nondet_size(), other = nondet_size();
    ASSUME(any < descriptor.count || (any == 0 && descriptor.count == 0));
    ASSUME(other <= any);
    const nona_capability *one = &descriptor.capabilities[any];
    looked_at.one = one;
    if (!is_table(&descriptor)) {
        return;
    }
    REACHED("a table");
    CLAIM(descriptor.board != 0 && descriptor.links != 0, "the board and a link are stated");
    if (descriptor.count == 0) {
        return;
    }
    CLAIM(looked_at.is_right, "each capability was looked at, and is right");
    CLAIM(one->number >= 1, "no number is 0");
    CLAIM(other == any || descriptor.capabilities[other].number < one->number,
          "they stand in the order of their numbers, and none comes twice");
    if (one->about != 0) {
        REACHED("an action that is about something");
        bool is_there = false;
        for (size_t i = 0; i < descriptor.count; i++) {
            const nona_capability *it = &descriptor.capabilities[i];
            is_there = is_there ||
                       (it->number == one->about && it->kind == 1 && it->access % 2 == 1);
        }
        CLAIM(is_there, "and that is a property that can be read");
    }
}

/* A table that keeps the rules is not refused. */
void step_is_right_table(void)
{
    const nona_descriptor descriptor = any_descriptor();
    ASSUME(descriptor.board != 0 && descriptor.links != 0);
    for (size_t i = 0; i < descriptor.count; i++) {
        const nona_capability *one = &descriptor.capabilities[i];
        ASSUME(one->number >= 1 && (i == 0 || one[-1].number < one->number));
        bool is_there = one->about == 0;
        for (size_t j = 0; j < descriptor.count; j++) {
            const nona_capability *it = &descriptor.capabilities[j];
            is_there = is_there ||
                       (it->number == one->about && it->kind == 1 && it->access % 2 == 1);
        }
        ASSUME(is_there);
    }
    looked_at.are_all_right = true;
    REACHED("a table that keeps the rules");
    CLAIM(is_table(&descriptor), "it is taken");
}

/* Writing. This writer of CBOR counts what has been announced and is still missing. */

static struct {
    size_t missing;
    size_t size;
    bool is_begun;
} written;

void nona_cbor_begin(nona_cbor_writer *writer, uint8_t *buffer, size_t capacity)
{
    CLAIM(capacity == 0 || __CPROVER_w_ok(buffer, capacity), "the buffer is as large as that");
    *writer = (nona_cbor_writer){.data = buffer, .capacity = capacity, .size = 0};
    written.missing = 1;
    written.is_begun = true;
}

/* So many bytes more. */
static void add_size(nona_cbor_writer *writer, size_t most)
{
    const size_t size = nondet_size();
    ASSUME(size >= 1 && size <= most);
    writer->size += size;
    written.size = writer->size;
}

/* One item, with so many more to come because of it. */
static void put_one(nona_cbor_writer *writer, size_t more)
{
    CLAIM(written.is_begun && written.missing > 0, "nothing stands behind the end");
    written.missing += more;
    written.missing -= 1;
    add_size(writer, 40);
}

void nona_cbor_put_int(nona_cbor_writer *writer, int64_t value)
{
    (void)value;
    put_one(writer, 0);
}

void nona_cbor_put_bool(nona_cbor_writer *writer, bool value)
{
    (void)value;
    put_one(writer, 0);
}

void nona_cbor_put_bytes(nona_cbor_writer *writer, const uint8_t *content, size_t size)
{
    CLAIM(size == 32 && __CPROVER_r_ok(content, size), "the digest is there");
    put_one(writer, 0);
}

void nona_cbor_put_array(nona_cbor_writer *writer, size_t items)
{
    put_one(writer, items);
}

void nona_cbor_put_map(nona_cbor_writer *writer, size_t entries)
{
    put_one(writer, 2 * entries);
}

nona_cbor_status nona_cbor_finish(const nona_cbor_writer *writer, nona_cbor_item *item)
{
    CLAIM(written.missing == 0, "everything that was announced is there");
    const bool fits = writer->size <= writer->capacity;
    *item = fits ? (nona_cbor_item){writer->data, writer->size} : (nona_cbor_item){NULL, 0};
    return fits ? NONA_CBOR_OK : NONA_CBOR_NO_SPACE;
}

/* A capability that has passed the check takes a key and one item, whatever it is. */
void step_put_capability(void)
{
    const nona_capability one = any_capability();
    ASSUME(is_good_capability(&one));
    nona_cbor_writer writer = {0};
    const size_t others = nondet_size();
    ASSUME(others <= 1000);
    written.is_begun = true;
    written.missing = 2 + others;
    put_capability(&writer, &one);
    REACHED("a capability is written");
    CLAIM(written.missing == others, "it has as many entries and items as it announces");
}

void model_put_capability(nona_cbor_writer *writer, const nona_capability *one)
{
    CLAIM(__CPROVER_r_ok(one, sizeof *one), "the capability is there");
    put_one(writer, 0);
    put_one(writer, 0);
    add_size(writer, 5000); /* larger than any, so that three can be too long */
}

static bool table_is_good;

bool model_is_table(const nona_descriptor *descriptor)
{
    (void)descriptor;
    table_is_good = nondet_bool();
    return table_is_good;
}

void step_write(void)
{
    const nona_descriptor descriptor = any_descriptor();
    const nona_buffer out = any_buffer();
    nona_bytes encoded = {out.data, 1};
    const nona_descriptor_status status = nona_descriptor_write(&descriptor, out, &encoded);
    CLAIM((status == NONA_DESCRIPTOR_BAD_TABLE) == !table_is_good, "a wrong table is refused");
    CLAIM(table_is_good || !written.is_begun, "and nothing is written then");
    CLAIM((status == NONA_DESCRIPTOR_TOO_LONG) == (table_is_good && written.size > 4096),
          "so is one that would be too long");
    CLAIM((status == NONA_DESCRIPTOR_NO_SPACE) ==
              (table_is_good && written.size <= 4096 && written.size > out.size),
          "and one that does not fit in");
    if (status == NONA_DESCRIPTOR_TOO_LONG) {
        REACHED("too long");
    }
    if (status == NONA_DESCRIPTOR_OK) {
        REACHED("a descriptor");
        CLAIM(encoded.data == out.data && encoded.size <= out.size, "it is in the buffer");
        CLAIM(encoded.size >= 1 && encoded.size <= 4096, "and not longer than any");
    } else {
        REACHED("none");
        CLAIM(encoded.data == NULL && encoded.size == 0, "nothing is given out");
    }
}
