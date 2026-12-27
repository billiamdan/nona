/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "read_table.h"

#include <stdlib.h>
#include <string.h>

#include "nona/cbor.h"
#include "nona/nona.h"
#include "support.h"

/* An integer from 0 to the highest one. */
static bool get_number(nona_cbor_item item, uint64_t highest, uint64_t *number)
{
    int64_t value;
    if (!nona_cbor_get_int(item, &value) || value < 0 || (uint64_t)value > highest) {
        return false;
    }
    *number = (uint64_t)value;
    return true;
}

static bool get_32(nona_cbor_item item, uint32_t *number)
{
    uint64_t value = 0;
    const bool is_one = get_number(item, UINT32_MAX, &value);
    *number = (uint32_t)value;
    return is_one;
}

static bool get_8(nona_cbor_item item, uint8_t *number)
{
    uint64_t value = 0;
    const bool is_one = get_number(item, UINT8_MAX, &value);
    *number = (uint8_t)value;
    return is_one;
}

static bool read_data(nona_cbor_item item, nona_data *data)
{
    nona_cbor_items items;
    nona_cbor_item parts[5];
    size_t count = 0;
    int64_t type;
    if (!nona_cbor_get_array(item, &items)) {
        return false;
    }
    while (items.size > 0) {
        if (count == 5 || !nona_cbor_next(&items, &parts[count++])) {
            return false;
        }
    }
    if (count == 0 || !nona_cbor_get_int(parts[0], &type)) {
        return false;
    }
    *data = (nona_data){0};
    switch (type) {
    case NONA_DATA_TRUTH: data->type = NONA_DATA_TRUTH; return count == 1;
    case NONA_DATA_INTEGER:
        data->type = NONA_DATA_INTEGER;
        return count == 5 && get_32(parts[1], &data->unit) && get_8(parts[2], &data->decimals) &&
               nona_cbor_get_int(parts[3], &data->lowest) &&
               nona_cbor_get_int(parts[4], &data->highest);
    case NONA_DATA_CHOICE:
        data->type = NONA_DATA_CHOICE;
        return count == 2 && get_32(parts[1], &data->choices);
    case NONA_DATA_TEXT:
    case NONA_DATA_BYTES:
        data->type = type == NONA_DATA_TEXT ? NONA_DATA_TEXT : NONA_DATA_BYTES;
        return count == 2 && get_8(parts[1], &data->longest);
    default: return false;
    }
}

/* One more than there can be is read, too, so that the core has to notice it. */
static bool read_list(nona_cbor_item item, nona_data data[NONA_MOST_VALUES + 1], uint8_t *count)
{
    nona_cbor_items items;
    if (!nona_cbor_get_array(item, &items)) {
        return false;
    }
    for (*count = 0; items.size > 0; (*count)++) {
        if (*count > NONA_MOST_VALUES || !nona_cbor_next(&items, &item) ||
            !read_data(item, &data[*count])) {
            return false;
        }
    }
    return true;
}

static bool read_report(nona_cbor_item item, nona_capability *capability)
{
    nona_cbor_items items;
    return nona_cbor_get_array(item, &items) && nona_cbor_next(&items, &item) &&
           get_32(item, &capability->pause) && nona_cbor_next(&items, &item) &&
           get_32(item, &capability->holds) &&
           (items.size == 0 ||
            (nona_cbor_next(&items, &item) && nona_cbor_get_int(item, &capability->step)));
}

static bool read_entry(int64_t key, nona_cbor_item item, struct table *table, size_t place)
{
    nona_capability *capability = &table->capabilities[place];
    uint8_t kind = 0;
    switch (key) {
    case 1:
        if (!get_8(item, &kind)) {
            return false;
        }
        capability->kind = kind == 1   ? NONA_PROPERTY
                           : kind == 2 ? NONA_ACTION
                           : kind == 3 ? NONA_EVENT
                                       : (nona_kind)0;
        return true;
    case 2: return get_32(item, &capability->what);
    case 3: return get_8(item, &capability->access);
    case 4:
    case 7: /* the arguments of an action stand where the values of the others are */
        capability->values = table->values[place];
        return read_list(item, table->values[place], &capability->value_count);
    case 5: return get_8(item, &capability->tier);
    case 6: return read_report(item, capability);
    case 8:
        capability->results = table->results[place];
        return read_list(item, table->results[place], &capability->result_count);
    case 9: return nona_cbor_get_bool(item, &capability->is_repeatable);
    case 10: return get_8(item, &capability->about);
    default: return false;
    }
}

static bool read_capabilities(nona_cbor_item item, struct table *table)
{
    nona_cbor_items entries, inside;
    if (!nona_cbor_get_map(item, &entries)) {
        return false;
    }
    size_t *count = &table->descriptor.count;
    for (*count = 0; entries.size > 0; (*count)++) {
        nona_cbor_item number, capability, key, value;
        int64_t label;
        if (*count == MOST_CAPABILITIES || !nona_cbor_next(&entries, &number) ||
            !get_8(number, &table->capabilities[*count].number) ||
            !nona_cbor_next(&entries, &capability) || !nona_cbor_get_map(capability, &inside)) {
            return false;
        }
        while (inside.size > 0) {
            if (!nona_cbor_next(&inside, &key) || !nona_cbor_get_int(key, &label) ||
                !nona_cbor_next(&inside, &value) || !read_entry(label, value, table, *count)) {
                return false;
            }
        }
    }
    return true;
}

static bool read_facts(nona_cbor_item item, nona_descriptor *descriptor)
{
    nona_cbor_items entries;
    if (!nona_cbor_get_map(item, &entries)) {
        return false;
    }
    while (entries.size > 0) {
        nona_cbor_item key, value;
        int64_t label;
        const uint8_t *bytes;
        size_t size;
        if (!nona_cbor_next(&entries, &key) || !nona_cbor_get_int(key, &label) ||
            !nona_cbor_next(&entries, &value)) {
            return false;
        }
        const bool is_right =
            label == 1   ? get_32(value, &descriptor->board)
            : label == 2 ? nona_cbor_get_bytes(value, &bytes, &size) && size == 32
            : label == 3 ? get_32(value, &descriptor->links)
                         : label == 4 && get_32(value, &descriptor->sleep);
        if (!is_right) {
            return false;
        }
        if (label == 2) {
            memcpy(descriptor->firmware, bytes, 32);
        }
    }
    return true;
}

/* The registry of semantic types: spec/04-descriptor.md, section 3.1. */

struct wanted {
    uint32_t what;
    nona_kind kind;
    const char *values; /* a letter for each: t is a truth value, c a choice, x a text */
    uint32_t unit;      /* and i an integer in this unit */
    const char *results;
    uint32_t about; /* the semantic type of what an action has to be about, or 0 */
};

static bool are(const char *letters, uint32_t unit, const nona_data *data, uint8_t count)
{
    if (strlen(letters) != count) {
        return false;
    }
    for (size_t i = 0; i < count; i++) {
        const char letter = " ticxb"[data[i].type];
        if (letter != letters[i] || data[i].unit != (letter == 'i' ? unit : 0)) {
            return false;
        }
    }
    return true;
}

/* What this capability is, or 0 if there is none with this number. */
static uint32_t what_is(const nona_descriptor *descriptor, uint8_t number)
{
    for (size_t i = 0; i < descriptor->count; i++) {
        if (descriptor->capabilities[i].number == number) {
            return descriptor->capabilities[i].what;
        }
    }
    return 0;
}

static bool is_as_registered(const nona_descriptor *descriptor, const nona_capability *capability)
{
    static const struct wanted registry[] = {
        {1, NONA_PROPERTY, "i", 1, "", 0},   {2, NONA_PROPERTY, "t", 0, "", 0},
        {3, NONA_ACTION, "", 0, "t", 2},     {4, NONA_EVENT, "c", 0, "", 0},
        {5, NONA_PROPERTY, "x", 0, "", 0},   {6, NONA_PROPERTY, "i", 3, "", 0},
        {7, NONA_PROPERTY, "iii", 4, "", 0}, {8, NONA_PROPERTY, "iii", 5, "", 0},
        {9, NONA_ACTION, "cii", 0, "", 0},   {10, NONA_EVENT, "cii", 0, "", 0},
        {11, NONA_PROPERTY, "i", 2, "", 0},  {12, NONA_PROPERTY, "t", 0, "", 0},
    };
    for (size_t i = 0; i < sizeof registry / sizeof *registry; i++) {
        const struct wanted *row = &registry[i];
        if (row->what == capability->what) {
            return row->kind == capability->kind &&
                   are(row->values, row->unit, capability->values, capability->value_count) &&
                   are(row->results, 0, capability->results, capability->result_count) &&
                   (row->about == 0 || what_is(descriptor, capability->about) == row->about);
        }
    }
    return true;
}

/* Whether the core takes this table, and makes the same bytes out of it. */
static bool is_written_like_that(const nona_descriptor *descriptor, nona_bytes encoded)
{
    /* Not one byte more than it needs, and with one byte less it says so. */
    uint8_t *space = checked(malloc(encoded.size));
    nona_bytes written;
    const nona_descriptor_status status =
        nona_descriptor_write(descriptor, (nona_buffer){space, encoded.size}, &written);
    const bool is_same = status == NONA_DESCRIPTOR_OK && written.size == encoded.size &&
                         memcmp(written.data, encoded.data, encoded.size) == 0;
    if (is_same && nona_descriptor_write(descriptor, (nona_buffer){space, encoded.size - 1},
                                         &written) != NONA_DESCRIPTOR_NO_SPACE) {
        fputs("it fits into less space than it needs\n", stderr);
        exit(1);
    }
    if (status != NONA_DESCRIPTOR_OK && written.size != 0) {
        fputs("something is given out\n", stderr);
        exit(1);
    }
    free(space);
    return is_same;
}

const char *read_table(nona_bytes encoded, struct table *table)
{
    nona_cbor_item item, key, value, facts = {0}, capabilities = {0};
    nona_cbor_items entries;
    int64_t label, version;
    *table = (struct table){0};
    table->descriptor.capabilities = table->capabilities;
    if (encoded.size > NONA_DESCRIPTOR_MAX_SIZE) {
        return "too-long";
    }
    if (nona_cbor_read_item(encoded.data, encoded.size, &item) != NONA_CBOR_OK ||
        !nona_cbor_get_map(item, &entries) || !nona_cbor_next(&entries, &key) ||
        !nona_cbor_get_int(key, &label) || label != 0 || !nona_cbor_next(&entries, &value) ||
        !nona_cbor_get_int(value, &version)) {
        return "malformed";
    }
    if (version != NONA_PROTOCOL_VERSION) {
        return "version";
    }
    if (!nona_cbor_next(&entries, &key) || !nona_cbor_get_int(key, &label) || label != 1 ||
        !nona_cbor_next(&entries, &facts) || !nona_cbor_next(&entries, &key) ||
        !nona_cbor_get_int(key, &label) || label != 2 || !nona_cbor_next(&entries, &capabilities) ||
        entries.size > 0 || !read_facts(facts, &table->descriptor) ||
        !read_capabilities(capabilities, table) ||
        !is_written_like_that(&table->descriptor, encoded)) {
        return "bad-content";
    }
    for (size_t i = 0; i < table->descriptor.count; i++) {
        if (!is_as_registered(&table->descriptor, &table->capabilities[i])) {
            return "registry";
        }
    }
    return NULL;
}
