/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/* The structure is in spec/04-descriptor.cddl. */

#include "nona/descriptor.h"

#include "nona/cbor.h"
#include "nona/nona.h"

/* The keys of the record, of the facts, and of a capability. */
enum { VERSION = 0, FACTS = 1, CAPABILITIES = 2 };
enum { BOARD = 1, FIRMWARE = 2, LINKS = 3, SLEEP = 4 };
enum {
    KIND = 1,
    WHAT = 2,
    ACCESS = 3,
    VALUES = 4,
    TIER = 5,
    REPORT = 6,
    ARGUMENTS = 7,
    RESULTS = 8,
    REPEATABLE = 9,
    ABOUT = 10
};

/* Whether the table keeps the rules of section 2 */

static bool is_number(const nona_data *data)
{
    return data->type == NONA_DATA_TRUTH || data->type == NONA_DATA_INTEGER ||
           data->type == NONA_DATA_CHOICE;
}

/* What does not belong to the type has to be 0. Otherwise somebody has mixed something up. */
static bool is_data(const nona_data *data)
{
    const bool is_plain = data->unit == 0 && data->decimals == 0 && data->lowest == 0 &&
                          data->highest == 0;
    switch (data->type) {
    case NONA_DATA_TRUTH: return is_plain && data->choices == 0 && data->longest == 0;
    case NONA_DATA_INTEGER:
        return data->decimals <= 9 && data->lowest <= data->highest && data->choices == 0 &&
               data->longest == 0;
    case NONA_DATA_CHOICE: return is_plain && data->choices != 0 && data->longest == 0;
    case NONA_DATA_TEXT:
    case NONA_DATA_BYTES: return is_plain && data->choices == 0 && data->longest != 0;
    default: return false;
    }
}

/* What there is in a list of data. */
struct list {
    bool is_right;
    bool has_integer;
    bool has_only_numbers;
};

static struct list look_at(const nona_data *data, uint8_t count)
{
    /* Somebody can have forgotten the list and not its count. */
    struct list list = {.is_right = count <= NONA_MOST_VALUES && (count == 0 || data != NULL),
                        .has_only_numbers = true};
    for (size_t i = 0; list.is_right && i < count; i++) {
        list.is_right = is_data(&data[i]);
        list.has_integer = list.has_integer || data[i].type == NONA_DATA_INTEGER;
        list.has_only_numbers = list.has_only_numbers && is_number(&data[i]);
    }
    return list;
}

/* Whether the three numbers of the report are there, if it can be followed, and right. */
static bool is_report(const nona_capability *capability, bool can_be_followed, bool has_step)
{
    if (!can_be_followed) {
        return capability->pause == 0 && capability->holds == 0 && capability->step == 0;
    }
    return capability->pause >= 100 && capability->pause <= 3600000 && capability->holds >= 10 &&
           capability->holds <= 3600 && capability->pause <= capability->holds * 1000 &&
           (has_step ? capability->step >= 1 : capability->step == 0);
}

static bool is_property(const nona_capability *capability, struct list values)
{
    const uint8_t access = capability->access;
    const bool can_be_followed = (access & NONA_CAN_FOLLOW) != 0;
    const bool can_be_written = (access & NONA_CAN_WRITE) != 0;
    return access >= 1 && access <= 7 && (!can_be_followed || (access & NONA_CAN_READ) != 0) &&
           (can_be_written ? capability->tier >= 1 && capability->tier <= 3
                           : capability->tier == 0) &&
           capability->value_count >= 1 && capability->result_count == 0 &&
           !capability->is_repeatable && capability->about == 0 &&
           (!can_be_followed || values.has_only_numbers) &&
           is_report(capability, can_be_followed, values.has_integer);
}

/* The number of the property that it is about is looked at elsewhere. */
static bool is_action(const nona_capability *capability)
{
    return capability->access == 0 && capability->tier >= 1 && capability->tier <= 3 &&
           is_report(capability, false, false);
}

static bool is_event(const nona_capability *capability, struct list values)
{
    return capability->access == 0 && capability->tier == 0 && capability->result_count == 0 &&
           !capability->is_repeatable && capability->about == 0 && values.has_only_numbers &&
           is_report(capability, true, false);
}

static bool is_capability(const nona_capability *capability)
{
    const struct list values = look_at(capability->values, capability->value_count);
    if (capability->what == 0 || !values.is_right ||
        !look_at(capability->results, capability->result_count).is_right) {
        return false;
    }
    switch (capability->kind) {
    case NONA_PROPERTY: return is_property(capability, values);
    case NONA_ACTION: return is_action(capability);
    case NONA_EVENT: return is_event(capability, values);
    default: return false;
    }
}

/* Whether there is a property with this number that can be read. */
static bool can_be_read(const nona_descriptor *descriptor, uint8_t number)
{
    bool is_there = false;
    for (size_t i = 0; i < descriptor->count; i++) {
        const nona_capability *one = &descriptor->capabilities[i];
        is_there = is_there || (one->number == number && one->kind == NONA_PROPERTY &&
                                (one->access & NONA_CAN_READ) != 0);
    }
    return is_there;
}

static bool is_table(const nona_descriptor *descriptor)
{
    if (descriptor->board == 0 || descriptor->links == 0) {
        return false;
    }
    uint8_t last = 0;
    for (size_t i = 0; i < descriptor->count; i++) {
        const nona_capability *one = &descriptor->capabilities[i];
        if (one->number <= last || !is_capability(one) ||
            (one->about != 0 && !can_be_read(descriptor, one->about))) {
            return false;
        }
        last = one->number;
    }
    return true;
}

/* Writing */

static void put_entry(nona_cbor_writer *writer, int64_t key, int64_t value)
{
    nona_cbor_put_int(writer, key);
    nona_cbor_put_int(writer, value);
}

static void put_data(nona_cbor_writer *writer, const nona_data *data)
{
    switch (data->type) {
    case NONA_DATA_INTEGER:
        nona_cbor_put_array(writer, 5);
        nona_cbor_put_int(writer, data->type);
        nona_cbor_put_int(writer, data->unit);
        nona_cbor_put_int(writer, data->decimals);
        nona_cbor_put_int(writer, data->lowest);
        nona_cbor_put_int(writer, data->highest);
        break;
    case NONA_DATA_CHOICE:
        nona_cbor_put_array(writer, 2);
        nona_cbor_put_int(writer, data->type);
        nona_cbor_put_int(writer, data->choices);
        break;
    case NONA_DATA_TEXT:
    case NONA_DATA_BYTES:
        nona_cbor_put_array(writer, 2);
        nona_cbor_put_int(writer, data->type);
        nona_cbor_put_int(writer, data->longest);
        break;
    default:
        nona_cbor_put_array(writer, 1);
        nona_cbor_put_int(writer, data->type);
        break;
    }
}

static void put_list(nona_cbor_writer *writer, int64_t key, const nona_data *data, uint8_t count)
{
    nona_cbor_put_int(writer, key);
    nona_cbor_put_array(writer, count);
    for (size_t i = 0; i < count; i++) {
        put_data(writer, &data[i]);
    }
}

static void put_report(nona_cbor_writer *writer, const nona_capability *capability)
{
    nona_cbor_put_int(writer, REPORT);
    nona_cbor_put_array(writer, capability->step != 0 ? 3 : 2);
    nona_cbor_put_int(writer, capability->pause);
    nona_cbor_put_int(writer, capability->holds);
    if (capability->step != 0) {
        nona_cbor_put_int(writer, capability->step);
    }
}

static void put_capability(nona_cbor_writer *writer, const nona_capability *capability)
{
    const bool has_tier = capability->tier != 0, has_report = capability->pause != 0;
    const bool is_action = capability->kind == NONA_ACTION, has_about = capability->about != 0;
    const bool is_property = capability->kind == NONA_PROPERTY;
    /* The kind and what it is; and then what there is of the others. */
    const size_t entries = 2 + (size_t)is_property + (is_action ? 3u : 1u) + (size_t)has_tier +
                           (size_t)has_report + (size_t)has_about;
    nona_cbor_put_int(writer, capability->number);
    nona_cbor_put_map(writer, entries);
    put_entry(writer, KIND, capability->kind);
    put_entry(writer, WHAT, capability->what);
    if (is_property) {
        put_entry(writer, ACCESS, capability->access);
    }
    if (!is_action) {
        put_list(writer, VALUES, capability->values, capability->value_count);
    }
    if (has_tier) {
        put_entry(writer, TIER, capability->tier);
    }
    if (has_report) {
        put_report(writer, capability);
    }
    if (is_action) {
        put_list(writer, ARGUMENTS, capability->values, capability->value_count);
        put_list(writer, RESULTS, capability->results, capability->result_count);
        nona_cbor_put_int(writer, REPEATABLE);
        nona_cbor_put_bool(writer, capability->is_repeatable);
    }
    if (has_about) {
        put_entry(writer, ABOUT, capability->about);
    }
}

nona_descriptor_status nona_descriptor_write(const nona_descriptor *descriptor, nona_buffer out,
                                             nona_bytes *encoded)
{
    *encoded = (nona_bytes){NULL, 0};
    if (!is_table(descriptor)) {
        return NONA_DESCRIPTOR_BAD_TABLE;
    }
    nona_cbor_writer writer;
    nona_cbor_begin(&writer, out.data, out.size);
    nona_cbor_put_map(&writer, 3);
    put_entry(&writer, VERSION, NONA_PROTOCOL_VERSION);
    nona_cbor_put_int(&writer, FACTS);
    nona_cbor_put_map(&writer, 4);
    put_entry(&writer, BOARD, descriptor->board);
    nona_cbor_put_int(&writer, FIRMWARE);
    nona_cbor_put_bytes(&writer, descriptor->firmware, sizeof descriptor->firmware);
    put_entry(&writer, LINKS, descriptor->links);
    put_entry(&writer, SLEEP, descriptor->sleep);
    nona_cbor_put_int(&writer, CAPABILITIES);
    nona_cbor_put_map(&writer, descriptor->count);
    for (size_t i = 0; i < descriptor->count; i++) {
        put_capability(&writer, &descriptor->capabilities[i]);
    }
    if (writer.size > NONA_DESCRIPTOR_MAX_SIZE) {
        return NONA_DESCRIPTOR_TOO_LONG;
    }
    nona_cbor_item item;
    if (nona_cbor_finish(&writer, &item) != NONA_CBOR_OK) {
        return NONA_DESCRIPTOR_NO_SPACE;
    }
    *encoded = (nona_bytes){item.data, item.size};
    return NONA_DESCRIPTOR_OK;
}
