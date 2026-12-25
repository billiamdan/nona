/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/* What a program sees of the library beyond the verdicts. */

#include <stdio.h>
#include <string.h>

#include "nona/cbor.h"

static int failures = 0;

#define CHECK(condition)                                                                           \
    do {                                                                                           \
        if (!(condition)) {                                                                        \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition);                        \
            failures++;                                                                            \
        }                                                                                          \
    } while (0)

static void a_message_can_be_taken_apart(void)
{
    /* [1, [10], h'00', h'14', h''], a structure of OSCORE (RFC 8613, C.5). */
    static const uint8_t message[] = {0x85, 0x01, 0x81, 0x0a, 0x41, 0x00, 0x41, 0x14, 0x40};
    nona_cbor_item item;
    nona_cbor_items fields;
    nona_cbor_items inner;
    int64_t number = 0;
    const uint8_t *bytes = NULL;
    size_t size = 99;

    CHECK(nona_cbor_read_item(message, sizeof message, &item) == NONA_CBOR_OK);
    CHECK(item.data == message && item.size == sizeof message);
    CHECK(nona_cbor_get_array(item, &fields));

    CHECK(nona_cbor_next(&fields, &item) && nona_cbor_get_int(item, &number) && number == 1);
    CHECK(nona_cbor_next(&fields, &item) && item.data == message + 2 && item.size == 2);
    CHECK(nona_cbor_get_array(item, &inner));
    CHECK(nona_cbor_next(&inner, &item) && nona_cbor_get_int(item, &number) && number == 10);
    CHECK(inner.size == 0 && !nona_cbor_next(&inner, &item));
    CHECK(nona_cbor_next(&fields, &item) && nona_cbor_get_bytes(item, &bytes, &size));
    CHECK(size == 1 && bytes == message + 5);
    CHECK(nona_cbor_next(&fields, &item) && nona_cbor_get_bytes(item, &bytes, &size));
    CHECK(size == 1 && bytes[0] == 0x14);
    CHECK(fields.size > 0);
    CHECK(nona_cbor_next(&fields, &item) && nona_cbor_get_bytes(item, &bytes, &size) && size == 0);
    CHECK(fields.size == 0 && !nona_cbor_next(&fields, &item));
}

static void a_wrong_type_changes_nothing(void)
{
    /* One item of each type. */
    static const uint8_t message[] = {0x05, 0x24, 0x41, 0x01, 0x61, 'a', 0x80, 0xa0, 0xf5, 0xf6};
    nona_cbor_items items;
    nona_cbor_item item;
    int types_found = 0;

    CHECK(nona_cbor_read_sequence(message, sizeof message, &items) == NONA_CBOR_OK);
    while (nona_cbor_next(&items, &item)) {
        int64_t number = 77;
        const uint8_t *bytes = NULL;
        const char *text = NULL;
        size_t bytes_size = 77;
        size_t text_size = 77;
        nona_cbor_items array = {NULL, 77};
        nona_cbor_items map = {NULL, 77};
        bool truth = false;

        const int types = (nona_cbor_get_int(item, &number) ? 1 : 0) +
                          (nona_cbor_get_bytes(item, &bytes, &bytes_size) ? 1 : 0) +
                          (nona_cbor_get_text(item, &text, &text_size) ? 1 : 0) +
                          (nona_cbor_get_array(item, &array) ? 1 : 0) +
                          (nona_cbor_get_map(item, &map) ? 1 : 0) +
                          (nona_cbor_get_bool(item, &truth) ? 1 : 0) +
                          (nona_cbor_is_null(item) ? 1 : 0);
        const int changes = (number != 77) + (bytes != NULL) + (bytes_size != 77) +
                            (text != NULL) + (text_size != 77) + (array.size != 77) +
                            (map.size != 77) + (truth ? 1 : 0);
        CHECK(types == 1);
        CHECK(changes == (nona_cbor_is_null(item) ? 0 : bytes != NULL || text != NULL ? 2 : 1));
        types_found++;
    }
    CHECK(types_found == 8);
}

static void a_refused_message_leaves_nothing_to_use(void)
{
    static const uint8_t message[] = {0x01, 0x18, 0x17};
    nona_cbor_item item = {message, 1};
    nona_cbor_items items = {message, 1};
    int64_t number;
    bool truth;

    CHECK(nona_cbor_read_item(message, sizeof message, &item) == NONA_CBOR_TRAILING);
    CHECK(item.data == NULL && item.size == 0);
    CHECK(!nona_cbor_get_int(item, &number) && !nona_cbor_get_bool(item, &truth) &&
          !nona_cbor_is_null(item));
    CHECK(nona_cbor_read_sequence(message, sizeof message, &items) == NONA_CBOR_NOT_SHORTEST);
    CHECK(items.data == NULL && items.size == 0 && !nona_cbor_next(&items, &item));

    /* No message at all. */
    CHECK(nona_cbor_read_item(NULL, 0, &item) == NONA_CBOR_TRUNCATED);
    CHECK(nona_cbor_read_sequence(NULL, 0, &items) == NONA_CBOR_OK);
    CHECK(!nona_cbor_next(&items, &item));
}

static void a_writer_says_how_much_space_it_needs(void)
{
    uint8_t buffer[16];
    for (size_t capacity = 0; capacity <= sizeof buffer; capacity++) {
        nona_cbor_writer writer;
        nona_cbor_item item;
        memset(buffer, 0xee, sizeof buffer);
        nona_cbor_begin(&writer, capacity > 0 ? buffer : NULL, capacity);
        nona_cbor_put_array(&writer, 3);
        nona_cbor_put_text(&writer, "Encrypt0", 8);
        nona_cbor_put_bytes(&writer, NULL, 0);
        nona_cbor_put_int(&writer, -65537);
        CHECK(nona_cbor_finish(&writer, &item) ==
              (capacity == 16 ? NONA_CBOR_OK : NONA_CBOR_NO_SPACE));
        CHECK(writer.size == 16);
        CHECK(item.size == (capacity == 16 ? 16 : 0));
        for (size_t i = capacity; i < sizeof buffer; i++) {
            CHECK(buffer[i] == 0xee);
        }
    }
}

static void a_small_item_does_not_slip_in_after_one_that_did_not_fit(void)
{
    static const uint8_t expected[] = {0x01, 0x68, 0x00, 0x00};
    uint8_t buffer[4] = {0};
    nona_cbor_writer writer;
    nona_cbor_items items;
    nona_cbor_begin(&writer, buffer, sizeof buffer);
    nona_cbor_put_int(&writer, 1);
    nona_cbor_put_text(&writer, "too long", 8);
    nona_cbor_put_int(&writer, 2);
    CHECK(nona_cbor_finish_sequence(&writer, &items) == NONA_CBOR_NO_SPACE);
    CHECK(writer.size == 11 && items.size == 0);
    CHECK(memcmp(buffer, expected, sizeof buffer) == 0);
}

/* The count of bytes does not wrap round when the sizes make no sense. */
static void sizes_do_not_wrap_round(void)
{
    uint8_t buffer[32]; /* more than a head needs, so that a wrapped sum would seem to fit */
    nona_cbor_writer writer;
    nona_cbor_item item;
    nona_cbor_begin(&writer, buffer, sizeof buffer);
    nona_cbor_put_bytes(&writer, buffer, SIZE_MAX);
    nona_cbor_put_bytes(&writer, buffer, SIZE_MAX);
    CHECK(writer.size == SIZE_MAX);
    CHECK(nona_cbor_finish(&writer, &item) == NONA_CBOR_NO_SPACE);
}

static void a_writer_refuses_what_a_reader_would(void)
{
    uint8_t buffer[32];
    nona_cbor_writer writer;
    nona_cbor_item item;

    nona_cbor_begin(&writer, buffer, sizeof buffer);
    CHECK(nona_cbor_finish(&writer, &item) == NONA_CBOR_TRUNCATED);

    nona_cbor_begin(&writer, buffer, sizeof buffer);
    nona_cbor_put_array(&writer, 2);
    nona_cbor_put_null(&writer);
    CHECK(nona_cbor_finish(&writer, &item) == NONA_CBOR_TRUNCATED);

    nona_cbor_begin(&writer, buffer, sizeof buffer);
    nona_cbor_put_map(&writer, 2);
    nona_cbor_put_int(&writer, 2);
    nona_cbor_put_null(&writer);
    nona_cbor_put_int(&writer, 1);
    nona_cbor_put_null(&writer);
    CHECK(nona_cbor_finish(&writer, &item) == NONA_CBOR_KEY_ORDER);

    nona_cbor_begin(&writer, buffer, sizeof buffer);
    nona_cbor_put_text(&writer, "\xff", 1);
    CHECK(nona_cbor_finish(&writer, &item) == NONA_CBOR_TEXT);

    nona_cbor_begin(&writer, buffer, sizeof buffer);
    for (int i = 0; i <= NONA_CBOR_MAX_LEVELS; i++) {
        nona_cbor_put_array(&writer, 1);
    }
    nona_cbor_put_bool(&writer, true);
    CHECK(nona_cbor_finish(&writer, &item) == NONA_CBOR_TOO_DEEP);
}

static void the_ends_of_the_range_survive(void)
{
    static const int64_t numbers[] = {INT64_MIN, INT64_MIN + 1, -1, 0, INT64_MAX - 1, INT64_MAX};
    for (size_t i = 0; i < sizeof numbers / sizeof numbers[0]; i++) {
        uint8_t buffer[9];
        nona_cbor_writer writer;
        nona_cbor_item item;
        int64_t number = 77;
        nona_cbor_begin(&writer, buffer, sizeof buffer);
        nona_cbor_put_int(&writer, numbers[i]);
        CHECK(nona_cbor_finish(&writer, &item) == NONA_CBOR_OK);
        CHECK(nona_cbor_get_int(item, &number) && number == numbers[i]);
    }
}

static void an_item_can_go_into_another_message_as_it_is(void)
{
    /* {1: [2, h'07']}, and behind it an integer. */
    static const uint8_t message[] = {0xa1, 0x01, 0x82, 0x02, 0x41, 0x07, 0x18, 0x2a};
    static const uint8_t expected[] = {0x82, 0xa1, 0x01, 0x82, 0x02, 0x41, 0x07, 0xf6};
    uint8_t buffer[9];
    nona_cbor_items items;
    nona_cbor_item map, result;
    nona_cbor_writer writer;
    CHECK(nona_cbor_read_sequence(message, sizeof message, &items) == NONA_CBOR_OK);
    CHECK(nona_cbor_next(&items, &map) && items.size == 2);

    for (size_t space = 0; space <= sizeof buffer; space++) {
        nona_cbor_begin(&writer, buffer, space);
        nona_cbor_put_array(&writer, 2);
        nona_cbor_put_item(&writer, map);
        nona_cbor_put_null(&writer);
        const nona_cbor_status status = nona_cbor_finish(&writer, &result);
        CHECK(status == (space >= sizeof expected ? NONA_CBOR_OK : NONA_CBOR_NO_SPACE));
    }
    CHECK(result.size == sizeof expected && memcmp(result.data, expected, sizeof expected) == 0);
}

int main(void)
{
    a_message_can_be_taken_apart();
    a_wrong_type_changes_nothing();
    a_refused_message_leaves_nothing_to_use();
    a_writer_says_how_much_space_it_needs();
    a_small_item_does_not_slip_in_after_one_that_did_not_fit();
    sizes_do_not_wrap_round();
    an_item_can_go_into_another_message_as_it_is();
    a_writer_refuses_what_a_reader_would();
    the_ends_of_the_range_survive();
    return failures == 0 ? 0 : 1;
}
