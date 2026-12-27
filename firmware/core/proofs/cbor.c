/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The proof that src/cbor.c reads and writes nothing out of bounds, that nothing in
 * it overflows and that it always comes to an end. CBMC checks that by itself in
 * everything that runs here. What is claimed besides is in the calls of CLAIM.
 *
 * It holds for messages, values and buffers of any size. A larger function is
 * proved with the smaller ones replaced by what they promise, and each promise is
 * proved for the real function. prove.py says what is replaced in which step, and
 * what is true each time a loop begins.
 */

#include "claims.h"

/* The proof needs the functions that are not public, too. */
#include "../src/cbor.c"

/*
 * Compares any number of bytes, with any result. The real one can do no more, and
 * all that can go wrong is that the bytes are not there.
 */
int memcmp(const void *a, const void *b, size_t size)
{
    CLAIM(__CPROVER_r_ok(a, size) && __CPROVER_r_ok(b, size), "the compared bytes are there");
    return nondet_bool() ? 0 : nondet_bool() ? 1 : -1;
}

/* The head of an item */

static bool promised_head(struct head head, struct place place, size_t begin, size_t at,
                          size_t size)
{
    if (at <= begin || at > size) {
        return false;
    }
    const size_t rest = size - at;
    switch (head.major) {
    case MAJOR_UNSIGNED:
    case MAJOR_NEGATIVE:
        return head.number <= INT64_MAX;
    case MAJOR_BYTES:
        return head.number <= rest && !place.key;
    case MAJOR_TEXT:
        return head.number <= rest;
    case MAJOR_ARRAY:
        return head.number <= rest && !place.key && !place.deepest;
    case MAJOR_MAP:
        return head.number <= rest / 2 && !place.key && !place.deepest;
    default:
        return head.major == 7 && !place.key;
    }
}

void step_read_head(void)
{
    const nona_bytes data = any_bytes();
    const struct place place = {.key = nondet_bool(), .deepest = nondet_bool()};
    const size_t begin = nondet_size();
    ASSUME(begin <= data.size);
    size_t at = begin;
    struct head head;
    if (read_head(data.data, data.size, &at, place, &head) == NONA_CBOR_OK) {
        REACHED("a head");
        CLAIM(promised_head(head, place, begin, at, data.size), "it is as promised");
    }
}

nona_cbor_status model_read_head(const uint8_t *data, size_t size, size_t *at,
                                 struct place place, struct head *head)
{
    const size_t begin = *at;
    CLAIM(begin <= size && __CPROVER_r_ok(data, size), "read_head gets what it asks for");
    *at = nondet_size();
    *head = (struct head){.major = nondet_byte(), .number = nondet_uint64()};
    if (nondet_bool()) {
        return NONA_CBOR_NOT_ALLOWED;
    }
    ASSUME(promised_head(*head, place, begin, *at, size));
    return NONA_CBOR_OK;
}

/* The bytes of a text */

void step_is_utf8(void)
{
    const nona_bytes text = any_bytes();
    if (nona_cbor_is_text((const char *)text.data, text.size)) {
        REACHED("a text");
    }
}

bool model_is_utf8(const uint8_t *text, size_t size)
{
    CLAIM(__CPROVER_r_ok(text, size), "is_utf8 gets what it asks for");
    return nondet_bool();
}

/* An item without the items inside it */

/* The level may be any of those that are open. */
static bool is_sound(const struct walk *walk, size_t level, size_t size)
{
    return walk->at <= size && walk->depth <= NONA_CBOR_MAX_LEVELS &&
           (walk->depth == 0 || walk->levels[walk->depth - 1].left > 0) &&
           (level >= walk->depth || (walk->levels[level].key <= walk->levels[level].key_end &&
                                     walk->levels[level].key_end <= size));
}

/* Begins anywhere, with any arrays and maps open, and not only at the first item. */
void step_check_next(void)
{
    const nona_bytes data = any_bytes();
    struct walk walk;
    for (size_t level = 0; level < NONA_CBOR_MAX_LEVELS; level++) {
        ASSUME(is_sound(&walk, level, data.size));
    }
    const size_t begin = walk.at;
    if (check_next(data.data, data.size, &walk) == NONA_CBOR_OK) {
        REACHED("an item");
        CLAIM(walk.at > begin, "the check goes forward");
        CLAIM(is_sound(&walk, nondet_size(), data.size), "it can go on from here");
    }
}

nona_cbor_status model_check_next(const uint8_t *data, size_t size, struct walk *walk)
{
    const size_t begin = walk->at;
    CLAIM(is_sound(walk, nondet_size(), size) && __CPROVER_r_ok(data, size),
          "check_next gets what it asks for");
    const struct walk after;
    *walk = after;
    if (nondet_bool()) {
        return NONA_CBOR_NOT_ALLOWED;
    }
    for (size_t level = 0; level < NONA_CBOR_MAX_LEVELS; level++) {
        ASSUME(is_sound(walk, level, size));
    }
    ASSUME(walk->at > begin);
    return NONA_CBOR_OK;
}

/* An item with everything inside it */

void step_check_one(void)
{
    const nona_bytes data = any_bytes();
    size_t end = nondet_size();
    if (check_one(data.data, data.size, &end) == NONA_CBOR_OK) {
        REACHED("an item");
        CLAIM(end > 0 && end <= data.size, "it ends inside the message");
    }
}

nona_cbor_status model_check_one(const uint8_t *data, size_t size, size_t *end)
{
    CLAIM(__CPROVER_r_ok(data, size), "check_one gets what it asks for");
    if (nondet_bool()) {
        return NONA_CBOR_NOT_ALLOWED;
    }
    *end = nondet_size();
    ASSUME(*end > 0 && *end <= size);
    return NONA_CBOR_OK;
}

/* Reading */

void step_read_item(void)
{
    const nona_bytes message = any_bytes();
    nona_cbor_item item;
    if (nona_cbor_read_item(message.data, message.size, &item) == NONA_CBOR_OK) {
        REACHED("an item");
        CLAIM(item.data == message.data && item.size == message.size && item.size > 0,
              "it is the whole message");
    } else {
        CLAIM(item.data == NULL && item.size == 0, "what is refused is empty");
    }
}

void step_read_sequence(void)
{
    const nona_bytes message = any_bytes();
    nona_cbor_items items;
    if (nona_cbor_read_sequence(message.data, message.size, &items) == NONA_CBOR_OK) {
        REACHED("a sequence");
        CLAIM(items.data == message.data && items.size == message.size, "it is the whole message");
    } else {
        CLAIM(items.data == NULL && items.size == 0, "what is refused is empty");
    }
}

/* What follows holds even for items that have not been checked. */

void step_next(void)
{
    const nona_bytes left = any_bytes();
    nona_cbor_items items = {left.data, left.size};
    nona_cbor_item item;
    if (nona_cbor_next(&items, &item)) {
        REACHED("an item");
        CLAIM(item.data == left.data && item.size > 0 && item.size <= left.size,
              "the item is at the front");
        CLAIM(items.data == left.data + item.size && items.size == left.size - item.size,
              "the others are behind it");
    } else {
        CLAIM(items.data == left.data && items.size == left.size, "nothing is taken");
    }
}

static nona_bytes whole;

static nona_cbor_item any_item(void)
{
    whole = any_bytes();
    return (nona_cbor_item){whole.data, whole.size};
}

static bool is_inside(const uint8_t *data, size_t size)
{
    return __CPROVER_same_object(data, whole.data) && data > whole.data && size < whole.size &&
           (size_t)(data - whole.data) <= whole.size - size;
}

void step_get(void)
{
    const nona_cbor_item item = any_item();
    int64_t number;
    bool flag;
    if (nona_cbor_get_int(item, &number)) {
        REACHED("a number");
    }
    if (nona_cbor_get_bool(item, &flag)) {
        REACHED("yes or no");
    }
    if (nona_cbor_is_null(item)) {
        REACHED("nothing");
    }
}

void step_get_content(void)
{
    const nona_cbor_item item = any_item();
    const uint8_t *bytes;
    const char *text;
    size_t size;
    nona_cbor_items content;
    if (nona_cbor_get_bytes(item, &bytes, &size)) {
        REACHED("bytes");
        CLAIM(is_inside(bytes, size), "the bytes are inside the item");
    }
    if (nona_cbor_get_text(item, &text, &size)) {
        REACHED("a text");
        CLAIM(is_inside((const uint8_t *)text, size), "the text is inside the item");
    }
    if (nona_cbor_get_array(item, &content)) {
        REACHED("an array");
        CLAIM(is_inside(content.data, content.size), "the array is inside the item");
    }
    if (nona_cbor_get_map(item, &content)) {
        REACHED("a map");
        CLAIM(is_inside(content.data, content.size), "the map is inside the item");
    }
}

/* Writing: one call after any others */

static nona_cbor_writer any_writer(void)
{
    const nona_buffer buffer = any_buffer();
    return (nona_cbor_writer){buffer.data, buffer.size, nondet_size()};
}

/* How many bytes stand in front of an item, or are all of it if it is a number. */
static size_t head_size(uint64_t number)
{
    return number < 24 ? 1 : number < 256 ? 2 : number < 65536 ? 3 : number <= UINT32_MAX ? 5 : 9;
}

void step_put(void)
{
    nona_cbor_writer writer = any_writer();
    const nona_cbor_writer before = writer;
    const nona_bytes content = any_bytes();
    const int64_t value = nondet_int64();
    const size_t items = nondet_size();
    size_t whole = 0;
    switch (nondet_byte()) {
    case 0:
        nona_cbor_put_int(&writer, value);
        whole = head_size(value < 0 ? (uint64_t)(-1 - value) : (uint64_t)value);
        break;
    case 1:
        nona_cbor_put_bytes(&writer, content.data, content.size);
        whole = head_size(content.size) + content.size;
        break;
    case 2:
        nona_cbor_put_text(&writer, (const char *)content.data, content.size);
        whole = head_size(content.size) + content.size;
        break;
    case 3:
        nona_cbor_put_array(&writer, items);
        whole = head_size(items);
        break;
    case 4:
        nona_cbor_put_map(&writer, nondet_size());
        break;
    case 5:
        nona_cbor_put_bool(&writer, nondet_bool());
        break;
    case 6:
        ASSUME(content.size > 0); /* no item is shorter */
        nona_cbor_put_item(&writer, (nona_cbor_item){content.data, content.size});
        break;
    default:
        nona_cbor_put_null(&writer);
        break;
    }
    if (writer.size > before.size && writer.size <= writer.capacity) {
        REACHED("it has fitted");
    }
    CLAIM(writer.size > before.size || writer.size == SIZE_MAX,
          "what has not fitted never fits later");
    CLAIM(writer.data == before.data && writer.capacity == before.capacity,
          "it stays in the same buffer");
    CLAIM(whole == 0 || writer.size == SIZE_MAX || writer.size - before.size == whole,
          "an item takes its content and the shortest head, and no more");
    if (whole > 0 && writer.size < SIZE_MAX) {
        REACHED("an item with a head");
    }
}

void step_finish(void)
{
    const nona_cbor_writer writer = any_writer();
    nona_cbor_item item;
    const nona_cbor_status status = nona_cbor_finish(&writer, &item);
    if (status == NONA_CBOR_OK) {
        REACHED("an item is complete");
        CLAIM(item.data == writer.data && item.size == writer.size, "it is what was written");
    } else {
        CLAIM(item.data == NULL && item.size == 0, "what is refused is empty");
    }
    CLAIM((status == NONA_CBOR_NO_SPACE) == (writer.size > writer.capacity),
          "too little space is a reason of its own");
}

void step_finish_sequence(void)
{
    const nona_cbor_writer writer = any_writer();
    nona_cbor_items items;
    const nona_cbor_status status = nona_cbor_finish_sequence(&writer, &items);
    if (status == NONA_CBOR_OK) {
        REACHED("a sequence is complete");
        CLAIM(items.data == writer.data && items.size == writer.size, "it is what was written");
    } else {
        CLAIM(items.data == NULL && items.size == 0, "what is refused is empty");
    }
    CLAIM((status == NONA_CBOR_NO_SPACE) == (writer.size > writer.capacity),
          "too little space is a reason of its own");
}

/* Both together: what is written is accepted, and gives the same value again */

void step_there_and_back(void)
{
    const nona_buffer buffer = any_buffer();
    nona_cbor_writer writer = {buffer.data, buffer.size, 0};
    const uint8_t kind = nondet_byte();
    const int64_t number = nondet_int64();
    const bool flag = nondet_bool();
    const nona_bytes bytes = any_bytes();
    switch (kind) {
    case 0:
        nona_cbor_put_int(&writer, number);
        break;
    case 1:
        nona_cbor_put_bool(&writer, flag);
        break;
    case 2:
        nona_cbor_put_null(&writer);
        break;
    default:
        nona_cbor_put_bytes(&writer, bytes.data, bytes.size);
        break;
    }
    nona_cbor_item item;
    const nona_cbor_status status = nona_cbor_finish(&writer, &item);
    if (writer.size > buffer.size) {
        return;
    }

    CLAIM(status == NONA_CBOR_OK, "it is accepted");
    int64_t same_number;
    bool same_flag;
    nona_bytes same_bytes;
    switch (kind) {
    case 0:
        REACHED("a number");
        CLAIM(nona_cbor_get_int(item, &same_number) && same_number == number, "the same number");
        break;
    case 1:
        REACHED("yes or no");
        CLAIM(nona_cbor_get_bool(item, &same_flag) && same_flag == flag, "the same answer");
        break;
    case 2:
        REACHED("nothing");
        CLAIM(nona_cbor_is_null(item), "nothing again");
        break;
    default:
        REACHED("bytes");
        CLAIM(nona_cbor_get_bytes(item, &same_bytes.data, &same_bytes.size) &&
                  same_bytes.size == bytes.size,
              "as many bytes");
        const size_t any = nondet_size();
        ASSUME(any < bytes.size);
        CLAIM(same_bytes.data[any] == bytes.data[any], "the same bytes");
        break;
    }
}
