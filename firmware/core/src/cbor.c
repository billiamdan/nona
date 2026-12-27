/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The numbers in the comments are the rows of the table in
 * spec/00-conventions.md, section 1.3, and the code follows their order.
 *
 * The reader is one loop with a small stack of its own. The Rust reader in
 * crates/nona-cbor/src/read.rs calls itself instead: the two are meant to
 * differ (ADR-0029).
 */

#include "nona/cbor.h"

#include <string.h>

/* The type of an item: the high three bits of its first byte. */
enum {
    MAJOR_UNSIGNED = 0,
    MAJOR_NEGATIVE = 1,
    MAJOR_BYTES = 2,
    MAJOR_TEXT = 3,
    MAJOR_ARRAY = 4,
    MAJOR_MAP = 5
};

/* The only first bytes of type 7 that the strict form has. */
enum {
    BYTE_FALSE = 0xf4,
    BYTE_TRUE = 0xf5,
    BYTE_NULL = 0xf6
};

/* The head of an item: its type and the number that goes with it. */
struct head {
    uint8_t major;
    uint64_t number;
};

/* An array or a map that has been opened and is not complete. */
struct level {
    size_t left;    /* items still to come; an entry of a map counts as two */
    size_t key;     /* where the last key of the map begins ... */
    size_t key_end; /* ... and where it ends, or 0 before the first key */
    bool map;
};

/* How far a check has come, and the arrays and maps that are open there. */
struct walk {
    size_t at;
    size_t depth; /* how many are open; the last one is the innermost */
    struct level levels[NONA_CBOR_MAX_LEVELS];
};

/* What the place of an item demands of it. */
struct place {
    bool key;     /* it is a map key */
    bool deepest; /* no further array or map may be opened */
};

/*
 * Reads the head of the item at *at and moves *at behind it. Checks
 * everything that can be told from the head alone.
 */
static nona_cbor_status read_head(const uint8_t *data, size_t size, size_t *at,
                                  struct place place, struct head *head)
{
    /* 1 */
    if (*at >= size) {
        return NONA_CBOR_TRUNCATED;
    }
    const uint8_t first = data[*at];
    const uint8_t major = (uint8_t)(first >> 5);
    const uint8_t low = (uint8_t)(first & 0x1f);
    *at += 1;

    /* 2 */
    const bool simple = first == BYTE_FALSE || first == BYTE_TRUE || first == BYTE_NULL;
    if (!simple && (major > MAJOR_MAP || low > 27)) {
        return NONA_CBOR_NOT_ALLOWED;
    }
    /* 3 */
    if (place.key && major != MAJOR_UNSIGNED && major != MAJOR_NEGATIVE && major != MAJOR_TEXT) {
        return NONA_CBOR_KEY_TYPE;
    }
    /* 4 */
    if (place.deepest && (major == MAJOR_ARRAY || major == MAJOR_MAP)) {
        return NONA_CBOR_TOO_DEEP;
    }

    /* The low bits hold the number, or say how many bytes after them do. */
    uint64_t number = low;
    if (low >= 24) {
        static const uint64_t least[] = {24, 0x100, 0x10000, 0x100000000};
        const size_t width = (size_t)1 << (low - 24);
        /* 5 */
        if (size - *at < width) {
            return NONA_CBOR_TRUNCATED;
        }
        number = 0;
        for (size_t i = 0; i < width; i++) {
            number = number << 8 | data[*at + i];
        }
        *at += width;
        /* 6 */
        if (number < least[low - 24]) {
            return NONA_CBOR_NOT_SHORTEST;
        }
    }

    const size_t rest = size - *at;
    switch (major) {
    case MAJOR_UNSIGNED:
    case MAJOR_NEGATIVE:
        /* 7: the limit is the same on both sides of zero, because -1 is written as 0. */
        if (number > INT64_MAX) {
            return NONA_CBOR_RANGE;
        }
        break;
    case MAJOR_BYTES:
    case MAJOR_TEXT:
    case MAJOR_ARRAY:
        /* 8 */
        if (number > rest) {
            return NONA_CBOR_TRUNCATED;
        }
        break;
    case MAJOR_MAP:
        /* 8 */
        if (number > rest / 2) {
            return NONA_CBOR_TRUNCATED;
        }
        break;
    default:
        break;
    }

    head->major = major;
    head->number = number;
    return NONA_CBOR_OK;
}

/* Whether the text is valid UTF-8, by the table in RFC 3629, section 4. */
static bool is_utf8(const uint8_t *text, size_t size)
{
    size_t at = 0;
    while (at < size) {
        const uint8_t first = text[at++];
        /* How many bytes follow, and the range of the first of them. */
        size_t more;
        uint8_t low = 0x80;
        uint8_t high = 0xbf;
        if (first <= 0x7f) {
            more = 0;
        } else if (first >= 0xc2 && first <= 0xdf) {
            more = 1;
        } else if (first >= 0xe0 && first <= 0xef) {
            more = 2;
            if (first == 0xe0) {
                low = 0xa0; /* below this, two bytes would do */
            } else if (first == 0xed) {
                high = 0x9f; /* above this are the surrogates */
            }
        } else if (first >= 0xf0 && first <= 0xf4) {
            more = 3;
            if (first == 0xf0) {
                low = 0x90; /* below this, three bytes would do */
            } else if (first == 0xf4) {
                high = 0x8f; /* above this, Unicode ends */
            }
        } else {
            return false;
        }
        for (; more > 0; more--) {
            if (at >= size || text[at] < low || text[at] > high) {
                return false;
            }
            at++;
            low = 0x80;
            high = 0xbf;
        }
    }
    return true;
}

bool nona_cbor_is_text(const char *text, size_t size)
{
    return is_utf8((const uint8_t *)text, size);
}

/* Whether the bytes of key b come after those of key a. */
static bool is_after(const uint8_t *a, size_t a_size, const uint8_t *b, size_t b_size)
{
    /*
     * No key is the beginning of another one, so two different keys differ
     * within the shorter of them.
     */
    return memcmp(a, b, a_size < b_size ? a_size : b_size) < 0;
}

/*
 * Checks the item that comes next, but not the items inside it: they come after
 * it. When an item ends here, every array and map that it completes is closed.
 */
static nona_cbor_status check_next(const uint8_t *data, size_t size, struct walk *walk)
{
    const size_t begin = walk->at;
    struct place place = {.key = false, .deepest = walk->depth == NONA_CBOR_MAX_LEVELS};
    if (walk->depth > 0) {
        struct level *level = &walk->levels[walk->depth - 1];
        place.key = level->map && level->left % 2 == 0;
        level->left--;
    }
    struct head head;
    const nona_cbor_status status = read_head(data, size, &walk->at, place, &head);
    if (status != NONA_CBOR_OK) {
        return status;
    }

    if (head.major == MAJOR_BYTES || head.major == MAJOR_TEXT) {
        const size_t length = (size_t)head.number;
        /* 9 */
        if (head.major == MAJOR_TEXT && !is_utf8(data + walk->at, length)) {
            return NONA_CBOR_TEXT;
        }
        walk->at += length;
    } else if ((head.major == MAJOR_ARRAY || head.major == MAJOR_MAP) && head.number > 0) {
        const bool map = head.major == MAJOR_MAP;
        const size_t count = (size_t)head.number;
        walk->levels[walk->depth] = (struct level){.left = map ? 2 * count : count, .map = map};
        walk->depth++;
        return NONA_CBOR_OK; /* the first item inside comes next */
    }

    if (place.key) {
        struct level *level = &walk->levels[walk->depth - 1];
        /* 10 */
        if (level->key_end > 0 && !is_after(data + level->key, level->key_end - level->key,
                                            data + begin, walk->at - begin)) {
            return NONA_CBOR_KEY_ORDER;
        }
        level->key = begin;
        level->key_end = walk->at;
    }
    while (walk->depth > 0 && walk->levels[walk->depth - 1].left == 0) {
        walk->depth--;
    }
    return NONA_CBOR_OK;
}

/*
 * Checks one item, which begins at data, together with everything inside it.
 * Returns where it ends in *end.
 */
static nona_cbor_status check_one(const uint8_t *data, size_t size, size_t *end)
{
    struct walk walk;
    walk.at = 0;
    walk.depth = 0;
    do {
        const nona_cbor_status status = check_next(data, size, &walk);
        if (status != NONA_CBOR_OK) {
            return status;
        }
    } while (walk.depth > 0);
    *end = walk.at;
    return NONA_CBOR_OK;
}

nona_cbor_status nona_cbor_read_item(const uint8_t *message, size_t size, nona_cbor_item *item)
{
    size_t end = 0;
    nona_cbor_status status = check_one(message, size, &end);
    if (status == NONA_CBOR_OK && end < size) {
        status = NONA_CBOR_TRAILING;
    }
    /* After a refusal the item is empty, so that no part of the message can be used. */
    *item = status == NONA_CBOR_OK ? (nona_cbor_item){message, size} : (nona_cbor_item){NULL, 0};
    return status;
}

nona_cbor_status nona_cbor_read_sequence(const uint8_t *message, size_t size,
                                         nona_cbor_items *items)
{
    *items = (nona_cbor_items){NULL, 0};
    for (size_t at = 0; at < size;) {
        size_t end = 0;
        const nona_cbor_status status = check_one(message + at, size - at, &end);
        if (status != NONA_CBOR_OK) {
            return status;
        }
        at += end;
    }
    *items = (nona_cbor_items){message, size};
    return NONA_CBOR_OK;
}

bool nona_cbor_next(nona_cbor_items *items, nona_cbor_item *item)
{
    /* Everything here has passed the check, so this fails only at the end. */
    size_t end = 0;
    if (check_one(items->data, items->size, &end) != NONA_CBOR_OK) {
        return false;
    }
    *item = (nona_cbor_item){items->data, end};
    items->data += end;
    items->size -= end;
    return true;
}

/*
 * Reads the head of an item of the given type. Returns false when the item is
 * of another type. *begin is where the content starts.
 */
static bool open_item(nona_cbor_item item, uint8_t major, struct head *head, size_t *begin)
{
    const struct place anywhere = {.key = false, .deepest = false};
    *begin = 0;
    return read_head(item.data, item.size, begin, anywhere, head) == NONA_CBOR_OK &&
           head->major == major;
}

bool nona_cbor_get_int(nona_cbor_item item, int64_t *value)
{
    struct head head;
    size_t begin;
    if (open_item(item, MAJOR_UNSIGNED, &head, &begin)) {
        *value = (int64_t)head.number;
        return true;
    }
    if (open_item(item, MAJOR_NEGATIVE, &head, &begin)) {
        *value = -1 - (int64_t)head.number;
        return true;
    }
    return false;
}

bool nona_cbor_get_bytes(nona_cbor_item item, const uint8_t **content, size_t *size)
{
    struct head head;
    size_t begin;
    if (!open_item(item, MAJOR_BYTES, &head, &begin)) {
        return false;
    }
    *content = item.data + begin;
    *size = (size_t)head.number;
    return true;
}

bool nona_cbor_get_text(nona_cbor_item item, const char **content, size_t *size)
{
    struct head head;
    size_t begin;
    if (!open_item(item, MAJOR_TEXT, &head, &begin)) {
        return false;
    }
    *content = (const char *)(item.data + begin);
    *size = (size_t)head.number;
    return true;
}

/* The content of an array or a map is everything after its head. */
static bool get_content(nona_cbor_item item, uint8_t major, nona_cbor_items *content)
{
    struct head head;
    size_t begin;
    if (!open_item(item, major, &head, &begin)) {
        return false;
    }
    *content = (nona_cbor_items){item.data + begin, item.size - begin};
    return true;
}

bool nona_cbor_get_array(nona_cbor_item item, nona_cbor_items *content)
{
    return get_content(item, MAJOR_ARRAY, content);
}

bool nona_cbor_get_map(nona_cbor_item item, nona_cbor_items *content)
{
    return get_content(item, MAJOR_MAP, content);
}

bool nona_cbor_get_bool(nona_cbor_item item, bool *value)
{
    if (item.size != 1 || (item.data[0] != BYTE_FALSE && item.data[0] != BYTE_TRUE)) {
        return false;
    }
    *value = item.data[0] == BYTE_TRUE;
    return true;
}

bool nona_cbor_is_null(nona_cbor_item item)
{
    return item.size == 1 && item.data[0] == BYTE_NULL;
}

void nona_cbor_begin(nona_cbor_writer *writer, uint8_t *buffer, size_t capacity)
{
    *writer = (nona_cbor_writer){.data = buffer, .capacity = capacity, .size = 0};
}

static void put(nona_cbor_writer *writer, const uint8_t *bytes, size_t size)
{
    /*
     * Once something did not fit, size is past the capacity and stays there,
     * so that a smaller item cannot slip in behind the gap.
     */
    if (size > 0 && writer->size <= writer->capacity && size <= writer->capacity - writer->size) {
        memcpy(writer->data + writer->size, bytes, size);
    }
    writer->size = size <= SIZE_MAX - writer->size ? writer->size + size : SIZE_MAX;
}

/* Appends the head of an item, with its number in the shortest form. */
static void put_head(nona_cbor_writer *writer, uint8_t major, uint64_t number)
{
    uint8_t bytes[9];
    size_t width; /* how many bytes hold the number */
    uint8_t low;
    if (number < 24) {
        width = 0;
        low = (uint8_t)number;
    } else if (number <= UINT8_MAX) {
        width = 1;
        low = 24;
    } else if (number <= UINT16_MAX) {
        width = 2;
        low = 25;
    } else if (number <= UINT32_MAX) {
        width = 4;
        low = 26;
    } else {
        width = 8;
        low = 27;
    }
    bytes[0] = (uint8_t)(major << 5 | low);
    for (size_t i = width; i > 0; i--) {
        bytes[i] = (uint8_t)(number & 0xff);
        number >>= 8;
    }
    put(writer, bytes, 1 + width);
}

void nona_cbor_put_int(nona_cbor_writer *writer, int64_t value)
{
    if (value < 0) {
        put_head(writer, MAJOR_NEGATIVE, (uint64_t)(-1 - value));
    } else {
        put_head(writer, MAJOR_UNSIGNED, (uint64_t)value);
    }
}

void nona_cbor_put_bytes(nona_cbor_writer *writer, const uint8_t *content, size_t size)
{
    put_head(writer, MAJOR_BYTES, size);
    put(writer, content, size);
}

void nona_cbor_put_text(nona_cbor_writer *writer, const char *content, size_t size)
{
    put_head(writer, MAJOR_TEXT, size);
    put(writer, (const uint8_t *)content, size);
}

void nona_cbor_put_array(nona_cbor_writer *writer, size_t items)
{
    put_head(writer, MAJOR_ARRAY, items);
}

void nona_cbor_put_map(nona_cbor_writer *writer, size_t entries)
{
    put_head(writer, MAJOR_MAP, entries);
}

void nona_cbor_put_bool(nona_cbor_writer *writer, bool value)
{
    const uint8_t byte = (uint8_t)(value ? BYTE_TRUE : BYTE_FALSE);
    put(writer, &byte, 1);
}

void nona_cbor_put_null(nona_cbor_writer *writer)
{
    const uint8_t byte = BYTE_NULL;
    put(writer, &byte, 1);
}

void nona_cbor_put_item(nona_cbor_writer *writer, nona_cbor_item item)
{
    put(writer, item.data, item.size);
}

nona_cbor_status nona_cbor_finish(const nona_cbor_writer *writer, nona_cbor_item *item)
{
    if (writer->size > writer->capacity) {
        *item = (nona_cbor_item){NULL, 0};
        return NONA_CBOR_NO_SPACE;
    }
    return nona_cbor_read_item(writer->data, writer->size, item);
}

nona_cbor_status nona_cbor_finish_sequence(const nona_cbor_writer *writer, nona_cbor_items *items)
{
    if (writer->size > writer->capacity) {
        *items = (nona_cbor_items){NULL, 0};
        return NONA_CBOR_NO_SPACE;
    }
    return nona_cbor_read_sequence(writer->data, writer->size, items);
}
