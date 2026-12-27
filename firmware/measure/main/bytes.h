/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/* Small helpers of the steps. */

#ifndef NONA_MEASURE_BYTES_H
#define NONA_MEASURE_BYTES_H

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "nona/bytes.h"

/* Bytes that were written down as hexadecimal digits, in memory of their own. */
struct published {
    uint8_t data[80];
    size_t size;
};

static inline struct published published(const char *digits)
{
    struct published bytes = {.size = strlen(digits) / 2};
    for (size_t i = 0; i < bytes.size; i++) {
        const char pair[] = {digits[2 * i], digits[2 * i + 1], '\0'};
        bytes.data[i] = (uint8_t)strtoul(pair, NULL, 16);
    }
    return bytes;
}

static inline nona_bytes all_of(const struct published *bytes)
{
    return (nona_bytes){bytes->data, bytes->size};
}

static inline bool is(nona_bytes bytes, const struct published *expected)
{
    return bytes.size == expected->size && memcmp(bytes.data, expected->data, bytes.size) == 0;
}

#define COUNT(array) (sizeof(array) / sizeof(array)[0])
#define BUFFER(array) ((nona_buffer){array, sizeof(array)})
#define BYTES_OF(array) ((nona_bytes){array, sizeof(array)})

#endif /* NONA_MEASURE_BYTES_H */
