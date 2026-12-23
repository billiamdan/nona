/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/* Two small types that the headers of the core share. */

#ifndef NONA_BYTES_H
#define NONA_BYTES_H

#include <stddef.h>
#include <stdint.h>

/* Bytes that belong to someone else, to be read. data may be NULL if size is 0. */
typedef struct {
    const uint8_t *data;
    size_t size;
} nona_bytes;

/* Memory that belongs to the caller, to be written. */
typedef struct {
    uint8_t *data;
    size_t size;
} nona_buffer;

#endif /* NONA_BYTES_H */
