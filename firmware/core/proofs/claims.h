/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * What the proofs share. They are for CBMC, and prove.py runs them.
 *
 * Every function that begins with "step_" is a proof of its own. It runs
 *
 * - to show that every CLAIM is true, for 64-bit addresses and for 32-bit ones, and
 * - with FIND_THE_WAY to show that every REACHED can be reached. A proof about
 *   something that never happens is worth nothing.
 */

#ifndef NONA_PROOFS_CLAIMS_H
#define NONA_PROOFS_CLAIMS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#include "nona/bytes.h"

#define ASSUME(condition) __CPROVER_assume(condition)

#ifndef FIND_THE_WAY
#define CLAIM(condition, words) __CPROVER_assert(condition, words)
#define REACHED(words) ((void)0)
#else
#define CLAIM(condition, words) __CPROVER_assume(condition)
#define REACHED(words) __CPROVER_assert(false, "reached: " words)
#endif

/* CBMC gives these any value, and a new one every time. */
bool nondet_bool(void);
uint8_t nondet_byte(void);
uint16_t nondet_uint16(void);
uint32_t nondet_uint32(void);
uint64_t nondet_uint64(void);
int64_t nondet_int64(void);
size_t nondet_size(void);

/*
 * No object is larger: 2^48 bytes with 64-bit addresses, and 64 KiB with 32-bit ones.
 * CBMC needs the other bits to tell the objects apart.
 */
#define LARGEST ((size_t)1 << (sizeof(size_t) * 8 - 16))

/* Memory of exactly this size, with anything in it. One byte more is out of bounds. */
static uint8_t *any_memory(size_t size)
{
    ASSUME(size <= LARGEST);
    uint8_t *data = malloc(size);
    ASSUME(data != NULL);
    return data;
}

static nona_bytes any_bytes(void)
{
    const size_t size = nondet_size();
    return (nona_bytes){any_memory(size), size};
}

static nona_buffer any_buffer(void)
{
    const size_t size = nondet_size();
    return (nona_buffer){any_memory(size), size};
}

#endif /* NONA_PROOFS_CLAIMS_H */
