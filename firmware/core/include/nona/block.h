/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * Bodies that are too large for one message (RFC 7959, and spec/02-session.md,
 * section 2.8).
 *
 * Whoever sends a body calls nona_block_cut for every part. Whoever receives one has a
 * nona_body, which says where each part belongs. The bytes themselves stay with the
 * caller, so they can go straight into flash.
 */

#ifndef NONA_BLOCK_H
#define NONA_BLOCK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nona/bytes.h"

#ifdef __cplusplus
extern "C" {
#endif

/* What is wrong with a block. The names are those of the specification. */
typedef enum {
    NONA_BLOCK_OK = 0,
    NONA_BLOCK_LENGTH,     /* the value of the option has more than three bytes */
    NONA_BLOCK_SIZE,       /* it states the size 7, which does not exist */
    NONA_BLOCK_PAYLOAD,    /* the payload does not have the size that it states */
    NONA_BLOCK_INCOMPLETE, /* one before it is missing, or it belongs to another body */
    NONA_BLOCK_TOO_LARGE,  /* the body becomes larger than it may be */
    NONA_BLOCK_NO_SUCH,    /* the body ends before it, or its number has more than 20 bits */
    NONA_BLOCK_OTHER       /* the answer is about another block than the one that was sent */
} nona_block_status;

/* The code of the answer to a request with such a block. */
uint8_t nona_block_answer(nona_block_status status);

/* What a Block1 or a Block2 option says. */
typedef struct {
    uint32_t number; /* which block it is, counted from 0; at most 20 bits */
    uint16_t size;   /* of a full block: 16, 32, 64, 128, 256, 512 or 1024 bytes */
    bool more;       /* others follow; in a request for a block this means nothing */
} nona_block;

#define NONA_BLOCK_LARGEST 1024

nona_block_status nona_block_read(nona_bytes value, nona_block *block);

/* The value of the option as it is written. */
typedef struct {
    uint8_t bytes[3];
    uint8_t size;
} nona_block_value;

nona_block_value nona_block_write(nona_block block);

/*
 * The block that comes after the one that was sent, when the other node has confirmed
 * that. The other node may want smaller blocks from now on.
 */
nona_block_status nona_block_after(nona_block sent, nona_block confirmed, nona_block *next);

/* A part of a body, to be sent in one message. */
typedef struct {
    bool has_block; /* false if all of it fits into one message, and nobody has asked */
    nona_block block;
    size_t begin; /* where it begins in the body */
    size_t size;
} nona_part;

/*
 * Cuts a part from a body of this size. largest is the size that the node itself wants for
 * its blocks. asked comes from the option in the request, or from nona_block_after, and
 * is NULL if there is neither.
 */
nona_block_status nona_block_cut(size_t total, uint16_t largest, const nona_block *asked,
                                 nona_part *part);

/*
 * A body that arrives in blocks. Only blocks from the same node and for the same resource
 * belong into one.
 */
typedef struct {
    size_t limit;
    size_t next;  /* where the next block has to begin */
    bool is_open; /* there is one before it, and more were announced */
    bool has_mark;
    uint8_t mark[8];
    uint8_t mark_size;
} nona_body;

/* Begins with nothing. The body may have up to limit bytes. */
void nona_body_begin(nona_body *body, size_t limit);

/*
 * Says where the payload of a block belongs, and whether the body is complete with it.
 *
 * block is what the option says, and NULL if there is none. size is the size of the
 * payload. mark is the value of the option by which the blocks of one body are
 * recognised: ETag in an answer, Request-Tag in a request. It is NULL if there is none,
 * and one of more than eight bytes does not count.
 *
 * The first block always begins a new body. A block that is refused changes nothing.
 */
nona_block_status nona_body_put(nona_body *body, const nona_block *block, const nona_bytes *mark,
                                size_t size, size_t *begin, bool *is_complete);

#ifdef __cplusplus
}
#endif

#endif /* NONA_BLOCK_H */
