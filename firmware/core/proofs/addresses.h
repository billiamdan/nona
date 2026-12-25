/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * How peer.c and handshake.c in this folder compare two addresses: without a loop that depends on a
 * size, which is less work for CBMC. step_same_address in peer.c shows that the result is that of
 * same_address.
 */

#ifndef NONA_PROOFS_ADDRESSES_H
#define NONA_PROOFS_ADDRESSES_H

#include "claims.h"
#include "nona/peer.h"

bool model_same_address(const nona_address *a, const nona_address *b)
{
    bool is_same = a->size == b->size;
    CLAIM(!is_same || a->size <= NONA_MAX_ADDRESS_SIZE, "there are as many bytes");
    for (size_t i = 0; i < NONA_MAX_ADDRESS_SIZE; i++) {
        is_same = is_same && (i >= a->size || a->bytes[i] == b->bytes[i]);
    }
    return is_same;
}

#endif /* NONA_PROOFS_ADDRESSES_H */
