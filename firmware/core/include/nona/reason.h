/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * Why a node does not do what it was asked (spec/00-conventions.md, section 2). Its answer has a
 * code and the number of the reason.
 */

#ifndef NONA_REASON_H
#define NONA_REASON_H

#include <stdint.h>

#include "nona/bytes.h"
#include "nona/coap.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The numbers are those of the specification. 0 is none. */
typedef enum {
    NONA_REASON_NONE = 0,
    NONA_REASON_BAD_OPTION = 1,       /* an option that must not be ignored, and is not known */
    NONA_REASON_NO_RESOURCE = 2,      /* there is nothing at this path */
    NONA_REASON_OTHER_DESCRIPTOR = 3, /* the request was made for another descriptor */
    NONA_REASON_NO_CAPABILITY = 4,    /* there is no capability with this number */
    NONA_REASON_METHOD = 5,           /* this cannot be done with it */
    NONA_REASON_MALFORMED = 6,        /* the payload does not have the right form */
    NONA_REASON_COUNT = 7,            /* it has too many values, or too few */
    NONA_REASON_TYPE = 8,             /* a value has the wrong type */
    NONA_REASON_OUT_OF_RANGE = 9,     /* a value has the right type, and is not allowed */
    NONA_REASON_STALE = 10,           /* the command has to prove that it is new */
    NONA_REASON_UNAVAILABLE = 11,     /* the node cannot do this now, and has not begun */
    NONA_REASON_FAILED = 12,          /* the node has begun, and it did not work */
    /* These are about large bodies: nona/block.h. */
    NONA_REASON_BLOCK_LENGTH = 13,
    NONA_REASON_BLOCK_SIZE = 14,
    NONA_REASON_BLOCK_PAYLOAD = 15,
    NONA_REASON_INCOMPLETE = 16,
    NONA_REASON_TOO_LARGE = 17,
    NONA_REASON_NO_SUCH_BLOCK = 18
} nona_reason;

/* The code of the answer. */
uint8_t nona_reason_code(nona_reason reason);

/*
 * Writes the answer for a request that is refused, in the form of nona/coap.h. The result is empty
 * if the buffer is too small. NONA_REFUSAL_MAX_SIZE bytes are always enough.
 *
 * Every request that a session has accepted needs an answer, also one that nobody here knows. For
 * that there is NONA_REASON_NO_RESOURCE.
 */
#define NONA_REFUSAL_MAX_SIZE 3
nona_bytes nona_refuse(nona_reason reason, nona_buffer out);

#ifdef __cplusplus
}
#endif

#endif /* NONA_REASON_H */
