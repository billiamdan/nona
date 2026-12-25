/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * A confirmable message on its way (spec/02-session.md, section 2.4), for peer.c and
 * handshake.c.
 */

#ifndef NONA_SENDING_H
#define NONA_SENDING_H

#include <string.h>

#include "nona/peer.h"

/* Times are in milliseconds. */
enum {
    FIRST_WAIT = 2000, /* for an acknowledgement, and up to so much more: */
    FIRST_WAIT_SPREAD = 1000,
    LONGEST_SPAN = 45000, /* from the first time that a message goes out to the last */
    PATIENCE = 30000,     /* for an answer after an empty acknowledgement */
    TIMES = 5             /* that a message goes out at most, to each address */
};

static inline uint64_t later(uint64_t time, uint64_t wait)
{
    return time < UINT64_MAX - wait ? time + wait : UINT64_MAX;
}

static inline bool same_address(const nona_address *a, const nona_address *b)
{
    return a->size == b->size && memcmp(a->bytes, b->bytes, a->size) == 0;
}

static inline nona_peer_sending new_sending(uint16_t id)
{
    return (nona_peer_sending){.id = id, .left = TIMES};
}

static inline bool has_gone_out(const nona_peer_sending *sending)
{
    return sending->left < TIMES;
}

/* It has gone out once more, and with that to all other addresses. */
static inline bool has_repeated(const nona_peer_sending *sending)
{
    return sending->left + 1 < TIMES;
}

typedef enum { WAITS, GOES_OUT, IS_GIVEN_UP } step;

/*
 * Finds out what a message needs now, and counts it as done. When it is repeated,
 * sending->place becomes 1: then it goes to the other addresses as well.
 */
static inline step take_step(nona_peer_sending *sending, nona_moment moment)
{
    if (!has_gone_out(sending)) {
        sending->wait = FIRST_WAIT + moment.random % (FIRST_WAIT_SPREAD + 1);
        sending->latest = later(moment.now, LONGEST_SPAN);
    } else if (moment.now < sending->due) {
        return WAITS;
    } else if (sending->left == 0 || moment.now > sending->latest) {
        return IS_GIVEN_UP;
    } else {
        sending->wait *= 2;
        sending->place = 1;
    }
    sending->left--;
    sending->due = later(moment.now, sending->wait);
    return GOES_OUT;
}

#endif /* NONA_SENDING_H */
