/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The simulated board: a temperature that changes slowly, and a relay. It stands for a node that
 * nobody has to buy or solder, and is the first one of every new thing.
 */

#ifndef NONA_BOARD_SIMULATED_H
#define NONA_BOARD_SIMULATED_H

#include <stdbool.h>
#include <stdint.h>

#include "nona/descriptor.h"
#include "nona/node.h"

/*
 * What the board offers with each firmware. There are three, to show what a Head does when a node
 * comes back with another one:
 *
 *     1   a temperature, a relay, and an action that toggles the relay
 *     2   the same offer, but it is other firmware
 *     3   another offer: whoever switches the relay has to prove now that the command is new, and
 *         there is a button
 *
 * NULL if there is no such firmware.
 */
const nona_descriptor *simulated_offer(unsigned firmware);

enum { SIMULATED_BUTTON = 4 }; /* the number of the event */

/* The board, and what happens on it. */
typedef struct {
    uint64_t now; /* the caller keeps this up to date; the temperature follows from it */
    bool is_on;   /* the relay */
} simulated_state;

/* Its functions. The context is a simulated_state. */
extern const nona_board simulated_functions;

/* When the temperature changes the next time. */
uint64_t simulated_next_change(const simulated_state *state);

#endif /* NONA_BOARD_SIMULATED_H */
