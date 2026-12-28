/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "board.h"

/* The numbers never get another meaning, whatever the firmware is. */
enum { TEMPERATURE = 1, RELAY = 2, TOGGLE = 3 };

/* This is the example in nona/descriptor.h. */
static const nona_data DEGREES[] = {{.type = NONA_DATA_INTEGER,
                                     .unit = NONA_UNIT_CELSIUS,
                                     .decimals = 1,
                                     .lowest = -400,
                                     .highest = 1250}};
static const nona_data ON[] = {{.type = NONA_DATA_TRUTH}};
static const nona_capability CAPABILITIES[] = {
    {.number = TEMPERATURE, .kind = NONA_PROPERTY, .what = NONA_TEMPERATURE,
     .access = NONA_CAN_READ | NONA_CAN_FOLLOW, .values = DEGREES, .value_count = 1,
     .pause = 1000, .holds = 60, .step = 2},
    {.number = RELAY, .kind = NONA_PROPERTY, .what = NONA_SWITCH,
     .access = NONA_CAN_READ | NONA_CAN_WRITE | NONA_CAN_FOLLOW, .tier = 1, .values = ON,
     .value_count = 1, .pause = 100, .holds = 60},
    {.number = TOGGLE, .kind = NONA_ACTION, .what = NONA_TOGGLE, .tier = 1, .results = ON,
     .result_count = 1, .about = RELAY},
};

/* The third firmware. The relay switches something now that can do harm. */
static const nona_data PRESS[] = {{.type = NONA_DATA_CHOICE, .choices = 1 << 1 | 1 << 2}};
static const nona_capability OTHER_CAPABILITIES[] = {
    {.number = TEMPERATURE, .kind = NONA_PROPERTY, .what = NONA_TEMPERATURE,
     .access = NONA_CAN_READ | NONA_CAN_FOLLOW, .values = DEGREES, .value_count = 1,
     .pause = 1000, .holds = 60, .step = 2},
    {.number = RELAY, .kind = NONA_PROPERTY, .what = NONA_SWITCH,
     .access = NONA_CAN_READ | NONA_CAN_WRITE | NONA_CAN_FOLLOW, .tier = 2, .values = ON,
     .value_count = 1, .pause = 100, .holds = 60},
    {.number = TOGGLE, .kind = NONA_ACTION, .what = NONA_TOGGLE, .tier = 2, .results = ON,
     .result_count = 1, .about = RELAY},
    {.number = SIMULATED_BUTTON, .kind = NONA_EVENT, .what = NONA_BUTTON, .values = PRESS,
     .value_count = 1, .pause = 100, .holds = 60},
};

/*
 * Nobody knows yet where a node gets the digest of its firmware from. A platform will have one.
 * These are made up.
 */
#define OFFER(number, table)                                                                       \
    {                                                                                              \
        .board = NONA_BOARD_SIMULATED, .firmware = {number}, .links = NONA_LINK_UDP, .sleep = 0,   \
        .capabilities = table, .count = sizeof(table) / sizeof(table)[0]                           \
    }

const nona_descriptor *simulated_offer(unsigned firmware)
{
    static const nona_descriptor offers[] = {
        OFFER(1, CAPABILITIES), OFFER(2, CAPABILITIES), OFFER(3, OTHER_CAPABILITIES)};
    return firmware >= 1 && firmware <= 3 ? &offers[firmware - 1] : NULL;
}

/* It gets warmer and colder again, a tenth of a degree every two seconds. */
enum { CHANGES_EVERY = 2000, COLDEST = 205, STEPS = 20 };

uint64_t simulated_next_change(const simulated_state *state)
{
    return (state->now / CHANGES_EVERY + 1) * CHANGES_EVERY;
}

static void read_property(void *context, uint8_t number, nona_value values[NONA_MOST_VALUES])
{
    const simulated_state *state = context;
    if (number == TEMPERATURE) {
        const int64_t step = (int64_t)(state->now / CHANGES_EVERY % (2 * STEPS));
        values[0].number = COLDEST + (step < STEPS ? step : 2 * STEPS - step);
        values[0].is_there = true;
    } else if (number == RELAY) {
        values[0].number = state->is_on;
        values[0].is_there = true;
    }
}

static nona_board_outcome write_property(void *context, uint8_t number,
                                         const nona_value values[NONA_MOST_VALUES])
{
    simulated_state *state = context;
    (void)number; /* only the relay can be written */
    state->is_on = values[0].number != 0;
    return NONA_BOARD_DONE;
}

static nona_board_outcome invoke_action(void *context, uint8_t number,
                                        const nona_value arguments[NONA_MOST_VALUES],
                                        nona_value results[NONA_MOST_VALUES])
{
    simulated_state *state = context;
    (void)number; /* there is only one */
    (void)arguments;
    state->is_on = !state->is_on;
    results[0].number = state->is_on;
    results[0].is_there = true;
    return NONA_BOARD_DONE;
}

const nona_board simulated_functions = {
    .context = NULL, /* the program puts its state here */
    .read = read_property,
    .write = write_property,
    .invoke = invoke_action,
};
