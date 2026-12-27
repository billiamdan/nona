/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * Descriptors: what a node has, and what can be done with it. The rules are in
 * spec/04-descriptor.md.
 *
 * A board states what it offers in a constant table. This writes it down for the Head, and
 * nona/node.h answers every request by it:
 *
 *     static const nona_data DEGREES[] = {{.type = NONA_DATA_INTEGER,
 *                                          .unit = NONA_UNIT_CELSIUS,
 *                                          .decimals = 1,
 *                                          .lowest = -400,
 *                                          .highest = 1250}};
 *     static const nona_data ON[] = {{.type = NONA_DATA_TRUTH}};
 *     static const nona_capability CAPABILITIES[] = {
 *         {.number = 1, .kind = NONA_PROPERTY, .what = NONA_TEMPERATURE,
 *          .access = NONA_CAN_READ | NONA_CAN_FOLLOW, .values = DEGREES, .value_count = 1,
 *          .pause = 1000, .holds = 60, .step = 2},
 *         {.number = 2, .kind = NONA_PROPERTY, .what = NONA_SWITCH,
 *          .access = NONA_CAN_READ | NONA_CAN_WRITE | NONA_CAN_FOLLOW, .tier = 1, .values = ON,
 *          .value_count = 1, .pause = 100, .holds = 60},
 *         {.number = 3, .kind = NONA_ACTION, .what = NONA_TOGGLE, .tier = 1, .results = ON,
 *          .result_count = 1, .about = 2},
 *     };
 *
 * A number keeps its meaning for as long as there is firmware for this device. If a capability
 * goes, its number goes with it.
 *
 * Nothing here allocates memory, does any input or output or keeps anything between two calls.
 */

#ifndef NONA_DESCRIPTOR_H
#define NONA_DESCRIPTOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nona/bytes.h"

#ifdef __cplusplus
extern "C" {
#endif

/* No descriptor is longer. */
#define NONA_DESCRIPTOR_MAX_SIZE 4096
#define NONA_FIRMWARE_HASH_SIZE 32

/* So many values, arguments or results a capability can have. */
#define NONA_MOST_VALUES 4

/* What a value can be. The numbers are those in a descriptor. */
typedef enum {
    NONA_DATA_TRUTH = 1,   /* true or false */
    NONA_DATA_INTEGER = 2, /* a whole number that counts decimal parts of a unit */
    NONA_DATA_CHOICE = 3,  /* one of up to 32 possibilities, each with a number from 0 to 31 */
    NONA_DATA_TEXT = 4,
    NONA_DATA_BYTES = 5
} nona_data_type;

/* A description of a value. Whatever does not belong to its type is 0. */
typedef struct {
    nona_data_type type;
    /* For an integer. */
    uint32_t unit;    /* NONA_UNIT_CELSIUS and so on, or 0 if it has none */
    uint8_t decimals; /* 0 to 9 digits stand behind the decimal point: with 1, 215 is 21.5 */
    int64_t lowest, highest;
    /* For a choice: the sum of 2^n for each number n that there is. */
    uint32_t choices;
    /* For a text or bytes: 1 to 255 bytes at most. */
    uint8_t longest;
} nona_data;

typedef enum {
    NONA_PROPERTY = 1, /* it has a value */
    NONA_ACTION = 2,   /* the node can do it */
    NONA_EVENT = 3     /* it happens */
} nona_kind;

/* What can be done with a property, added up. What can be followed can also be read. */
enum {
    NONA_CAN_READ = 1,
    NONA_CAN_WRITE = 2,
    NONA_CAN_FOLLOW = 4
};

/* One capability. Whatever does not belong to its kind is 0. */
typedef struct {
    uint8_t number; /* from 1 on */
    nona_kind kind;
    uint32_t what; /* its semantic type: NONA_TEMPERATURE and so on */
    uint8_t access; /* to a property */
    /*
     * How much harm it can do to write this property or to invoke this action: 1 is routine, 2 is
     * consequential and 3 is critical (section 2.1). For 2 and 3 a command has to prove that it is
     * new, which nona/node.h sees to.
     */
    uint8_t tier;
    /* The values of a property or an event, or the arguments of an action. */
    const nona_data *values;
    uint8_t value_count;
    /* What an action says when it is done or has begun. */
    const nona_data *results;
    uint8_t result_count;
    /* Whether it is the same to do an action twice as to do it once. */
    bool is_repeatable;
    /* The number of the property that an action changes, or in which its progress shows. */
    uint8_t about;
    /*
     * How often something that is followed is reported (section 2.3): at least so many milliseconds
     * and at most so many seconds pass between two reports, and an integer that has changed by less
     * than the step is not reported for that. An event has no step, and neither has a property
     * without an integer.
     */
    uint32_t pause, holds;
    int64_t step;
} nona_capability;

typedef struct {
    uint32_t board; /* NONA_BOARD_SIMULATED and so on */
    uint8_t firmware[NONA_FIRMWARE_HASH_SIZE]; /* the SHA-256 digest of what is running */
    uint32_t links; /* that it can use, added up: NONA_LINK_UDP and so on */
    uint32_t sleep; /* for how many seconds it may not listen, at most */
    const nona_capability *capabilities; /* in the order of their numbers */
    size_t count;
} nona_descriptor;

typedef enum {
    NONA_DESCRIPTOR_OK = 0,
    NONA_DESCRIPTOR_BAD_TABLE, /* a Head would refuse what the table says */
    NONA_DESCRIPTOR_TOO_LONG,  /* it would have more than NONA_DESCRIPTOR_MAX_SIZE bytes */
    NONA_DESCRIPTOR_NO_SPACE,  /* the buffer is too small */
    NONA_DESCRIPTOR_FAILED     /* the cryptography could not do its work; try again */
} nona_descriptor_status;

/*
 * Writes it as a Head gets it. *encoded is empty unless the result is NONA_DESCRIPTOR_OK.
 *
 * This checks all rules but one. It does not know the registry of semantic types, so it does not
 * notice a temperature in per cent. Whoever makes a board lets nona-capability in crates/ read the
 * result once.
 */
nona_descriptor_status nona_descriptor_write(const nona_descriptor *descriptor, nona_buffer out,
                                             nona_bytes *encoded);

/* The numbers of the registries in section 3. From 65536 on they are for everybody's own use. */

/* Semantic types */
enum {
    NONA_TEMPERATURE = 1,       /* property: an integer in degrees Celsius */
    NONA_SWITCH = 2,            /* property: a truth value */
    NONA_TOGGLE = 3,            /* action about a switch. Its result is a truth value */
    NONA_BUTTON = 4,            /* event: a choice, 1 for a short press and 2 for a long one */
    NONA_DISPLAY_TEXT = 5,      /* property: a text */
    NONA_BRIGHTNESS = 6,        /* property: an integer in per cent */
    NONA_ACCELERATION = 7,      /* property: three integers in m/s2 */
    NONA_ROTATION = 8,          /* property: three integers in degrees per second */
    NONA_INFRARED_SEND = 9,     /* action: the protocol, a choice, and two plain integers */
    NONA_INFRARED_RECEIVED = 10, /* event: the same */
    NONA_BATTERY_LEVEL = 11,    /* property: an integer in per cent of a full battery */
    NONA_CHARGING = 12          /* property: a truth value */
};

/* Units */
enum {
    NONA_UNIT_NONE = 0,
    NONA_UNIT_CELSIUS = 1,
    NONA_UNIT_PER_CENT_OF_BATTERY = 2,
    NONA_UNIT_PER_CENT = 3,
    NONA_UNIT_METRES_PER_SECOND_SQUARED = 4,
    NONA_UNIT_DEGREES_PER_SECOND = 5
};

/* Boards */
enum {
    NONA_BOARD_SIMULATED = 1,
    NONA_BOARD_M5STACK_STICKS3 = 2,
    NONA_BOARD_M5STACK_CARDPUTER_ADV = 3
};

/* Links */
enum {
    NONA_LINK_UDP = 1,
    NONA_LINK_USB_SERIAL = 2,
    NONA_LINK_ESP_NOW = 4,
    NONA_LINK_LORA = 8,
    NONA_LINK_RS_485 = 16,
    NONA_LINK_CAN = 32,
    NONA_LINK_BLUETOOTH_LE = 64
};

#ifdef __cplusplus
}
#endif

#endif /* NONA_DESCRIPTOR_H */
