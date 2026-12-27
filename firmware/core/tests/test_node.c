/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * What the test vectors for descriptors and for a node do not cover: tables that are wrong in a way
 * that no descriptor can show, buffers that are too small, a board that gives something impossible,
 * the ends of the clock and of a count, and a library that fails. The argument is the file with the
 * vectors for descriptors.
 */

#include <stdlib.h>
#include <string.h>

#include "failing.h"
#include "line.h"
#include "nona/cbor.h"
#include "nona/node.h"
#include "nona/reason.h"

static int failures;

#define CHECK(condition)                                                                           \
    do {                                                                                           \
        if (!(condition)) {                                                                        \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition);                        \
            failures++;                                                                            \
        }                                                                                          \
    } while (0)

/* The example at the head of nona/descriptor.h: the simulated node of Phase 0. */
static const nona_data DEGREES[] = {{.type = NONA_DATA_INTEGER,
                                     .unit = NONA_UNIT_CELSIUS,
                                     .decimals = 1,
                                     .lowest = -400,
                                     .highest = 1250}};
static const nona_data ON[] = {{.type = NONA_DATA_TRUTH}};
static const nona_capability CAPABILITIES[] = {
    {.number = 1, .kind = NONA_PROPERTY, .what = NONA_TEMPERATURE,
     .access = NONA_CAN_READ | NONA_CAN_FOLLOW, .values = DEGREES, .value_count = 1,
     .pause = 1000, .holds = 60, .step = 2},
    {.number = 2, .kind = NONA_PROPERTY, .what = NONA_SWITCH,
     .access = NONA_CAN_READ | NONA_CAN_WRITE | NONA_CAN_FOLLOW, .tier = 1, .values = ON,
     .value_count = 1, .pause = 100, .holds = 60},
    {.number = 3, .kind = NONA_ACTION, .what = NONA_TOGGLE, .tier = 1, .results = ON,
     .result_count = 1, .about = 2},
};

static nona_descriptor simulated(void)
{
    static const char firmware[] = "a firmware that never was";
    const nona_bytes content = {(const uint8_t *)firmware, sizeof firmware - 1};
    nona_descriptor descriptor = {.board = NONA_BOARD_SIMULATED, .links = NONA_LINK_UDP,
                                  .capabilities = CAPABILITIES, .count = 3};
    CHECK(nona_crypto_digest(NONA_HASH_SHA_256, &content, 1,
                             (nona_buffer){descriptor.firmware, sizeof descriptor.firmware}));
    return descriptor;
}

/* The first descriptor among the vectors is this one. */
static void test_example(const char *path)
{
    FILE *file = fopen(path, "r");
    struct text text = {0};
    CHECK(file != NULL);
    while (read_line(file, &text) && strncmp(text.data, "descriptor ", 11) != 0) {
    }
    struct line line;
    split_line(text.data, &line);
    const nona_bytes stated = bytes_at(&line, 1);
    const nona_descriptor descriptor = simulated();
    /* Every size up to the right one, each in memory of its own. */
    for (size_t size = 0; size <= stated.size; size++) {
        const nona_buffer out = buffer_of(size);
        nona_bytes encoded = {out.data, 1};
        const nona_descriptor_status status = nona_descriptor_write(&descriptor, out, &encoded);
        CHECK(status == (size < stated.size ? NONA_DESCRIPTOR_NO_SPACE : NONA_DESCRIPTOR_OK));
        CHECK(encoded.size == (size < stated.size ? 0 : size));
        if (size == stated.size) {
            CHECK(memcmp(encoded.data, stated.data, size) == 0);
        }
        free(out.data);
    }
    free_line(&line);
    text_free(&text);
    fclose(file);
}

/* Whether the core takes a node with this one capability, and with a property that can be read. */
static bool takes(nona_capability capability)
{
    static uint8_t space[NONA_DESCRIPTOR_MAX_SIZE];
    nona_bytes encoded;
    const nona_capability both[] = {capability,
                                    {.number = 250, .kind = NONA_PROPERTY, .what = 70000,
                                     .access = NONA_CAN_READ, .values = ON, .value_count = 1}};
    const nona_descriptor descriptor = {
        .board = 1, .links = 1, .capabilities = both, .count = 2};
    const nona_descriptor_status status =
        nona_descriptor_write(&descriptor, (nona_buffer){space, sizeof space}, &encoded);
    CHECK(status == NONA_DESCRIPTOR_OK || (status == NONA_DESCRIPTOR_BAD_TABLE &&
                                           encoded.data == NULL && encoded.size == 0));
    return status == NONA_DESCRIPTOR_OK;
}

/* The same with this as the only value of a property. */
static bool takes_data(nona_data data)
{
    return takes((nona_capability){.number = 1, .kind = NONA_PROPERTY, .what = 70000,
                                   .access = NONA_CAN_READ, .values = &data, .value_count = 1});
}

/*
 * What does not belong to the type or to the kind has to be 0. The encoding would leave it out, and
 * whoever has written it means something by it.
 */
static void test_data_that_do_not_belong(void)
{
    const nona_data good[] = {
        {.type = NONA_DATA_TRUTH},
        {.type = NONA_DATA_INTEGER, .unit = 7, .decimals = 9, .lowest = -1, .highest = 1},
        {.type = NONA_DATA_CHOICE, .choices = 1},
        {.type = NONA_DATA_TEXT, .longest = 1},
        {.type = NONA_DATA_BYTES, .longest = 255},
    };
    for (size_t i = 0; i < sizeof good / sizeof *good; i++) {
        const bool is_integer = good[i].type == NONA_DATA_INTEGER;
        const bool is_choice = good[i].type == NONA_DATA_CHOICE;
        const bool has_size = good[i].type == NONA_DATA_TEXT || good[i].type == NONA_DATA_BYTES;
        nona_data data = good[i];
        CHECK(takes_data(data));
        data.unit = 1;
        CHECK(takes_data(data) == is_integer);
        data = good[i];
        data.decimals = 1;
        CHECK(takes_data(data) == is_integer);
        data = good[i];
        data.lowest = -2;
        CHECK(takes_data(data) == is_integer);
        data = good[i];
        data.highest = 2;
        CHECK(takes_data(data) == is_integer);
        data = good[i];
        data.choices = 2;
        CHECK(takes_data(data) == is_choice);
        data = good[i];
        data.longest = 2;
        CHECK(takes_data(data) == has_size);
        data = good[i];
        data.type = (nona_data_type)0;
        CHECK(!takes_data(data));
        data.type = (nona_data_type)6;
        CHECK(!takes_data(data));
    }
}

static void test_entries_that_do_not_belong(void)
{
    const nona_capability property = {.number = 1, .kind = NONA_PROPERTY, .what = 70000,
                                      .access = NONA_CAN_READ, .values = ON, .value_count = 1};
    const nona_capability action = {.number = 1, .kind = NONA_ACTION, .what = 70000, .tier = 1};
    const nona_capability event = {.number = 1, .kind = NONA_EVENT, .what = 70000, .pause = 100,
                                   .holds = 10};
    const nona_capability *const kinds[] = {&property, &action, &event};
    for (size_t i = 0; i < 3; i++) {
        const bool is_action = kinds[i]->kind == NONA_ACTION;
        nona_capability one = *kinds[i];
        CHECK(takes(one));
        one.is_repeatable = true;
        CHECK(takes(one) == is_action);
        one = *kinds[i];
        one.about = 250;
        CHECK(takes(one) == is_action);
        one = *kinds[i];
        one.results = ON;
        one.result_count = 1;
        CHECK(takes(one) == is_action);
        one = *kinds[i];
        one.tier = 2;
        CHECK(takes(one) == is_action);
        one = *kinds[i];
        one.step = 1;
        CHECK(!takes(one));
        one = *kinds[i];
        one.step = -1;
        CHECK(!takes(one));
        one = *kinds[i];
        one.access = one.access == 0 ? NONA_CAN_READ : 0;
        CHECK(!takes(one));
        one = *kinds[i];
        one.access = 8;
        CHECK(!takes(one));
        one.access = 8 | NONA_CAN_READ;
        CHECK(!takes(one));
        one = *kinds[i];
        one.kind = (nona_kind)0;
        CHECK(!takes(one));
        one.kind = (nona_kind)4;
        CHECK(!takes(one));
        one = *kinds[i];
        one.number = 0;
        CHECK(!takes(one));
        one.number = 250; /* there is one with this number behind it */
        CHECK(!takes(one));
        one.number = 251; /* it would have to come behind that one */
        CHECK(!takes(one));
        one = *kinds[i];
        one.value_count = 5; /* nothing behind the fourth is looked at */
        const nona_data many[NONA_MOST_VALUES] = {*ON, *ON, *ON, *ON};
        one.values = many;
        CHECK(!takes(one));
    }
    nona_capability one = property;
    one.pause = 100;
    CHECK(!takes(one));
    one.pause = 0;
    one.holds = 10;
    CHECK(!takes(one));
    one = action;
    one.about = 1; /* itself */
    CHECK(!takes(one));
    /* A count without a list: somebody has forgotten it. */
    one = property;
    one.values = NULL;
    CHECK(!takes(one));
    one = action;
    one.result_count = 1;
    CHECK(!takes(one));
}

static void test_long_ones(void)
{
    static const nona_data widest[NONA_MOST_VALUES] = {
        {.type = NONA_DATA_INTEGER, .lowest = INT64_MIN, .highest = INT64_MAX},
        {.type = NONA_DATA_INTEGER, .lowest = INT64_MIN, .highest = INT64_MAX},
        {.type = NONA_DATA_INTEGER, .lowest = INT64_MIN, .highest = INT64_MAX},
        {.type = NONA_DATA_INTEGER, .lowest = INT64_MIN, .highest = INT64_MAX},
    };
    static nona_capability all[256];
    static uint8_t space[60000];
    nona_bytes encoded;
    for (size_t i = 0; i < 256; i++) {
        all[i] = (nona_capability){.number = (uint8_t)(i + 1), .kind = NONA_PROPERTY, .what = 70000,
                                   .access = NONA_CAN_READ, .values = widest, .value_count = 4};
    }
    nona_descriptor descriptor = {.board = 1, .links = 1, .capabilities = all, .count = 255};
    CHECK(nona_descriptor_write(&descriptor, (nona_buffer){space, sizeof space}, &encoded) ==
          NONA_DESCRIPTOR_TOO_LONG);
    CHECK(encoded.size == 0);
    /* The usual buffer is too small for it as well, but a larger one would not help. */
    const nona_buffer usual = {space, NONA_DESCRIPTOR_MAX_SIZE};
    CHECK(nona_descriptor_write(&descriptor, usual, &encoded) == NONA_DESCRIPTOR_TOO_LONG);
    /* The number of the last one is 0 again. */
    descriptor.count = 256;
    CHECK(nona_descriptor_write(&descriptor, (nona_buffer){space, sizeof space}, &encoded) ==
          NONA_DESCRIPTOR_BAD_TABLE);
    descriptor.count = 1;
    descriptor.board = 0;
    CHECK(nona_descriptor_write(&descriptor, (nona_buffer){space, sizeof space}, &encoded) ==
          NONA_DESCRIPTOR_BAD_TABLE);
    descriptor.board = 1;
    descriptor.links = 0;
    CHECK(nona_descriptor_write(&descriptor, (nona_buffer){space, sizeof space}, &encoded) ==
          NONA_DESCRIPTOR_BAD_TABLE);
}

/* A node that has a text, a truth value, an event and an action with a text as its result. */

static const nona_data TEXT[] = {{.type = NONA_DATA_TEXT, .longest = 9}};
static const nona_capability ODD[] = {
    {.number = 1, .kind = NONA_PROPERTY, .what = 70000,
     .access = NONA_CAN_READ | NONA_CAN_WRITE, .tier = 1, .values = TEXT, .value_count = 1},
    {.number = 2, .kind = NONA_PROPERTY, .what = 70000,
     .access = NONA_CAN_READ | NONA_CAN_FOLLOW, .values = ON, .value_count = 1, .pause = 100,
     .holds = 60},
    {.number = 3, .kind = NONA_EVENT, .what = 70000, .values = ON, .value_count = 1, .pause = 100,
     .holds = 60},
    {.number = 4, .kind = NONA_ACTION, .what = 70000, .results = TEXT, .result_count = 1,
     .tier = 1},
};

static struct {
    nona_value value;
    bool is_restless; /* the next time it says something else */
    nona_board_outcome outcome;
    int asked;
} odd_board;

static void odd_reads(void *context, uint8_t number, nona_value values[NONA_MOST_VALUES])
{
    CHECK(context == &odd_board && number <= 2);
    odd_board.asked++;
    values[0] = odd_board.value;
    odd_board.value.number ^= odd_board.is_restless ? 1 : 0;
}

static nona_board_outcome odd_writes(void *context, uint8_t number,
                                     const nona_value values[NONA_MOST_VALUES])
{
    CHECK(context == &odd_board && number == 1 && values[0].is_there && !values[1].is_there);
    odd_board.asked++;
    return NONA_BOARD_DONE;
}

static nona_board_outcome odd_invokes(void *context, uint8_t number,
                                      const nona_value arguments[NONA_MOST_VALUES],
                                      nona_value results[NONA_MOST_VALUES])
{
    CHECK(context == &odd_board && number == 4 && !arguments[0].is_there);
    odd_board.asked++;
    results[0] = odd_board.value;
    return odd_board.outcome;
}

static const nona_board ODD_BOARD = {&odd_board, odd_reads, odd_writes, odd_invokes};
static uint8_t odd_space[NONA_DESCRIPTOR_MAX_SIZE];
static nona_reported odd_reported[4];

static nona_node odd_node(void)
{
    static nona_descriptor descriptor;
    nona_node node;
    descriptor = simulated();
    descriptor.capabilities = ODD;
    descriptor.count = 4;
    memset(odd_reported, 0xa5, sizeof odd_reported);
    CHECK(nona_node_start(&node, &descriptor, &ODD_BOARD,
                          (nona_buffer){odd_space, sizeof odd_space}, odd_reported,
                          0) == NONA_DESCRIPTOR_OK);
    odd_board.value = (nona_value){0};
    odd_board.is_restless = false;
    odd_board.outcome = NONA_BOARD_DONE;
    odd_board.asked = 0;
    return node;
}

/* Asks the node, and compares the answer with these bytes. */
static bool answers(nona_node *node, uint64_t now, uint8_t code, const char *number, bool follows,
                    const char *payload, const char *expected, size_t size)
{
    uint8_t space[64], out[NONA_NODE_ANSWER_SIZE];
    nona_coap_writer writer;
    nona_coap_message request;
    nona_node_answer answer;
    nona_coap_begin(&writer, (nona_buffer){space, sizeof space}, code);
    if (follows) {
        nona_coap_put_option(&writer, NONA_COAP_OBSERVE, (nona_bytes){NULL, 0});
    }
    nona_coap_put_option(&writer, NONA_COAP_URI_PATH,
                         (nona_bytes){(const uint8_t *)node->short_hash, 4});
    nona_coap_put_option(&writer, NONA_COAP_URI_PATH,
                         (nona_bytes){(const uint8_t *)number, strlen(number)});
    nona_coap_put_payload(&writer, (nona_bytes){(const uint8_t *)payload, strlen(payload)});
    CHECK(nona_coap_finish(&writer, &request) == NONA_COAP_OK);
    /* With one byte less nothing happens at all. */
    const int asked = odd_board.asked;
    nona_node_serve(node, now, request, true, (nona_buffer){out, sizeof out - 1}, &answer);
    CHECK(answer.message.size == 0 && answer.follows == 0 && odd_board.asked == asked);
    nona_node_serve(node, now, request, true, (nona_buffer){out, sizeof out}, &answer);
    return answer.message.size == size && memcmp(answer.message.data, expected, size) == 0;
}

static void test_impossible_values(void)
{
    nona_node node = odd_node();
    static const uint8_t good[] = "abc", bad[] = "ab\xff";
    CHECK(answers(&node, 0, NONA_COAP_GET, "1", false, "", "\x45\xff\x81\xf6", 4));
    odd_board.value = (nona_value){.is_there = true, .bytes = {good, 3}};
    CHECK(answers(&node, 0, NONA_COAP_GET, "1", false, "", "\x45\xff\x81\x63" "abc", 7));
    CHECK(answers(&node, 0, NONA_COAP_POST, "4", false, "", "\x44\xff\x81\x63" "abc", 7));
    /* A text that is no UTF-8: the Head hears of no value. The action is done all the same. */
    odd_board.value.bytes.data = bad;
    CHECK(answers(&node, 0, NONA_COAP_GET, "1", false, "", "\x45\xff\x81\xf6", 4));
    CHECK(answers(&node, 0, NONA_COAP_POST, "4", false, "", "\x44\xff\x81\xf6", 4));
    /* A truth value is 0 or 1. */
    odd_board.value = (nona_value){.is_there = true, .number = 1};
    CHECK(answers(&node, 0, NONA_COAP_GET, "2", false, "", "\x45\xff\x81\xf5", 4));
    for (int64_t number = -1; number <= 2; number += 3) {
        odd_board.value.number = number;
        CHECK(answers(&node, 0, NONA_COAP_GET, "2", false, "", "\x45\xff\x81\xf6", 4));
    }
    CHECK(odd_board.asked == 8);
    CHECK(answers(&node, 0, NONA_COAP_PUT, "1", false, "\x81\x61" "a", "\x44", 1));
    CHECK(odd_board.asked == 9);
}

static nona_node_due poll(nona_node *node, uint64_t now)
{
    static uint8_t out[NONA_NODE_ANSWER_SIZE];
    nona_node_due due;
    nona_node_poll(node, now, (nona_buffer){out, sizeof out - 1}, &due);
    CHECK(due.kind == NONA_NODE_IDLE);
    nona_node_report(node, now, 2, (nona_buffer){out, sizeof out - 1}, &due);
    CHECK(due.kind == NONA_NODE_IDLE);
    nona_node_report(node, now, 5, (nona_buffer){out, sizeof out}, &due);
    CHECK(due.kind == NONA_NODE_IDLE && due.message.size == 0);
    nona_node_poll(node, now, (nona_buffer){out, sizeof out}, &due);
    return due;
}

/* What a report has said is what the next one is compared with, and not what the board says now. */
static void test_a_restless_board(void)
{
    nona_node node = odd_node();
    odd_board.value = (nona_value){.is_there = true, .number = 1};
    odd_board.is_restless = true;
    CHECK(answers(&node, 0, NONA_COAP_GET, "2", true, "", "\x45\x60\x81\x3c\xff\x81\xf5", 7));
    CHECK(odd_board.asked == 1);
    odd_board.is_restless = false;
    odd_board.value.number = 1;
    const nona_node_due due = poll(&node, 1000);
    CHECK(due.kind == NONA_NODE_WAIT && due.until == 60000);
}

/* Only one outcome says that nothing has begun. Whatever is none counts as a failure. */
static void test_outcomes(void)
{
    nona_node node = odd_node();
    odd_board.outcome = NONA_BOARD_UNAVAILABLE;
    CHECK(answers(&node, 0, NONA_COAP_POST, "4", false, "", "\xa3\xff\x0b", 3));
    odd_board.outcome = NONA_BOARD_FAILED;
    CHECK(answers(&node, 0, NONA_COAP_POST, "4", false, "", "\xa0\xff\x0c", 3));
    odd_board.outcome = (nona_board_outcome)(NONA_BOARD_FAILED + 1);
    CHECK(answers(&node, 0, NONA_COAP_POST, "4", false, "", "\xa0\xff\x0c", 3));
}

static void test_events(void)
{
    nona_node node = odd_node();
    const nona_value values[NONA_MOST_VALUES] = {{.is_there = true, .number = 1}};
    /* Nothing with these numbers ever happens: a property, an action, and nothing at all. */
    static const uint8_t others[] = {0, 1, 2, 4, 5, 255};
    for (size_t i = 0; i < sizeof others; i++) {
        nona_node_happened(&node, 0, others[i], values);
        nona_node_report_at(&node, others[i], 0);
        nona_node_unfollow(&node, others[i]);
    }
    for (size_t i = 0; i < 4; i++) {
        CHECK(odd_reported[i].count == 0 && !odd_reported[i].is_followed);
    }
    CHECK(answers(&node, 0, NONA_COAP_GET, "3", false, "", "\x45\xff\x81\x00", 4));
    nona_node_happened(&node, 5000, 3, values);
    CHECK(answers(&node, 7999, NONA_COAP_GET, "3", false, "", "\x45\xff\x83\x01\x02\xf5", 6));
    /* A clock that goes back is a fault of the caller. Nothing gets out of its limits by that. */
    CHECK(answers(&node, 4999, NONA_COAP_GET, "3", false, "", "\x45\xff\x83\x01\x00\xf5", 6));
    /* What a board cannot mean counts as not known. */
    const nona_value wrong[NONA_MOST_VALUES] = {{.is_there = true, .number = 7}};
    nona_node_happened(&node, 8000, 3, wrong);
    CHECK(answers(&node, 8000, NONA_COAP_GET, "3", false, "", "\x45\xff\x83\x02\x00\xf6", 6));

    /* The count ends with the largest number that a message can hold. */
    odd_reported[2].count = INT64_MAX - 1;
    static const char largest[] = "\x45\xff\x83\x1b\x7f\xff\xff\xff\xff\xff\xff\xff\x00\xf5";
    for (int i = 0; i < 3; i++) {
        nona_node_happened(&node, 8000, 3, values);
        CHECK(answers(&node, 8000, NONA_COAP_GET, "3", false, "", largest, sizeof largest - 1));
    }

    /* Nobody follows it, so there is nothing to report. */
    nona_node_report_at(&node, 3, 0);
    CHECK(poll(&node, 1000).kind == NONA_NODE_IDLE);
}

static void test_the_end_of_time(void)
{
    nona_node node = odd_node();
    const uint64_t late = UINT64_MAX - 99;
    CHECK(answers(&node, late, NONA_COAP_GET, "2", true, "", "\x45\x60\x81\x3c\xff\x81\xf6", 7));
    nona_node_due due = poll(&node, late);
    CHECK(due.kind == NONA_NODE_WAIT && due.until == UINT64_MAX);
    odd_board.value = (nona_value){.is_there = true};
    due = poll(&node, late);
    CHECK(due.kind == NONA_NODE_WAIT && due.until == UINT64_MAX);
    due = poll(&node, UINT64_MAX);
    CHECK(due.kind == NONA_NODE_REPORT && due.number == 2);
}

/* A board without a function that its table needs would jump to nowhere when somebody asks. */
static void test_missing_functions(void)
{
    static nona_descriptor descriptor;
    static const nona_capability *const needed[] = {&ODD[1], &ODD[0], &ODD[3]};
    descriptor = simulated();
    descriptor.count = 1;
    for (int missing = 0; missing < 3; missing++) {
        nona_board board = ODD_BOARD;
        board.read = missing == 0 ? NULL : board.read;
        board.write = missing == 1 ? NULL : board.write;
        board.invoke = missing == 2 ? NULL : board.invoke;
        for (size_t i = 0; i < 4; i++) {
            nona_node node;
            descriptor.capabilities = &ODD[i];
            /* The first one can be read and written, so it needs both. */
            const bool is_needed = &ODD[i] == needed[missing] || (i == 0 && missing == 0);
            CHECK(nona_node_start(&node, &descriptor, &board,
                                  (nona_buffer){odd_space, sizeof odd_space}, odd_reported, 0) ==
                  (is_needed ? NONA_DESCRIPTOR_BAD_TABLE : NONA_DESCRIPTOR_OK));
            CHECK((node.descriptor == NULL) == is_needed);
        }
    }
}

static void test_failing_library(void)
{
    const nona_descriptor descriptor = simulated();
    nona_node node;
    nona_reported reported[3];
    calls = 0;
    failing = 1;
    memset(&node, 0xa5, sizeof node);
    CHECK(nona_node_start(&node, &descriptor, &ODD_BOARD,
                          (nona_buffer){odd_space, sizeof odd_space}, reported,
                          0) == NONA_DESCRIPTOR_FAILED);
    CHECK(node.descriptor == NULL && node.encoded.size == 0);
    failing = 0;
    CHECK(nona_node_start(&node, &descriptor, &ODD_BOARD,
                          (nona_buffer){odd_space, sizeof odd_space}, reported,
                          0) == NONA_DESCRIPTOR_OK);
    /* What cannot be written cannot be started. */
    CHECK(nona_node_start(&node, &descriptor, &ODD_BOARD, (nona_buffer){odd_space, 9}, reported,
                          0) == NONA_DESCRIPTOR_NO_SPACE);
    CHECK(node.descriptor == NULL);
}

static void test_reasons(void)
{
    /* The table in spec/00-conventions.md, section 2.2: 4.02 is 82, and 5.00 is a0. */
    static const uint8_t codes[] = {0,    0x82, 0x84, 0x84, 0x84, 0x85, 0x80, 0x80, 0x80, 0x80,
                                    0x81, 0xa3, 0xa0, 0x82, 0x80, 0x80, 0x88, 0x8d, 0x80};
    for (int number = NONA_REASON_BAD_OPTION; number <= NONA_REASON_NO_SUCH_BLOCK; number++) {
        CHECK(nona_reason_code((nona_reason)number) == codes[number]);
        for (size_t size = 0; size <= NONA_REFUSAL_MAX_SIZE; size++) {
            const nona_buffer out = buffer_of(size);
            const nona_bytes message = nona_refuse((nona_reason)number, out);
            CHECK(message.size == (size < 3 ? 0 : 3));
            if (size == 3) {
                CHECK(message.data[0] == codes[number] && message.data[1] == 0xff &&
                      message.data[2] == number);
            }
            free(out.data);
        }
    }
}

int main(int argc, char **argv)
{
    if (argc != 2 || !nona_crypto_start()) {
        fputs("the file with the vectors is missing, or the library does not start\n", stderr);
        return 1;
    }
    test_example(argv[1]);
    test_data_that_do_not_belong();
    test_entries_that_do_not_belong();
    test_long_ones();
    test_impossible_values();
    test_a_restless_board();
    test_outcomes();
    test_events();
    test_the_end_of_time();
    test_missing_functions();
    test_failing_library();
    test_reasons();
    return failures == 0 ? 0 : 1;
}
