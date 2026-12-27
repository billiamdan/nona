/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The numbers in the comments are the rows of the table in spec/03-node-interface.md, section 5.1,
 * and the code follows their order.
 */

#include "nona/node.h"

#include <string.h>

#include "nona/block.h"
#include "nona/cbor.h"
#include "nona/crypto.h"
#include "nona/reason.h"

/* How old the proof may be that a command is new, in milliseconds. */
enum { MOST_AGE = 10000, PROOF_SIZE = 8 };

static const nona_bytes NOTHING = {NULL, 0};

/* The start */

/* Whether the board has a function for everything that its descriptor lists. */
static bool can_do_all(const nona_board *board, const nona_descriptor *descriptor)
{
    for (size_t i = 0; i < descriptor->count; i++) {
        const nona_capability *one = &descriptor->capabilities[i];
        if ((board->read == NULL && (one->access & NONA_CAN_READ) != 0) ||
            (board->write == NULL && (one->access & NONA_CAN_WRITE) != 0) ||
            (board->invoke == NULL && one->kind == NONA_ACTION)) {
            return false;
        }
    }
    return true;
}

/* Three bytes in base64url (RFC 4648, section 5), which are four characters. */
static void shorten(const uint8_t hash[3], char short_hash[4])
{
    static const char letters[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const uint32_t bits = (uint32_t)hash[0] << 16 | (uint32_t)hash[1] << 8 | hash[2];
    for (size_t i = 0; i < 4; i++) {
        short_hash[i] = letters[bits >> (18 - 6 * i) & 63];
    }
}

nona_descriptor_status nona_node_start(nona_node *node, const nona_descriptor *descriptor,
                                       const nona_board *board, nona_buffer space,
                                       nona_reported *reported, uint64_t random)
{
    uint8_t hash[32];
    *node = (nona_node){0};
    nona_bytes encoded;
    const nona_descriptor_status status = nona_descriptor_write(descriptor, space, &encoded);
    if (status != NONA_DESCRIPTOR_OK) {
        return status;
    }
    if (!can_do_all(board, descriptor)) {
        return NONA_DESCRIPTOR_BAD_TABLE;
    }
    if (!nona_crypto_digest(NONA_HASH_SHA_256, &encoded, 1, (nona_buffer){hash, sizeof hash})) {
        return NONA_DESCRIPTOR_FAILED;
    }
    for (size_t i = 0; i < descriptor->count; i++) {
        reported[i] = (nona_reported){0};
    }
    *node = (nona_node){.descriptor = descriptor,
                        .board = board,
                        .reported = reported,
                        .encoded = encoded,
                        .random = random};
    memcpy(node->hash, hash, sizeof node->hash);
    shorten(hash, node->short_hash);
    return NONA_DESCRIPTOR_OK;
}

/* Values */

/* Whether the descriptor allows a value of the right type. */
static bool is_allowed(const nona_data *data, const nona_value *value)
{
    switch (data->type) {
    case NONA_DATA_TRUTH: return value->number == 0 || value->number == 1;
    case NONA_DATA_INTEGER: return value->number >= data->lowest && value->number <= data->highest;
    case NONA_DATA_CHOICE:
        return value->number >= 0 && value->number < 32 &&
               (data->choices >> value->number & 1) != 0;
    case NONA_DATA_TEXT:
        return value->bytes.size <= data->longest &&
               nona_cbor_is_text((const char *)value->bytes.data, value->bytes.size);
    default: return value->bytes.size <= data->longest;
    }
}

/* Reads a value of this type. Returns false if it is of another one. */
static bool read_value(nona_cbor_item item, nona_data_type type, nona_value *value)
{
    bool truth;
    const char *text;
    *value = (nona_value){.is_there = true};
    switch (type) {
    case NONA_DATA_TRUTH:
        if (!nona_cbor_get_bool(item, &truth)) {
            return false;
        }
        value->number = truth ? 1 : 0;
        return true;
    case NONA_DATA_TEXT:
        if (!nona_cbor_get_text(item, &text, &value->bytes.size)) {
            return false;
        }
        value->bytes.data = (const uint8_t *)text;
        return true;
    case NONA_DATA_BYTES:
        return nona_cbor_get_bytes(item, &value->bytes.data, &value->bytes.size);
    default: return nona_cbor_get_int(item, &value->number);
    }
}

/* How many items there are. It does not count further than one more than there can be. */
static size_t count_items(nona_cbor_items items)
{
    nona_cbor_item item;
    size_t count = 0;
    while (count <= NONA_MOST_VALUES && nona_cbor_next(&items, &item)) {
        count++;
    }
    return count;
}

/* 7 to 10: the values of a command, as many as the descriptor lists. */
static nona_reason read_command(nona_bytes payload, const nona_data *data, uint8_t count,
                                nona_value values[NONA_MOST_VALUES])
{
    nona_cbor_items items = {NULL, 0};
    nona_cbor_item item;
    if (payload.size > 0 &&
        (nona_cbor_read_item(payload.data, payload.size, &item) != NONA_CBOR_OK ||
         !nona_cbor_get_array(item, &items) || items.size == 0)) {
        return NONA_REASON_MALFORMED;
    }
    if (count_items(items) != count) {
        return NONA_REASON_COUNT;
    }
    for (size_t i = 0; i < count; i++) {
        if (!nona_cbor_next(&items, &item) || !read_value(item, data[i].type, &values[i])) {
            return NONA_REASON_TYPE;
        }
        if (!is_allowed(&data[i], &values[i])) {
            return NONA_REASON_OUT_OF_RANGE;
        }
    }
    return NONA_REASON_NONE;
}

/* What the node states about a capability, or about a command: a list of values. */
struct statement {
    const nona_data *data;
    uint8_t count;
    nona_value values[NONA_MOST_VALUES];
    /* If it is an event, this comes first: how often, and if it was ever, how many seconds ago. */
    bool is_event;
    uint64_t happened, seconds;
};

/* What the descriptor does not allow is not stated. */
static void leave_out_wrong_ones(struct statement *statement)
{
    for (size_t i = 0; i < statement->count; i++) {
        nona_value *value = &statement->values[i];
        value->is_there = value->is_there && is_allowed(&statement->data[i], value);
    }
}

static void put_value(nona_cbor_writer *writer, const nona_data *data, const nona_value *value)
{
    if (!value->is_there) {
        nona_cbor_put_null(writer);
        return;
    }
    switch (data->type) {
    case NONA_DATA_TRUTH: nona_cbor_put_bool(writer, value->number != 0); break;
    case NONA_DATA_TEXT:
        nona_cbor_put_text(writer, (const char *)value->bytes.data, value->bytes.size);
        break;
    case NONA_DATA_BYTES:
        nona_cbor_put_bytes(writer, value->bytes.data, value->bytes.size);
        break;
    default: nona_cbor_put_int(writer, value->number); break;
    }
}

static void put_statement(nona_cbor_writer *writer, const struct statement *statement)
{
    const size_t in_front = !statement->is_event ? 0 : statement->happened == 0 ? 1 : 2;
    nona_cbor_put_array(writer, in_front + statement->count);
    if (in_front > 0) {
        nona_cbor_put_int(writer, (int64_t)statement->happened);
    }
    if (in_front > 1) {
        nona_cbor_put_int(writer, (int64_t)statement->seconds);
    }
    for (size_t i = 0; i < statement->count; i++) {
        put_value(writer, &statement->data[i], &statement->values[i]);
    }
}

/*
 * Ends a message with this as its payload, or without any if there is nothing to state. There is
 * always enough space, and every value has passed is_allowed. So the result is only empty if the
 * board has changed one of its texts in the meantime, and it is none any more.
 */
static nona_bytes finish_with(nona_coap_writer *writer, const struct statement *statement)
{
    nona_coap_message message;
    if (statement->count > 0 || statement->is_event) {
        nona_cbor_writer payload;
        nona_cbor_item item;
        /* The first time only to see how much space it needs. */
        nona_cbor_begin(&payload, NULL, 0);
        put_statement(&payload, statement);
        const size_t size = payload.size;
        nona_cbor_begin(&payload, nona_coap_put_payload_space(writer, size), size);
        put_statement(&payload, statement);
        if (nona_cbor_finish(&payload, &item) != NONA_CBOR_OK) {
            return NOTHING;
        }
    }
    nona_coap_finish(writer, &message);
    return message.encoded;
}

/* The state of a capability */

static const nona_capability *capability_at(const nona_node *node, size_t place)
{
    return &node->descriptor->capabilities[place];
}

/* In whole seconds. If the clock has gone back, which is a fault, it is 0. */
static uint64_t time_since(uint64_t then, uint64_t now)
{
    return now >= then ? (now - then) / 1000 : 0;
}

/* How a property is now, or how an event stands. */
static void look_at(const nona_node *node, uint64_t now, size_t place, struct statement *state)
{
    const nona_capability *capability = capability_at(node, place);
    const nona_reported *reported = &node->reported[place];
    *state = (struct statement){.data = capability->values, .count = capability->value_count};
    if (capability->kind == NONA_PROPERTY) {
        node->board->read(node->board->context, capability->number, state->values);
        leave_out_wrong_ones(state);
        return;
    }
    state->is_event = true;
    state->happened = reported->count;
    if (reported->count == 0) {
        state->count = 0;
        return;
    }
    state->seconds = time_since(reported->happened_at, now);
    for (size_t i = 0; i < state->count; i++) {
        state->values[i].is_there = (reported->there >> i & 1) != 0;
        state->values[i].number = reported->numbers[i];
    }
}

/* An integer as the value of an option: in as few bytes as it needs. */
static nona_bytes shortest(uint32_t number, uint8_t bytes[4])
{
    size_t size = 0;
    for (uint32_t rest = number; rest > 0; rest >>= 8) {
        size++;
    }
    for (size_t i = size; i > 0; i--) {
        bytes[i - 1] = (uint8_t)(number & 0xff);
        number >>= 8;
    }
    return (nona_bytes){bytes, size};
}

/* No sum goes beyond the highest time there is. */
static uint64_t later(uint64_t time, uint64_t wait)
{
    return time <= UINT64_MAX - wait ? time + wait : UINT64_MAX;
}

static void remember(nona_reported *reported, const struct statement *state, uint64_t now,
                     uint32_t holds)
{
    reported->told_at = now;
    reported->latest = later(now, UINT64_C(1000) * holds);
    reported->is_followed = true;
    reported->count_told = reported->count;
    if (!state->is_event) { /* otherwise they are there already */
        reported->there = 0;
        for (size_t i = 0; i < state->count; i++) {
            reported->numbers[i] = state->values[i].number;
            reported->there = (uint8_t)(reported->there | (state->values[i].is_there ? 1u << i : 0));
        }
    }
}

/* Reports how this capability is now to whoever follows it. */
static nona_bytes report(nona_node *node, uint64_t now, size_t place, nona_buffer out)
{
    const uint32_t holds = capability_at(node, place)->holds;
    struct statement state;
    uint8_t bytes[4];
    nona_coap_writer writer;
    look_at(node, now, place, &state);
    remember(&node->reported[place], &state, now, holds);
    nona_coap_begin(&writer, out, NONA_COAP_CONTENT);
    nona_coap_put_option(&writer, NONA_COAP_OBSERVE, NOTHING);
    nona_coap_put_option(&writer, NONA_COAP_MAX_AGE, shortest(holds, bytes));
    return finish_with(&writer, &state);
}

/* Requests */

/* 2, 3: the two segments of the path of a capability, or only that of the descriptor. */
struct path {
    nona_bytes segments[2];
    size_t count; /* 3 if there are more than two */
};

static struct path path_of(nona_coap_options options)
{
    struct path path = {.count = 0};
    nona_coap_option option;
    while (nona_coap_next(&options, &option)) {
        if (option.number != NONA_COAP_URI_PATH) {
            continue;
        }
        if (path.count < 2) {
            path.segments[path.count] = option.value;
        }
        path.count += path.count < 3 ? 1 : 0;
    }
    return path;
}

static bool is(nona_bytes bytes, const char *text, size_t size)
{
    return bytes.size == size && memcmp(bytes.data, text, size) == 0;
}

static bool is_descriptor(const struct path *path)
{
    return path->count == 1 && is(path->segments[0], "d", 1);
}

/* The number of a capability in decimal digits, without a zero in front. 0 if it is none. */
static uint8_t number_in(nona_bytes digits)
{
    uint32_t number = 0;
    if (digits.size == 0 || digits.size > 3 || digits.data[0] == '0') {
        return 0;
    }
    for (size_t i = 0; i < digits.size; i++) {
        const uint8_t digit = digits.data[i];
        if (digit < '0' || digit > '9') {
            return 0;
        }
        number = 10 * number + (uint32_t)(digit - '0');
    }
    return number <= UINT8_MAX ? (uint8_t)number : 0;
}

/* Finds the capability with this number, which is not 0. Returns false if there is none. */
static bool find(const nona_node *node, uint8_t number, size_t *place)
{
    for (size_t i = 0; i < node->descriptor->count; i++) {
        if (capability_at(node, i)->number == number) {
            *place = i;
            return number != 0;
        }
    }
    return false;
}

/* 5 */
static bool is_possible(const nona_capability *capability, uint8_t code)
{
    switch (capability->kind) {
    case NONA_PROPERTY:
        return (code == NONA_COAP_GET && (capability->access & NONA_CAN_READ) != 0) ||
               (code == NONA_COAP_PUT && (capability->access & NONA_CAN_WRITE) != 0);
    case NONA_ACTION: return code == NONA_COAP_POST;
    default: return code == NONA_COAP_GET;
    }
}

static bool can_be_followed(const nona_capability *capability)
{
    return capability->pause > 0;
}

/* Chapter 2, section 1.6: the first Observe option is the integer 0, in three bytes at most. */
static bool asks_to_follow(nona_coap_message request)
{
    nona_bytes observe = NOTHING;
    if (nona_coap_find(request.options, NONA_COAP_OBSERVE, &observe) == 0 || observe.size > 3) {
        return false;
    }
    for (size_t i = 0; i < observe.size; i++) {
        if (observe.data[i] != 0) {
            return false;
        }
    }
    return true;
}

/* 6, and section 2.4 */
static nona_reason give_descriptor(const nona_node *node, nona_coap_message request,
                                   nona_buffer out, nona_bytes *answer)
{
    static const nona_reason reasons[] = {
        [NONA_BLOCK_LENGTH] = NONA_REASON_BLOCK_LENGTH,
        [NONA_BLOCK_SIZE] = NONA_REASON_BLOCK_SIZE,
        [NONA_BLOCK_NO_SUCH] = NONA_REASON_NO_SUCH_BLOCK,
    };
    nona_bytes value;
    nona_block asked;
    nona_part part;
    const bool has_block = nona_coap_find(request.options, NONA_COAP_BLOCK2, &value) > 0;
    nona_block_status status = has_block ? nona_block_read(value, &asked) : NONA_BLOCK_OK;
    if (status == NONA_BLOCK_OK) {
        status = nona_block_cut(node->encoded.size, NONA_BLOCK_LARGEST, has_block ? &asked : NULL,
                                &part);
    }
    if (status != NONA_BLOCK_OK) {
        return reasons[status];
    }
    nona_coap_writer writer;
    nona_coap_message message;
    nona_coap_begin(&writer, out, NONA_COAP_CONTENT);
    if (part.has_block) {
        const nona_block_value block = nona_block_write(part.block);
        nona_coap_put_option(&writer, NONA_COAP_ETAG, (nona_bytes){node->hash, sizeof node->hash});
        nona_coap_put_option(&writer, NONA_COAP_BLOCK2, (nona_bytes){block.bytes, block.size});
    }
    nona_coap_put_payload(&writer, (nona_bytes){node->encoded.data + part.begin, part.size});
    nona_coap_finish(&writer, &message);
    *answer = message.encoded;
    return NONA_REASON_NONE;
}

/* 11: whether the request brings back a value that this node has given out just now (section 4.2). */
static bool is_new(const nona_node *node, uint64_t now, nona_coap_message request)
{
    nona_bytes value;
    if (nona_coap_find(request.options, NONA_COAP_ECHO, &value) == 0 || value.size != PROOF_SIZE) {
        return false;
    }
    uint64_t given = 0;
    for (size_t i = 0; i < PROOF_SIZE; i++) {
        given = given << 8 | value.data[i];
    }
    /* If it was not given out since this start, this is any time, and almost never the right one. */
    const uint64_t then = given ^ node->random;
    return then <= now && now - then <= MOST_AGE;
}

/* The answer to a command without such a value. It brings one. */
static nona_bytes demand_proof(const nona_node *node, uint64_t now, nona_buffer out)
{
    uint8_t value[PROOF_SIZE];
    uint64_t number = now ^ node->random;
    for (size_t i = PROOF_SIZE; i > 0; i--) {
        value[i - 1] = (uint8_t)(number & 0xff);
        number >>= 8;
    }
    const uint8_t reason = NONA_REASON_STALE;
    nona_coap_writer writer;
    nona_coap_message message;
    nona_coap_begin(&writer, out, nona_reason_code(NONA_REASON_STALE));
    nona_coap_put_option(&writer, NONA_COAP_ECHO, (nona_bytes){value, sizeof value});
    nona_coap_put_payload(&writer, (nona_bytes){&reason, 1});
    nona_coap_finish(&writer, &message);
    return message.encoded;
}

/* 7 to 13 */
static nona_reason obey(const nona_node *node, uint64_t now, const nona_capability *capability,
                        nona_coap_message request, nona_buffer out, nona_bytes *answer)
{
    nona_value values[NONA_MOST_VALUES] = {{0}};
    const nona_reason reason =
        read_command(request.payload, capability->values, capability->value_count, values);
    if (reason != NONA_REASON_NONE) {
        return reason;
    }
    if (capability->tier >= 2 && !is_new(node, now, request)) {
        return NONA_REASON_STALE;
    }
    const nona_board *board = node->board;
    struct statement results = {.data = capability->results, .count = capability->result_count};
    const nona_board_outcome outcome =
        capability->kind == NONA_ACTION
            ? board->invoke(board->context, capability->number, values, results.values)
            : board->write(board->context, capability->number, values);
    if (outcome != NONA_BOARD_DONE) {
        return outcome == NONA_BOARD_UNAVAILABLE ? NONA_REASON_UNAVAILABLE : NONA_REASON_FAILED;
    }
    leave_out_wrong_ones(&results);
    nona_coap_writer writer;
    nona_coap_begin(&writer, out, NONA_COAP_CHANGED);
    *answer = finish_with(&writer, &results);
    return answer->size > 0 ? NONA_REASON_NONE : NONA_REASON_FAILED;
}

static nona_reason serve(nona_node *node, uint64_t now, nona_coap_message request, bool may_follow,
                         nona_buffer out, nona_node_answer *answer)
{
    static const uint16_t known[] = {NONA_COAP_URI_PATH, NONA_COAP_BLOCK2};
    const struct path path = path_of(request.options);
    nona_bytes block;
    /* 1. A second Block2 counts as an option that is not known (RFC 7252, section 5.4.5). */
    const size_t known_here = is_descriptor(&path) ? 2 : 1;
    if (nona_coap_unknown_critical(request.options, known, known_here) != 0 ||
        nona_coap_find(request.options, NONA_COAP_BLOCK2, &block) > 1) {
        return NONA_REASON_BAD_OPTION;
    }
    if (is_descriptor(&path)) {
        return request.code == NONA_COAP_GET ? give_descriptor(node, request, out, &answer->message)
                                             : NONA_REASON_METHOD;
    }
    /* 2, 3 */
    if (path.count != 2 || path.segments[0].size != sizeof node->short_hash) {
        return NONA_REASON_NO_RESOURCE;
    }
    if (!is(path.segments[0], node->short_hash, sizeof node->short_hash)) {
        return NONA_REASON_OTHER_DESCRIPTOR;
    }
    /* 4, 5 */
    size_t place;
    if (!find(node, number_in(path.segments[1]), &place)) {
        return NONA_REASON_NO_CAPABILITY;
    }
    const nona_capability *capability = capability_at(node, place);
    if (!is_possible(capability, request.code)) {
        return NONA_REASON_METHOD;
    }
    if (request.code != NONA_COAP_GET) {
        return obey(node, now, capability, request, out, &answer->message);
    }
    /* A follow that takes the place of an older one needs no room. */
    if ((may_follow || node->reported[place].is_followed) && can_be_followed(capability) &&
        asks_to_follow(request)) {
        /* This cannot fail: what can be followed has no text in it. */
        answer->follows = capability->number;
        answer->message = report(node, now, place, out);
        return NONA_REASON_NONE;
    }
    struct statement state;
    nona_coap_writer writer;
    look_at(node, now, place, &state);
    nona_coap_begin(&writer, out, NONA_COAP_CONTENT);
    answer->message = finish_with(&writer, &state);
    return answer->message.size > 0 ? NONA_REASON_NONE : NONA_REASON_FAILED;
}

void nona_node_serve(nona_node *node, uint64_t now, nona_coap_message request, bool may_follow,
                     nona_buffer out, nona_node_answer *answer)
{
    *answer = (nona_node_answer){0};
    if (out.size < NONA_NODE_ANSWER_SIZE) {
        return;
    }
    const nona_reason reason = serve(node, now, request, may_follow, out, answer);
    if (reason != NONA_REASON_NONE) {
        answer->message =
            reason == NONA_REASON_STALE ? demand_proof(node, now, out) : nona_refuse(reason, out);
    }
}

/* Reports */

/* Whether two integers differ by the step or more. It is at least 1. */
static bool differs(int64_t one, int64_t other, int64_t step)
{
    const int64_t lower = one < other ? one : other;
    const int64_t higher = one < other ? other : one;
    return lower <= INT64_MAX - step && higher >= lower + step;
}

/* Whether something is different from the last report (section 3). */
static bool has_changed(const nona_capability *capability, const nona_reported *reported,
                        const struct statement *state)
{
    if (state->is_event) {
        return reported->count != reported->count_told;
    }
    for (size_t i = 0; i < state->count; i++) {
        const bool was_there = (reported->there >> i & 1) != 0;
        const nona_value *value = &state->values[i];
        /* For everything but an integer, any difference counts. */
        const int64_t step = state->data[i].type == NONA_DATA_INTEGER ? capability->step : 1;
        if (value->is_there != was_there ||
            (was_there && differs(value->number, reported->numbers[i], step))) {
            return true;
        }
    }
    return false;
}

/* When the next report is due, as things are now. */
static uint64_t due_at(const nona_node *node, uint64_t now, size_t place)
{
    const nona_capability *capability = capability_at(node, place);
    const nona_reported *reported = &node->reported[place];
    struct statement state;
    look_at(node, now, place, &state);
    const uint64_t paused = later(reported->told_at, capability->pause);
    return has_changed(capability, reported, &state) && paused < reported->latest
               ? paused
               : reported->latest;
}

void nona_node_poll(nona_node *node, uint64_t now, nona_buffer out, nona_node_due *due)
{
    const size_t none = node->descriptor->count;
    size_t first = none;
    *due = (nona_node_due){.kind = NONA_NODE_IDLE};
    if (out.size < NONA_NODE_ANSWER_SIZE) {
        return;
    }
    for (size_t i = 0; i < node->descriptor->count; i++) {
        if (!node->reported[i].is_followed) {
            continue;
        }
        const uint64_t at = due_at(node, now, i);
        if (due->kind == NONA_NODE_IDLE || at < due->until) {
            *due = (nona_node_due){.kind = NONA_NODE_WAIT, .until = at};
        }
        /* The oldest report goes first, and of equal ones that with the lowest number. */
        if (at <= now &&
            (first == none || node->reported[i].told_at < node->reported[first].told_at)) {
            first = i;
        }
    }
    if (first != none) {
        *due = (nona_node_due){.kind = NONA_NODE_REPORT,
                               .number = capability_at(node, first)->number,
                               .message = report(node, now, first, out)};
    }
}

void nona_node_report(nona_node *node, uint64_t now, uint8_t number, nona_buffer out,
                      nona_node_due *due)
{
    size_t place;
    *due = (nona_node_due){.kind = NONA_NODE_IDLE};
    if (out.size >= NONA_NODE_ANSWER_SIZE && find(node, number, &place) &&
        node->reported[place].is_followed) {
        *due = (nona_node_due){.kind = NONA_NODE_REPORT,
                               .number = number,
                               .message = report(node, now, place, out)};
    }
}

void nona_node_happened(nona_node *node, uint64_t now, uint8_t number,
                        const nona_value values[NONA_MOST_VALUES])
{
    size_t place;
    if (!find(node, number, &place) || capability_at(node, place)->kind != NONA_EVENT) {
        return;
    }
    const nona_capability *capability = capability_at(node, place);
    nona_reported *reported = &node->reported[place];
    reported->count += reported->count < INT64_MAX ? 1 : 0;
    reported->happened_at = now;
    reported->there = 0;
    for (size_t i = 0; i < capability->value_count; i++) {
        const bool is_there = values[i].is_there && is_allowed(&capability->values[i], &values[i]);
        reported->numbers[i] = is_there ? values[i].number : 0;
        reported->there = (uint8_t)(reported->there | (is_there ? 1u << i : 0));
    }
}

void nona_node_report_at(nona_node *node, uint8_t number, uint64_t at)
{
    size_t place;
    if (find(node, number, &place) && at < node->reported[place].latest) {
        node->reported[place].latest = at;
    }
}

void nona_node_unfollow(nona_node *node, uint8_t number)
{
    size_t place;
    if (find(node, number, &place)) {
        node->reported[place].is_followed = false;
    }
}
