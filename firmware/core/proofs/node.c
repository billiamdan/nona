/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The proof that a node keeps the rules of spec/03-node-interface.md: whatever it is asked, whatever
 * its board says, whatever time it is, and in any order.
 *
 * It works by induction, as in peer.c. holds() says what is true of a node between two calls. The
 * steps of the first part start from anything for which holds() is true, make one call, and show
 * that the rules are kept and that holds() is still true. The steps of the second part are about
 * single functions of src/node.c. The first ones use models of these, which promise what is shown
 * there and no more.
 *
 * There are at most PLACES capabilities here. That is enough for one that something happens to, and
 * for another one to which nothing may happen.
 */

#include "../src/node.c"
#include "any_table.h"
#include "claims.h"

enum { PLACES = 2, MOST = 4 };

/* The numbers of the specification, once more, so that nobody changes them by accident. */
enum { TEN_SECONDS = 10000, SECOND = 1000 };
enum { GET = 1, POST = 2, PUT = 3, CONTENT = 0x45, CHANGED = 0x44 };
enum { HAS_NOT_BEGUN = 11, DID_NOT_WORK = 12, HAS_TO_PROVE = 10 };

nona_node nondet_node(void);
nona_reported nondet_reported(void);
nona_value nondet_value(void);
nona_coap_message nondet_message(void);

static nona_node node;
static nona_descriptor descriptor;
static nona_reported *reported;
static uint64_t now;
static nona_coap_message request;
static nona_buffer out;
/* For how many milliseconds a report about each of them holds. */
static uint64_t holding[PLACES];

/* Everything as it was when the step began. */
static nona_node before;
static nona_reported reported_before[PLACES];

/* What the request says. The models of what reads it take it from here. */
struct option {
    bool is_there;
    nona_bytes value;
};
static struct option observe, echo, block;
static bool has_unknown; /* an option that must not be ignored */
static bool has_two_blocks;
static struct path asked;
static uint8_t asked_number;
static uint8_t payload_reason; /* why its payload is refused, or 0 */

/* What the board and the models have seen since then. */
static struct {
    unsigned commands, reads;
    nona_board_outcome outcome;
    nona_value first[PLACES][MOST]; /* how each property was when it was first looked at */
    bool is_read[PLACES];
    nona_value last[MOST]; /* what the board has said last */
    struct statement statement;
    unsigned statements;
    nona_reason part; /* what became of a request for the descriptor */
    uint64_t then, seconds; /* the event was at this time, and that is so long ago */
} seen;

/* What is true at any time */

/* This stands for valid UTF-8. Every text can be valid here or not, and it stays like that. */
bool nona_cbor_is_text(const char *text, size_t size)
{
    CLAIM(size == 0 || __CPROVER_r_ok(text, size), "the text is there");
    return size == 0 || *(const uint8_t *)text != 0xff;
}

/* Chapter 4, section 2.2. */
static bool is_right(const nona_data *data, const nona_value *value)
{
    switch ((int)data->type) {
    case 1: return value->number == 0 || value->number == 1;
    case 2: return data->lowest <= value->number && value->number <= data->highest;
    case 3:
        return value->number >= 0 && value->number <= 31 &&
               (data->choices & (uint32_t)1 << value->number) != 0;
    case 4:
        return value->bytes.size <= data->longest &&
               nona_cbor_is_text((const char *)value->bytes.data, value->bytes.size);
    default: return value->bytes.size <= data->longest;
    }
}

static const nona_capability *at_place(size_t i)
{
    return &descriptor.capabilities[i];
}

/* The number of a character of base64url (RFC 4648, section 5), or 64. */
static uint32_t letter(char is)
{
    return is >= 'A' && is <= 'Z'   ? (uint32_t)(is - 'A')
           : is >= 'a' && is <= 'z' ? (uint32_t)(is - 'a' + 26)
           : is >= '0' && is <= '9' ? (uint32_t)(is - '0' + 52)
           : is == '-'              ? 62
           : is == '_'              ? 63
                                    : 64;
}

static bool is_there(const nona_reported *state, size_t i)
{
    return (state->there & 1u << i) != 0;
}

static bool holds(void)
{
    if (letter(node.short_hash[0]) > 63 || letter(node.short_hash[1]) > 63 ||
        letter(node.short_hash[2]) > 63 || letter(node.short_hash[3]) > 63) {
        return false;
    }
    for (size_t i = 0; i < descriptor.count; i++) {
        const nona_capability *one = at_place(i);
        const nona_reported *state = &reported[i];
        if (state->there >> one->value_count != 0 || state->count_told > state->count ||
            state->count > INT64_MAX || state->happened_at > now ||
            (state->is_followed &&
             (one->pause == 0 || (state->latest > state->told_at &&
                                  state->latest - state->told_at > holding[i])))) {
            return false;
        }
        for (size_t j = 0; j < one->value_count; j++) {
            const nona_value value = {.number = state->numbers[j]};
            if (is_there(state, j) && !is_right(&one->values[j], &value)) {
                return false;
            }
        }
    }
    return true;
}

/* Anything to begin with */

static void board_read(void *context, uint8_t number, nona_value values[MOST]);
static nona_board_outcome board_write(void *context, uint8_t number,
                                      const nona_value values[MOST]);
static nona_board_outcome board_invoke(void *context, uint8_t number,
                                       const nona_value arguments[MOST],
                                       nona_value results[MOST]);
static nona_board board = {&seen, board_read, board_write, board_invoke};

/*
 * The memory of the table and of the states. It has a fixed size, which is much less work for CBMC.
 * With the most capabilities, or the most values, the entry behind the last one is out of bounds.
 * With fewer it is there and can be anything, so that nothing can be true because of it.
 */
static nona_data first_values[MOST], second_values[MOST];
static nona_data first_results[MOST], second_results[MOST];
static nona_capability capabilities[PLACES];
static nona_reported all_reported[PLACES];

static void any_list(nona_data list[MOST])
{
    for (size_t i = 0; i < MOST; i++) {
        list[i] = nondet_data();
    }
}

/* A table that keeps the rules, as descriptor.c in this folder shows. */
static void any_table(void)
{
    any_list(first_values);
    any_list(second_values);
    any_list(first_results);
    any_list(second_results);
    for (size_t i = 0; i < PLACES; i++) {
        capabilities[i] = nondet_capability();
        capabilities[i].is_repeatable = nondet_bool();
    }
    capabilities[0].values = first_values;
    capabilities[0].results = first_results;
    capabilities[1].values = second_values;
    capabilities[1].results = second_results;
    descriptor.capabilities = capabilities;
    descriptor.count = nondet_size();
    ASSUME(descriptor.count <= PLACES);
    for (size_t i = 0; i < PLACES; i++) {
        ASSUME(i >= descriptor.count || is_good_capability(&capabilities[i]));
        ASSUME(i >= descriptor.count || capabilities[i].number >= 1);
    }
    ASSUME(descriptor.count < 2 || capabilities[0].number < capabilities[1].number);
    for (size_t i = 0; i < PLACES; i++) {
        holding[i] = UINT64_C(1000) * capabilities[i].holds;
    }
    reported = all_reported;
}

/* Where all text and bytes are, those of a request and those that the board gives. */
static nona_bytes memory;

static void begin(void)
{
    any_table();
    memory = any_bytes();
    for (size_t i = 0; i < PLACES; i++) {
        reported[i] = nondet_reported();
        reported[i].is_followed = nondet_bool();
    }
    node = nondet_node();
    node.descriptor = &descriptor;
    node.board = &board;
    node.reported = reported;
    node.encoded = any_bytes();
    ASSUME(node.encoded.size >= 1 && node.encoded.size <= 4096);
    now = nondet_uint64();
    ASSUME(now < UINT64_MAX); /* which stands for never */
    ASSUME(holds());
    out = any_buffer();
    before = node;
    for (size_t i = 0; i < PLACES; i++) {
        reported_before[i] = reported[i];
    }
}

/* What a step looks at afterwards */

static bool is_same_state(size_t i)
{
    const nona_reported *is = &reported[i], *was = &reported_before[i];
    return is->numbers[0] == was->numbers[0] && is->numbers[1] == was->numbers[1] &&
           is->numbers[2] == was->numbers[2] && is->numbers[3] == was->numbers[3] &&
           is->there == was->there && is->count == was->count &&
           is->count_told == was->count_told && is->told_at == was->told_at &&
           is->latest == was->latest && is->happened_at == was->happened_at &&
           is->is_followed == was->is_followed;
}

/* Whether nothing has changed but perhaps the state of this capability. */
static bool is_same_but_for(size_t place)
{
    for (size_t i = 0; i < descriptor.count; i++) {
        if (i != place && !is_same_state(i)) {
            return false;
        }
    }
    return node.descriptor == before.descriptor && node.board == before.board &&
           node.reported == before.reported && node.encoded.data == before.encoded.data &&
           node.encoded.size == before.encoded.size && node.random == before.random &&
           node.short_hash[0] == before.short_hash[0] &&
           node.short_hash[1] == before.short_hash[1] &&
           node.short_hash[2] == before.short_hash[2] &&
           node.short_hash[3] == before.short_hash[3];
}

/* The place of the capability with this number, or descriptor.count. */
static size_t place_of(uint8_t number)
{
    size_t place = 0;
    while (place < descriptor.count && at_place(place)->number != number) {
        place++;
    }
    return place;
}

/* Whether a request brings back a value that was given out in the last ten seconds. */
static bool proves_that_it_is_new(void)
{
    if (!echo.is_there || echo.value.size != 8) {
        return false;
    }
    const uint8_t *data = echo.value.data;
    const uint64_t value = (uint64_t)data[0] << 56 | (uint64_t)data[1] << 48 |
                           (uint64_t)data[2] << 40 | (uint64_t)data[3] << 32 |
                           (uint64_t)data[4] << 24 | (uint64_t)data[5] << 16 |
                           (uint64_t)data[6] << 8 | data[7];
    const uint64_t then = value ^ node.random;
    return now >= then && now - then <= TEN_SECONDS;
}

/*
 * Whether a statement says these values about this list, and null for what is not allowed. A text and
 * bytes are those that the board has given, so they are in its memory.
 */
static bool states(const nona_data *data, uint8_t count, const nona_value values[MOST])
{
    if (seen.statement.data != data || seen.statement.count != count) {
        return false;
    }
    for (size_t i = 0; i < count; i++) {
        const nona_value *is = &seen.statement.values[i], *was = &values[i];
        if (is->is_there != (was->is_there && is_right(&data[i], was)) ||
            (is->is_there && (is->number != was->number || is->bytes.data != was->bytes.data ||
                              is->bytes.size != was->bytes.size))) {
            return false;
        }
    }
    return true;
}

/* Whether it says how an event stands: how often, how long ago, and what it had to say. */
static bool states_event(size_t place)
{
    const nona_capability *one = at_place(place);
    const nona_reported *state = &reported_before[place];
    if (!seen.statement.is_event || seen.statement.happened != state->count ||
        (state->count > 0 &&
         (seen.then != state->happened_at || seen.statement.seconds != seen.seconds)) ||
        seen.statement.data != one->values ||
        seen.statement.count != (state->count == 0 ? 0 : one->value_count)) {
        return false;
    }
    for (size_t i = 0; i < seen.statement.count; i++) {
        const nona_value *is = &seen.statement.values[i];
        if (is->is_there != is_there(state, i) ||
            (is->is_there && is->number != state->numbers[i])) {
            return false;
        }
    }
    return true;
}

static bool states_all_of(size_t place)
{
    const nona_capability *one = at_place(place);
    return one->kind == NONA_EVENT
               ? states_event(place)
               : !seen.statement.is_event && states(one->values, one->value_count, seen.last);
}

/* Whether these are the options of a report: Observe without a value, and Max-Age. */
static bool begins_like_a_report(uint32_t holds)
{
    const uint8_t *data = out.data;
    const uint8_t size = holds < 256 ? 1 : holds < 65536 ? 2 : 3;
    uint32_t value = 0;
    for (size_t i = 0; i < size; i++) {
        value = value << 8 | data[3 + i];
    }
    return data[0] == CONTENT && data[1] == 0x60 && data[2] == (0x80 | size) && value == holds;
}

/* So long after a time, or the end of time if there is no such moment. */
static uint64_t so_long_after(uint64_t time, uint64_t wait)
{
    return UINT64_MAX - time < wait ? UINT64_MAX : time + wait;
}

/* Whether this has just been reported, and is what counts from now on. */
static bool is_noted(size_t place)
{
    const nona_capability *one = at_place(place);
    const nona_reported *is = &reported[place], *was = &reported_before[place];
    if (!is->is_followed || is->told_at != now || is->count != was->count ||
        is->count_told != is->count || is->happened_at != was->happened_at) {
        return false;
    }
    if (is->latest != so_long_after(now, holding[place])) {
        return false; /* so long it holds, or until the end of time */
    }
    if (one->kind == NONA_EVENT) {
        return is->there == was->there;
    }
    for (size_t i = 0; i < one->value_count; i++) {
        const nona_value *value = &seen.last[i];
        if (is_there(is, i) != (value->is_there && is_right(&one->values[i], value)) ||
            (is_there(is, i) && is->numbers[i] != value->number)) {
            return false;
        }
    }
    return true;
}

/* The start */

static nona_descriptor_status descriptor_status;
static uint8_t digest[32];
static bool digest_works;

nona_descriptor_status nona_descriptor_write(const nona_descriptor *of, nona_buffer into,
                                             nona_bytes *encoded)
{
    CLAIM(of == &descriptor, "the descriptor is written");
    descriptor_status = nondet_byte();
    ASSUME(descriptor_status <= NONA_DESCRIPTOR_FAILED);
    const size_t size = nondet_size();
    ASSUME(size >= 1 && size <= into.size && size <= 4096);
    *encoded = descriptor_status == NONA_DESCRIPTOR_OK ? (nona_bytes){into.data, size}
                                                       : (nona_bytes){NULL, 0};
    return descriptor_status;
}

bool nona_crypto_digest(nona_hash hash, const nona_bytes *parts, size_t count, nona_buffer into)
{
    CLAIM(hash == NONA_HASH_SHA_256 && count == 1 && parts->data == out.data &&
              into.size == 32 && __CPROVER_w_ok(into.data, 32),
          "the whole descriptor gets a hash");
    for (size_t i = 0; i < 32; i++) {
        into.data[i] = digest[i] = nondet_byte();
    }
    digest_works = nondet_bool();
    return digest_works;
}

/* Whether the descriptor lists something for which this board has no function. */
static bool needs_more_than(const nona_board *given, size_t place)
{
    const nona_capability *one = at_place(place);
    return (given->read == NULL && one->kind == NONA_PROPERTY && one->access % 2 == 1) ||
           (given->write == NULL && (one->access == 2 || one->access == 3 || one->access == 7)) ||
           (given->invoke == NULL && one->kind == NONA_ACTION);
}

void step_start(void)
{
    any_table();
    for (size_t i = 0; i < PLACES; i++) {
        reported[i] = nondet_reported();
    }
    out = any_buffer();
    ASSUME(out.size >= 1);
    const uint64_t random = nondet_uint64();
    nona_board given = board;
    given.read = nondet_bool() ? NULL : given.read;
    given.write = nondet_bool() ? NULL : given.write;
    given.invoke = nondet_bool() ? NULL : given.invoke;
    node = nondet_node();
    const nona_descriptor_status status =
        nona_node_start(&node, &descriptor, &given, out, reported, random);
    if (status != NONA_DESCRIPTOR_OK) {
        REACHED("no start");
        const bool is_too_much = (descriptor.count > 0 && needs_more_than(&given, 0)) ||
                                 (descriptor.count > 1 && needs_more_than(&given, 1));
        CLAIM(status == descriptor_status ||
                  (status == NONA_DESCRIPTOR_BAD_TABLE && is_too_much) ||
                  (status == NONA_DESCRIPTOR_FAILED && !digest_works),
              "it says why");
        CLAIM(node.descriptor == NULL && node.encoded.size == 0, "and there is nothing");
        return;
    }
    REACHED("a start");
    CLAIM(descriptor_status == NONA_DESCRIPTOR_OK && digest_works, "the descriptor is right");
    CLAIM(holds(), "it begins as it should");
    const size_t any = nondet_size(), at = nondet_size();
    ASSUME(any < descriptor.count || descriptor.count == 0);
    CLAIM(descriptor.count == 0 || (!reported[any].is_followed && reported[any].count == 0),
          "nothing is followed, and nothing has happened");
    CLAIM(descriptor.count == 0 || !needs_more_than(&given, any),
          "the board has a function for everything that somebody can ask for");
    ASSUME(at < sizeof node.hash);
    CLAIM(node.hash[at] == digest[at], "it has the beginning of the hash");
    const uint32_t one = letter(node.short_hash[0]), two = letter(node.short_hash[1]),
                   three = letter(node.short_hash[2]), four = letter(node.short_hash[3]);
    CLAIM(one < 64 && two < 64 && three < 64 && four < 64, "the short hash is text");
    CLAIM((one << 18 | two << 12 | three << 6 | four) ==
              ((uint32_t)digest[0] << 16 | (uint32_t)digest[1] << 8 | digest[2]),
          "and says the first three bytes");
    CLAIM(node.random == random && node.board == &given, "it has what it was given");
}

/* Requests */

/* Whether the request was made for this descriptor. */
static bool names_this_descriptor(void)
{
    return asked.count == 2 && asked.segments[0].size == 4 &&
           asked.segments[0].data[0] == (uint8_t)node.short_hash[0] &&
           asked.segments[0].data[1] == (uint8_t)node.short_hash[1] &&
           asked.segments[0].data[2] == (uint8_t)node.short_hash[2] &&
           asked.segments[0].data[3] == (uint8_t)node.short_hash[3];
}

/* Whether it names a capability of it, and which. */
static bool names_a_capability(size_t *place)
{
    *place = place_of(asked_number);
    return names_this_descriptor() && *place < descriptor.count;
}

/* Whether this capability can be used in this way: chapter 3, section 1.1. */
static bool has_use(const nona_capability *one, uint8_t code)
{
    return one->kind == NONA_PROPERTY ? (code == GET && (one->access == 1 || one->access == 3 ||
                                                         one->access == 5 || one->access == 7)) ||
                                            (code == PUT && (one->access == 2 ||
                                                             one->access == 3 || one->access == 7))
           : one->kind == NONA_ACTION ? code == POST
                                      : code == GET;
}

/* The first of rows 1 to 3 of the table in section 5.1 that applies, or of those about blocks. */
static int first_row(void)
{
    if (has_unknown || has_two_blocks) {
        return 1;
    }
    if (asked.count == 1 && asked.segments[0].size == 1 && asked.segments[0].data[0] == 'd') {
        return request.code == GET ? (int)seen.part : 5;
    }
    if (asked.count != 2 || asked.segments[0].size != 4) {
        return 2;
    }
    return names_this_descriptor() ? 0 : 3;
}

/* The arguments of a command, or the values that a property gets. */
static void check_command(uint8_t number, const nona_value values[MOST], uint8_t code)
{
    size_t place;
    CLAIM(seen.commands == 0, "it is done once at most");
    seen.commands++;
    CLAIM(request.code == code, "it was asked for with this method");
    CLAIM(!has_unknown && !has_two_blocks, "nothing in it is unknown that must not be ignored");
    CLAIM(names_a_capability(&place) && number == asked_number, "and with this path");
    const nona_capability *one = at_place(place);
    CLAIM(has_use(one, code), "it is possible");
    CLAIM(payload_reason == 0, "its values have passed the check");
    const size_t any = nondet_size();
    ASSUME(any < MOST);
    CLAIM(any >= one->value_count ||
              (values[any].is_there && is_right(&one->values[any], &values[any])),
          "each of them is there and allowed");
    CLAIM(any < one->value_count || !values[any].is_there, "and there are no others");
    CLAIM(one->tier == 1 || proves_that_it_is_new(), "it was new not longer than ten seconds ago");
}

/* Anything that a board can say. A text and bytes are in some memory, if they are there. */
static void any_values(nona_value values[MOST])
{
    for (size_t i = 0; i < MOST; i++) {
        values[i] = nondet_value();
        values[i].is_there = nondet_bool();
        if (values[i].is_there) {
            values[i].bytes.data = memory.data;
            ASSUME(values[i].bytes.size <= memory.size);
        }
    }
}

static bool are_empty(const nona_value values[MOST])
{
    const size_t any = nondet_size();
    ASSUME(any < MOST);
    return !values[any].is_there && values[any].number == 0 && values[any].bytes.size == 0;
}

static void board_read(void *context, uint8_t number, nona_value values[MOST])
{
    const size_t place = place_of(number);
    CLAIM(context == &seen, "the board gets its context");
    CLAIM(place < descriptor.count && at_place(place)->kind == NONA_PROPERTY &&
              at_place(place)->access % 2 == 1,
          "only a property that can be read is read");
    CLAIM(are_empty(values), "its values are empty at first");
    any_values(values);
    seen.reads++;
    for (size_t i = 0; i < MOST; i++) {
        seen.last[i] = values[i];
        if (!seen.is_read[place]) {
            seen.first[place][i] = values[i];
        }
    }
    seen.is_read[place] = true;
}

static nona_board_outcome board_write(void *context, uint8_t number, const nona_value values[MOST])
{
    CLAIM(context == &seen, "the board gets its context");
    check_command(number, values, PUT);
    seen.outcome = nondet_byte();
    return seen.outcome;
}

static nona_board_outcome board_invoke(void *context, uint8_t number,
                                       const nona_value arguments[MOST], nona_value results[MOST])
{
    CLAIM(context == &seen, "the board gets its context");
    check_command(number, arguments, POST);
    CLAIM(are_empty(results), "its results are empty at first");
    any_values(results);
    for (size_t i = 0; i < MOST; i++) {
        seen.last[i] = results[i];
    }
    seen.outcome = nondet_byte();
    return seen.outcome;
}

static struct option any_option(void)
{
    return (struct option){nondet_bool(), any_bytes()};
}

/* Any request. The bytes of its path and of its options can be anything as well. */
static void any_request(void)
{
    request = nondet_message();
    request.payload = any_bytes();
    observe = any_option();
    echo = any_option();
    block = any_option();
    has_unknown = nondet_bool();
    has_two_blocks = block.is_there && nondet_bool();
    asked.count = nondet_size();
    ASSUME(asked.count <= 3);
    asked.segments[0] = any_bytes();
    asked.segments[1] = any_bytes();
    asked_number = nondet_byte();
    payload_reason = nondet_byte();
    ASSUME(payload_reason == 0 || (payload_reason >= 6 && payload_reason <= 9));
}

/* Whether the answer is a refusal for this reason, with the code that belongs to it. */
static bool is_refusal(nona_bytes answer, int reason)
{
    const uint8_t code = nona_reason_code((nona_reason)reason);
    if (reason != HAS_TO_PROVE) {
        return answer.size == 3 && answer.data[0] == code && answer.data[1] == 0xff &&
               answer.data[2] == reason;
    }
    /* It brings the time of the node, for the next try: an Echo option with eight bytes. */
    return answer.size == 13 && answer.data[0] == code && answer.data[1] == 0xd8 &&
           answer.data[2] == 252 - 13 && answer.data[11] == 0xff && answer.data[12] == reason;
}

/* Asks the node. Returns false if there is no room for an answer, and then nothing is done. */
static bool serve_any(bool may_follow, nona_node_answer *answer)
{
    nona_node_serve(&node, now, request, may_follow, out, answer);
    if (out.size < 1088) {
        CLAIM(answer->message.size == 0 && answer->follows == 0 && seen.commands == 0 &&
                  is_same_but_for(PLACES),
              "without room for the answer nothing is done");
        return false;
    }
    CLAIM(answer->message.size > 0 && answer->message.data == out.data &&
              answer->message.size <= out.size,
          "there is always an answer");
    return true;
}

/* Whether it is refused because of its options, of its path or of a block. The answer says so. */
static bool is_refused_early(const nona_node_answer *answer)
{
    const int reason = first_row();
    if (reason != 0) {
        REACHED("a request that is refused");
        CLAIM(is_refusal(answer->message, reason), "the first row that applies gives the reason");
        CLAIM(seen.commands == 0 && seen.reads == 0 && answer->follows == 0, "nothing is done");
    }
    return reason != 0;
}

/* Whether there is no such capability, or it cannot be used like that. */
static bool is_refused_late(const nona_node_answer *answer, size_t *place)
{
    const bool is_named = names_a_capability(place);
    if (is_named && has_use(at_place(*place), request.code)) {
        return false;
    }
    REACHED("another number, or another method");
    CLAIM(is_refusal(answer->message, is_named ? 5 : 4), "the answer says which of the two");
    CLAIM(seen.commands == 0 && seen.reads == 0 && answer->follows == 0, "nothing is done");
    return true;
}

/* A GET changes nothing but what is followed. */
void step_serve_get(void)
{
    begin();
    any_request();
    ASSUME(request.code == GET);
    const bool may_follow = nondet_bool();
    nona_node_answer answer;
    size_t place;
    if (!serve_any(may_follow, &answer)) {
        return;
    }
    CLAIM(seen.commands == 0, "to ask for something changes nothing");
    if (answer.follows == 0) {
        CLAIM(is_same_but_for(PLACES), "also here");
    }
    if (is_refused_early(&answer)) {
        return;
    }
    const uint8_t code = answer.message.data[0];
    if (asked.count == 1) {
        REACHED("the descriptor");
        CLAIM(code == CONTENT && answer.follows == 0, "it is given out");
        return;
    }
    if (is_refused_late(&answer, &place)) {
        return;
    }
    const nona_capability *one = at_place(place);
    const bool is_followed = (may_follow || reported_before[place].is_followed) &&
                             one->pause > 0 && observe.is_there &&
                             observe.value.size <= 3 &&
                             (observe.value.size < 1 || observe.value.data[0] == 0) &&
                             (observe.value.size < 2 || observe.value.data[1] == 0) &&
                             (observe.value.size < 3 || observe.value.data[2] == 0);
    CLAIM(seen.statements == 1 && states_all_of(place), "it states how things are");
    CLAIM(code == CONTENT, "that is the answer");
    CLAIM(answer.follows == (is_followed ? one->number : 0), "it is followed if that is asked");
    if (is_followed) {
        REACHED("it is followed from now on");
        CLAIM(begins_like_a_report(one->holds) && is_noted(place), "with the first report");
        CLAIM(holds() && is_same_but_for(place), "and nothing else changes");
    } else {
        REACHED("it is read");
    }
}

/* Any other request can only change what the board does, and changes nothing in the node. */
void step_serve_command(void)
{
    begin();
    any_request();
    ASSUME(request.code != GET);
    nona_node_answer answer;
    size_t place;
    if (!serve_any(nondet_bool(), &answer)) {
        return;
    }
    CLAIM(is_same_but_for(PLACES) && answer.follows == 0, "a command follows nothing");
    if (is_refused_early(&answer) || is_refused_late(&answer, &place)) {
        return;
    }
    const nona_capability *one = at_place(place);
    CLAIM(seen.reads == 0, "nothing is read");
    if (payload_reason != 0) {
        REACHED("a payload that is refused");
        CLAIM(is_refusal(answer.message, payload_reason) && seen.commands == 0, "nothing is done");
        return;
    }
    if (one->tier >= 2 && !proves_that_it_is_new()) {
        REACHED("a command that has to prove that it is new");
        CLAIM(is_refusal(answer.message, HAS_TO_PROVE) && seen.commands == 0, "nothing is done");
        return;
    }
    CLAIM(seen.commands == 1, "every other command is carried out");
    if (one->tier >= 2) {
        REACHED("a command that could do harm");
    } else {
        REACHED("a routine command");
    }
    if (seen.outcome != NONA_BOARD_DONE) {
        REACHED("it did not work");
        CLAIM(is_refusal(answer.message, seen.outcome == NONA_BOARD_UNAVAILABLE ? HAS_NOT_BEGUN
                                                                               : DID_NOT_WORK),
              "the answer says whether it has begun");
        return;
    }
    REACHED("it is done");
    CLAIM(answer.message.data[0] == CHANGED && seen.statements == 1, "the answer says so");
    CLAIM(!seen.statement.is_event &&
              (one->kind == NONA_ACTION ? states(one->results, one->result_count, seen.last)
                                        : seen.statement.count == 0),
          "and has the results");
}

/* Reports */

/* Whether two integers are this far apart. It is at least 1. */
static bool is_apart(int64_t a, int64_t b, int64_t step)
{
    return a >= b ? b <= INT64_MAX - step && a >= b + step : a <= INT64_MAX - step && b >= a + step;
}

/* Whether anything is different from the last report, as section 3 says it. */
static bool is_different(size_t place)
{
    const nona_capability *one = at_place(place);
    const nona_reported *was = &reported_before[place];
    if (one->kind == NONA_EVENT) {
        return was->count != was->count_told;
    }
    for (size_t i = 0; i < one->value_count; i++) {
        const nona_value value = seen.first[place][i];
        const bool is = value.is_there && is_right(&one->values[i], &value);
        if (is != is_there(was, i) ||
            (is && is_apart(value.number, was->numbers[i],
                            one->values[i].type == NONA_DATA_INTEGER ? one->step : 1))) {
            return true;
        }
    }
    return false;
}

/*
 * Whether the next report of this one is due at a certain time or before: in any case then, or
 * because something is different and the pause is over.
 */
static bool is_due_by(size_t place, uint64_t time)
{
    const nona_reported *was = &reported_before[place];
    return time >= was->latest || (time >= was->told_at && is_different(place) &&
                                   time - was->told_at >= at_place(place)->pause);
}

void step_poll(void)
{
    begin();
    nona_node_due due;
    nona_node_poll(&node, now, out, &due);
    CLAIM(seen.commands == 0, "no command is given");
    if (out.size < 1088) {
        CLAIM(due.kind == NONA_NODE_IDLE && is_same_but_for(PLACES), "without room nothing goes");
        return;
    }
    const size_t any = nondet_size();
    ASSUME(any < PLACES);
    const bool is_followed = any < descriptor.count && reported_before[any].is_followed;
    if (due.kind == NONA_NODE_IDLE) {
        REACHED("nothing is followed");
        CLAIM(!is_followed && is_same_but_for(PLACES), "there is nothing to do");
        return;
    }
    if (due.kind == NONA_NODE_WAIT) {
        REACHED("nothing is due");
        CLAIM(due.until > now && is_same_but_for(PLACES), "it is for later");
        CLAIM(!is_followed || !is_due_by(any, due.until - 1), "and nothing is due before");
        return;
    }
    CLAIM(due.kind == NONA_NODE_REPORT, "there is nothing else");
    const size_t place = place_of(due.number);
    CLAIM(place < descriptor.count && reported_before[place].is_followed, "somebody follows it");
    CLAIM(is_due_by(place, now), "its time has come");
    CLAIM(due.message.size > 0 && due.message.data == out.data && due.message.size <= out.size,
          "there is a message");
    CLAIM(begins_like_a_report(at_place(place)->holds) && states_all_of(place),
          "it says how things are, and for how long that counts");
    CLAIM(holds() && is_same_but_for(place) && is_noted(place), "that is noted");
    if (is_followed && any != place && is_due_by(any, now)) {
        REACHED("another one is due");
        const uint64_t its = reported_before[any].told_at, this = reported_before[place].told_at;
        CLAIM(this < its || (this == its && place < any), "this one is older, or comes first");
    }
    const uint64_t told_at = reported_before[place].told_at;
    if (reported_before[place].latest == so_long_after(told_at, holding[place])) {
        REACHED("the last report has gone out");
        CLAIM(now - told_at >= at_place(place)->pause,
              "then there are never more reports than the descriptor says");
    }
}

/* The turn of a report has come. */
void step_report(void)
{
    begin();
    const uint8_t number = nondet_byte();
    nona_node_due due;
    nona_node_report(&node, now, number, out, &due);
    const size_t place = place_of(number);
    CLAIM(seen.commands == 0, "no command is given");
    if (out.size < 1088 || place == descriptor.count || !reported_before[place].is_followed) {
        CLAIM(due.kind == NONA_NODE_IDLE && due.message.size == 0 && is_same_but_for(PLACES),
              "nobody follows it, or there is no room");
        return;
    }
    REACHED("a report");
    CLAIM(due.kind == NONA_NODE_REPORT && due.number == number && due.message.size > 0 &&
              due.message.data == out.data && due.message.size <= out.size,
          "there is a message");
    CLAIM(begins_like_a_report(at_place(place)->holds) && states_all_of(place),
          "it says how things are, and for how long that counts");
    CLAIM(holds() && is_same_but_for(place) && is_noted(place), "that is noted");
}

/* What changes the state besides */

void step_happened(void)
{
    begin();
    const uint8_t number = nondet_byte();
    nona_value values[MOST];
    any_values(values);
    nona_node_happened(&node, now, number, values);
    const size_t place = place_of(number);
    CLAIM(seen.commands == 0 && seen.reads == 0, "the board has nothing to do with it");
    CLAIM(holds(), "holds() is still true");
    if (place == descriptor.count || at_place(place)->kind != NONA_EVENT) {
        CLAIM(is_same_but_for(PLACES), "there is no such event");
        return;
    }
    REACHED("an event");
    const nona_reported *is = &reported[place], *was = &reported_before[place];
    CLAIM(is_same_but_for(place), "nothing else changes");
    CLAIM(is->count == was->count + 1 || was->count == INT64_MAX, "it has happened once more");
    CLAIM(is->happened_at == now, "and that was now");
    CLAIM(is->count_told == was->count_told && is->told_at == was->told_at &&
              is->latest == was->latest && is->is_followed == was->is_followed,
          "nobody has heard of that yet");
    const size_t any = nondet_size();
    if (any < at_place(place)->value_count) {
        const bool is_known = values[any].is_there &&
                              is_right(&at_place(place)->values[any], &values[any]);
        CLAIM(is_there(is, any) == is_known, "what is not allowed counts as not known");
        CLAIM(!is_known || is->numbers[any] == values[any].number, "and the rest is kept");
    }
}

void step_report_at(void)
{
    begin();
    const uint8_t number = nondet_byte();
    const uint64_t at = nondet_uint64();
    nona_node_report_at(&node, number, at);
    const size_t place = place_of(number);
    CLAIM(holds() && is_same_but_for(place), "nothing else changes");
    if (place < descriptor.count) {
        REACHED("a capability");
        const nona_reported *is = &reported[place], *was = &reported_before[place];
        CLAIM(is->latest <= at && (is->latest == at || is->latest == was->latest),
              "its report goes out then, or sooner if it was due sooner");
        CLAIM(is->is_followed == was->is_followed && is->told_at == was->told_at &&
                  is->count_told == was->count_told,
              "and the last one stays the last one");
    }
}

void step_unfollow(void)
{
    begin();
    const uint8_t number = nondet_byte();
    nona_node_unfollow(&node, number);
    const size_t place = place_of(number);
    CLAIM(holds() && is_same_but_for(place), "nothing else changes");
    if (place < descriptor.count) {
        REACHED("a capability");
        CLAIM(!reported[place].is_followed, "nobody follows it");
    }
}

/* Single functions, and the models that promise the same */

void step_is_allowed(void)
{
    const nona_data data = nondet_data();
    nona_value value = nondet_value();
    value.bytes = any_bytes();
    ASSUME(is_good_data(&data));
    CLAIM(is_allowed(&data, &value) == is_right(&data, &value), "exactly these values are allowed");
    if (data.type == NONA_DATA_CHOICE) {
        REACHED("a choice");
        const uint8_t number = nondet_byte();
        ASSUME(number < 32);
        value.number = number;
        CLAIM(is_allowed(&data, &value) == (data.choices / (UINT32_C(1) << number) % 2 == 1),
              "each choice that the descriptor lists");
    }
}

void step_time_since(void)
{
    const uint64_t then = nondet_uint64(), later_on = nondet_uint64();
    const uint64_t seconds = time_since(then, later_on);
    if (later_on < then) {
        CLAIM(seconds == 0, "the clock has gone back");
        return;
    }
    REACHED("some time");
    CLAIM(seconds <= UINT64_MAX / SECOND, "it is a small number");
    const uint64_t rest = later_on - then - seconds * SECOND;
    CLAIM(seconds * SECOND <= later_on - then && rest < SECOND, "whole seconds, rounded down");
}

/* A division is hard work for CBMC, so the large steps get any number. */
uint64_t model_time_since(uint64_t then, uint64_t later_on)
{
    CLAIM(later_on == now, "it is now");
    seen.then = then;
    seen.seconds = nondet_uint64();
    ASSUME(seen.seconds <= UINT64_MAX / SECOND);
    return seen.seconds;
}

/* Which CBOR item a value is. The items of a payload are whatever this says. A choice is an integer. */
static nona_data_type any_type(void)
{
    const uint8_t type = nondet_byte();
    ASSUME(type >= 1 && type <= 5 && type != NONA_DATA_CHOICE);
    return type;
}

static struct {
    size_t next; /* so many items have been taken out of the payload */
    size_t count;
    nona_data_type types[MOST];
    nona_value values[MOST];
    bool is_item, is_array;
} content;

nona_cbor_status nona_cbor_read_item(const uint8_t *data, size_t size, nona_cbor_item *item)
{
    CLAIM(data == request.payload.data && size == request.payload.size, "the payload is checked");
    *item = content.is_item ? (nona_cbor_item){data, size} : (nona_cbor_item){NULL, 0};
    return content.is_item ? NONA_CBOR_OK : NONA_CBOR_TRUNCATED;
}

/* What an array holds. Its size says how many items are left, which is all that matters here. */
bool nona_cbor_get_array(nona_cbor_item item, nona_cbor_items *items)
{
    CLAIM(content.is_item && item.data == request.payload.data, "it has passed the check");
    if (content.is_array) {
        *items = (nona_cbor_items){item.data, content.count};
    }
    return content.is_array;
}

bool nona_cbor_next(nona_cbor_items *items, nona_cbor_item *item)
{
    if (items->size == 0) {
        return false;
    }
    content.next = content.count - items->size;
    items->size--;
    *item = (nona_cbor_item){request.payload.data, 1};
    return true;
}

bool nona_cbor_get_bool(nona_cbor_item item, bool *value)
{
    CLAIM(item.size > 0 && content.next < MOST, "there is an item");
    *value = content.values[content.next].number == 1;
    return content.types[content.next] == NONA_DATA_TRUTH;
}

bool nona_cbor_get_int(nona_cbor_item item, int64_t *value)
{
    CLAIM(item.size > 0 && content.next < MOST, "there is an item");
    *value = content.values[content.next].number;
    return content.types[content.next] == NONA_DATA_INTEGER;
}

bool nona_cbor_get_bytes(nona_cbor_item item, const uint8_t **bytes, size_t *size)
{
    CLAIM(item.size > 0 && content.next < MOST, "there is an item");
    *bytes = content.values[content.next].bytes.data;
    *size = content.values[content.next].bytes.size;
    return content.types[content.next] == NONA_DATA_BYTES;
}

bool nona_cbor_get_text(nona_cbor_item item, const char **text, size_t *size)
{
    CLAIM(item.size > 0 && content.next < MOST, "there is an item");
    *text = (const char *)content.values[content.next].bytes.data;
    *size = content.values[content.next].bytes.size;
    return content.types[content.next] == NONA_DATA_TEXT;
}

/* Whether an item of the payload is of the type that the descriptor lists. */
static bool is_of_type(const nona_data *data, size_t i)
{
    const nona_data_type type = content.types[i];
    return type == data->type || (type == NONA_DATA_INTEGER && data->type == NONA_DATA_CHOICE);
}

void step_read_command(void)
{
    const uint8_t count = nondet_byte();
    const nona_data *data = any_data_of(count);
    ASSUME(count <= MOST);
    nona_value values[MOST] = {{0}};
    size_t wrong = 0; /* the first item that is not as the descriptor says */
    request.payload = any_bytes();
    content.is_item = nondet_bool();
    content.is_array = content.is_item && nondet_bool();
    content.count = content.is_array ? nondet_size() : 0;
    for (size_t i = 0; i < MOST; i++) {
        content.types[i] = any_type();
        content.values[i] = nondet_value();
        content.values[i].bytes = any_bytes();
        ASSUME(content.types[i] != NONA_DATA_TRUTH || content.values[i].number == 0 ||
               content.values[i].number == 1);
        ASSUME(i >= count || is_good_data(&data[i]));
        wrong += wrong == i && i < count && is_of_type(&data[i], i) &&
                         is_right(&data[i], &content.values[i])
                     ? 1
                     : 0;
    }
    const nona_reason reason = read_command(request.payload, data, count, values);
    if (reason == NONA_REASON_NONE) {
        REACHED("a command");
        CLAIM(request.payload.size == 0 ? count == 0 : content.is_array && content.count > 0,
              "it is empty, or an array in the strict form with something in it");
        CLAIM((request.payload.size == 0 || content.count == count) && wrong == count,
              "with exactly the values that are listed");
        const size_t any = nondet_size();
        ASSUME(any < MOST);
        CLAIM(values[any].is_there == (any < count), "all of them are there");
        if (any < count && data[any].type >= NONA_DATA_TEXT) {
            CLAIM(values[any].bytes.data == content.values[any].bytes.data &&
                      values[any].bytes.size == content.values[any].bytes.size,
                  "a text and bytes as they are");
        } else if (any < count) {
            CLAIM(values[any].number == content.values[any].number, "and a number, too");
        }
    } else if (reason == NONA_REASON_MALFORMED) {
        REACHED("no array");
        CLAIM(request.payload.size > 0 && (!content.is_array || content.count == 0),
              "it is not an array with anything in it");
    } else if (reason == NONA_REASON_COUNT) {
        REACHED("too many, or too few");
        CLAIM(request.payload.size == 0 ? count > 0 : content.count != count, "they do not match");
    } else {
        REACHED("a wrong value");
        CLAIM(wrong < count, "one of them is wrong");
        CLAIM(reason == (is_of_type(&data[wrong], wrong) ? NONA_REASON_OUT_OF_RANGE
                                                        : NONA_REASON_TYPE),
              "the first one gives the reason");
    }
}

nona_reason model_read_command(nona_bytes payload, const nona_data *data, uint8_t count,
                               nona_value values[MOST])
{
    size_t place;
    CLAIM(names_a_capability(&place) && data == at_place(place)->values &&
              count == at_place(place)->value_count,
          "its values are those of this capability");
    CLAIM(payload.data == request.payload.data && payload.size == request.payload.size,
          "the payload is read");
    for (size_t i = 0; i < count; i++) {
        values[i] = nondet_value();
        values[i].is_there = true;
        values[i].bytes.data = memory.data;
        ASSUME(values[i].bytes.size <= memory.size);
        ASSUME(payload_reason != 0 || is_right(&data[i], &values[i]));
    }
    return (nona_reason)payload_reason;
}

/* This writer of CBOR notes one of the items, any one. */
static struct {
    size_t missing;
    size_t count;
    size_t wanted;
    nona_data_type type;
    bool is_null;
    int64_t number;
    nona_bytes bytes;
} written;

void nona_cbor_begin(nona_cbor_writer *writer, uint8_t *buffer, size_t capacity)
{
    CLAIM(capacity == 0 || __CPROVER_w_ok(buffer, capacity), "the buffer is as large as that");
    *writer = (nona_cbor_writer){.data = buffer, .capacity = capacity, .size = 0};
    written.missing = 1;
    written.count = 0;
}

/* The size of an integer, or of what stands in front of a content (chapter 0, section 1.2). */
static size_t head_size(uint64_t number)
{
    return number < 24 ? 1 : number < 256 ? 2 : number < 65536 ? 3 : number <= UINT32_MAX ? 5 : 9;
}

static bool put_one(nona_cbor_writer *writer, size_t size)
{
    CLAIM(written.missing > 0, "nothing stands behind the end");
    written.missing--;
    writer->size += size;
    return written.count++ == written.wanted;
}

void nona_cbor_put_array(nona_cbor_writer *writer, size_t items)
{
    CLAIM(written.count == 0, "there is one array, around everything");
    put_one(writer, head_size(items));
    written.missing += items;
}

void nona_cbor_put_null(nona_cbor_writer *writer)
{
    if (put_one(writer, 1)) {
        written.is_null = true;
    }
}

void nona_cbor_put_bool(nona_cbor_writer *writer, bool value)
{
    if (put_one(writer, 1)) {
        written.is_null = false;
        written.type = NONA_DATA_TRUTH;
        written.number = value ? 1 : 0;
    }
}

void nona_cbor_put_int(nona_cbor_writer *writer, int64_t value)
{
    if (put_one(writer, head_size(value < 0 ? (uint64_t)(-1 - value) : (uint64_t)value))) {
        written.is_null = false;
        written.type = NONA_DATA_INTEGER;
        written.number = value;
    }
}

static void put_content(nona_cbor_writer *writer, nona_data_type type, nona_bytes bytes)
{
    CLAIM(bytes.size == 0 || __CPROVER_r_ok(bytes.data, bytes.size), "what is written is there");
    if (put_one(writer, head_size(bytes.size) + bytes.size)) {
        written.is_null = false;
        written.type = type;
        written.bytes = bytes;
    }
}

void nona_cbor_put_bytes(nona_cbor_writer *writer, const uint8_t *bytes, size_t size)
{
    put_content(writer, NONA_DATA_BYTES, (nona_bytes){bytes, size});
}

void nona_cbor_put_text(nona_cbor_writer *writer, const char *text, size_t size)
{
    CLAIM(nona_cbor_is_text(text, size), "it is a text");
    put_content(writer, NONA_DATA_TEXT, (nona_bytes){(const uint8_t *)text, size});
}

/* A text that was valid when it was looked at still is. Nothing changes it here. */
nona_cbor_status nona_cbor_finish(const nona_cbor_writer *writer, nona_cbor_item *item)
{
    CLAIM(written.missing == 0, "everything that was announced is there");
    const bool fits = writer->size <= writer->capacity;
    *item = fits ? (nona_cbor_item){writer->data, writer->size} : (nona_cbor_item){NULL, 0};
    return fits ? NONA_CBOR_OK : NONA_CBOR_NO_SPACE;
}

/* The most that a message has in front of its payload here: a code and the options of a report. */
enum { MOST_BEFORE = 7 };

void step_finish_with(void)
{
    struct statement statement = {.count = nondet_byte(),
                                  .is_event = nondet_bool(),
                                  .happened = nondet_uint64(),
                                  .seconds = nondet_uint64()};
    ASSUME(statement.count <= MOST && statement.happened <= INT64_MAX);
    ASSUME(statement.seconds <= UINT64_MAX / SECOND);
    ASSUME(!statement.is_event || statement.happened > 0 || statement.count == 0);
    const nona_data *data = any_data_of(statement.count);
    statement.data = data;
    memory = any_bytes();
    any_values(statement.values);
    for (size_t i = 0; i < statement.count; i++) {
        ASSUME(is_good_data(&data[i]) &&
               (!statement.values[i].is_there || is_right(&data[i], &statement.values[i])));
        ASSUME(!statement.is_event || is_good_number(&data[i]));
    }
    out = any_buffer();
    ASSUME(out.size >= 1088);
    nona_coap_writer writer;
    const uint8_t age[] = {nondet_byte(), nondet_byte(), nondet_byte(), nondet_byte()};
    nona_coap_begin(&writer, out, CONTENT);
    if (nondet_bool()) {
        nona_coap_put_option(&writer, NONA_COAP_OBSERVE, NOTHING);
        nona_coap_put_option(&writer, NONA_COAP_MAX_AGE, (nona_bytes){age, sizeof age});
    }
    CLAIM(writer.size <= MOST_BEFORE, "that is all that can stand in front");
    const size_t start = writer.size;
    written.wanted = nondet_size();
    const nona_bytes answer = finish_with(&writer, &statement);
    REACHED("a message");
    CLAIM(answer.size > 0 && answer.data == out.data && answer.size <= out.size,
          "it is in the buffer, whatever is stated");
    if (statement.count == 0 && !statement.is_event) {
        REACHED("nothing is stated");
        CLAIM(answer.size == start, "then there is no payload");
        return;
    }
    const size_t in_front = !statement.is_event ? 0 : statement.happened == 0 ? 1 : 2;
    CLAIM(written.missing == 0 && written.count == 1 + in_front + statement.count,
          "the payload is an array with everything in it");
    CLAIM(answer.size > start + 1 && out.data[start] == 0xff, "it stands behind the options");
    if (written.wanted == 0 || written.wanted >= written.count) {
        return;
    }
    if (written.wanted <= in_front) {
        REACHED("an event");
        CLAIM(!written.is_null && written.type == NONA_DATA_INTEGER &&
                  written.number == (int64_t)(written.wanted == 1 ? statement.happened
                                                                  : statement.seconds),
              "first how often it has happened, and then how long ago");
        return;
    }
    const size_t i = written.wanted - in_front - 1;
    const nona_value *value = &statement.values[i];
    CLAIM(written.is_null == !value->is_there, "null stands for what is not known");
    if (value->is_there) {
        REACHED("a value");
        CLAIM(written.type == (data[i].type == NONA_DATA_CHOICE ? NONA_DATA_INTEGER : data[i].type),
              "it has its type");
        CLAIM(data[i].type >= NONA_DATA_TEXT ? written.bytes.data == value->bytes.data &&
                                                   written.bytes.size == value->bytes.size
                                             : written.number == value->number,
              "and it is the same");
    }
}

nona_bytes model_finish_with(nona_coap_writer *writer, const struct statement *statement)
{
    CLAIM(writer->buffer.data == out.data && writer->buffer.size == out.size && !writer->closed &&
              !writer->impossible && writer->size <= MOST_BEFORE && out.size >= 1088,
          "there is room for the payload");
    CLAIM(seen.statements == 0, "nothing is stated twice");
    seen.statements++;
    seen.statement = *statement;
    CLAIM(!statement->is_event || statement->happened > 0 || statement->count == 0,
          "an event that never happened has nothing to say");
    for (size_t i = 0; i < statement->count; i++) {
        const nona_value *value = &statement->values[i];
        CLAIM(!value->is_there || is_right(&statement->data[i], value), "only what is allowed");
    }
    const size_t size = nondet_size();
    ASSUME(size >= writer->size && size <= out.size);
    return (nona_bytes){out.data, size};
}

/* Options are any here, and every one of them is taken out of what is left. */
static struct {
    size_t count; /* the segments of the path */
    nona_bytes segments[2];
} found;

void step_path_of(void)
{
    const nona_bytes options = any_bytes();
    found.count = 0;
    const struct path path = path_of((nona_coap_options){options, 0});
    CLAIM(path.count == (found.count < 3 ? found.count : 3), "it counts the segments, up to three");
    if (path.count >= 1) {
        REACHED("a path");
        CLAIM(path.segments[0].data == found.segments[0].data &&
                  path.segments[0].size == found.segments[0].size,
              "it has the first one");
    }
    if (path.count >= 2) {
        CLAIM(path.segments[1].data == found.segments[1].data &&
                  path.segments[1].size == found.segments[1].size,
              "and the second one");
    }
}

bool model_nona_coap_next(nona_coap_options *options, nona_coap_option *option)
{
    if (options->left.size == 0) {
        return false;
    }
    const size_t size = nondet_size(), value = nondet_size();
    ASSUME(size > 0 && size <= options->left.size && value < size);
    *option = (nona_coap_option){nondet_uint16(),
                                 {options->left.data + (size - value), value}};
    options->left.data += size;
    options->left.size -= size;
    options->number = option->number;
    if (option->number == 11) {
        if (found.count < 2) {
            found.segments[found.count] = option->value;
        }
        ASSUME(found.count < SIZE_MAX);
        found.count++;
    }
    return true;
}

struct path model_path_of(nona_coap_options options)
{
    CLAIM(options.left.data == request.options.left.data, "the path of the request is read");
    return asked;
}

uint16_t model_nona_coap_unknown_critical(nona_coap_options options, const uint16_t *known,
                                          size_t count)
{
    CLAIM(options.left.data == request.options.left.data, "the options of the request are read");
    CLAIM(count >= 1 && known[0] == 11, "a path is known everywhere");
    const bool is_d = asked.count == 1 && asked.segments[0].size == 1 &&
                      asked.segments[0].data[0] == 'd';
    CLAIM(is_d ? count == 2 && known[1] == 23 : count == 1, "and a block at the descriptor only");
    return has_unknown ? 1 : 0;
}

size_t model_nona_coap_find(nona_coap_options options, uint16_t number, nona_bytes *value)
{
    CLAIM(options.left.data == request.options.left.data, "the options of the request are read");
    CLAIM(number == 6 || number == 23 || number == 252, "no other option matters");
    const struct option *option = number == 6 ? &observe : number == 23 ? &block : &echo;
    if (option->is_there) {
        *value = option->value;
    }
    return !option->is_there ? 0 : number == 23 && has_two_blocks ? 2 : 1;
}

/* Which number the second segment is. */
uint8_t model_number_in(nona_bytes digits)
{
    CLAIM(asked.count == 2 && digits.data == asked.segments[1].data &&
              digits.size == asked.segments[1].size,
          "the second segment is read");
    return asked_number;
}

/* A number from 1 to 255 in decimal digits, as anybody writes it. */
static bool is_written(nona_bytes digits, uint8_t number)
{
    const uint8_t hundreds = number / 100, tens = number / 10 % 10, ones = number % 10;
    const size_t size = number >= 100 ? 3 : number >= 10 ? 2 : 1;
    return digits.size == size && digits.data[size - 1] == '0' + ones &&
           (size < 2 || digits.data[size - 2] == '0' + tens) &&
           (size < 3 || digits.data[0] == '0' + hundreds);
}

void step_number_in(void)
{
    const nona_bytes digits = any_bytes();
    const uint8_t number = number_in(digits), any = nondet_byte();
    ASSUME(any != 0);
    CLAIM(is_written(digits, any) == (number == any), "every number has one way to be written");
    if (number == 255) {
        REACHED("the largest one");
    }
}

void step_shortest(void)
{
    const uint32_t number = nondet_uint32();
    uint8_t bytes[4];
    const nona_bytes value = shortest(number, bytes);
    uint32_t read = 0;
    CLAIM(value.size <= 4 && (value.size == 0 || value.data[0] != 0), "it needs so many bytes");
    for (size_t i = 0; i < value.size; i++) {
        read = read << 8 | value.data[i];
    }
    CLAIM(read == number, "it is the same number");
    if (number > 65535) {
        REACHED("three bytes or four");
    }
}

/* What a node gives out to prove that a command is new, and what it makes of it later. */
void step_proof(void)
{
    begin();
    any_request();
    CLAIM(is_new(&node, now, request) == proves_that_it_is_new(), "nothing else is a proof");
    ASSUME(out.size >= 1088);
    const uint64_t then = now;
    const nona_bytes answer = demand_proof(&node, then, out);
    CLAIM(is_refusal(answer, HAS_TO_PROVE), "it is an answer with an Echo option");
    echo = (struct option){true, {out.data + 3, 8}};
    now = nondet_uint64();
    const uint64_t random = node.random;
    if (nondet_bool()) {
        node.random = nondet_uint64(); /* the node has been started again */
    }
    ASSUME(now >= then || node.random != random);
    const bool is_accepted = is_new(&node, now, request);
    CLAIM(is_accepted == proves_that_it_is_new(), "it looks at its age");
    if (node.random == random) {
        CLAIM(is_accepted == (now - then <= TEN_SECONDS), "it counts for ten seconds");
        if (is_accepted) {
            REACHED("a command that has just been made");
        }
    } else if (is_accepted) {
        /* This happens for 10,001 of 2^64 random numbers. */
        REACHED("the new number is by chance the right one");
        const uint64_t other = then ^ random ^ node.random;
        CLAIM(other <= now && now - other <= TEN_SECONDS, "and only then");
    }
}

/* What nona_block_cut and nona_block_read do is proved in block.c. One of them can refuse. */
static nona_block_status cut;

nona_block_status model_nona_block_read(nona_bytes value, nona_block *asked_block)
{
    CLAIM(value.data == block.value.data && value.size == block.value.size, "the option is read");
    const uint8_t status = nondet_byte();
    ASSUME(status == NONA_BLOCK_OK || status == NONA_BLOCK_LENGTH || status == NONA_BLOCK_SIZE);
    *asked_block = (nona_block){nondet_uint32(), nondet_uint16(), nondet_bool()};
    cut = status;
    return status;
}

static nona_part part;

nona_block_status model_nona_block_cut(size_t total, uint16_t largest, const nona_block *wanted,
                                       nona_part *result)
{
    CLAIM(total == node.encoded.size && largest == 1024 && (wanted != NULL) == block.is_there,
          "the descriptor is cut");
    part = (nona_part){.has_block = wanted != NULL || total > largest,
                       .block = {nondet_uint32(), 1024, nondet_bool()},
                       .begin = nondet_size(),
                       .size = nondet_size()};
    ASSUME(part.begin <= total && part.size <= total - part.begin && part.size > 0);
    ASSUME(part.has_block ? part.size <= 1024 && part.block.number <= 0xfffff
                          : part.begin == 0 && part.size == total);
    cut = nondet_bool() ? NONA_BLOCK_OK : NONA_BLOCK_NO_SUCH;
    ASSUME(cut == NONA_BLOCK_OK || wanted != NULL);
    *result = part;
    return cut;
}

void step_give_descriptor(void)
{
    begin();
    any_request();
    ASSUME(out.size >= 1088);
    nona_bytes answer = {NULL, 0};
    const nona_reason reason = give_descriptor(&node, request, out, &answer);
    if (reason != NONA_REASON_NONE) {
        REACHED("no such block");
        CLAIM(block.is_there && reason == (cut == NONA_BLOCK_LENGTH ? 13
                                           : cut == NONA_BLOCK_SIZE ? 14
                                                                    : 18),
              "it says why");
        CLAIM(answer.size == 0, "and there is nothing");
        return;
    }
    CLAIM(answer.data == out.data && answer.size > part.size && answer.size <= out.size,
          "it is in the buffer");
    const size_t start = answer.size - part.size, any = nondet_size();
    CLAIM(out.data[0] == CONTENT && out.data[start - 1] == 0xff, "it has a payload");
    ASSUME(any < part.size);
    CLAIM(out.data[start + any] == node.encoded.data[part.begin + any], "that is this part");
    if (!part.has_block) {
        REACHED("all of it");
        CLAIM(start == 2, "without any option");
        return;
    }
    REACHED("a block");
    const size_t at = nondet_size();
    ASSUME(at < 8);
    CLAIM(out.data[1] == 0x48 && out.data[2 + at] == node.hash[at], "it says of which descriptor");
    const nona_block_value value = nona_block_write(part.block);
    CLAIM(out.data[10] == (0xd0 | value.size) && out.data[11] == 23 - 4 - 13 &&
              start == 13u + value.size,
          "and which block it is");
}

/* For step_serve, which does not look at the message itself. */
nona_reason model_give_descriptor(const nona_node *of, nona_coap_message message, nona_buffer into,
                                  nona_bytes *answer)
{
    CLAIM(of == &node && message.code == GET && into.data == out.data, "it is asked for");
    seen.part = nondet_byte();
    ASSUME(seen.part == 0 || (block.is_there && (seen.part == 13 || seen.part == 14 ||
                                                 seen.part == 18)));
    if (seen.part == 0) {
        into.data[0] = CONTENT;
        const size_t size = nondet_size();
        ASSUME(size > 2 && size <= into.size);
        *answer = (nona_bytes){into.data, size};
    }
    return seen.part;
}
