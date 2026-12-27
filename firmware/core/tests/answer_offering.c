/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/* The notation of spec/vectors/README.md for 03-node.txt and 04-descriptors.txt. */

#include <stdlib.h>
#include <string.h>

#include "answer.h"
#include "nona/cbor.h"
#include "nona/node.h"
#include "read_table.h"

/* Descriptors */

static void add_signed(struct text *answer, int64_t number)
{
    text_add(answer, number < 0 ? "-" : "");
    add_number(answer, number < 0 ? (uint64_t)-(number + 1) + 1 : (uint64_t)number);
}

/* A space, a word if there is one, and a number. */
static void add_named(struct text *answer, const char *name, uint64_t number)
{
    text_add(answer, name);
    text_add(answer, " ");
    add_number(answer, number);
}

static void add_data(struct text *answer, const nona_data *data, uint8_t count)
{
    static const char *const names[] = {"", "truth", "integer:", "choice:", "text:", "bytes:"};
    text_add(answer, count == 0 ? " -" : " ");
    for (size_t i = 0; i < count; i++) {
        text_add(answer, i > 0 ? "," : "");
        text_add(answer, names[data[i].type]);
        if (data[i].type == NONA_DATA_INTEGER) {
            add_number(answer, data[i].unit);
            text_add(answer, ":");
            add_number(answer, data[i].decimals);
            text_add(answer, ":");
            add_signed(answer, data[i].lowest);
            text_add(answer, ":");
            add_signed(answer, data[i].highest);
        } else if (data[i].type == NONA_DATA_CHOICE) {
            add_number(answer, data[i].choices);
        } else if (data[i].type != NONA_DATA_TRUTH) {
            add_number(answer, data[i].longest);
        }
    }
}

static void add_capability(struct text *answer, const nona_capability *capability)
{
    static const char *const kinds[] = {"", "is property", "is action", "is event"};
    const bool is_action = capability->kind == NONA_ACTION;
    add_named(answer, kinds[capability->kind], capability->what);
    if (capability->kind == NONA_PROPERTY) {
        add_named(answer, " access", capability->access);
    }
    text_add(answer, is_action ? " arguments" : " values");
    add_data(answer, capability->values, capability->value_count);
    if (is_action) {
        text_add(answer, " results");
        add_data(answer, capability->results, capability->result_count);
    }
    if (capability->tier > 0) {
        add_named(answer, " tier", capability->tier);
    }
    if (capability->pause > 0) {
        add_named(answer, " report", capability->pause);
        add_named(answer, "", capability->holds);
        if (capability->step > 0) {
            add_named(answer, "", (uint64_t)capability->step);
        }
    }
    if (is_action) {
        text_add(answer, capability->is_repeatable ? " repeatable" : " once");
    }
    if (capability->about > 0) {
        add_named(answer, " about", capability->about);
    }
}

static void add_descriptor(struct text *answer, const nona_descriptor *descriptor,
                           nona_bytes encoded, const nona_node *node)
{
    uint8_t hash[32];
    nona_crypto_digest(NONA_HASH_SHA_256, &encoded, 1, (nona_buffer){hash, sizeof hash});
    text_add(answer, "is ");
    text_add_hex(answer, hash, sizeof hash);
    text_add(answer, " ");
    text_append(answer, node->short_hash, sizeof node->short_hash);
    add_named(answer, "", descriptor->board);
    text_add(answer, " ");
    text_add_hex(answer, descriptor->firmware, sizeof descriptor->firmware);
    add_named(answer, "", descriptor->links);
    add_named(answer, "", descriptor->sleep);
    text_add(answer, descriptor->count == 0 ? " -" : " ");
    for (size_t i = 0; i < descriptor->count; i++) {
        text_add(answer, i > 0 ? "," : "");
        add_number(answer, descriptor->capabilities[i].number);
    }
}

/* Nodes */

/* A node with everything that it needs, and with a board that does what a story says. */
struct offering {
    char name[16];
    struct table table;
    nona_node node;
    nona_buffer space;
    nona_reported *reported;
    /* What the board says about each property: an array of CBOR. */
    nona_bytes says[MOST_CAPABILITIES + 1];
    nona_board_outcome outcome;
    nona_bytes results;
    struct text asked; /* what the board was asked to do since the last request */
};

enum { MOST_OFFERINGS = 4 };
static struct offering *offerings[MOST_OFFERINGS];

/* The values in an array of CBOR. If there are fewer, the others stay as they are. */
static void read_values(nona_bytes array, nona_value values[NONA_MOST_VALUES])
{
    nona_cbor_item item;
    nona_cbor_items items;
    bool truth;
    const char *text;
    if (array.size == 0) {
        return;
    }
    if (nona_cbor_read_item(array.data, array.size, &item) != NONA_CBOR_OK ||
        !nona_cbor_get_array(item, &items)) {
        fputs("the values stand in an array\n", stderr);
        exit(1);
    }
    for (size_t i = 0; i < NONA_MOST_VALUES && nona_cbor_next(&items, &item); i++) {
        nona_value *value = &values[i];
        value->is_there = true;
        if (nona_cbor_is_null(item)) {
            *value = (nona_value){0};
        } else if (nona_cbor_get_bool(item, &truth)) {
            value->number = truth ? 1 : 0;
        } else if (nona_cbor_get_text(item, &text, &value->bytes.size)) {
            value->bytes.data = (const uint8_t *)text;
        } else if (!nona_cbor_get_int(item, &value->number) &&
                   !nona_cbor_get_bytes(item, &value->bytes.data, &value->bytes.size)) {
            fputs("no value is a list or a map\n", stderr);
            exit(1);
        }
    }
}

static const nona_capability *capability_of(const struct offering *offering, uint8_t number)
{
    for (size_t i = 0; i < offering->table.descriptor.count; i++) {
        if (offering->table.capabilities[i].number == number) {
            return &offering->table.capabilities[i];
        }
    }
    fputs("there is no such capability\n", stderr);
    exit(1);
}

static void must_be_empty(const nona_value values[NONA_MOST_VALUES])
{
    for (size_t i = 0; i < NONA_MOST_VALUES; i++) {
        if (values[i].is_there || values[i].number != 0 || values[i].bytes.size != 0) {
            fputs("the board gets values that nobody has given\n", stderr);
            exit(1);
        }
    }
}

static void board_reads(void *context, uint8_t number, nona_value values[NONA_MOST_VALUES])
{
    const struct offering *offering = context;
    must_be_empty(values);
    if (capability_of(offering, number)->kind != NONA_PROPERTY) {
        fputs("this is no property\n", stderr);
        exit(1);
    }
    read_values(offering->says[number], values);
}

/* Notes the command as it stands in the test vectors. A list without any values is a "-". */
static nona_board_outcome board_obeys(struct offering *offering, const char *what, uint8_t number,
                                      const nona_value values[NONA_MOST_VALUES])
{
    const nona_capability *capability = capability_of(offering, number);
    uint8_t space[NONA_NODE_ANSWER_SIZE];
    nona_cbor_writer writer;
    nona_cbor_item written;
    nona_cbor_begin(&writer, space, sizeof space);
    nona_cbor_put_array(&writer, capability->value_count);
    for (size_t i = 0; i < NONA_MOST_VALUES; i++) {
        const nona_value *value = &values[i];
        if (value->is_there != (i < capability->value_count)) {
            text_add(&offering->asked, " with other values than the descriptor lists");
        } else if (i >= capability->value_count) {
            continue;
        } else if (capability->values[i].type == NONA_DATA_TRUTH) {
            nona_cbor_put_bool(&writer, value->number != 0);
        } else if (capability->values[i].type == NONA_DATA_TEXT) {
            nona_cbor_put_text(&writer, (const char *)value->bytes.data, value->bytes.size);
        } else if (capability->values[i].type == NONA_DATA_BYTES) {
            nona_cbor_put_bytes(&writer, value->bytes.data, value->bytes.size);
        } else {
            nona_cbor_put_int(&writer, value->number);
        }
    }
    text_add(&offering->asked, what);
    add_named(&offering->asked, "", number);
    text_add(&offering->asked, " ");
    if (capability->value_count == 0) {
        text_add(&offering->asked, "-");
    } else if (nona_cbor_finish(&writer, &written) == NONA_CBOR_OK) {
        text_add_hex(&offering->asked, written.data, written.size);
    }
    return offering->outcome;
}

static nona_board_outcome board_writes(void *context, uint8_t number,
                                       const nona_value values[NONA_MOST_VALUES])
{
    return board_obeys(context, " write", number, values);
}

static nona_board_outcome board_invokes(void *context, uint8_t number,
                                        const nona_value arguments[NONA_MOST_VALUES],
                                        nona_value results[NONA_MOST_VALUES])
{
    struct offering *offering = context;
    must_be_empty(results);
    read_values(offering->results, results);
    return board_obeys(offering, " invoke", number, arguments);
}

static void forget_offering(struct offering *offering)
{
    if (offering == NULL) {
        return;
    }
    for (size_t i = 0; i <= MOST_CAPABILITIES; i++) {
        free((void *)offering->says[i].data);
    }
    free((void *)offering->results.data);
    free((void *)offering->node.board);
    free(offering->space.data);
    free(offering->reported);
    text_free(&offering->asked);
    free(offering);
}

void forget_offerings(void)
{
    for (size_t i = 0; i < MOST_OFFERINGS; i++) {
        forget_offering(offerings[i]);
        offerings[i] = NULL;
    }
}

/* Makes a node out of its descriptor. Returns the name of a refusal if that is a wrong one. */
static const char *begin_offering(struct line *line, size_t word, const char *name, uint64_t random,
                                  struct offering **made)
{
    const nona_bytes encoded = bytes_at(line, word);
    struct offering *offering = checked(calloc(1, sizeof *offering));
    const char *refusal = read_table(encoded, &offering->table);
    *made = NULL;
    if (refusal != NULL) {
        free(offering);
        return refusal;
    }
    if (strlen(name) >= sizeof offering->name) {
        fail(line, "too long a name");
    }
    strcpy(offering->name, name);
    const size_t count = offering->table.descriptor.count;
    offering->space = buffer_of(encoded.size);
    offering->reported = checked(malloc((count > 0 ? count : 1) * sizeof *offering->reported));
    memset(offering->reported, 0xa5, count * sizeof *offering->reported);
    nona_board *board = checked(malloc(sizeof *board));
    *board = (nona_board){offering, board_reads, board_writes, board_invokes};
    if (nona_node_start(&offering->node, &offering->table.descriptor, board, offering->space,
                        offering->reported, random) != NONA_DESCRIPTOR_OK) {
        fail(line, "the node does not start");
    }
    *made = offering;
    return NULL;
}

static struct offering *offering_at(const struct line *line)
{
    for (size_t i = 0; i < MOST_OFFERINGS; i++) {
        if (offerings[i] != NULL && strcmp(offerings[i]->name, line->words[1]) == 0) {
            return offerings[i];
        }
    }
    fail(line, "there is no such node");
}

/* Puts a new node in the place of the one with this name, or in a free one. */
static void answer_offers(struct line *line, struct text *answer)
{
    struct offering *made;
    size_t place = MOST_OFFERINGS;
    if (begin_offering(line, 2, line->words[1], number_at(line, 3), &made) != NULL) {
        fail(line, "the descriptor is good here");
    }
    for (size_t i = MOST_OFFERINGS; i > 0; i--) {
        const struct offering *there = offerings[i - 1];
        if (there == NULL && place == MOST_OFFERINGS) {
            place = i - 1;
        }
        if (there != NULL && strcmp(there->name, made->name) == 0) {
            place = i - 1;
            break;
        }
    }
    if (place == MOST_OFFERINGS) {
        fail(line, "too many nodes");
    }
    forget_offering(offerings[place]);
    offerings[place] = made;
    text_add(answer, "ok");
}

/* A copy, because the line is gone when the next one comes. */
static void keep(nona_bytes *place, nona_bytes bytes)
{
    uint8_t *copy = checked(malloc(bytes.size > 0 ? bytes.size : 1));
    if (bytes.size > 0) {
        memcpy(copy, bytes.data, bytes.size);
    }
    free((void *)place->data);
    *place = (nona_bytes){copy, bytes.size};
}

static void answer_serve(struct line *line, struct offering *offering, bool may_follow,
                         struct text *answer)
{
    nona_coap_message request;
    nona_node_answer given;
    if (nona_coap_read(bytes_at(line, 3), &request) != NONA_COAP_OK) {
        fail(line, "the request can be read here");
    }
    const nona_buffer out = buffer_of(NONA_NODE_ANSWER_SIZE);
    offering->asked.size = 0;
    nona_node_serve(&offering->node, number_at(line, 2), request, may_follow, out, &given);
    add_bytes(answer, given.message);
    if (given.follows > 0) {
        add_named(answer, " follows", given.follows);
    }
    if (offering->asked.size > 0) {
        text_append(answer, offering->asked.data, offering->asked.size);
    }
    free(out.data);
}

static uint8_t capability_at(const struct line *line, size_t word)
{
    return (uint8_t)number_up_to(line, word, UINT8_MAX);
}

/* What there is to report, or with a number, how this capability is now. */
static void answer_reports(struct line *line, struct offering *offering, struct text *answer)
{
    nona_node_due due;
    const nona_buffer out = buffer_of(NONA_NODE_ANSWER_SIZE);
    if (line->count == 4) {
        nona_node_report(&offering->node, number_at(line, 2), capability_at(line, 3), out, &due);
    } else {
        nona_node_poll(&offering->node, number_at(line, 2), out, &due);
    }
    if (due.kind == NONA_NODE_REPORT) {
        add_named(answer, "report", due.number);
        text_add(answer, " ");
        add_bytes(answer, due.message);
    } else if (due.kind == NONA_NODE_WAIT) {
        add_named(answer, "wait", due.until);
    } else {
        text_add(answer, "idle");
    }
    free(out.data);
}

static void answer_descriptor(struct line *line, struct text *answer)
{
    struct offering *made;
    const char *refusal = begin_offering(line, 1, "judged", 0, &made);
    if (refusal != NULL) {
        text_add(answer, "refused ");
        text_add(answer, refusal);
    } else if (line->count == 2) {
        add_descriptor(answer, &made->table.descriptor, made->node.encoded, &made->node);
    } else {
        add_capability(answer, capability_of(made, capability_at(line, 2)));
    }
    forget_offering(made);
}

bool answer_offering(struct line *line, struct text *answer)
{
    static const char *const outcomes[] = {"done", "unavailable", "failed", NULL};
    const char *command = line->words[0];
    if ((strcmp(command, "descriptor") == 0 && line->count == 2) ||
        (strcmp(command, "capability") == 0 && line->count == 3)) {
        answer_descriptor(line, answer);
        return true;
    }
    if (strcmp(command, "offers") == 0 && line->count == 4) {
        answer_offers(line, answer);
        return true;
    }
    if (strcmp(command, "serve") == 0 && line->count == 4) {
        answer_serve(line, offering_at(line), true, answer);
        return true;
    }
    if (strcmp(command, "no-room") == 0 && line->count == 4) {
        answer_serve(line, offering_at(line), false, answer);
        return true;
    }
    if ((strcmp(command, "reports") == 0 && line->count == 3) ||
        (strcmp(command, "turn") == 0 && line->count == 4)) {
        answer_reports(line, offering_at(line), answer);
        return true;
    }
    if (strcmp(command, "board") == 0 && line->count == 4) {
        keep(&offering_at(line)->says[capability_at(line, 2)], bytes_at(line, 3));
    } else if (strcmp(command, "outcome") == 0 && line->count == 4) {
        struct offering *offering = offering_at(line);
        offering->outcome = (nona_board_outcome)choice_at(line, 2, outcomes);
        keep(&offering->results, bytes_at(line, 3));
    } else if (strcmp(command, "happened") == 0 && line->count == 5) {
        nona_value values[NONA_MOST_VALUES] = {{0}};
        read_values(bytes_at(line, 4), values);
        nona_node_happened(&offering_at(line)->node, number_at(line, 2), capability_at(line, 3),
                           values);
    } else if (strcmp(command, "report-at") == 0 && line->count == 4) {
        nona_node_report_at(&offering_at(line)->node, capability_at(line, 2), number_at(line, 3));
    } else if (strcmp(command, "unfollow") == 0 && line->count == 3) {
        nona_node_unfollow(&offering_at(line)->node, capability_at(line, 2));
    } else {
        return false;
    }
    text_add(answer, "ok");
    return true;
}
