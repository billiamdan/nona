/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "answer.h"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

#include "nona/coap.h"
#include "nona/oscore.h"

static const nona_aead AEAD = NONA_AEAD_AES_CCM_16_64_128;

/* The words of a line. Bytes that were read from it are kept until it is done. */
enum { MAX_WORDS = 8 };

struct line {
    char *copy;
    const char *words[MAX_WORDS];
    size_t count;
    uint8_t *bytes[MAX_WORDS];
    const char *whole;
};

static void fail(const struct line *line, const char *why)
{
    fprintf(stderr, "%s: %s\n", why, line->whole);
    exit(1);
}

static void split_line(const char *text, struct line *line)
{
    *line = (struct line){.whole = text};
    line->copy = checked(malloc(strlen(text) + 1));
    strcpy(line->copy, text);
    for (char *word = strtok(line->copy, " "); word != NULL; word = strtok(NULL, " ")) {
        if (line->count == MAX_WORDS) {
            fail(line, "too many words");
        }
        line->words[line->count++] = word;
    }
}

static void free_line(struct line *line)
{
    for (size_t i = 0; i < MAX_WORDS; i++) {
        free(line->bytes[i]);
    }
    free(line->copy);
}

static nona_bytes bytes_at(struct line *line, size_t i)
{
    size_t size = 0;
    if (line->bytes[i] != NULL || read_hex(line->words[i], &line->bytes[i], &size) == NULL) {
        fail(line, "not hexadecimal");
    }
    return (nona_bytes){line->bytes[i], size};
}

static uint64_t number_at(const struct line *line, size_t i)
{
    char *end;
    const uint64_t number = strtoull(line->words[i], &end, 10);
    if (end == line->words[i] || *end != '\0') {
        fail(line, "not a number");
    }
    return number;
}

static void add_bytes(struct text *answer, nona_bytes bytes)
{
    if (bytes.size == 0) {
        text_add(answer, "-");
    }
    text_add_hex(answer, bytes.data, bytes.size);
}

static void add_number(struct text *answer, uint64_t number)
{
    char shown[24];
    snprintf(shown, sizeof shown, "%" PRIu64, number);
    text_add(answer, shown);
}

/* Memory of exactly this size, filled with something that is not zero. */
static nona_buffer buffer_of(size_t size)
{
    nona_buffer buffer = {checked(malloc(size > 0 ? size : 1)), size};
    memset(buffer.data, 0xa5, size > 0 ? size : 1);
    return buffer;
}

/* The borrowed cryptography */

static void answer_hkdf(struct line *line, struct text *answer)
{
    nona_buffer output = buffer_of(number_at(line, 4));
    if (nona_crypto_derive_bytes(NONA_HASH_SHA_256, bytes_at(line, 1), bytes_at(line, 2),
                                 bytes_at(line, 3), output)) {
        add_bytes(answer, (nona_bytes){output.data, output.size});
    } else {
        text_add(answer, "failed");
    }
    free(output.data);
}

static void answer_seal(struct line *line, struct text *answer, nona_key_use use)
{
    const size_t tag = nona_aead_facts_of(AEAD)->tag_size;
    const nona_bytes nonce = bytes_at(line, 2);
    const nona_bytes associated = bytes_at(line, 3);
    const nona_bytes input = bytes_at(line, 4);
    nona_key key;
    if (!test_import_key(AEAD, use, bytes_at(line, 1), &key)) {
        fail(line, "not a key");
    }
    nona_buffer output;
    if (use == NONA_KEY_PROTECTS) {
        output = buffer_of(input.size + tag);
        if (nona_crypto_seal(AEAD, key, nonce, associated, input, output)) {
            add_bytes(answer, (nona_bytes){output.data, output.size});
        } else {
            text_add(answer, "failed");
        }
    } else {
        output = buffer_of(input.size > tag ? input.size - tag : 0);
        switch (nona_crypto_open(AEAD, key, nonce, associated, input, output)) {
        case NONA_OPENED:
            text_add(answer, "is ");
            add_bytes(answer, (nona_bytes){output.data, output.size});
            break;
        case NONA_NOT_AUTHENTIC:
            text_add(answer, "refused not-authentic");
            for (size_t i = 0; i < output.size; i++) {
                if (output.data[i] != 0) {
                    text_add(answer, " (but something is left of it)");
                    break;
                }
            }
            break;
        case NONA_OPEN_FAILED:
            text_add(answer, "failed");
            break;
        }
    }
    free(output.data);
    nona_crypto_destroy(key);
}

/* CoAP messages */

static const char *name_of_unreadable(nona_coap_status status)
{
    switch (status) {
    case NONA_COAP_OK: return "ok";
    case NONA_COAP_TRUNCATED: return "truncated";
    case NONA_COAP_RESERVED: return "reserved";
    case NONA_COAP_NUMBER: return "number";
    case NONA_COAP_EMPTY_PAYLOAD: return "empty-payload";
    case NONA_COAP_NO_SPACE: return "no-space";
    case NONA_COAP_IMPOSSIBLE: return "impossible";
    }
    return "unknown";
}

/* Returns false if the message is not readable, and says so in the answer. */
static bool is_readable(nona_coap_status status, struct text *answer)
{
    if (status != NONA_COAP_OK) {
        text_add(answer, "unreadable ");
        text_add(answer, name_of_unreadable(status));
    }
    return status == NONA_COAP_OK;
}

/* Every readable message is also written again from what it holds. */
static void answer_message(struct line *line, struct text *answer)
{
    const nona_bytes encoded = bytes_at(line, 1);
    nona_coap_message message;
    if (!is_readable(nona_coap_read(encoded, &message), answer)) {
        return;
    }
    char code[16];
    snprintf(code, sizeof code, "is %d.%02d", message.code >> 5, message.code & 0x1f);
    text_add(answer, code);

    nona_buffer buffer = buffer_of(encoded.size);
    nona_coap_writer writer;
    nona_coap_begin(&writer, buffer, message.code);
    nona_coap_options options = message.options;
    nona_coap_option option;
    while (nona_coap_next(&options, &option)) {
        text_add(answer, " ");
        add_number(answer, option.number);
        text_add(answer, ":");
        add_bytes(answer, option.value);
        nona_coap_put_option(&writer, option.number, option.value);
    }
    if (message.payload.size > 0) {
        text_add(answer, " payload ");
        add_bytes(answer, message.payload);
    }
    nona_coap_put_payload(&writer, message.payload);
    nona_coap_message written;
    if (nona_coap_finish(&writer, &written) != NONA_COAP_OK ||
        written.encoded.size != encoded.size ||
        memcmp(buffer.data, encoded.data, encoded.size) != 0) {
        text_add(answer, " (but the writer does not reproduce it)");
    }
    free(buffer.data);
}

/* The stories about OSCORE */

enum {
    MAX_NODES = 4,
    MAX_SLOTS = 16
};

/* What a node remembers. The two kinds of slots are kept apart. */
struct slot {
    char name[8];
    nona_oscore_exchange exchange;
    nona_oscore_origin origin;
};

static struct node {
    char name[16];
    nona_oscore_context context;
    struct slot sent[MAX_SLOTS];
    struct slot received[MAX_SLOTS];
} nodes[MAX_NODES];

void forget_nodes(void)
{
    for (size_t i = 0; i < MAX_NODES; i++) {
        if (nodes[i].name[0] != '\0') {
            nona_oscore_stop(&nodes[i].context);
        }
        memset(&nodes[i], 0, sizeof nodes[i]);
    }
}

/* Finds the node with this name, or else a free place. */
static struct node *node_at(const struct line *line, size_t word)
{
    struct node *free_place = NULL;
    for (size_t i = 0; i < MAX_NODES; i++) {
        if (strcmp(nodes[i].name, line->words[word]) == 0) {
            return &nodes[i];
        }
        if (nodes[i].name[0] == '\0' && free_place == NULL) {
            free_place = &nodes[i];
        }
    }
    if (free_place == NULL) {
        fail(line, "too many nodes");
    }
    return free_place;
}

/* Finds the slot with this name, or makes one if it may be new. */
static struct slot *slot_at(const struct line *line, struct slot slots[MAX_SLOTS], bool may_be_new)
{
    const char *name = line->words[2];
    for (size_t i = 0; i < MAX_SLOTS; i++) {
        if (strcmp(slots[i].name, name) == 0) {
            return &slots[i];
        }
        if (slots[i].name[0] == '\0' && may_be_new) {
            if (strlen(name) >= sizeof slots[i].name) {
                break;
            }
            strcpy(slots[i].name, name);
            return &slots[i];
        }
    }
    fail(line, "no such slot");
    return NULL;
}

static const char *name_of_refusal(nona_oscore_status status)
{
    switch (status) {
    case NONA_OSCORE_OK: return "ok";
    case NONA_OSCORE_UNPROVEN: return "unproven";
    case NONA_OSCORE_NOT_PROTECTED: return "not-protected";
    case NONA_OSCORE_MALFORMED: return "malformed";
    case NONA_OSCORE_UNKNOWN_CONTEXT: return "unknown-context";
    case NONA_OSCORE_TOO_LONG: return "too-long";
    case NONA_OSCORE_WORN_OUT: return "worn-out";
    case NONA_OSCORE_STORE_FIRST: return "store-first";
    case NONA_OSCORE_NOT_NEW: return "not-new";
    case NONA_OSCORE_NOT_AUTHENTIC: return "not-authentic";
    case NONA_OSCORE_BAD_CONTENT: return "bad-content";
    case NONA_OSCORE_BAD_PARAMETER: return "bad-parameter";
    case NONA_OSCORE_NO_SPACE: return "no-space";
    case NONA_OSCORE_FAILED: return "failed";
    }
    return "unknown";
}

static void refuse(struct text *answer, nona_oscore_status status)
{
    text_add(answer, "refused ");
    text_add(answer, name_of_refusal(status));
}

static void answer_context(struct line *line, struct text *answer)
{
    struct node *node = node_at(line, 1);
    if (node->name[0] != '\0') {
        nona_oscore_stop(&node->context);
    }
    memset(node, 0, sizeof *node);
    const bool has_id_context = strcmp(line->words[4], "none") != 0;
    const nona_bytes id_context = has_id_context ? bytes_at(line, 4) : (nona_bytes){0};
    const nona_oscore_parameters parameters = {
        .aead = AEAD,
        .hash = NONA_HASH_SHA_256,
        .master_secret = bytes_at(line, 2),
        .master_salt = bytes_at(line, 3),
        .id_context = has_id_context ? &id_context : NULL,
        .sender_id = bytes_at(line, 5),
        .recipient_id = bytes_at(line, 6),
    };
    const nona_oscore_status status =
        nona_oscore_start(&node->context, &parameters, number_at(line, 7));
    if (status != NONA_OSCORE_OK) {
        refuse(answer, status);
        return;
    }
    if (strlen(line->words[1]) >= sizeof node->name) {
        fail(line, "the name is too long");
    }
    strcpy(node->name, line->words[1]);
    text_add(answer, "ok");
}

/* One of the five calls that turn one message into another. */
struct call {
    enum { PROTECT_REQUEST, VERIFY_REQUEST, PROTECT_RESPONSE, CHALLENGE, VERIFY_RESPONSE } kind;
    nona_coap_message message;
    nona_coap_options outer;
    nona_oscore_exchange exchange;
    nona_oscore_origin origin;
};

static nona_oscore_status run(struct call *call, nona_oscore_context *context, nona_buffer out,
                              nona_coap_message *result)
{
    switch (call->kind) {
    case PROTECT_REQUEST:
        return nona_oscore_protect_request(context, call->message.encoded, call->outer, out,
                                           result, &call->exchange);
    case VERIFY_REQUEST:
        return nona_oscore_verify_request(context, call->message, out, result, &call->origin);
    case PROTECT_RESPONSE:
        return nona_oscore_protect_response(context, &call->origin, call->message.encoded, out,
                                            result);
    case CHALLENGE:
        return nona_oscore_challenge(context, &call->origin, out, result);
    case VERIFY_RESPONSE:
        return nona_oscore_verify_response(context, &call->exchange, call->message, out, result);
    }
    return NONA_OSCORE_FAILED;
}

/*
 * Runs a call first without any space for the result. That must change nothing
 * and tell the size, which is then given exactly.
 */
static bool answer_call(struct call *call, nona_oscore_context *context, struct text *answer)
{
    nona_coap_message result;
    nona_oscore_status status = run(call, context, (nona_buffer){NULL, 0}, &result);
    nona_buffer out = {0};
    if (status == NONA_OSCORE_NO_SPACE) {
        out = buffer_of(result.encoded.size);
        status = run(call, context, out, &result);
    }
    const bool verifies = call->kind == VERIFY_REQUEST || call->kind == VERIFY_RESPONSE;
    if (status == NONA_OSCORE_OK) {
        text_add(answer, verifies ? "accepted " : "");
        add_bytes(answer, result.encoded);
        if (result.encoded.data != out.data || result.encoded.size != out.size) {
            text_add(answer, " (but it is not what fills the buffer)");
        }
    } else {
        if (status == NONA_OSCORE_UNPROVEN) {
            text_add(answer, "unproven");
        } else {
            refuse(answer, status);
        }
        for (size_t i = 0; verifies && i < out.size; i++) {
            if (out.data[i] != 0) {
                text_add(answer, " (but something is left of it)");
                break;
            }
        }
        if (result.encoded.data != NULL || result.encoded.size != 0) {
            text_add(answer, " (but there is a result)");
        }
    }
    free(out.data);
    return status == NONA_OSCORE_OK || status == NONA_OSCORE_UNPROVEN;
}

static void answer_story(struct line *line, struct text *answer)
{
    const char *command = line->words[0];
    struct node *node = node_at(line, 1);
    if (node->name[0] == '\0') {
        fail(line, "no such node");
    }
    nona_oscore_context *context = &node->context;
    if (strcmp(command, "reserve") == 0 && line->count == 3) {
        uint64_t number;
        const nona_oscore_status status =
            nona_oscore_reserve(context, (uint32_t)number_at(line, 2), &number);
        if (status == NONA_OSCORE_OK) {
            add_number(answer, number);
        } else {
            refuse(answer, status);
        }
    } else if (strcmp(command, "stored") == 0 && line->count == 3) {
        nona_oscore_stored(context, number_at(line, 2));
        text_add(answer, "ok");
    } else if (strcmp(command, "protect-request") == 0 && line->count == 5) {
        struct call call = {.kind = PROTECT_REQUEST};
        if (is_readable(nona_coap_read(bytes_at(line, 3), &call.message), answer) &&
            is_readable(nona_coap_read_options(bytes_at(line, 4), &call.outer), answer) &&
            answer_call(&call, context, answer)) {
            slot_at(line, node->sent, true)->exchange = call.exchange;
        }
    } else if (strcmp(command, "verify-request") == 0 && line->count == 4) {
        struct call call = {.kind = VERIFY_REQUEST};
        if (is_readable(nona_coap_read(bytes_at(line, 3), &call.message), answer) &&
            answer_call(&call, context, answer)) {
            slot_at(line, node->received, true)->origin = call.origin;
        }
    } else if (strcmp(command, "protect-response") == 0 && line->count == 4) {
        struct call call = {.kind = PROTECT_RESPONSE,
                            .origin = slot_at(line, node->received, false)->origin};
        if (is_readable(nona_coap_read(bytes_at(line, 3), &call.message), answer)) {
            answer_call(&call, context, answer);
        }
    } else if (strcmp(command, "challenge") == 0 && line->count == 3) {
        struct call call = {.kind = CHALLENGE,
                            .origin = slot_at(line, node->received, false)->origin};
        answer_call(&call, context, answer);
    } else if (strcmp(command, "verify-response") == 0 && line->count == 4) {
        struct slot *slot = slot_at(line, node->sent, false);
        struct call call = {.kind = VERIFY_RESPONSE, .exchange = slot->exchange};
        if (is_readable(nona_coap_read(bytes_at(line, 3), &call.message), answer)) {
            answer_call(&call, context, answer);
            slot->exchange = call.exchange;
        }
    } else {
        fail(line, "not a step of a story");
    }
}

void answer(const char *text, struct text *answer)
{
    struct line line;
    split_line(text, &line);
    const char *command = line.count > 0 ? line.words[0] : "";
    if (strcmp(command, "hkdf") == 0 && line.count == 5) {
        answer_hkdf(&line, answer);
    } else if (strcmp(command, "seal") == 0 && line.count == 5) {
        answer_seal(&line, answer, NONA_KEY_PROTECTS);
    } else if (strcmp(command, "unseal") == 0 && line.count == 5) {
        answer_seal(&line, answer, NONA_KEY_OPENS);
    } else if (strcmp(command, "message") == 0 && line.count == 2) {
        answer_message(&line, answer);
    } else if (strcmp(command, "context") == 0 && line.count == 8) {
        answer_context(&line, answer);
    } else if (line.count >= 2) {
        answer_story(&line, answer);
    } else {
        fail(&line, "not a question");
    }
    free_line(&line);
}
