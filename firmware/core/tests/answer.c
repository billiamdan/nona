/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "answer.h"

#include <stdlib.h>
#include <string.h>

#include "nona/block.h"
#include "nona/coap.h"
#include "nona/oscore.h"
#include "nona/peer.h"

static const nona_aead AEAD = NONA_AEAD_AES_CCM_16_64_128;

/* The borrowed cryptography */

static void answer_hkdf(struct line *line, struct text *answer)
{
    nona_buffer output = buffer_of(number_up_to(line, 4, MAX_ROOM));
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

static void answer_digest(struct line *line, struct text *answer)
{
    /* In two parts, so that both ways through the library are taken. */
    const nona_bytes whole = bytes_at(line, 1);
    const size_t half = whole.size / 2;
    const nona_bytes parts[] = {{whole.data, half},
                                {whole.size > 0 ? whole.data + half : NULL, whole.size - half}};
    uint8_t digest[NONA_HASH_MAX_SIZE];
    const nona_buffer place = {digest, nona_hash_size(NONA_HASH_SHA_256)};
    if (nona_crypto_digest(NONA_HASH_SHA_256, parts, 2, place)) {
        add_bytes(answer, (nona_bytes){place.data, place.size});
    } else {
        text_add(answer, "failed");
    }
}

/* Two secrets, one made out of the other, and bytes out of the second one. */
static void answer_chain(struct line *line, struct text *answer)
{
    nona_buffer output = buffer_of(number_up_to(line, 5, MAX_ROOM));
    nona_secret first, second = 0;
    if (nona_crypto_extract_bytes(NONA_HASH_SHA_256, bytes_at(line, 1), bytes_at(line, 2),
                                  &first) &&
        nona_crypto_expand(NONA_HASH_SHA_256, first, bytes_at(line, 3), &second) &&
        nona_crypto_expand_bytes(NONA_HASH_SHA_256, second, bytes_at(line, 4), output)) {
        add_bytes(answer, (nona_bytes){output.data, output.size});
    } else {
        text_add(answer, "failed");
    }
    nona_crypto_destroy(first);
    nona_crypto_destroy(second);
    free(output.data);
}

/* Shows what can be derived from a shared secret, because it does not come out itself. */
static void add_shared(struct text *answer, nona_secret shared)
{
    static const nona_bytes nothing = {NULL, 0};
    uint8_t bytes[32];
    nona_secret secret;
    if (nona_crypto_extract(NONA_HASH_SHA_256, nothing, shared, &secret) &&
        nona_crypto_expand_bytes(NONA_HASH_SHA_256, secret, nothing,
                                 (nona_buffer){bytes, sizeof bytes})) {
        add_bytes(answer, (nona_bytes){bytes, sizeof bytes});
    } else {
        text_add(answer, "failed");
    }
    nona_crypto_destroy(secret);
    nona_crypto_destroy(shared);
}

/* After a refusal there must be no key, whatever stood there before. */
static void has_to_be_none(struct text *answer, uint32_t key)
{
    if (key != 0) {
        text_add(answer, "a key and ");
    }
}

static void answer_kem(struct line *line, struct text *answer)
{
    const nona_kem kem = NONA_KEM_P_256;
    const nona_kem_facts *facts = nona_kem_facts_of(kem);
    const char *command = line->words[0];
    nona_buffer output = buffer_of(facts->public_size);
    nona_private_key pair = UINT32_MAX;
    nona_secret shared = UINT32_MAX;
    nona_key_verdict verdict = NONA_KEY_BAD;
    if (strcmp(command, "pair") == 0) {
        if (nona_crypto_make_key_pair(kem, bytes_at(line, 1), &pair, output)) {
            verdict = NONA_KEY_GOOD;
            add_bytes(answer, (nona_bytes){output.data, output.size});
        } else {
            has_to_be_none(answer, pair);
        }
    } else if (strcmp(command, "encapsulate") == 0) {
        pair = 0;
        nona_public_key checked;
        verdict = nona_crypto_check_public_key(kem, bytes_at(line, 1), &checked);
        if (nona_crypto_encapsulate(&checked, bytes_at(line, 2), output, &shared)) {
            add_bytes(answer, (nona_bytes){output.data, output.size});
            text_add(answer, " ");
            add_shared(answer, shared);
        } else {
            has_to_be_none(answer, shared);
            verdict = verdict == NONA_KEY_GOOD ? NONA_KEY_BAD : verdict; /* the random bytes */
        }
    } else if (nona_crypto_make_key_pair(kem, bytes_at(line, 1), &pair, output)) {
        verdict = nona_crypto_decapsulate(kem, pair, bytes_at(line, 2), &shared);
        if (verdict == NONA_KEY_GOOD) {
            add_shared(answer, shared);
        } else {
            has_to_be_none(answer, shared);
        }
    }
    if (verdict != NONA_KEY_GOOD) {
        text_add(answer, verdict == NONA_KEY_BAD ? "refused not-a-key" : "failed");
    }
    nona_crypto_destroy(pair);
    free(output.data);
}

/* CoAP messages */

const char *name_of_unreadable(nona_coap_status status)
{
    switch (status) {
    case NONA_COAP_OK: return "ok";
    case NONA_COAP_TRUNCATED: return "truncated";
    case NONA_COAP_RESERVED: return "reserved";
    case NONA_COAP_NUMBER: return "number";
    case NONA_COAP_EMPTY_PAYLOAD: return "empty-payload";
    case NONA_COAP_TOO_LONG: return "too-long";
    case NONA_COAP_VERSION: return "version";
    case NONA_COAP_TOKEN_SIZE: return "token-size";
    case NONA_COAP_TYPE: return "type";
    case NONA_COAP_NOT_EMPTY: return "not-empty";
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

/* Shows what a message holds, and writes it again from that into the buffer. */
static nona_coap_status show_message(nona_coap_message message, nona_buffer buffer,
                                     nona_coap_message *written, struct text *answer)
{
    char code[16];
    snprintf(code, sizeof code, "%d.%02d", message.code >> 5, message.code & 0x1f);
    text_add(answer, code);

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
    return nona_coap_finish(&writer, written);
}

static void compare(bool is_written, nona_bytes written, nona_bytes encoded, struct text *answer)
{
    if (!is_written || written.size != encoded.size ||
        memcmp(written.data, encoded.data, encoded.size) != 0) {
        text_add(answer, " (but the writer does not reproduce it)");
    }
}

/* Every readable message is also written again from what it holds. */
static void answer_message(struct line *line, struct text *answer)
{
    const nona_bytes encoded = bytes_at(line, 1);
    nona_coap_message message, written;
    if (!is_readable(nona_coap_read(encoded, &message), answer)) {
        return;
    }
    text_add(answer, "is ");
    nona_buffer buffer = buffer_of(encoded.size);
    const nona_coap_status status = show_message(message, buffer, &written, answer);
    compare(status == NONA_COAP_OK, written.encoded, encoded, answer);
    free(buffer.data);
}

/* The same with a header. */
static void answer_datagram(struct line *line, struct text *answer)
{
    static const char *const types[] = {"con", "non", "ack", "rst"};
    const nona_bytes encoded = bytes_at(line, 1);
    nona_coap_datagram datagram;
    if (!is_readable(nona_coap_read_datagram(encoded, &datagram), answer)) {
        return;
    }
    char header[16];
    snprintf(header, sizeof header, "is %s %04x ", types[datagram.type], datagram.id);
    text_add(answer, header);
    add_bytes(answer, datagram.token);
    text_add(answer, " ");

    /* Exactly the room that is needed, in front of the message and in all. */
    const size_t size = encoded.size - 3 - datagram.token.size;
    nona_buffer buffer = buffer_of(NONA_COAP_HEADROOM + size);
    uint8_t *place = buffer.data + NONA_COAP_HEADROOM;
    nona_coap_message written;
    const nona_coap_status status =
        show_message(datagram.message, (nona_buffer){place, size}, &written, answer);
    const nona_bytes all = nona_coap_put_header(place, size, datagram.type, datagram.id,
                                                datagram.token);
    compare(status == NONA_COAP_OK, all, encoded, answer);
    if (datagram.message.code == NONA_COAP_EMPTY) {
        uint8_t empty[NONA_COAP_EMPTY_SIZE];
        nona_coap_write_empty(empty, datagram.type, datagram.id);
        compare(true, (nona_bytes){empty, sizeof empty}, encoded, answer);
    }
    free(buffer.data);
}

/* Large bodies */

static struct {
    char name[8];
    nona_body body;
} bodies[2];

static nona_body *body_at(const struct line *line, bool may_be_new)
{
    const char *name = line->words[1];
    for (size_t i = 0; i < sizeof bodies / sizeof *bodies; i++) {
        if (bodies[i].name[0] == '\0' && may_be_new && strlen(name) < sizeof bodies[i].name) {
            strcpy(bodies[i].name, name);
        }
        if (strcmp(bodies[i].name, name) == 0) {
            return &bodies[i].body;
        }
    }
    fail(line, "no such body");
    return NULL;
}

static const char *name_of_bad_block(nona_block_status status)
{
    switch (status) {
    case NONA_BLOCK_OK: return "ok";
    case NONA_BLOCK_LENGTH: return "block-length";
    case NONA_BLOCK_SIZE: return "block-size";
    case NONA_BLOCK_PAYLOAD: return "block-payload";
    case NONA_BLOCK_INCOMPLETE: return "incomplete";
    case NONA_BLOCK_TOO_LARGE: return "too-large";
    case NONA_BLOCK_NO_SUCH: return "no-such-block";
    case NONA_BLOCK_OTHER: return "other-block";
    }
    return "unknown";
}

static void add_block(struct text *answer, nona_block block)
{
    const nona_block_value value = nona_block_write(block);
    add_bytes(answer, (nona_bytes){value.bytes, value.size});
}

/* Reads the value of an option, or "none". Returns NULL for that. */
static const nona_block *block_at(struct line *line, size_t word, nona_block *block,
                                  nona_block_status *status)
{
    if (strcmp(line->words[word], "none") == 0) {
        return NULL;
    }
    if (*status == NONA_BLOCK_OK) {
        *status = nona_block_read(bytes_at(line, word), block);
    }
    return block;
}

/* The same where there has to be one. */
static nona_block some_block_at(struct line *line, size_t word, nona_block_status *status)
{
    nona_block block = {0};
    if (block_at(line, word, &block, status) == NULL) {
        fail(line, "a block is missing");
    }
    return block;
}

/* The size that a node wants for its blocks. nona_block_cut relies on it that there is one. */
static uint16_t block_size_at(const struct line *line, size_t word)
{
    const uint64_t size = number_up_to(line, word, NONA_BLOCK_LARGEST);
    if (size < 16 || (size & (size - 1)) != 0) {
        fail(line, "no block has this size");
    }
    return (uint16_t)size;
}

static nona_block_status answer_blocks(struct line *line, struct text *answer)
{
    const char *command = line->words[0];
    nona_block_status status = NONA_BLOCK_OK;
    nona_block block = {0};
    if (strcmp(command, "block") == 0 && line->count == 2) {
        block = some_block_at(line, 1, &status);
        if (status == NONA_BLOCK_OK) {
            text_add(answer, "is ");
            add_number(answer, block.number);
            text_add(answer, block.more ? " more " : " last ");
            add_number(answer, block.size);
            text_add(answer, " as ");
            add_block(answer, block);
        }
    } else if (strcmp(command, "cut") == 0 && line->count == 4) {
        nona_part part = {0};
        const nona_block *asked = block_at(line, 3, &block, &status);
        if (status == NONA_BLOCK_OK) {
            status = nona_block_cut(number_at(line, 1), block_size_at(line, 2), asked, &part);
        }
        if (status == NONA_BLOCK_OK) {
            if (part.has_block) {
                add_block(answer, part.block);
            } else {
                text_add(answer, "none");
            }
            text_add(answer, " ");
            add_number(answer, part.begin);
            text_add(answer, " ");
            add_number(answer, part.size);
        }
    } else if (strcmp(command, "after") == 0 && line->count == 3) {
        nona_block next;
        block = some_block_at(line, 1, &status);
        const nona_block confirmed = some_block_at(line, 2, &status);
        if (status == NONA_BLOCK_OK) {
            status = nona_block_after(block, confirmed, &next);
        }
        if (status == NONA_BLOCK_OK) {
            add_block(answer, next);
        }
    } else if (strcmp(command, "body") == 0 && line->count == 3) {
        nona_body_begin(body_at(line, true), number_at(line, 2));
        text_add(answer, "ok");
    } else if (strcmp(command, "put") == 0 && line->count == 5) {
        const nona_block *option = block_at(line, 2, &block, &status);
        const bool has_mark = strcmp(line->words[3], "none") != 0;
        const nona_bytes mark = has_mark ? bytes_at(line, 3) : (nona_bytes){0};
        size_t begin;
        bool is_complete;
        if (status == NONA_BLOCK_OK) {
            status = nona_body_put(body_at(line, false), option, has_mark ? &mark : NULL,
                                   number_at(line, 4), &begin, &is_complete);
        }
        if (status == NONA_BLOCK_OK) {
            text_add(answer, "at ");
            add_number(answer, begin);
            text_add(answer, is_complete ? " complete" : "");
        }
    } else {
        fail(line, "not a step of a story");
    }
    return status;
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

static void forget_peers(void);

void forget_nodes(void)
{
    for (size_t i = 0; i < MAX_NODES; i++) {
        if (nodes[i].name[0] != '\0') {
            nona_oscore_stop(&nodes[i].context);
        }
        memset(&nodes[i], 0, sizeof nodes[i]);
    }
    memset(bodies, 0, sizeof bodies);
    forget_peers();
    forget_edhoc();
    forget_offerings();
    forget_handshakes();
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

/* The words 2 to 6 of a line. The ID Context is kept in *id_context. */
static nona_oscore_parameters parameters_at(struct line *line, nona_bytes *id_context)
{
    const bool has_id_context = strcmp(line->words[4], "none") != 0;
    *id_context = has_id_context ? bytes_at(line, 4) : (nona_bytes){0};
    return (nona_oscore_parameters){
        .aead = AEAD,
        .hash = NONA_HASH_SHA_256,
        .master_secret = bytes_at(line, 2),
        .master_salt = bytes_at(line, 3),
        .id_context = has_id_context ? id_context : NULL,
        .sender_id = bytes_at(line, 5),
        .recipient_id = bytes_at(line, 6),
    };
}

static void answer_context(struct line *line, struct text *answer)
{
    struct node *node = node_at(line, 1);
    if (node->name[0] != '\0') {
        nona_oscore_stop(&node->context);
    }
    memset(node, 0, sizeof *node);
    nona_bytes id_context;
    const nona_oscore_parameters parameters = parameters_at(line, &id_context);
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
            nona_oscore_reserve(context, number_32_at(line, 2), &number);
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

/* The stories about the transport */

static struct peer {
    char name[16];
    nona_peer peer;
    nona_peer_memory memory;
} peers[MAX_NODES];

static void forget_peer(struct peer *peer)
{
    if (peer->name[0] != '\0') {
        nona_peer_stop(&peer->peer);
        free(peer->memory.content.data);
        free(peer->memory.request.data);
        free(peer->memory.answer.data);
        free(peer->memory.news.data);
        free(peer->memory.follows);
        free(peer->memory.followers);
    }
    memset(peer, 0, sizeof *peer);
}

static void forget_peers(void)
{
    for (size_t i = 0; i < MAX_NODES; i++) {
        forget_peer(&peers[i]);
    }
}

/* Finds the peer with this name, or a free place if that is wanted. */
static struct peer *peer_at(const char *name)
{
    for (size_t i = 0; i < MAX_NODES; i++) {
        if (strcmp(peers[i].name, name) == 0) {
            return &peers[i];
        }
    }
    return NULL;
}

nona_address address_at(struct line *line, size_t word)
{
    const nona_bytes bytes = bytes_at(line, word);
    nona_address address = {.size = (uint8_t)bytes.size};
    if (bytes.size == 0 || bytes.size > sizeof address.bytes) {
        fail(line, "not an address");
    }
    memcpy(address.bytes, bytes.data, bytes.size);
    return address;
}

static const char *name_of_status(nona_peer_status status)
{
    switch (status) {
    case NONA_PEER_OK: return "ok";
    case NONA_PEER_LATER: return "later";
    case NONA_PEER_NOBODY: return "nobody";
    case NONA_PEER_UNEXPECTED: return "refused unexpected";
    case NONA_PEER_BUSY: return "refused busy";
    case NONA_PEER_NO_ADDRESS: return "refused no-address";
    case NONA_PEER_GONE: return "refused gone";
    case NONA_PEER_NO_ROOM: return "refused no-room";
    default: return "unknown";
    }
}

/* Says what came of a call, unless it went well and there is more to say. */
static bool is_well(nona_peer_status status, struct text *answer)
{
    if (status >= NONA_PEER_OSCORE) {
        refuse(answer, (nona_oscore_status)(status - NONA_PEER_OSCORE));
    } else if (status >= NONA_PEER_COAP) {
        is_readable((nona_coap_status)(status - NONA_PEER_COAP), answer);
    } else if (status != NONA_PEER_OK) {
        text_add(answer, name_of_status(status));
    }
    return status == NONA_PEER_OK;
}

static void answer_peer(struct line *line, struct text *answer)
{
    static const char *const kinds_of_tokens[] = {"known", "any", NULL};
    struct peer *peer = peer_at(line->words[1]);
    if (peer != NULL) {
        forget_peer(peer);
    } else {
        peer = peer_at("");
    }
    if (peer == NULL || strlen(line->words[1]) >= sizeof peer->name) {
        fail(line, "too many peers, or the name is too long");
    }
    strcpy(peer->name, line->words[1]);
    const size_t places = number_up_to(line, 10, MAX_ROOM);
    peer->memory = (nona_peer_memory){
        .content = buffer_of(NONA_PEER_CONTENT_SIZE),
        .request = buffer_of(NONA_COAP_MAX_DATAGRAM_SIZE),
        .answer = buffer_of(NONA_COAP_MAX_DATAGRAM_SIZE),
        .news = buffer_of(NONA_COAP_MAX_DATAGRAM_SIZE),
        .follows = (void *)buffer_of(places * sizeof(nona_peer_follow)).data,
        .followers = (void *)buffer_of(places * sizeof(nona_peer_follower)).data,
        .places = places,
    };
    nona_bytes id_context;
    const nona_oscore_parameters parameters = parameters_at(line, &id_context);
    const bool has_address = strcmp(line->words[8], "none") != 0;
    const nona_address address = has_address ? address_at(line, 8) : (nona_address){0};
    const char *id = line->words[9];
    if (strlen(id) > 4 || id[strspn(id, "0123456789abcdef")] != '\0') {
        fail(line, "not a message ID");
    }
    const uint16_t first_id = (uint16_t)strtoul(id, NULL, 16);
    const nona_peer_tokens tokens =
        choice_at(line, 11, kinds_of_tokens) == 0 ? NONA_PEER_KNOWN_TOKENS : NONA_PEER_ANY_TOKENS;
    if (is_well(nona_peer_start(&peer->peer, &peer->memory, &parameters, number_at(line, 7),
                                has_address ? &address : NULL, first_id, tokens),
                answer)) {
        text_add(answer, "ok");
    } else {
        forget_peer(peer);
    }
}

static nona_moment moment_at(const struct line *line)
{
    return (nona_moment){number_at(line, 2), number_32_at(line, 3)};
}

static void add_with_number(struct text *answer, const char *word, uint64_t number)
{
    text_add(answer, word);
    text_add(answer, " ");
    add_number(answer, number);
}

static void answer_receive(struct line *line, nona_peer *peer, struct text *answer)
{
    const nona_address from = address_at(line, 4);
    const nona_buffer out = buffer_of(NONA_COAP_MAX_DATAGRAM_SIZE);
    nona_peer_received received;
    const nona_peer_status status =
        nona_peer_receive(peer, moment_at(line), &from, bytes_at(line, 5), out, &received);
    if (is_well(status, answer)) {
        switch (received.kind) {
        case NONA_PEER_NOTHING: text_add(answer, "nothing"); break;
        case NONA_PEER_REQUEST: add_with_number(answer, "request", received.number); break;
        case NONA_PEER_ANSWER: text_add(answer, "answer"); break;
        case NONA_PEER_FOLLOW: add_with_number(answer, "follow", received.number); break;
        case NONA_PEER_NEWS: add_with_number(answer, "news", received.number); break;
        case NONA_PEER_END: add_with_number(answer, "end", received.number); break;
        case NONA_PEER_RESTARTED: text_add(answer, "restarted"); break;
        }
    }
    if (received.message.encoded.size > 0) {
        text_add(answer, " ");
        add_bytes(answer, received.message.encoded);
    }
    free(out.data);
}

static void answer_poll(struct line *line, nona_peer *peer, struct text *answer)
{
    nona_peer_due due;
    nona_peer_poll(peer, moment_at(line), &due);
    switch (due.kind) {
    case NONA_PEER_IDLE: text_add(answer, "idle"); break;
    case NONA_PEER_WAIT: add_with_number(answer, "wait", due.number); break;
    case NONA_PEER_SEND:
        text_add(answer, "send ");
        add_bytes(answer, (nona_bytes){due.address.bytes, due.address.size});
        text_add(answer, " ");
        add_bytes(answer, due.datagram);
        break;
    case NONA_PEER_STORE:
        add_with_number(answer, "store", due.number);
        add_with_number(answer, "", due.key);
        break;
    case NONA_PEER_NO_ANSWER: text_add(answer, "no-answer"); break;
    case NONA_PEER_BEHIND: add_with_number(answer, "behind", due.number); break;
    case NONA_PEER_SILENT: add_with_number(answer, "silent", due.number); break;
    }
}

/* Returns false if this is not a step of a story about the transport. */
static bool answer_transport(struct line *line, struct text *answer)
{
    const char *command = line->words[0];
    if (strcmp(command, "peer") == 0 && line->count == 12) {
        answer_peer(line, answer);
        return true;
    }
    struct peer *found = peer_at(line->words[1]);
    if (found == NULL) {
        return false;
    }
    nona_peer *peer = &found->peer;
    nona_peer_status status = NONA_PEER_OK;
    const char *well = "ok";
    if (strcmp(command, "receive") == 0 && line->count == 6) {
        answer_receive(line, peer, answer);
        return true;
    }
    if (strcmp(command, "poll") == 0 && line->count == 4) {
        answer_poll(line, peer, answer);
        return true;
    }
    if (strcmp(command, "belongs") == 0 && line->count == 4) {
        const nona_address from = address_at(line, 2);
        text_add(answer, nona_peer_is_for(peer, &from, bytes_at(line, 3)) ? "yes" : "no");
        return true;
    }
    if (strcmp(command, "health") == 0 && line->count == 2) {
        nona_peer_health health;
        nona_peer_get_health(peer, &health);
        add_bytes(answer, (nona_bytes){health.recipient_id.bytes, health.recipient_id.size});
        text_add(answer, " ");
        add_number(answer, health.accepted);
        text_add(answer, " ");
        add_number(answer, health.given_up);
        text_add(answer, health.is_worn_out    ? " worn-out"
                         : health.is_half_worn ? " half-worn"
                                               : " fresh");
        text_add(answer, health.is_promised ? " promised "
                         : health.is_asking ? " asking "
                         : health.is_open   ? " open "
                                            : " quiet ");
        const nona_address *addresses[] = {&health.seen, &health.other};
        for (size_t i = 0; i < 2; i++) {
            text_add(answer, i > 0 ? " " : "");
            if (addresses[i]->size > 0) {
                text_add_hex(answer, addresses[i]->bytes, addresses[i]->size);
            } else {
                text_add(answer, "none");
            }
        }
        return true;
    }
    if (strcmp(command, "stored") == 0 && line->count == 4) {
        nona_peer_stored(peer, number_at(line, 3), number_at(line, 2));
    } else if (strcmp(command, "address") == 0 && line->count == 3) {
        const bool is_known = strcmp(line->words[2], "none") != 0;
        const nona_address address = is_known ? address_at(line, 2) : (nona_address){0};
        nona_peer_set_address(peer, is_known ? &address : NULL);
    } else if (strcmp(command, "give-up") == 0 && line->count == 2) {
        nona_peer_give_up(peer);
    } else if (strcmp(command, "rekey") == 0 && line->count == 8) {
        nona_bytes id_context;
        const nona_oscore_parameters parameters = parameters_at(line, &id_context);
        status = nona_peer_replace_key(peer, &parameters, number_at(line, 7));
    } else if (strcmp(command, "came-from") == 0 && line->count == 3) {
        const nona_address address = address_at(line, 2);
        nona_peer_came_from(peer, &address);
    } else if (strcmp(command, "ask") == 0 && line->count == 3) {
        status = nona_peer_ask(peer, bytes_at(line, 2));
    } else if (strcmp(command, "answer") == 0 && line->count == 5) {
        status = nona_peer_answer(peer, number_at(line, 2), number_32_at(line, 3),
                                  bytes_at(line, 4));
    } else if (strcmp(command, "tell") == 0 && line->count == 4) {
        status = nona_peer_tell(peer, number_32_at(line, 2), bytes_at(line, 3));
        well = "sent";
    } else if (strcmp(command, "forget") == 0 && line->count == 3) {
        nona_peer_forget(peer, number_at(line, 2));
    } else {
        return false;
    }
    if (is_well(status, answer)) {
        text_add(answer, well);
    }
    return true;
}

static bool is_about_blocks(const char *command)
{
    static const char *const commands[] = {"block", "cut", "after", "body", "put"};
    for (size_t i = 0; i < sizeof commands / sizeof *commands; i++) {
        if (strcmp(command, commands[i]) == 0) {
            return true;
        }
    }
    return false;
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
    } else if (strcmp(command, "digest") == 0 && line.count == 2) {
        answer_digest(&line, answer);
    } else if (strcmp(command, "chain") == 0 && line.count == 6) {
        answer_chain(&line, answer);
    } else if ((strcmp(command, "pair") == 0 && line.count == 2) ||
               ((strcmp(command, "encapsulate") == 0 || strcmp(command, "decapsulate") == 0) &&
                line.count == 3)) {
        answer_kem(&line, answer);
    } else if (strcmp(command, "message") == 0 && line.count == 2) {
        answer_message(&line, answer);
    } else if (strcmp(command, "datagram") == 0 && line.count == 2) {
        answer_datagram(&line, answer);
    } else if (is_about_blocks(command)) {
        const nona_block_status status = answer_blocks(&line, answer);
        if (status != NONA_BLOCK_OK) {
            text_add(answer, "refused ");
            text_add(answer, name_of_bad_block(status));
        }
    } else if (line.count >= 2 &&
               (answer_credential(&line, answer) || answer_offering(&line, answer) ||
                answer_handshake(&line, answer) || answer_edhoc(&line, answer) ||
                answer_transport(&line, answer))) {
        /* It is done. */
    } else if (strcmp(command, "context") == 0 && line.count == 8) {
        answer_context(&line, answer);
    } else if (line.count >= 2) {
        answer_story(&line, answer);
    } else {
        fail(&line, "not a question");
    }
    free_line(&line);
}
