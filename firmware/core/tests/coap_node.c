/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * A tool for the tests, not a test: a node that talks over UDP. coap_outside.py lets programs
 * by other people talk to it. The Rust side has the same one, in
 * crates/nona-peer/examples/coap_node.rs, and crates/nona-peer/tests/nodes.rs lets the two talk
 * to each other.
 *
 *     coap_node SECRET SALT SENDER_ID RECIPIENT_ID NUMBER_FILE known|any PORT [OTHER_PORT]
 *
 * Here the key is set by hand. The first four are in hexadecimal with small letters, up to 32
 * bytes each, and "-" stands for none. "known" is another node of Nona, whose tokens this one
 * knows, and "any" another implementation.
 *
 *     coap_node node|head FOLDER PORT [OTHER_PORT]
 *
 * Here it comes from a handshake, which the node begins and the Head answers. The file "state"
 * in the folder has to hold a line with the shared key of the two, 16 to 64 bytes, whose first
 * name is 0731:
 *
 *     key NAME SECRET
 *
 * After that the program keeps the file up to date, and says "session" when there is a new one.
 * It shows how the parts of the core go together, but not what to do with a secret: here one lies
 * in a file that everybody can read, and stays in the memory.
 *
 * It says "ready" and its port. What it offers:
 *
 *     temperature   GET: a value that changes all the time, and can be followed
 *     count         POST adds one, GET and POST give the sum
 *     text          PUT and GET, up to 6,000 bytes, in blocks if necessary
 *     slow          GET: an answer that takes a second and a half
 *
 * It reads what it has to ask from its input, one line at a time, and writes a line for
 * each answer: its code and its payload.
 *
 *     get PATH | put PATH TEXT | post PATH TEXT
 *     follow PATH      then "follow N ..." and "news N ..." for each notification
 *     forget N
 *     load PATH SIZE   GET, in blocks of this size
 *     save PATH SIZE TEXT   PUT, in blocks of this size
 */

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nona/block.h"
#include "nona/handshake.h"
#include "nona/peer.h"
#include "posix.h"

enum {
    MAX_TEXT = 6000,
    MAX_LINE = MAX_TEXT + 200,
    BLOCK_SIZE = 512, /* that the node wants when it sends the text */
    PLACES = 2,
    TEMPERATURE = 1, /* a topic */
    CHANGES_EVERY = 100,
    SLOW = 1500
};

static nona_peer peer; /* without a key before the first handshake */
static nona_address other; /* where the other node is, if that was said at the start */
static int udp;
static char number_file[FILENAME_MAX]; /* empty at a Head, because its sessions end with it */

/* Where the key of the conversation comes from: somebody has set it, or from a handshake. */
static enum { BY_HAND, IS_NODE, IS_HEAD } role;
static nona_node_handshake handshake;
static nona_head_handshakes handshakes;

/* What the node offers. */
static struct {
    uint32_t temperature;
    uint64_t changes_at;
    uint32_t count;
    char text[MAX_TEXT];
    size_t text_size;
    uint8_t version; /* of the text */
    char incoming[MAX_TEXT];
    nona_body body;
    uint64_t slow_at; /* 0 if nobody waits for the slow answer */
    uint64_t slow_ticket;
} offers;

/* What a line wants from the other node. */
static struct {
    enum { NOTHING, ASK, LOAD, SAVE } kind;
    bool waits; /* it has to go out, or its next part */
    uint8_t method;
    bool follows;
    char path[64];
    char text[MAX_TEXT];
    size_t text_size;
    uint16_t block_size;
    bool has_block;
    nona_block block;
    nona_body body;
    uint8_t echo[NONA_OSCORE_MAX_ECHO_SIZE]; /* that the other application has asked for */
    size_t echo_size;
} wish;

/*
 * What only the handshake wants to ask. It is the next request, also between two parts of
 * something large.
 */
static enum { NO_CHECK, A_QUESTION, A_HANDSHAKE } check;
static bool is_checking; /* the last request was one of those */

static nona_bytes text_bytes(const char *text)
{
    return (nona_bytes){(const uint8_t *)text, strlen(text)};
}

static _Noreturn void give_up(const char *why)
{
    fprintf(stderr, "%s\n", why);
    exit(1);
}

static bool is(nona_bytes bytes, const char *text)
{
    return bytes.size == strlen(text) && memcmp(bytes.data, text, bytes.size) == 0;
}

/*
 * Takes the next word, and the space or the end of the line behind it. It is always the whole word.
 * scanf would cut one for which there is no room, and nobody would notice.
 */
static nona_bytes take_word(const char **text)
{
    const nona_bytes word = {(const uint8_t *)*text, strcspn(*text, " \n")};
    *text += word.size;
    *text += **text != '\0';
    return word;
}

/* Returns how many bytes there are. "-" stands for none. */
static uint8_t read_hex(nona_bytes word, uint8_t *bytes, size_t room)
{
    static const char digits[] = "0123456789abcdef";
    if (is(word, "-")) {
        return 0;
    }
    if (word.size == 0 || word.size % 2 != 0 || word.size > 2 * room) {
        give_up("bytes in hexadecimal are missing, or there are too many");
    }
    for (size_t i = 0; i < word.size / 2; i++) {
        const char *high = memchr(digits, word.data[2 * i], 16);
        const char *low = memchr(digits, word.data[2 * i + 1], 16);
        if (high == NULL || low == NULL) {
            give_up("something is not hexadecimal with small letters");
        }
        bytes[i] = (uint8_t)((high - digits) * 16 + (low - digits));
    }
    return (uint8_t)(word.size / 2);
}

/* Returns false if the word is anything but a number. */
static bool read_number(nona_bytes word, uint64_t *number)
{
    const char *text = (const char *)word.data;
    char *end;
    errno = 0;
    *number = strtoull(text, &end, 10);
    /* strtoull also takes white space in front, and makes a very high number of -1. */
    return *text > ' ' && *text != '-' && end == text + word.size && errno == 0;
}

static uint16_t read_port(const char *text)
{
    uint64_t port;
    if (!read_number(text_bytes(text), &port) || port > UINT16_MAX) {
        give_up("that is not a port");
    }
    return (uint16_t)port;
}

/* What survives a loss of power */

/*
 * The number in a file, or 0 if there is no such file. The result is false if it cannot be read. If
 * the line has no end, this may be only the beginning of a higher number.
 */
static bool load_number(const char *path, uint64_t *number)
{
    char text[32];
    const char *next = text;
    *number = 0;
    return nona_posix_load(path, text, sizeof text) &&
           (text[0] == '\0' || (read_number(take_word(&next), number) &&
                                strcmp(next - 1, "\n") == 0));
}

/*
 * With a handshake, the shared keys, the older one first, the two addresses that were learned, and
 * at the node its session with a count. All of it is in the file "state" and changes at once.
 *
 * The numbers of each session are in a file of their own, so that none is taken for that of another
 * one. Its name has the count, which goes up with each session, so no two ever have the same. The
 * keys that nona_peer_due counts would not do for that: they begin again with every start.
 */
static const char *folder;
static struct {
    nona_shared_key older, newer; /* the size is 0 if there is none */
    nona_session session;
    uint64_t count; /* 0 if there is no session */
    /* The port from which the last message came, and the other one that was learned, or 0. */
    uint16_t seen, seen_before;
} state;
static uint64_t seen_at; /* when that was written */

static const char *path_of(const char *name)
{
    static char path[FILENAME_MAX];
    if ((size_t)snprintf(path, sizeof path, "%s/%s", folder, name) >= sizeof path) {
        give_up("the name of the folder is too long");
    }
    return path;
}

static void name_number_file(void)
{
    char name[32];
    snprintf(name, sizeof name, "number-%" PRIu64, state.count);
    strcpy(number_file, path_of(name));
}

/* Puts a word in front, the bytes behind it, and one more character. */
static void put(char text[600], const char *word, const uint8_t *bytes, size_t size, char end)
{
    char *next = text + strlen(text);
    next += snprintf(next, 16, "%s%s", word, size == 0 ? "-" : "");
    for (size_t i = 0; i < size; i++) {
        next += snprintf(next, 3, "%02x", bytes[i]);
    }
    *next++ = end;
    *next = '\0';
}

/* The state as it stands in the file. */
static void write_state(char text[600])
{
    const nona_shared_key *const keys[] = {&state.older, &state.newer};
    text[0] = '\0';
    for (size_t i = 0; i < 2; i++) {
        if (keys[i]->size > 0) {
            put(text, "key ", keys[i]->name, keys[i]->name_size, ' ');
            put(text, "", keys[i]->secret, keys[i]->size, '\n');
        }
    }
    if (state.count > 0) {
        const nona_session *session = &state.session;
        put(text, "session ", session->master_secret, sizeof session->master_secret, ' ');
        put(text, "", session->master_salt, sizeof session->master_salt, ' ');
        put(text, "", session->other_id.bytes, session->other_id.size, ' ');
        put(text, "", session->own_id.bytes, session->own_id.size, ' ');
        snprintf(text + strlen(text), 32, "%" PRIu64 "\n", state.count);
    }
    if (state.seen > 0) {
        snprintf(text + strlen(text), 20, "seen %u %u\n", state.seen, state.seen_before);
    }
}

static void store_state(void)
{
    char text[600];
    write_state(text);
    if (!nona_posix_store(path_of("state"), text)) {
        give_up("the state cannot be stored");
    }
}

static void load_state(void)
{
    char text[600], again[600];
    const char *next = text;
    if (!nona_posix_load(path_of("state"), text, sizeof text)) {
        give_up("the state cannot be read");
    }
    memset(&state, 0, sizeof state);
    for (nona_bytes word = take_word(&next); word.size > 0; word = take_word(&next)) {
        nona_shared_key *key = &state.newer;
        nona_session *session = &state.session;
        if (is(word, "key")) {
            state.older = *key;
            key->name_size = read_hex(take_word(&next), key->name, sizeof key->name);
            key->size = read_hex(take_word(&next), key->secret, sizeof key->secret);
            if (key->size < NONA_SHARED_KEY_MIN_SIZE) {
                give_up("the shared key is too short");
            }
        } else if (is(word, "session")) {
            read_hex(take_word(&next), session->master_secret, sizeof session->master_secret);
            read_hex(take_word(&next), session->master_salt, sizeof session->master_salt);
            session->other_id.size =
                read_hex(take_word(&next), session->other_id.bytes, sizeof session->other_id.bytes);
            session->own_id.size =
                read_hex(take_word(&next), session->own_id.bytes, sizeof session->own_id.bytes);
            read_number(take_word(&next), &state.count);
        } else if (is(word, "seen")) {
            uint64_t port;
            state.seen = read_number(take_word(&next), &port) ? (uint16_t)(port & UINT16_MAX) : 0;
            state.seen_before =
                read_number(take_word(&next), &port) ? (uint16_t)(port & UINT16_MAX) : 0;
        }
    }
    /* The program has understood only what it would write in the same way. */
    write_state(again);
    if (strcmp(text, again) != 0) {
        give_up("the state cannot be read");
    }
    if (state.newer.size == 0) {
        give_up("there is no shared key");
    }
}

static void put_block(nona_coap_writer *writer, uint16_t option, nona_block block)
{
    const nona_block_value value = nona_block_write(block);
    nona_coap_put_option(writer, option, (nona_bytes){value.bytes, value.size});
}

/* Reads a Block option. Returns NULL if there is none. */
static const nona_block *find_block(nona_coap_message message, uint16_t option, nona_block *block,
                                    nona_block_status *status)
{
    nona_bytes value = {NULL, 0};
    if (nona_coap_find(message.options, option, &value) == 0) {
        return NULL;
    }
    *status = nona_block_read(value, block);
    return block;
}

/* Answers */

static uint8_t memory[NONA_PEER_MAX_CONTENT_SIZE];

static void answer(uint64_t ticket, uint8_t code, const char *payload)
{
    nona_coap_writer writer;
    nona_coap_message message;
    nona_coap_begin(&writer, (nona_buffer){memory, sizeof memory}, code);
    nona_coap_put_payload(&writer, text_bytes(payload));
    nona_coap_finish(&writer, &message);
    nona_peer_answer(&peer, ticket, 0, message.encoded);
}

static nona_bytes write_temperature(bool can_be_followed)
{
    char payload[16];
    snprintf(payload, sizeof payload, "%u.%02u", (unsigned)(offers.temperature / 100),
             (unsigned)(offers.temperature % 100));
    static const uint8_t age[] = {5};
    nona_coap_writer writer;
    nona_coap_message message;
    nona_coap_begin(&writer, (nona_buffer){memory, sizeof memory}, NONA_COAP_CONTENT);
    if (can_be_followed) {
        nona_coap_put_option(&writer, NONA_COAP_OBSERVE, (nona_bytes){NULL, 0});
    }
    nona_coap_put_option(&writer, NONA_COAP_MAX_AGE, (nona_bytes){age, sizeof age});
    nona_coap_put_payload(&writer, text_bytes(payload));
    nona_coap_finish(&writer, &message);
    return message.encoded;
}

static void give_text(uint64_t ticket, nona_coap_message request)
{
    nona_block asked;
    nona_part part;
    nona_block_status status = NONA_BLOCK_OK;
    const nona_block *block = find_block(request, NONA_COAP_BLOCK2, &asked, &status);
    if (status == NONA_BLOCK_OK) {
        status = nona_block_cut(offers.text_size, BLOCK_SIZE, block, &part);
    }
    if (status != NONA_BLOCK_OK) {
        answer(ticket, nona_block_answer(status), "");
        return;
    }
    nona_coap_writer writer;
    nona_coap_message message;
    nona_coap_begin(&writer, (nona_buffer){memory, sizeof memory}, NONA_COAP_CONTENT);
    nona_coap_put_option(&writer, NONA_COAP_ETAG, (nona_bytes){&offers.version, 1});
    if (part.has_block) {
        put_block(&writer, NONA_COAP_BLOCK2, part.block);
    }
    nona_coap_put_payload(&writer, (nona_bytes){(const uint8_t *)offers.text + part.begin,
                                                part.size});
    nona_coap_finish(&writer, &message);
    nona_peer_answer(&peer, ticket, 0, message.encoded);
}

static void take_text(uint64_t ticket, nona_coap_message request)
{
    nona_block read;
    nona_block_status status = NONA_BLOCK_OK;
    const nona_block *block = find_block(request, NONA_COAP_BLOCK1, &read, &status);
    nona_bytes mark;
    const bool has_mark = nona_coap_find(request.options, NONA_COAP_REQUEST_TAG, &mark) > 0;
    size_t begin = 0;
    bool is_complete = false;
    if (status == NONA_BLOCK_OK) {
        status = nona_body_put(&offers.body, block, has_mark ? &mark : NULL, request.payload.size,
                               &begin, &is_complete);
    }
    if (status != NONA_BLOCK_OK) {
        answer(ticket, nona_block_answer(status), "");
        return;
    }
    if (request.payload.size > 0) {
        memcpy(offers.incoming + begin, request.payload.data, request.payload.size);
    }
    if (is_complete) {
        offers.text_size = begin + request.payload.size;
        memcpy(offers.text, offers.incoming, offers.text_size);
        offers.version++;
    }
    nona_coap_writer writer;
    nona_coap_message message;
    nona_coap_begin(&writer, (nona_buffer){memory, sizeof memory},
                    is_complete ? NONA_COAP_CHANGED : NONA_COAP_CONTINUE);
    if (block != NULL) {
        put_block(&writer, NONA_COAP_BLOCK1, *block);
    }
    nona_coap_finish(&writer, &message);
    nona_peer_answer(&peer, ticket, 0, message.encoded);
}

static void serve(uint64_t ticket, nona_coap_message request)
{
    if (role == IS_NODE && nona_handshake_is_wish(request)) {
        nona_node_handshake_asked(&handshake);
        answer(ticket, NONA_COAP_CHANGED, "");
        return;
    }
    static const uint16_t known[] = {NONA_COAP_URI_PATH, NONA_COAP_BLOCK1, NONA_COAP_BLOCK2};
    if (nona_coap_unknown_critical(request.options, known, 3) != 0) {
        answer(ticket, NONA_COAP_BAD_OPTION, "");
        return;
    }
    nona_bytes path = {NULL, 0}, observe;
    const size_t segments = nona_coap_find(request.options, NONA_COAP_URI_PATH, &path);
    const bool gets = request.code == NONA_COAP_GET;
    if (segments == 1 && is(path, "temperature") && gets) {
        const bool follows =
            nona_coap_find(request.options, NONA_COAP_OBSERVE, &observe) > 0 && observe.size == 0;
        if (!follows || nona_peer_answer(&peer, ticket, TEMPERATURE, write_temperature(true)) !=
                            NONA_PEER_OK) {
            nona_peer_answer(&peer, ticket, 0, write_temperature(false));
        }
    } else if (segments == 1 && is(path, "count") && (gets || request.code == NONA_COAP_POST)) {
        offers.count += !gets;
        char sum[16];
        snprintf(sum, sizeof sum, "%" PRIu32, offers.count);
        answer(ticket, gets ? NONA_COAP_CONTENT : NONA_COAP_CHANGED, sum);
    } else if (segments == 1 && is(path, "text") && gets) {
        give_text(ticket, request);
    } else if (segments == 1 && is(path, "text") && request.code == NONA_COAP_PUT) {
        take_text(ticket, request);
    } else if (segments == 1 && is(path, "slow") && gets) {
        offers.slow_at = nona_posix_moment().now + SLOW;
        offers.slow_ticket = ticket;
    } else if (segments == 1 && (is(path, "temperature") || is(path, "count") ||
                                 is(path, "text") || is(path, "slow"))) {
        answer(ticket, NONA_COAP_NOT_ALLOWED, "");
    } else {
        answer(ticket, NONA_COAP_NOT_FOUND, "");
    }
}

/* Requests */

static void say(const char *words, uint64_t number, nona_coap_message message)
{
    if (words != NULL) {
        printf("%s %" PRIu64 " ", words, number);
    }
    printf("%d.%02d %.*s\n", message.code >> 5, message.code & 31, (int)message.payload.size,
           (const char *)message.payload.data);
}

/* Writes the segments of the path, and what is behind a question mark as a query. */
static void put_path(nona_coap_writer *writer)
{
    enum { URI_QUERY = 15 };
    char path[sizeof wish.path];
    strcpy(path, wish.path);
    char *query = strchr(path, '?');
    if (query != NULL) {
        *query++ = '\0';
    }
    for (char *segment = strtok(path, "/"); segment != NULL; segment = strtok(NULL, "/")) {
        nona_coap_put_option(writer, NONA_COAP_URI_PATH, text_bytes(segment));
    }
    if (query != NULL) {
        nona_coap_put_option(writer, URI_QUERY, text_bytes(query));
    }
}

/* Returns whether it has gone out. */
static bool send_request(nona_bytes request)
{
    const nona_peer_status status = nona_peer_ask(&peer, request);
    if (status != NONA_PEER_OK) {
        printf("refused %d\n", (int)status);
    }
    return status == NONA_PEER_OK;
}

/* Asks for what a line wants, or for the next part of it. */
static void ask(void)
{
    nona_part part = {.size = wish.text_size};
    wish.waits = false;
    if (wish.kind == SAVE &&
        nona_block_cut(wish.text_size, wish.block_size, wish.has_block ? &wish.block : NULL,
                       &part) != NONA_BLOCK_OK) {
        abort(); /* it asks for the next one only if there is one */
    }
    nona_coap_writer writer;
    nona_coap_message message;
    nona_coap_begin(&writer, (nona_buffer){memory, sizeof memory}, wish.method);
    if (wish.follows) {
        nona_coap_put_option(&writer, NONA_COAP_OBSERVE, (nona_bytes){NULL, 0});
    }
    put_path(&writer);
    if (wish.kind == LOAD) {
        put_block(&writer, NONA_COAP_BLOCK2, wish.block);
    }
    if (wish.kind == SAVE && part.has_block) {
        wish.block = part.block;
        put_block(&writer, NONA_COAP_BLOCK1, part.block);
    }
    if (wish.echo_size > 0) {
        nona_coap_put_option(&writer, NONA_COAP_ECHO, (nona_bytes){wish.echo, wish.echo_size});
    }
    nona_coap_put_payload(&writer, (nona_bytes){(const uint8_t *)wish.text + part.begin,
                                                wish.kind == LOAD ? 0 : part.size});
    nona_coap_finish(&writer, &message);
    if (!send_request(message.encoded)) {
        wish.kind = NOTHING;
    }
}

/* Whether there is a session in which the node may ask something now. */
static bool can_ask(void)
{
    nona_peer_health health;
    return nona_peer_get_health(&peer, &health) &&
           (role != IS_NODE || nona_node_handshake_may_ask(&handshake));
}

/*
 * Sends the next request as soon as none is open: first what the handshake wants to know, and then
 * what a line wants, or its next part. During a handshake the lines have to wait, because the Head
 * may end the session before the answer comes.
 */
static void ask_next(void)
{
    static const nona_bytes question = {(const uint8_t *)"\x01", 1}; /* a GET without options */
    nona_peer_health health;
    if (!nona_peer_get_health(&peer, &health) || health.is_asking) {
        return;
    }
    if (check != NO_CHECK) {
        send_request(check == A_HANDSHAKE ? nona_handshake_wish : question);
        check = NO_CHECK;
        is_checking = true;
    } else if (wish.kind != NOTHING && wish.waits && can_ask()) {
        is_checking = false;
        ask();
    }
}

/* Whether there is another part to be asked for or to be sent. */
static bool goes_on(nona_coap_message message)
{
    nona_block block;
    nona_block_status status = NONA_BLOCK_OK;
    if (wish.kind == SAVE && message.code == NONA_COAP_CONTINUE) {
        const nona_block *confirmed = find_block(message, NONA_COAP_BLOCK1, &block, &status);
        wish.has_block = true;
        return status == NONA_BLOCK_OK && confirmed != NULL &&
               nona_block_after(wish.block, block, &wish.block) == NONA_BLOCK_OK;
    }
    if (wish.kind != LOAD || message.code != NONA_COAP_CONTENT) {
        return false;
    }
    const nona_block *part = find_block(message, NONA_COAP_BLOCK2, &block, &status);
    nona_bytes mark;
    const bool has_mark = nona_coap_find(message.options, NONA_COAP_ETAG, &mark) > 0;
    size_t begin;
    bool is_complete;
    if (status == NONA_BLOCK_OK) {
        status = nona_body_put(&wish.body, part, has_mark ? &mark : NULL, message.payload.size,
                               &begin, &is_complete);
    }
    if (status != NONA_BLOCK_OK) {
        printf("a wrong block: %d\n", (int)status);
        wish.kind = NOTHING;
        return false;
    }
    if (message.payload.size > 0) {
        memcpy(wish.text + begin, message.payload.data, message.payload.size);
    }
    wish.text_size = begin + message.payload.size;
    if (is_complete) {
        return false;
    }
    return nona_block_after(*part, *part, &wish.block) == NONA_BLOCK_OK;
}

/* The answer to the last request. */
static void hear(const nona_peer_received *received)
{
    static const uint16_t known[] = {NONA_COAP_BLOCK1, NONA_COAP_BLOCK2};
    const nona_coap_message message = received->message;
    if (is_checking) {
        return; /* it is there, and that was the question */
    }
    if (nona_coap_unknown_critical(message.options, known, 2) != 0) {
        puts("an unknown option");
        wish.kind = NOTHING;
        return;
    }
    /* Another implementation, or an application, may want a proof with a value of its own. */
    nona_bytes echo;
    if (message.code == NONA_COAP_UNAUTHORIZED && wish.echo_size == 0 &&
        nona_coap_find(message.options, NONA_COAP_ECHO, &echo) > 0 &&
        echo.size <= sizeof wish.echo) {
        memcpy(wish.echo, echo.data, echo.size);
        wish.echo_size = echo.size;
        wish.waits = true;
        return;
    }
    wish.echo_size = 0;
    if (goes_on(message)) {
        wish.waits = true;
        return;
    }
    if (wish.kind == LOAD && message.code == NONA_COAP_CONTENT) {
        printf("2.05 %.*s\n", (int)wish.text_size, wish.text);
    } else if (wish.kind != NOTHING) {
        say(received->kind == NONA_PEER_FOLLOW ? "follow" : NULL, received->number, message);
    }
    wish.kind = NOTHING;
}

/* Does what a line says. Returns false if it says nothing that makes sense. */
static bool obey(const char *line)
{
    const nona_bytes command = take_word(&line), path = take_word(&line);
    const bool loads = is(command, "load"), saves = is(command, "save");
    const bool follows = is(command, "follow"), forgets = is(command, "forget");
    const bool posts = is(command, "post"), stores = saves || is(command, "put");
    memset(&wish, 0, sizeof wish);
    if (path.size == 0 || path.size >= sizeof wish.path ||
        !(loads || follows || forgets || posts || stores || is(command, "get"))) {
        return false;
    }
    memcpy(wish.path, path.data, path.size);
    if (forgets) {
        uint64_t number;
        if (read_number(path, &number)) {
            nona_peer_forget(&peer, number);
        }
        return true;
    }
    if (loads || saves) {
        uint64_t size;
        if (!read_number(saves ? take_word(&line) : text_bytes(line), &size) || size < 16 ||
            size > NONA_BLOCK_LARGEST || (size & (size - 1)) != 0) {
            return false;
        }
        wish.block_size = (uint16_t)size;
        wish.block = (nona_block){.size = (uint16_t)size};
        nona_body_begin(&wish.body, sizeof wish.text);
    }
    if (posts || stores) {
        wish.text_size = strlen(line);
        if (wish.text_size > sizeof wish.text) {
            return false;
        }
        memcpy(wish.text, line, wish.text_size);
    }
    wish.kind = loads ? LOAD : saves ? SAVE : ASK;
    wish.follows = follows;
    wish.method = posts ? NONA_COAP_POST : stores ? NONA_COAP_PUT : NONA_COAP_GET;
    wish.waits = true;
    return true;
}

/* The handshake */

/*
 * Who the two nodes are, as credential in spec/02-session.cddl has it: "node" and "head", whose
 * first shared key has the name 0731.
 */
static const uint8_t node_credential[] = "\xa2\x02\x64node\x08\xa1\x01\xa2\x01\x04\x02\x42\x07\x31";
static const uint8_t head_credential[] = "\xa2\x02\x64head\x08\xa1\x01\xa2\x01\x04\x02\x42\x07\x31";
static const nona_edhoc_credentials credentials = {
    .initiator = {node_credential, sizeof node_credential - 1},
    .responder = {head_credential, sizeof head_credential - 1},
};

enum { ONLY_NODE = 1 }; /* the number of the only one that the Head knows */

static nona_handshake_place handshake_places[2];
static nona_handshake_known known_node;

static nona_peer_status start(const nona_oscore_parameters *parameters, uint64_t number,
                              nona_peer_tokens tokens)
{
    static uint8_t content[NONA_PEER_CONTENT_SIZE], messages[3][NONA_COAP_MAX_DATAGRAM_SIZE];
    static nona_peer_follow follows[PLACES];
    static nona_peer_follower followers[PLACES];
    const nona_peer_memory all = {
        .content = {content, sizeof content},
        .request = {messages[0], sizeof messages[0]},
        .answer = {messages[1], sizeof messages[1]},
        .news = {messages[2], sizeof messages[2]},
        .follows = follows,
        .followers = followers,
        .places = PLACES,
    };
    return nona_peer_start(&peer, &all, parameters, number, other.size > 0 ? &other : NULL,
                           (uint16_t)nona_posix_moment().random, tokens);
}

/* A conversation that begins learns what the storage holds: the last address comes last. */
static void learn_addresses(void)
{
    const uint16_t ports[] = {state.seen_before, state.seen};
    for (size_t i = 0; i < 2; i++) {
        if (ports[i] > 0) {
            const nona_address address = nona_posix_local_address(ports[i]);
            nona_peer_came_from(&peer, &address);
        }
    }
}

/* What the conversation has learned, for the storage. Returns whether that is something new. */
static bool note_addresses(void)
{
    nona_peer_health health;
    if (!nona_peer_get_health(&peer, &health) || health.seen.size == 0) {
        return false;
    }
    const uint16_t seen = nona_posix_port_of(&health.seen);
    const uint16_t before = health.other.size > 0 ? nona_posix_port_of(&health.other) : 0;
    const bool is_new = seen != state.seen || before != state.seen_before;
    state.seen = seen;
    state.seen_before = before;
    return is_new;
}

/* A handshake has ended there. The address before that becomes the other one (section 2.2). */
static void note_end_of_handshake(const nona_address *address)
{
    const uint16_t port = nona_posix_port_of(address);
    note_addresses();
    if (state.seen > 0 && state.seen != port) {
        state.seen_before = state.seen;
    }
    state.seen = port;
}

/* A handshake has ended well. The conversation goes on with its key. */
static void use_session(const nona_session *session)
{
    check = NO_CHECK;
    nona_peer_health health;
    const bool is_new = !nona_peer_get_health(&peer, &health);
    const nona_oscore_parameters parameters = nona_session_parameters(session);
    const nona_peer_status status = is_new ? start(&parameters, 0, NONA_PEER_KNOWN_TOKENS)
                                           : nona_peer_replace_key(&peer, &parameters, 0);
    if (status != NONA_PEER_OK) {
        give_up("the session cannot begin");
    }
    if (is_new) {
        learn_addresses();
    }
    nona_peer_came_from(&peer, &session->address);
    puts("session");
}

static void store_keys(const nona_handshake_store *store)
{
    state.older = store->older != NULL ? *store->older : (nona_shared_key){0};
    state.newer = *store->newer;
    store_state();
}

/* A datagram that belongs to no session. */
static void shake_hands(const nona_address *from, nona_bytes datagram)
{
    if (role == IS_NODE) {
        const nona_handshake_result *result;
        nona_node_handshake_receive(&handshake, nona_posix_moment().now, from, datagram, &result);
        if (result != NULL) {
            state.older = (nona_shared_key){0}; /* only a Head has two */
            state.newer = result->next_key;
            state.session = result->session;
            note_end_of_handshake(&state.session.address);
            state.count++;
            store_state();
            name_number_file();
            nona_node_handshake_stored(&handshake, nona_posix_moment().now, true);
            use_session(&state.session);
        }
    } else {
        uint8_t random[NONA_HEAD_HANDSHAKES_RANDOM_SIZE];
        nona_handshake_store store;
        nona_session session;
        nona_posix_random(random, sizeof random);
        nona_head_handshakes_receive(&handshakes, nona_posix_moment().now, from, datagram, random,
                                     &store);
        if (store.newer != NULL) {
            store_keys(&store);
            if (nona_head_handshakes_stored(&handshakes, nona_posix_moment().now, store.node,
                                            store.ticket, true, &session)) {
                note_end_of_handshake(&session.address);
                use_session(&session);
                nona_crypto_wipe(&session, sizeof session);
            }
        }
    }
}

static void begin_handshake(const nona_peer_health *health)
{
    uint8_t random[NONA_NODE_HANDSHAKE_RANDOM_SIZE], own_id[1];
    load_state();
    do {
        nona_posix_random(own_id, sizeof own_id);
    } while (health != NULL && own_id[0] == health->recipient_id.bytes[0]);
    nona_posix_random(random, sizeof random);
    nona_node_handshake_begin(&handshake, &state.newer, (nona_bytes){own_id, sizeof own_id},
                              random);
}

/* Does what is due for the handshake, and returns the time until which there is nothing more. */
static uint64_t keep_a_session(void)
{
    for (;;) {
        nona_peer_health now;
        const nona_peer_health *health = nona_peer_get_health(&peer, &now) ? &now : NULL;
        if (role == IS_NODE) {
            nona_node_handshake_due due;
            nona_node_handshake_poll(&handshake, nona_posix_moment(), health, &due);
            switch (due.kind) {
            case NONA_NODE_HANDSHAKE_IDLE: return UINT64_MAX;
            case NONA_NODE_HANDSHAKE_WAIT: return due.until;
            case NONA_NODE_HANDSHAKE_SEND: nona_posix_send(udp, &due.address, due.datagram); break;
            case NONA_NODE_HANDSHAKE_BEGIN: begin_handshake(health); break;
            case NONA_NODE_HANDSHAKE_STORE: break; /* a write that fails ends this program */
            case NONA_NODE_HANDSHAKE_ASK:
                /* Any request will do, so if a line has one, that is it. */
                check = wish.kind != NOTHING && wish.waits ? NO_CHECK : A_QUESTION;
                break;
            }
        } else if (role == IS_HEAD) {
            const uint64_t time = nona_posix_moment().now;
            nona_head_handshakes_due due;
            if (health != NULL) {
                nona_head_handshakes_look_at(&handshakes, time, ONLY_NODE, health);
            }
            nona_head_handshakes_poll(&handshakes, time, &due);
            switch (due.kind) {
            case NONA_HEAD_HANDSHAKES_IDLE: return UINT64_MAX;
            case NONA_HEAD_HANDSHAKES_WAIT: return due.until;
            case NONA_HEAD_HANDSHAKES_SEND: nona_posix_send(udp, &due.address, due.datagram); break;
            case NONA_HEAD_HANDSHAKES_STORE:
                store_keys(&due.store);
                nona_head_handshakes_stored(&handshakes, time, due.store.node, due.store.ticket,
                                            true, &(nona_session){0}); /* there is none */
                break;
            case NONA_HEAD_HANDSHAKES_RENEW: check = A_HANDSHAKE; break;
            }
        } else {
            return UINT64_MAX;
        }
    }
}

/* The loop */

/* The same for the conversation. */
static uint64_t converse(void)
{
    for (;;) {
        nona_peer_due due;
        nona_peer_poll(&peer, nona_posix_moment(), &due);
        switch (due.kind) {
        case NONA_PEER_IDLE: return UINT64_MAX;
        case NONA_PEER_WAIT: return due.number;
        case NONA_PEER_SEND: nona_posix_send(udp, &due.address, due.datagram); break;
        case NONA_PEER_STORE: {
            char text[32];
            snprintf(text, sizeof text, "%" PRIu64 "\n", due.number);
            if (number_file[0] != '\0' && !nona_posix_store(number_file, text)) {
                give_up("the number cannot be stored");
            }
            nona_peer_stored(&peer, due.key, due.number);
            break;
        }
        case NONA_PEER_NO_ANSWER:
            if (!is_checking) {
                puts("no-answer");
                wish.kind = NOTHING;
            }
            break;
        case NONA_PEER_BEHIND: nona_peer_tell(&peer, TEMPERATURE, write_temperature(true)); break;
        case NONA_PEER_SILENT: printf("silent %" PRIu64 "\n", due.number); break;
        }
    }
}

/*
 * Stores where the other node is now, if that is somewhere else. Whoever passes on messages can
 * change it with each of them, so this happens once in a minute at most.
 */
static void keep_address(void)
{
    const uint64_t now = nona_posix_moment().now;
    if (role != BY_HAND && now >= seen_at + 60000 && note_addresses()) {
        store_state();
        seen_at = now;
    }
}

static uint64_t do_what_is_due(void)
{
    /*
     * The conversation comes first, because a new one has a number to store before it can ask
     * what the handshake wants to know. And it comes last, to send that.
     */
    converse();
    const uint64_t one = keep_a_session();
    ask_next();
    const uint64_t other = converse();
    keep_address();
    return one < other ? one : other;
}

static void receive(const nona_address *from, nona_bytes datagram)
{
    static uint8_t content[NONA_COAP_MAX_DATAGRAM_SIZE];
    if (role != BY_HAND && !nona_peer_is_for(&peer, from, datagram)) {
        shake_hands(from, datagram);
        return;
    }
    nona_peer_received received;
    if (nona_peer_receive(&peer, nona_posix_moment(), from, datagram,
                          (nona_buffer){content, sizeof content}, &received) != NONA_PEER_OK) {
        return;
    }
    switch (received.kind) {
    case NONA_PEER_NOTHING: break;
    case NONA_PEER_REQUEST: serve(received.number, received.message); break;
    case NONA_PEER_ANSWER:
    case NONA_PEER_FOLLOW: hear(&received); break;
    case NONA_PEER_NEWS: say("news", received.number, received.message); break;
    case NONA_PEER_END: say("end", received.number, received.message); break;
    case NONA_PEER_RESTARTED:
        if (!is_checking) {
            puts("restarted");
            wish.kind = NOTHING;
        }
        break;
    }
}

/* What changes by itself. Returns when that happens next. */
static uint64_t let_time_pass(void)
{
    const uint64_t now = nona_posix_moment().now;
    if (now >= offers.changes_at) {
        offers.changes_at = now + CHANGES_EVERY;
        offers.temperature++;
        nona_peer_tell(&peer, TEMPERATURE, write_temperature(true));
    }
    if (offers.slow_at != 0 && now >= offers.slow_at) {
        offers.slow_at = 0;
        answer(offers.slow_ticket, NONA_COAP_CONTENT, "at last");
    }
    return offers.slow_at != 0 && offers.slow_at < offers.changes_at ? offers.slow_at
                                                                     : offers.changes_at;
}

/* Reads the words that say which key there is, and begins with it. */
static bool begin_by_hand(char **words)
{
    uint8_t bytes[4][32];
    nona_bytes parts[4];
    for (size_t i = 0; i < 4; i++) {
        parts[i] =
            (nona_bytes){bytes[i], read_hex(text_bytes(words[i]), bytes[i], sizeof bytes[i])};
    }
    const nona_oscore_parameters parameters = {
        .aead = NONA_AEAD_AES_CCM_16_64_128,
        .hash = NONA_HASH_SHA_256,
        .master_secret = parts[0],
        .master_salt = parts[1],
        .sender_id = parts[2],
        .recipient_id = parts[3],
    };
    if (words[4][0] == '\0' || strlen(words[4]) >= sizeof number_file) {
        return false; /* without a name, nothing would be stored */
    }
    strcpy(number_file, words[4]);
    uint64_t number;
    if (!load_number(number_file, &number)) {
        give_up("nobody knows which numbers have been used");
    }
    const bool is_any = strcmp(words[5], "any") == 0;
    return (is_any || strcmp(words[5], "known") == 0) &&
           start(&parameters, number,
                 is_any ? NONA_PEER_ANY_TOKENS : NONA_PEER_KNOWN_TOKENS) == NONA_PEER_OK;
}

/*
 * Goes on with the session from the storage. A node that cannot read it, or its number, has none.
 * Then it makes another one (section 3.9).
 */
static void go_on_with_session(void)
{
    uint64_t number;
    name_number_file();
    const nona_oscore_parameters parameters = nona_session_parameters(&state.session);
    if (!load_number(number_file, &number) ||
        start(&parameters, number, NONA_PEER_KNOWN_TOKENS) != NONA_PEER_OK) {
        nona_peer_stop(&peer);
        puts("no-session");
    } else {
        learn_addresses();
    }
}

static bool begin_with_handshake(void)
{
    load_state();
    nona_known_addresses known = {.given = other};
    if (state.seen > 0) {
        known.seen = nona_posix_local_address(state.seen);
    }
    if (state.seen_before > 0) {
        known.other = nona_posix_local_address(state.seen_before);
    }
    if (role == IS_HEAD) {
        return nona_head_handshakes_start(&handshakes, handshake_places, 2, &known_node, 1) &&
               nona_head_handshakes_add(&handshakes, ONLY_NODE, &credentials,
                                        state.older.size > 0 ? &state.older : NULL, &state.newer,
                                        &known);
    }
    /*
     * The program ends as soon as a write has failed. When it is started again, the key that it
     * reads may be in the memory of the system only, and a node must not begin with such a one. So
     * it writes it once more.
     */
    store_state();
    if (state.count > 0) {
        go_on_with_session();
    }
    return nona_node_handshake_start(&handshake, &credentials, &known, NULL);
}

int main(int argc, char **argv)
{
    /* Whoever reads the output waits for every line. This has to come before the first one. */
    setvbuf(stdout, NULL, _IOLBF, 0);
    role = argc < 2                         ? BY_HAND
           : strcmp(argv[1], "node") == 0 ? IS_NODE
           : strcmp(argv[1], "head") == 0 ? IS_HEAD
                                          : BY_HAND;
    const int first = role == BY_HAND ? 7 : 3; /* the port of this node */
    if (argc != first + 1 && argc != first + 2) {
        give_up("coap_node SECRET SALT SENDER_ID RECIPIENT_ID NUMBER_FILE known|any PORT "
                "[OTHER_PORT]\n"
                "coap_node node|head FOLDER PORT [OTHER_PORT]");
    }
    folder = argv[2];
    uint16_t port = read_port(argv[first]);
    if (argc == first + 2) {
        other = nona_posix_local_address(read_port(argv[first + 1]));
    }
    nona_address here = nona_posix_local_address(port);
    udp = nona_posix_open(&here);
    port = nona_posix_port_of(&here);
    if (udp < 0 || !nona_crypto_start() ||
        !(role == BY_HAND ? begin_by_hand(argv + 1) : begin_with_handshake())) {
        give_up("the node cannot start");
    }
    nona_body_begin(&offers.body, sizeof offers.incoming);
    offers.temperature = 2100;
    printf("ready %u\n", port);

    static char line[MAX_LINE];
    bool has_line = false;
    nona_posix_input input = {.line = line, .room = sizeof line};
    for (;;) {
        const uint64_t changes = let_time_pass();
        const uint64_t due = do_what_is_due();
        /* One request at a time: the next line waits until this one is done. */
        nona_posix_wait(udp, wish.kind == NOTHING && !has_line, due < changes ? due : changes);
        static uint8_t datagram[NONA_COAP_MAX_DATAGRAM_SIZE + 1];
        nona_address from;
        nona_bytes received;
        while (nona_posix_receive(udp, (nona_buffer){datagram, sizeof datagram}, &from,
                                  &received)) {
            receive(&from, received);
            do_what_is_due();
        }
        while (wish.kind == NOTHING && (has_line || nona_posix_next_line(&input))) {
            has_line = !can_ask();
            if (has_line) {
                break;
            }
            if (!obey(line)) {
                printf("what is \"%s\"?\n", line);
            }
        }
        if (input.has_ended) {
            return 0; /* whoever started it has gone */
        }
    }
}
