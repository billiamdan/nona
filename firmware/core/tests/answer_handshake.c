/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/* The notation of spec/vectors/README.md for 02-handshake.txt. */

#include <stdlib.h>
#include <string.h>

#include "answer.h"
#include "nona/handshake.h"

enum { MOST_NAMES = 8, MOST_NODES = 16 };

/* The credentials of a pair have to last as long as whatever uses them. */
struct pair {
    uint8_t bytes[2][NONA_EDHOC_MAX_CREDENTIAL_SIZE];
    nona_edhoc_credentials credentials;
};

/* The nodes and the Heads of a story. A free one has no name. */
static struct node {
    char name[16];
    nona_node_handshake handshake;
    nona_handshake_result last_result; /* that it had to store */
    struct pair pair;
} nodes[MOST_NAMES];

static struct head {
    char name[16];
    nona_head_handshakes handshakes;
    nona_handshake_place *places; /* exactly as many as the story says */
    nona_handshake_known known[MOST_NODES];
    struct pair pairs[MOST_NODES * 4];
    size_t pair_count;
} heads[MOST_NAMES];

void forget_handshakes(void)
{
    for (size_t i = 0; i < MOST_NAMES; i++) {
        nona_node_handshake_stop(&nodes[i].handshake);
        nodes[i].name[0] = '\0';
        nona_head_handshakes_stop(&heads[i].handshakes);
        free(heads[i].places);
        memset(&heads[i], 0, sizeof heads[i]);
    }
}

/*
 * The place in one of the two lists, each of which begins with the name, or a free one if the
 * name may be new.
 */
static size_t find(const struct line *line, const void *list, size_t size, bool may_be_new)
{
    size_t free_place = MOST_NAMES;
    for (size_t i = 0; i < MOST_NAMES; i++) {
        const char *name = (const char *)list + i * size;
        if (strcmp(name, line->words[1]) == 0) {
            return i;
        }
        free_place = name[0] == '\0' && free_place == MOST_NAMES ? i : free_place;
    }
    if (!may_be_new) {
        fail(line, "nobody has this name");
    }
    if (free_place == MOST_NAMES || strlen(line->words[1]) >= sizeof nodes[0].name) {
        fail(line, "too many names, or too long a name");
    }
    return free_place;
}

static nona_moment moment_at(const struct line *line)
{
    return (nona_moment){number_at(line, 2), number_32_at(line, 3)};
}

static bool is_yes(const struct line *line, size_t word)
{
    static const char *const answers[] = {"no", "yes", NULL};
    return choice_at(line, word, answers) == 1;
}

/* Returns NULL if the word is "none". */
static const nona_address *known_address(struct line *line, size_t word, nona_address *address)
{
    if (strcmp(line->words[word], "none") == 0) {
        return NULL;
    }
    *address = address_at(line, word);
    return address;
}

/* The one that somebody has stated, the one seen last, and the other one. */
static nona_known_addresses known_addresses(struct line *line, size_t word)
{
    nona_known_addresses known = {.given = {.size = 0}};
    known_address(line, word, &known.given);
    known_address(line, word + 1, &known.seen);
    known_address(line, word + 2, &known.other);
    return known;
}

/* Copies bytes to where there is room for them. memcpy must not get NULL, not even for none. */
static void copy(uint8_t *to, nona_bytes from)
{
    if (from.size > 0) {
        memcpy(to, from.data, from.size);
    }
}

static void keep_pair(struct line *line, size_t word, struct pair *pair)
{
    const nona_bytes one = bytes_at(line, word), other = bytes_at(line, word + 1);
    if (one.size > sizeof pair->bytes[0] || other.size > sizeof pair->bytes[1]) {
        fail(line, "a credential is too long");
    }
    copy(pair->bytes[0], one);
    copy(pair->bytes[1], other);
    pair->credentials.initiator = (nona_bytes){pair->bytes[0], one.size};
    pair->credentials.responder = (nona_bytes){pair->bytes[1], other.size};
}

/* A key and its name. If one of them is too long, the key has no size, so nobody can use it. */
static nona_shared_key shared_key_at(struct line *line, size_t word)
{
    const nona_bytes name = bytes_at(line, word), secret = bytes_at(line, word + 1);
    nona_shared_key key = {.size = 0};
    if (name.size <= sizeof key.name && secret.size <= sizeof key.secret) {
        key.name_size = (uint8_t)name.size;
        key.size = (uint8_t)secret.size;
        copy(key.name, name);
        copy(key.secret, secret);
    }
    return key;
}

/* How a session goes, in the words of the answer to "health", or none. */
static const nona_peer_health *health_at(struct line *line, size_t word, nona_peer_health *health)
{
    if (line->count == word + 1 && strcmp(line->words[word], "none") == 0) {
        return NULL;
    }
    if (line->count != word + 7) {
        fail(line, "a session has seven words");
    }
    /* Each of these words says more than the one before. */
    static const char *const how_worn[] = {"fresh", "half-worn", "worn-out", NULL};
    static const char *const how_open[] = {"quiet", "open", "asking", "promised", NULL};
    const size_t worn = choice_at(line, word + 3, how_worn);
    const size_t open = choice_at(line, word + 4, how_open);
    const nona_bytes id = bytes_at(line, word);
    if (id.size > sizeof health->recipient_id.bytes) {
        fail(line, "the ID is too long");
    }
    *health = (nona_peer_health){
        .accepted = number_at(line, word + 1),
        .given_up = number_at(line, word + 2),
        .is_half_worn = worn >= 1,
        .is_worn_out = worn >= 2,
        .is_open = open >= 1,
        .is_asking = open >= 2,
        .is_promised = open >= 3,
    };
    copy(health->recipient_id.bytes, id);
    health->recipient_id.size = (uint8_t)id.size;
    known_address(line, word + 5, &health->seen);
    known_address(line, word + 6, &health->other);
    return health;
}

static void add_status(struct text *answer, nona_handshake_status status)
{
    static const char *const names[] = {
        [NONA_HANDSHAKE_OK] = "nothing",
        [NONA_HANDSHAKE_UNEXPECTED] = "refused unexpected",
        [NONA_HANDSHAKE_ERROR] = "refused error",
        [NONA_HANDSHAKE_UNKNOWN_HANDSHAKE] = "refused unknown-handshake",
        [NONA_HANDSHAKE_TOO_OLD] = "refused too-old",
        [NONA_HANDSHAKE_BUSY] = "refused busy",
    };
    if (status > NONA_HANDSHAKE_EDHOC) {
        text_add(answer, "refused ");
        text_add(answer, name_of_edhoc((nona_edhoc_status)(status - NONA_HANDSHAKE_EDHOC)));
    } else if (status > NONA_HANDSHAKE_COAP) {
        text_add(answer, "unreadable ");
        text_add(answer, name_of_unreadable((nona_coap_status)(status - NONA_HANDSHAKE_COAP)));
    } else {
        text_add(answer, names[status]);
    }
}

static void add_key(struct text *answer, const nona_shared_key *key)
{
    text_add(answer, " ");
    add_bytes(answer, (nona_bytes){key->name, key->name_size});
    text_add(answer, " ");
    add_bytes(answer, (nona_bytes){key->secret, key->size});
}

static void add_session(struct text *answer, const nona_session *session)
{
    const nona_oscore_parameters parameters = nona_session_parameters(session);
    const nona_bytes parts[] = {parameters.master_secret, parameters.master_salt,
                                parameters.sender_id, parameters.recipient_id,
                                {session->address.bytes, session->address.size}};
    for (size_t i = 0; i < sizeof parts / sizeof parts[0]; i++) {
        text_add(answer, " ");
        add_bytes(answer, parts[i]);
    }
}

static void add_store(struct text *answer, const nona_handshake_store *store)
{
    text_add(answer, "store ");
    add_number(answer, store->node);
    text_add(answer, " ");
    add_number(answer, store->ticket);
    if (store->older != NULL) {
        add_key(answer, store->older);
    }
    add_key(answer, store->newer);
}

static void add_sent(struct text *answer, const nona_address *to, nona_bytes datagram)
{
    text_add(answer, "send ");
    add_bytes(answer, (nona_bytes){to->bytes, to->size});
    text_add(answer, " ");
    add_bytes(answer, datagram);
}

static void add_wait(struct text *answer, uint64_t until)
{
    text_add(answer, "wait ");
    add_number(answer, until);
}

static void poll_node(struct line *line, struct node *node, struct text *answer)
{
    nona_node_handshake_due due;
    nona_peer_health health;
    nona_node_handshake_poll(&node->handshake, moment_at(line), health_at(line, 4, &health), &due);
    switch (due.kind) {
    case NONA_NODE_HANDSHAKE_IDLE: text_add(answer, "idle"); break;
    case NONA_NODE_HANDSHAKE_WAIT: add_wait(answer, due.until); break;
    case NONA_NODE_HANDSHAKE_SEND: add_sent(answer, &due.address, due.datagram); break;
    case NONA_NODE_HANDSHAKE_BEGIN: text_add(answer, "begin"); break;
    case NONA_NODE_HANDSHAKE_STORE:
        if (due.result == NULL ||
            memcmp(due.result, &node->last_result, sizeof node->last_result) != 0) {
            fail(line, "this is not what has to be stored");
        }
        text_add(answer, "store");
        break;
    case NONA_NODE_HANDSHAKE_ASK: text_add(answer, "ask"); break;
    }
}

static void poll_head(struct line *line, nona_head_handshakes *head, struct text *answer)
{
    nona_head_handshakes_due due;
    nona_head_handshakes_poll(head, number_at(line, 2), &due);
    switch (due.kind) {
    case NONA_HEAD_HANDSHAKES_IDLE: text_add(answer, "idle"); break;
    case NONA_HEAD_HANDSHAKES_WAIT: add_wait(answer, due.until); break;
    case NONA_HEAD_HANDSHAKES_SEND: add_sent(answer, &due.address, due.datagram); break;
    case NONA_HEAD_HANDSHAKES_STORE: add_store(answer, &due.store); break;
    case NONA_HEAD_HANDSHAKES_RENEW:
        text_add(answer, "renew ");
        add_number(answer, due.node);
        break;
    }
}

/* Random bytes for a handshake, in memory of their own, because the core wipes them. */
static void random_at(struct line *line, size_t place, uint8_t *random, size_t size)
{
    const nona_bytes bytes = bytes_at(line, place);
    if (bytes.size != size) {
        fail(line, "a node takes 44 random bytes, and a Head 40");
    }
    memcpy(random, bytes.data, size);
}

/* Nobody can check the private key of a handshake but by looking for it. */
static void expect_wiped(struct line *line, const uint8_t *random, size_t size)
{
    for (size_t i = 0; i < size; i++) {
        if (random[i] != 0) {
            fail(line, "the random bytes are still there, and with them a private key");
        }
    }
}

static void start_node(struct line *line, struct text *answer)
{
    struct node *node = &nodes[find(line, nodes, sizeof nodes[0], true)];
    const nona_node_handshake_settings settings = {
        .longest_session = number_at(line, 7),
        .longest_silence = number_at(line, 8),
    };
    const nona_known_addresses known = known_addresses(line, 2);
    nona_node_handshake_stop(&node->handshake);
    strcpy(node->name, line->words[1]);
    keep_pair(line, 5, &node->pair);
    const bool can_be = nona_node_handshake_start(&node->handshake, &node->pair.credentials,
                                                  &known, &settings);
    text_add(answer, can_be ? "ok" : "refused bad-parameter");
}

static void answer_node(struct line *line, struct node *named, struct text *answer)
{
    nona_node_handshake *node = &named->handshake;
    const char *command = line->words[0] + strlen("node-");
    nona_handshake_status status = NONA_HANDSHAKE_OK;
    if (strcmp(command, "poll") == 0 && line->count >= 5) {
        poll_node(line, named, answer);
        return;
    }
    if (strcmp(command, "receive") == 0 && line->count == 5) {
        const nona_address from = address_at(line, 3);
        const nona_handshake_result *result;
        status = nona_node_handshake_receive(node, number_at(line, 2), &from, bytes_at(line, 4),
                                             &result);
        if (result != NULL) {
            memcpy(&named->last_result, result, sizeof named->last_result);
            text_add(answer, "finished");
            add_key(answer, &result->next_key);
            add_session(answer, &result->session);
        } else {
            add_status(answer, status);
        }
        return;
    }
    if (strcmp(command, "may-ask") == 0 && line->count == 2) {
        text_add(answer, nona_node_handshake_may_ask(node) ? "yes" : "no");
        return;
    }
    if (strcmp(command, "begin") == 0 && line->count == 6) {
        const nona_shared_key key = shared_key_at(line, 2);
        uint8_t random[NONA_NODE_HANDSHAKE_RANDOM_SIZE];
        random_at(line, 5, random, sizeof random);
        status = nona_node_handshake_begin(node, &key, bytes_at(line, 4), random);
        expect_wiped(line, random, sizeof random);
    } else if (strcmp(command, "stored") == 0 && line->count == 4) {
        nona_node_handshake_stored(node, number_at(line, 2), is_yes(line, 3));
    } else if (strcmp(command, "asked") == 0 && line->count == 2) {
        nona_node_handshake_asked(node);
    } else if (strcmp(command, "address") == 0 && line->count == 3) {
        nona_address address;
        nona_node_handshake_set_address(node, known_address(line, 2, &address));
    } else {
        fail(line, "not something that a node does");
    }
    if (status == NONA_HANDSHAKE_OK) {
        text_add(answer, "ok");
    } else {
        add_status(answer, status);
    }
}

static void start_head(struct line *line, struct text *answer)
{
    struct head *head = &heads[find(line, heads, sizeof heads[0], true)];
    const size_t places = number_up_to(line, 2, MAX_ROOM);
    nona_head_handshakes_stop(&head->handshakes);
    free(head->places);
    head->places = checked(calloc(places > 0 ? places : 1, sizeof *head->places));
    strcpy(head->name, line->words[1]);
    head->pair_count = 0;
    const bool can_be = nona_head_handshakes_start(&head->handshakes, head->places, places,
                                                   head->known, MOST_NODES);
    text_add(answer, can_be ? "ok" : "refused bad-parameter");
}

static void add_node(struct line *line, struct head *head, struct text *answer)
{
    const bool has_two = line->count == 12;
    if (head->pair_count == sizeof head->pairs / sizeof head->pairs[0]) {
        fail(line, "too many nodes");
    }
    struct pair *pair = &head->pairs[head->pair_count++];
    keep_pair(line, 6, pair);
    const nona_shared_key first = shared_key_at(line, 8);
    const nona_shared_key second = has_two ? shared_key_at(line, 10) : first;
    const nona_known_addresses known = known_addresses(line, 3);
    const bool can_be =
        nona_head_handshakes_add(&head->handshakes, number_32_at(line, 2), &pair->credentials,
                                 has_two ? &first : NULL, &second, &known);
    text_add(answer, can_be ? "ok" : "refused bad-parameter");
}

static void answer_head(struct line *line, struct head *head, struct text *answer)
{
    const char *command = line->words[0] + strlen("head-");
    nona_head_handshakes *handshakes = &head->handshakes;
    if (strcmp(command, "poll") == 0 && line->count == 3) {
        poll_head(line, handshakes, answer);
    } else if (strcmp(command, "receive") == 0 && line->count == 6) {
        const nona_address from = address_at(line, 3);
        uint8_t random[NONA_HEAD_HANDSHAKES_RANDOM_SIZE];
        random_at(line, 5, random, sizeof random);
        nona_handshake_store store;
        const nona_handshake_status status =
            nona_head_handshakes_receive(handshakes, number_at(line, 2), &from, bytes_at(line, 4),
                                         random, &store);
        expect_wiped(line, random, sizeof random);
        if (store.newer != NULL) {
            add_store(answer, &store);
        } else {
            add_status(answer, status);
        }
    } else if (strcmp(command, "stored") == 0 && line->count == 6) {
        nona_session session;
        if (nona_head_handshakes_stored(handshakes, number_at(line, 2), number_32_at(line, 3),
                                        number_at(line, 4), is_yes(line, 5), &session)) {
            text_add(answer, "session");
            add_session(answer, &session);
        } else {
            text_add(answer, "nothing");
        }
    } else if (strcmp(command, "add") == 0 && (line->count == 10 || line->count == 12)) {
        add_node(line, head, answer);
    } else if (strcmp(command, "address") == 0 && line->count == 4) {
        nona_address address;
        nona_head_handshakes_set_address(handshakes, number_32_at(line, 2),
                                         known_address(line, 3, &address));
        text_add(answer, "ok");
    } else if (strcmp(command, "remove") == 0 && line->count == 3) {
        nona_head_handshakes_remove(handshakes, number_32_at(line, 2));
        text_add(answer, "ok");
    } else if (strcmp(command, "health") == 0 && line->count == 11) {
        nona_peer_health health;
        nona_head_handshakes_look_at(handshakes, number_at(line, 2), number_32_at(line, 3),
                                     health_at(line, 4, &health));
        text_add(answer, "ok");
    } else {
        fail(line, "not something that a Head does");
    }
}

bool answer_handshake(struct line *line, struct text *answer)
{
    const char *command = line->words[0];
    if (strcmp(command, "node") == 0 && line->count == 9) {
        start_node(line, answer);
    } else if (strcmp(command, "head") == 0 && line->count == 3) {
        start_head(line, answer);
    } else if (strncmp(command, "node-", strlen("node-")) == 0) {
        answer_node(line, &nodes[find(line, nodes, sizeof nodes[0], false)], answer);
    } else if (strncmp(command, "head-", strlen("head-")) == 0) {
        answer_head(line, &heads[find(line, heads, sizeof heads[0], false)], answer);
    } else {
        return false;
    }
    return true;
}
