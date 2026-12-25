/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/* What the stories about the handshake do not cover: sizes, limits, misuse, and memory. */

#include <stdio.h>
#include <string.h>

#include "nona/handshake.h"

static int failures;

#define CHECK(condition)                                                                           \
    do {                                                                                           \
        if (!(condition)) {                                                                        \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition);                        \
            failures++;                                                                            \
        }                                                                                          \
    } while (0)

#define BYTES(literal) ((nona_bytes){(const uint8_t *)(literal), sizeof(literal) - 1})

static const nona_edhoc_credentials WHO = {{(const uint8_t *)"\x61n", 2},
                                           {(const uint8_t *)"\x61h", 2}};
static const nona_node_handshake_settings NEVER = {0, 0};
static const nona_moment NOW = {0, 0};
static const nona_address NODE = {{0x0b}, 1}, HEAD = {{0x0a}, 1};
static const nona_known_addresses OF_NODE = {.given = {{0x0b}, 1}};
static const nona_known_addresses OF_HEAD = {.given = {{0x0a}, 1}};

/* What the random bytes of the two consist of. The core wipes them, so they are made anew. */
static uint8_t for_node = 1, for_head = 2;

static uint8_t *random_bytes(uint8_t value)
{
    static uint8_t bytes[NONA_NODE_HANDSHAKE_RANDOM_SIZE];
    memset(bytes, value, sizeof bytes);
    return bytes;
}

static nona_shared_key key_of(size_t name_size, size_t size)
{
    nona_shared_key key = {.name_size = (uint8_t)name_size, .size = (uint8_t)size};
    memset(key.name, 7, sizeof key.name);
    memset(key.secret, 42, sizeof key.secret);
    return key;
}

/* A node that is about to begin, and a Head that knows it. */
struct pair {
    nona_node_handshake node;
    nona_head_handshakes head;
    nona_handshake_place places[2];
    nona_handshake_known nodes[2];
};

static void begin(struct pair *pair, const nona_shared_key *key)
{
    nona_node_handshake_due due;
    CHECK(nona_node_handshake_start(&pair->node, &WHO, &OF_HEAD, &NEVER));
    CHECK(nona_head_handshakes_start(&pair->head, pair->places, 2, pair->nodes, 2));
    CHECK(nona_head_handshakes_add(&pair->head, 7, &WHO, NULL, key, NULL));
    nona_node_handshake_poll(&pair->node, NOW, NULL, &due);
    CHECK(due.kind == NONA_NODE_HANDSHAKE_BEGIN);
    CHECK(nona_node_handshake_begin(&pair->node, key, BYTES("\x0b"), random_bytes(for_node)) ==
          NONA_HANDSHAKE_OK);
}

/*
 * What the node sends arrives at the Head, and what that answers at the node. Returns true if
 * the node has finished, with what it has got out of it.
 */
static bool go_on(struct pair *pair, nona_session *of_head, nona_handshake_result *of_node)
{
    nona_node_handshake_due sent;
    nona_head_handshakes_due answer;
    nona_handshake_store store;
    const nona_handshake_result *result = NULL;
    nona_node_handshake_poll(&pair->node, NOW, NULL, &sent);
    CHECK(sent.kind == NONA_NODE_HANDSHAKE_SEND);
    CHECK(nona_head_handshakes_receive(&pair->head, 0, &NODE, sent.datagram,
                                       random_bytes(for_head), &store) ==
          NONA_HANDSHAKE_OK);
    if (store.newer != NULL) {
        CHECK(store.node == 7 && store.older != NULL);
        CHECK(nona_head_handshakes_stored(&pair->head, 0, 7, store.ticket, true, of_head));
    }
    nona_head_handshakes_poll(&pair->head, 0, &answer);
    CHECK(answer.kind == NONA_HEAD_HANDSHAKES_SEND);
    CHECK(nona_node_handshake_receive(&pair->node, 0, &HEAD, answer.datagram, &result) ==
          NONA_HANDSHAKE_OK);
    if (result == NULL) {
        return false;
    }
    *of_node = *result;
    nona_node_handshake_stored(&pair->node, 0, true);
    return true;
}

static bool is_zero(const void *memory, size_t size)
{
    const uint8_t *bytes = memory;
    for (size_t i = 0; i < size; i++) {
        if (bytes[i] != 0) {
            return false;
        }
    }
    return true;
}

static void test_the_smallest_and_the_largest_key(void)
{
    static const size_t sizes[][2] = {{0, 16}, {8, 64}, {2, 32}};
    for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
        static struct pair pair;
        const nona_shared_key key = key_of(sizes[i][0], sizes[i][1]);
        nona_session of_head;
        nona_handshake_result of_node;
        begin(&pair, &key);
        CHECK(!go_on(&pair, &of_head, &of_node));
        CHECK(go_on(&pair, &of_head, &of_node));
        const nona_oscore_parameters one = nona_session_parameters(&of_node.session);
        const nona_oscore_parameters other = nona_session_parameters(&of_head);
        CHECK(memcmp(one.master_secret.data, other.master_secret.data, 16) == 0);
        CHECK(one.sender_id.size == 2 && one.recipient_id.size == 1);
        CHECK(memcmp(one.sender_id.data, other.recipient_id.data, 2) == 0);
        CHECK(memcmp(one.recipient_id.data, other.sender_id.data, 1) == 0);
        /* What was needed on the way is gone. */
        CHECK(is_zero(&pair.node.key, sizeof pair.node.key));
        CHECK(is_zero(&pair.node.result, sizeof pair.node.result));
        CHECK(is_zero(&pair.nodes[0].accepted, sizeof pair.nodes[0].accepted));

        nona_node_handshake_stop(&pair.node);
        nona_head_handshakes_stop(&pair.head);
        CHECK(is_zero(&pair, sizeof pair));
        /* One time too often does no harm. */
        nona_node_handshake_stop(&pair.node);
        nona_head_handshakes_stop(&pair.head);
    }
}

/*
 * A Head with two places and one node, each in memory of its own, so that a step behind the end
 * is noticed. What was in that memory before does not matter. With fewer places there is no Head.
 */
static void test_the_smallest_head(void)
{
    static nona_node_handshake node;
    static nona_head_handshakes head;
    static nona_handshake_place places[2];
    static nona_handshake_known known;
    static nona_session session;
    memset(&node, 0xa5, sizeof node);
    memset(&head, 0xa5, sizeof head);
    memset(places, 0xa5, sizeof places);
    memset(&known, 0xa5, sizeof known);
    nona_shared_key right = key_of(2, 32), wrong = right;
    wrong.name[0]++;
    for (size_t few = 0; few < 2; few++) {
        CHECK(!nona_head_handshakes_start(&head, places, few, &known, 1));
        CHECK(is_zero(&head, sizeof head));
        CHECK(!nona_head_handshakes_add(&head, 7, &WHO, NULL, &right, NULL));
    }
    CHECK(nona_head_handshakes_start(&head, places, 2, &known, 1));
    CHECK(nona_head_handshakes_add(&head, 7, &WHO, NULL, &right, NULL));
    CHECK(!nona_head_handshakes_add(&head, 8, &WHO, NULL, &right, NULL)); /* no room */

    /* First with a key that the Head does not know, and then with the right one. */
    for (int i = 0; i < 2; i++) {
        nona_node_handshake_due due;
        nona_head_handshakes_due answer;
        nona_handshake_store store;
        const nona_handshake_result *result;
        CHECK(nona_node_handshake_start(&node, &WHO, &OF_HEAD, &NEVER));
        nona_node_handshake_poll(&node, NOW, NULL, &due);
        CHECK(due.kind == NONA_NODE_HANDSHAKE_BEGIN);
        CHECK(nona_node_handshake_begin(&node, i == 0 ? &wrong : &right, BYTES("\x0b"),
                                        random_bytes(for_node)) ==
              NONA_HANDSHAKE_OK);
        nona_node_handshake_poll(&node, NOW, NULL, &due);
        CHECK(nona_head_handshakes_receive(&head, 0, &NODE, due.datagram,
                                           random_bytes(for_head), &store) ==
              NONA_HANDSHAKE_OK);
        nona_head_handshakes_poll(&head, 0, &answer);
        CHECK(answer.kind == NONA_HEAD_HANDSHAKES_SEND);
        CHECK(nona_node_handshake_receive(&node, 0, &HEAD, answer.datagram, &result) ==
              NONA_HANDSHAKE_OK);
        nona_node_handshake_poll(&node, NOW, NULL, &due);
        const nona_handshake_status status =
            nona_head_handshakes_receive(&head, 0, &NODE, due.datagram,
                                           random_bytes(for_head), &store);
        nona_node_handshake_stop(&node);
        if (i == 0) {
            CHECK(status == NONA_HANDSHAKE_EDHOC + NONA_EDHOC_UNKNOWN_KEY && store.newer == NULL);
            for_node = 3; /* another message 1, and not a copy */
            for_head = 4;
        } else {
            CHECK(status == NONA_HANDSHAKE_OK && store.node == 7 && store.ticket == 1);
            CHECK(nona_head_handshakes_stored(&head, 0, 7, 1, true, &session));
        }
    }
    for_node = 1;
    for_head = 2;
    nona_head_handshakes_stop(&head);
}

/* Nobody knows where the other one is. So there is nowhere to begin and nobody to call. */
static void test_without_an_address(void)
{
    static struct pair pair;
    const nona_shared_key key = key_of(2, 32);
    nona_node_handshake_due due;
    nona_head_handshakes_due call;
    CHECK(nona_node_handshake_start(&pair.node, &WHO, NULL, &NEVER));
    nona_node_handshake_poll(&pair.node, NOW, NULL, &due);
    CHECK(due.kind == NONA_NODE_HANDSHAKE_IDLE);
    CHECK(nona_head_handshakes_start(&pair.head, pair.places, 2, pair.nodes, 2));
    CHECK(nona_head_handshakes_add(&pair.head, 7, &WHO, NULL, &key, NULL));
    nona_head_handshakes_poll(&pair.head, 0, &call);
    CHECK(call.kind == NONA_HEAD_HANDSHAKES_IDLE);
    nona_node_handshake_stop(&pair.node);
    nona_head_handshakes_stop(&pair.head);
}

static void test_what_cannot_be_used(void)
{
    static struct pair pair;
    static const size_t bad[][2] = {{9, 32}, {2, 15}, {2, 65}, {2, 0}};
    const nona_shared_key good = key_of(2, 32);
    const nona_edhoc_credentials same = {WHO.initiator, WHO.initiator};
    const nona_edhoc_credentials two = {WHO.initiator, BYTES("\x01\x02")};
    nona_node_handshake node;
    CHECK(!nona_node_handshake_start(&node, &same, &OF_HEAD, &NEVER));
    CHECK(!nona_node_handshake_start(&node, &two, &OF_HEAD, &NEVER));

    CHECK(nona_head_handshakes_start(&pair.head, pair.places, 2, pair.nodes, 2));
    CHECK(!nona_head_handshakes_add(&pair.head, 7, &same, NULL, &good, NULL));
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        const nona_shared_key key = key_of(bad[i][0], bad[i][1]);
        CHECK(!nona_head_handshakes_add(&pair.head, 7, &WHO, NULL, &key, NULL));
        CHECK(!nona_head_handshakes_add(&pair.head, 7, &WHO, &key, &good, NULL));
        CHECK(nona_node_handshake_start(&node, &WHO, &OF_HEAD, &NEVER));
        CHECK(nona_node_handshake_begin(&node, &key, BYTES("\x0b"), random_bytes(for_node)) ==
              NONA_HANDSHAKE_EDHOC + NONA_EDHOC_BAD_PARAMETER);
    }
    /* A number that is there already, and more nodes than there is room for. */
    CHECK(nona_head_handshakes_add(&pair.head, 7, &WHO, NULL, &good, NULL));
    CHECK(!nona_head_handshakes_add(&pair.head, 7, &WHO, NULL, &good, NULL));
    CHECK(nona_head_handshakes_add(&pair.head, 8, &WHO, &good, &good, &OF_NODE));
    CHECK(!nona_head_handshakes_add(&pair.head, 9, &WHO, NULL, &good, NULL));
    nona_head_handshakes_set_address(&pair.head, 5, &HEAD);
    nona_head_handshakes_remove(&pair.head, 5);
    nona_head_handshakes_remove(&pair.head, 7);
    CHECK(is_zero(&pair.nodes[1], sizeof pair.nodes[1]));
    CHECK(nona_head_handshakes_add(&pair.head, 9, &WHO, NULL, &good, NULL));
    CHECK(pair.nodes[0].number == 8 && pair.nodes[1].number == 9);
    nona_head_handshakes_stop(&pair.head);
}

/* In Rust nobody can make up a ticket. Here a caller can, and it must have no effect. */
static void test_a_ticket_that_is_none(void)
{
    static struct pair pair;
    const nona_shared_key key = key_of(2, 32);
    nona_session session;
    nona_handshake_result result;
    begin(&pair, &key);
    for (uint64_t ticket = 0; ticket < 3; ticket++) {
        CHECK(!nona_head_handshakes_stored(&pair.head, 0, 7, ticket, true, &session));
        CHECK(!nona_head_handshakes_stored(&pair.head, 0, 8, ticket, true, &session));
    }
    nona_node_handshake_stored(&pair.node, 0, true);
    CHECK(is_zero(&session, sizeof session));
    CHECK(!go_on(&pair, &session, &result) && go_on(&pair, &session, &result));
    CHECK(!nona_head_handshakes_stored(&pair.head, 0, 7, 0, true, &session));
    CHECK(!nona_head_handshakes_stored(&pair.head, 0, 7, 1, true, &session));
    nona_node_handshake_stop(&pair.node);
    nona_head_handshakes_stop(&pair.head);
}

/* Without settings a node asks something after ten minutes, and wants another key after a day. */
static void test_what_the_specification_recommends(void)
{
    static const uint64_t minute = 60000, day = 24 * 60 * minute;
    static nona_node_handshake node;
    nona_peer_health health = {.recipient_id = {.bytes = {0x0b}, .size = 1}};
    nona_node_handshake_due due;
    CHECK(nona_node_handshake_start(&node, &WHO, &OF_HEAD, NULL));
    nona_node_handshake_poll(&node, NOW, &health, &due);
    CHECK(due.kind == NONA_NODE_HANDSHAKE_ASK); /* to see whether its session works */
    health.accepted++;
    nona_node_handshake_poll(&node, NOW, &health, &due);
    CHECK(due.kind == NONA_NODE_HANDSHAKE_WAIT && due.until == 10 * minute);
    nona_node_handshake_poll(&node, (nona_moment){10 * minute, 0}, &health, &due);
    CHECK(due.kind == NONA_NODE_HANDSHAKE_ASK);
    health.accepted++;
    nona_node_handshake_poll(&node, (nona_moment){day - 1, 0}, &health, &due);
    CHECK(due.kind == NONA_NODE_HANDSHAKE_WAIT && due.until == day);
    nona_node_handshake_poll(&node, (nona_moment){day, 0}, &health, &due);
    CHECK(due.kind == NONA_NODE_HANDSHAKE_BEGIN);
    nona_node_handshake_stop(&node);
}

static void test_a_wish_is_a_request_to_the_path_and_nothing_else(void)
{
    static const struct {
        nona_bytes request;
        bool is_wish;
    } cases[] = {
        {{(const uint8_t *)"\x02\xbb.well-known\x05" "edhoc", 19}, true},
        /* With something that can be skipped, with something that must be understood, with
         * another method, with less or more of the path, and with a payload. */
        {{(const uint8_t *)"\x02\xbb.well-known\x05" "edhoc\x31\x05", 21}, true},
        {{(const uint8_t *)"\x02\xbb.well-known\x05" "edhoc\x43now", 23}, false},
        {{(const uint8_t *)"\x01\xbb.well-known\x05" "edhoc", 19}, false},
        {{(const uint8_t *)"\x02\xbb.well-known", 13}, false},
        {{(const uint8_t *)"\x02\xbb.well-known\x05" "edhoc\x01x", 21}, false},
        {{(const uint8_t *)"\x02\xbb.well-known\x05" "edhoc\xff\xf5", 21}, false},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        nona_coap_message message;
        CHECK(nona_coap_read(cases[i].request, &message) == NONA_COAP_OK);
        CHECK(nona_handshake_is_wish(message) == cases[i].is_wish);
    }
    CHECK(nona_handshake_wish.size == cases[0].request.size &&
          memcmp(nona_handshake_wish.data, cases[0].request.data, nona_handshake_wish.size) == 0);
}

int main(void)
{
    if (!nona_crypto_start()) {
        fputs("the library does not start\n", stderr);
        return 1;
    }
    test_the_smallest_and_the_largest_key();
    test_the_smallest_head();
    test_without_an_address();
    test_what_cannot_be_used();
    test_a_ticket_that_is_none();
    test_what_the_specification_recommends();
    test_a_wish_is_a_request_to_the_path_and_nothing_else();
    return failures == 0 ? 0 : 1;
}
