/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * What happens to a whole handshake when the borrowed cryptography fails, as it may with a busy
 * hardware engine or no space for another key. Each call to it fails in turn. Nobody has to try
 * again but the nodes themselves: a message is repeated, or another handshake begins. In the end
 * both have the same session and the same shared key, and no key of the library stays behind.
 */

#include <stdio.h>
#include <string.h>

#include "failing.h"
#include "nona/handshake.h"

static int failures;

#define CHECK(condition)                                                                           \
    do {                                                                                           \
        if (!(condition)) {                                                                        \
            fprintf(stderr, "%s:%d: %s, when call %d fails\n", __FILE__, __LINE__, #condition,     \
                    failing);                                                                      \
            failures++;                                                                            \
        }                                                                                          \
    } while (0)

static const nona_edhoc_credentials WHO = {{(const uint8_t *)"\x61n", 2},
                                           {(const uint8_t *)"\x61h", 2}};
static const nona_address NODE = {{0x0b}, 1}, HEAD = {{0x0a}, 1};
static const nona_known_addresses OF_HEAD = {.given = {{0x0a}, 1}};

static uint64_t now;
static uint8_t used; /* random bytes that nobody uses again */
static nona_node_handshake node;
static nona_head_handshakes head;
static nona_handshake_place places[2];
static nona_handshake_known nodes[1];
/* What the two have in their storage. */
static nona_shared_key of_node, of_head[2];
static nona_session node_session, head_session;
static bool is_finished;
static uint64_t finished_at;
static int beginnings;

static void fill(uint8_t *bytes, size_t size)
{
    memset(bytes, ++used, size);
    bytes[0] = 1; /* so that it is a number for the curve */
}

static void at_node(nona_bytes datagram)
{
    const nona_handshake_result *result;
    nona_node_handshake_receive(&node, now, &HEAD, datagram, &result);
    if (result != NULL) {
        of_node = result->next_key;
        node_session = result->session;
        nona_node_handshake_stored(&node, now, true);
        is_finished = true;
        finished_at = now;
    }
}

static void at_head(nona_bytes datagram)
{
    uint8_t random[NONA_HEAD_HANDSHAKES_RANDOM_SIZE];
    nona_handshake_store store;
    fill(random, sizeof random);
    nona_head_handshakes_receive(&head, now, &NODE, datagram, random, &store);
    if (store.newer != NULL) {
        of_head[0] = *store.older;
        of_head[1] = *store.newer;
        CHECK(nona_head_handshakes_stored(&head, now, store.node, store.ticket, true,
                                          &head_session));
    }
}

/* Both do what is due. Returns when there is more. */
static uint64_t poll(void)
{
    uint64_t until = UINT64_MAX;
    nona_head_handshakes_due answer;
    do {
        nona_head_handshakes_poll(&head, now, &answer);
        if (answer.kind == NONA_HEAD_HANDSHAKES_SEND) {
            at_node(answer.datagram);
        }
    } while (answer.kind == NONA_HEAD_HANDSHAKES_SEND);
    nona_node_handshake_due due;
    nona_node_handshake_poll(&node, (nona_moment){now, 0}, NULL, &due);
    if (due.kind == NONA_NODE_HANDSHAKE_SEND) {
        at_head(due.datagram);
        until = now;
    } else if (due.kind == NONA_NODE_HANDSHAKE_BEGIN) {
        uint8_t random[NONA_NODE_HANDSHAKE_RANDOM_SIZE];
        const nona_bytes own_id = {(const uint8_t *)"\x0b", 1};
        beginnings++;
        do {
            fill(random, sizeof random);
        } while (nona_node_handshake_begin(&node, &of_node, own_id, random) != NONA_HANDSHAKE_OK);
        until = now;
    } else if (due.kind == NONA_NODE_HANDSHAKE_WAIT) {
        until = due.until;
    }
    return until;
}

static bool same_key(const nona_shared_key *a, const nona_shared_key *b)
{
    return memcmp(a, b, sizeof *a) == 0;
}

static void shake_hands(void)
{
    static const nona_node_handshake_settings never = {0, 0};
    now = used = 0;
    is_finished = false;
    beginnings = 0;
    of_node = (nona_shared_key){.name = {7, 0x31}, .name_size = 2, .size = 32};
    memset(of_node.secret, 42, of_node.size);
    CHECK(nona_node_handshake_start(&node, &WHO, &OF_HEAD, &never));
    CHECK(nona_head_handshakes_start(&head, places, 2, nodes, 1));
    CHECK(nona_head_handshakes_add(&head, 7, &WHO, NULL, &of_node, NULL));
    while (!is_finished && now < 1000000) {
        now = poll();
    }
    CHECK(is_finished);
    CHECK(failing > 0 || keys == 0); /* otherwise another handshake can be waiting */
    CHECK(same_key(&of_node, &of_head[1]) && !same_key(&of_node, &of_head[0]));
    CHECK(memcmp(node_session.master_secret, head_session.master_secret, 16) == 0);
    CHECK(memcmp(&node_session.own_id, &head_session.other_id, sizeof node_session.own_id) == 0);
    /* The head keeps nothing but the handshakes whose time is not over. */
    nona_head_handshakes_due due;
    nona_head_handshakes_poll(&head, now + 200000, &due);
    CHECK(keys == 0);
    nona_node_handshake_stop(&node);
    nona_head_handshakes_stop(&head);
    CHECK(keys == 0);
}

/* Does a handshake up to message 3, and leaves that in *datagram. */
static void go_to_message_3(nona_node_handshake *begins, uint8_t *copy, nona_bytes *datagram)
{
    static const nona_node_handshake_settings never = {0, 0};
    uint8_t random[NONA_NODE_HANDSHAKE_RANDOM_SIZE], for_head[NONA_HEAD_HANDSHAKES_RANDOM_SIZE];
    nona_node_handshake_due due;
    nona_head_handshakes_due answer;
    nona_handshake_store store;
    const nona_handshake_result *result;
    fill(random, sizeof random);
    fill(for_head, sizeof for_head);
    CHECK(nona_node_handshake_start(begins, &WHO, &OF_HEAD, &never));
    nona_node_handshake_poll(begins, (nona_moment){0, 0}, NULL, &due);
    CHECK(nona_node_handshake_begin(begins, &of_node, (nona_bytes){(const uint8_t *)"\x0b", 1},
                                    random) == NONA_HANDSHAKE_OK);
    nona_node_handshake_poll(begins, (nona_moment){0, 0}, NULL, &due);
    CHECK(nona_head_handshakes_receive(&head, 0, &NODE, due.datagram, for_head, &store) ==
          NONA_HANDSHAKE_OK);
    nona_head_handshakes_poll(&head, 0, &answer);
    CHECK(nona_node_handshake_receive(begins, 0, &HEAD, answer.datagram, &result) ==
          NONA_HANDSHAKE_OK);
    nona_node_handshake_poll(begins, (nona_moment){0, 0}, NULL, &due);
    memcpy(copy, due.datagram.data, due.datagram.size);
    *datagram = (nona_bytes){copy, due.datagram.size};
}

/* Message 3 of a handshake arrives after that of a later one. It is refused, and leaves no key. */
static void find_a_message_too_old(void)
{
    static nona_node_handshake before, after;
    static uint8_t copies[2][NONA_COAP_MAX_DATAGRAM_SIZE];
    uint8_t random[NONA_HEAD_HANDSHAKES_RANDOM_SIZE];
    nona_bytes early, late;
    nona_handshake_store store;
    of_node = (nona_shared_key){.name = {7, 0x31}, .name_size = 2, .size = 32};
    CHECK(nona_head_handshakes_start(&head, places, 2, nodes, 1));
    CHECK(nona_head_handshakes_add(&head, 7, &WHO, NULL, &of_node, NULL));
    go_to_message_3(&before, copies[0], &late);
    go_to_message_3(&after, copies[1], &early);
    fill(random, sizeof random);
    CHECK(nona_head_handshakes_receive(&head, 0, &NODE, early, random, &store) ==
          NONA_HANDSHAKE_OK);
    CHECK(nona_head_handshakes_stored(&head, 0, 7, store.ticket, true, &head_session));
    const int keys_before = keys;
    fill(random, sizeof random);
    CHECK(nona_head_handshakes_receive(&head, 0, &NODE, late, random, &store) ==
          NONA_HANDSHAKE_TOO_OLD);
    CHECK(keys == keys_before && store.newer == NULL);
    nona_node_handshake_stop(&before);
    nona_node_handshake_stop(&after);
    nona_head_handshakes_stop(&head);
    CHECK(keys == 0);
}

int main(void)
{
    if (!nona_crypto_start()) {
        fputs("the library does not start\n", stderr);
        return 1;
    }
    find_a_message_too_old();
    calls = 0;
    shake_hands();
    const int all = calls;
    CHECK(all == 48 && beginnings == 1 && finished_at == 0);
    for (failing = 1; failing <= all; failing++) {
        calls = 0;
        shake_hands();
        CHECK(calls > all);
        /* The next repetition succeeds, unless the node could try again at once. */
        CHECK(beginnings == 1 && finished_at <= 2000);
    }
    return failures == 0 ? 0 : 1;
}
