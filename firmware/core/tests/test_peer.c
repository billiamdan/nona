/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * What the test vectors for the transport do not cover: memory of any size, places, long
 * addresses, a failing library, and misuse.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nona/peer.h"

static int failures;

#define CHECK(condition)                                                                           \
    do {                                                                                           \
        if (!(condition)) {                                                                        \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition);                        \
            failures++;                                                                            \
        }                                                                                          \
    } while (0)

#define BYTES(literal) ((nona_bytes){(const uint8_t *)(literal), sizeof(literal) - 1})

#define GET BYTES("\x01\xb4temp")
#define FOLLOW BYTES("\x01\x60\x54temp")
#define CONTENT BYTES("\x45\xff\x18\xd7")
#define CONTENT_SIZE 4
#define NEWS BYTES("\x45\x60\xff\x18\xd8")

static const nona_address HERE = {{0x0a}, 1};
static const nona_address THERE = {{0x0b}, 1};
static const nona_moment START = {0, 0};

/* A node whose memory has exactly these sizes, so that the sanitizer sees any overrun. */
struct node {
    nona_peer peer;
    nona_peer_memory memory;
};

static nona_buffer memory_of(size_t size)
{
    return (nona_buffer){malloc(size > 0 ? size : 1), size};
}

static nona_oscore_parameters parameters_of(bool is_head)
{
    const nona_bytes head = BYTES("\x02"), node = BYTES("\x01");
    return (nona_oscore_parameters){
        .aead = NONA_AEAD_AES_CCM_16_64_128,
        .hash = NONA_HASH_SHA_256,
        .master_secret = BYTES("sixteen bytes!!!"),
        .sender_id = is_head ? head : node,
        .recipient_id = is_head ? node : head,
    };
}

static void start_with(struct node *node, bool is_head, size_t content, size_t datagram,
                       size_t places, uint64_t stored, nona_peer_tokens tokens)
{
    node->memory = (nona_peer_memory){
        .content = memory_of(content),
        .request = memory_of(datagram),
        .answer = memory_of(datagram),
        .news = memory_of(datagram),
        .follows = (void *)memory_of(places * sizeof(nona_peer_follow)).data,
        .followers = (void *)memory_of(places * sizeof(nona_peer_follower)).data,
        .places = places,
    };
    const nona_oscore_parameters parameters = parameters_of(is_head);
    CHECK(nona_peer_start(&node->peer, &node->memory, &parameters, stored,
                          is_head ? &THERE : &HERE, 0, tokens) == NONA_PEER_OK);
}

static void start(struct node *node, bool is_head, size_t content, size_t datagram, size_t places,
                  uint64_t stored)
{
    start_with(node, is_head, content, datagram, places, stored, NONA_PEER_KNOWN_TOKENS);
}

static void stop(struct node *node)
{
    nona_peer_stop(&node->peer);
    free(node->memory.content.data);
    free(node->memory.request.data);
    free(node->memory.answer.data);
    free(node->memory.news.data);
    free(node->memory.follows);
    free(node->memory.followers);
}

/* Does what is due until there is something to send, and returns that, or nothing. */
static nona_bytes sent(struct node *node, nona_moment moment)
{
    nona_peer_due due;
    do {
        nona_peer_poll(&node->peer, moment, &due);
        if (due.kind == NONA_PEER_STORE) {
            nona_peer_stored(&node->peer, due.key, due.number);
        }
        if (due.kind == NONA_PEER_SEND) {
            return due.datagram;
        }
    } while (due.kind != NONA_PEER_WAIT && due.kind != NONA_PEER_IDLE);
    return (nona_bytes){NULL, 0};
}

static uint8_t inside[NONA_COAP_MAX_DATAGRAM_SIZE];

static nona_peer_received received(struct node *node, nona_moment moment, nona_bytes datagram)
{
    nona_peer_received received;
    const nona_address *from = node->peer.given.bytes[0] == HERE.bytes[0] ? &HERE : &THERE;
    CHECK(nona_peer_receive(&node->peer, moment, from, datagram,
                            (nona_buffer){inside, sizeof inside}, &received) == NONA_PEER_OK);
    return received;
}

static bool says(nona_peer_received received, nona_peer_received_kind kind, nona_bytes content)
{
    return received.kind == kind && received.message.encoded.size == content.size &&
           memcmp(received.message.encoded.data, content.data, content.size) == 0;
}

/* Every size of memory from nothing to enough: the message fits, or it is too long. */
static void test_memory(void)
{
    static struct node head, node;
    size_t least_content = 0, least_datagram = 0;
    for (size_t size = 0; size <= 64; size++) {
        start(&head, true, 64, size, 1, 0);
        start(&node, false, 64, size, 1, 0);
        sent(&head, START);
        sent(&node, START);
        const nona_peer_status status = nona_peer_ask(&head.peer, FOLLOW);
        CHECK(status == NONA_PEER_OK || status == NONA_PEER_OSCORE + NONA_OSCORE_TOO_LONG);
        if (status == NONA_PEER_OK) {
            least_datagram = least_datagram == 0 ? size : least_datagram;
            const nona_peer_received request = received(&node, START, sent(&head, START));
            CHECK(says(request, NONA_PEER_REQUEST, FOLLOW));
            if (nona_peer_answer(&node.peer, request.number, 7, NEWS) == NONA_PEER_OK) {
                CHECK(says(received(&head, START, sent(&node, START)), NONA_PEER_FOLLOW, NEWS));
                CHECK(nona_peer_tell(&node.peer, 7, NEWS) == NONA_PEER_OK);
                CHECK(says(received(&head, START, sent(&node, START)), NONA_PEER_NEWS, NEWS));
            }
        }
        stop(&head);
        stop(&node);

        start(&head, true, size, 64, 1, 0);
        sent(&head, START);
        if (nona_peer_ask(&head.peer, GET) == NONA_PEER_OK) {
            least_content = least_content == 0 ? size : least_content;
        }
        stop(&head);
    }
    /* The headroom, code, Observe, OSCORE with its option, a marker, the content with its tag. */
    CHECK(least_datagram == NONA_COAP_HEADROOM + 1 + 1 + 4 + 1 + FOLLOW.size + 8);
    CHECK(least_content == GET.size);
}

/* The second version of a request needs room as well, where the challenge was read. */
static void test_no_room_for_a_second_version(void)
{
    static struct node head, node;
    int repeated = 0, over = 0;
    for (size_t size = 8; size <= 24; size++) {
        start(&head, true, 64, 64, 1, 0);
        start(&node, false, 64, 64, 1, 100);
        sent(&head, START);
        sent(&node, START);
        CHECK(nona_peer_ask(&head.peer, GET) == NONA_PEER_OK);
        CHECK(received(&node, START, sent(&head, START)).kind == NONA_PEER_NOTHING);
        uint8_t *exact = malloc(size);
        nona_peer_received result;
        const nona_peer_status status = nona_peer_receive(
            &head.peer, START, &THERE, sent(&node, START), (nona_buffer){exact, size}, &result);
        CHECK(status == NONA_PEER_OK && result.message.encoded.size == 0);
        repeated += result.kind == NONA_PEER_NOTHING && sent(&head, START).size > 0;
        over += result.kind == NONA_PEER_RESTARTED && sent(&head, START).size == 0;
        free(exact);
        stop(&head);
        stop(&node);
    }
    /* The option has two bytes in front of its value of one. So 8 bytes are not enough. */
    CHECK(over == 1 && repeated == 16);
}

/* Neither does a request that has to carry the value of a challenge. */
static void test_no_room_for_a_proof(void)
{
    static struct node head, node;
    start(&head, true, GET.size + 2, 64, 1, 0);
    start(&node, false, 64, 64, 1, 100);
    sent(&head, START);
    sent(&node, START);
    CHECK(nona_peer_ask(&head.peer, BYTES("\x02")) == NONA_PEER_OK);
    received(&node, START, sent(&head, START));
    CHECK(received(&head, START, sent(&node, START)).kind == NONA_PEER_RESTARTED);
    CHECK(nona_peer_ask(&head.peer, GET) == NONA_PEER_OSCORE + NONA_OSCORE_TOO_LONG);
    CHECK(sent(&head, START).size == 0);
    CHECK(nona_peer_ask(&head.peer, BYTES("\x01\xb3tem")) == NONA_PEER_OK);
    CHECK(received(&node, START, sent(&head, START)).kind == NONA_PEER_REQUEST);
    stop(&head);
    stop(&node);
}

/* Too little room for what arrives is no reason to forget it. */
static void test_no_room_for_the_content(void)
{
    static struct node head, node;
    start(&head, true, 64, 64, 1, 0);
    start(&node, false, 64, 64, 1, 0);
    sent(&head, START);
    sent(&node, START);
    CHECK(nona_peer_ask(&head.peer, GET) == NONA_PEER_OK);
    const nona_bytes request = sent(&head, START);
    nona_peer_received result;
    uint8_t *small = malloc(GET.size - 1);
    CHECK(nona_peer_receive(&node.peer, START, &HERE, request,
                            (nona_buffer){small, GET.size - 1},
                            &result) == NONA_PEER_OSCORE + NONA_OSCORE_NO_SPACE);
    CHECK(sent(&node, START).size == 0);
    CHECK(says(received(&node, START, request), NONA_PEER_REQUEST, GET));
    free(small);
    stop(&head);
    stop(&node);
}

/* Without a place, a node can ask and answer, but nobody can follow. */
static void test_no_places(void)
{
    static struct node head, node;
    start(&head, true, 64, 64, 0, 0);
    start(&node, false, 64, 64, 0, 0);
    sent(&head, START);
    sent(&node, START);
    CHECK(nona_peer_ask(&head.peer, FOLLOW) == NONA_PEER_NO_ROOM);
    CHECK(nona_peer_ask(&head.peer, GET) == NONA_PEER_OK);
    const nona_peer_received request = received(&node, START, sent(&head, START));
    /* Nobody has asked to follow, so this is a mistake and no want of room. */
    CHECK(nona_peer_answer(&node.peer, request.number, 1, NEWS) ==
          NONA_PEER_OSCORE + NONA_OSCORE_BAD_CONTENT);
    CHECK(nona_peer_answer(&node.peer, request.number, 1, CONTENT) == NONA_PEER_OK);
    CHECK(says(received(&head, START, sent(&node, START)), NONA_PEER_ANSWER, CONTENT));
    CHECK(nona_peer_tell(&node.peer, 1, NEWS) == NONA_PEER_NOBODY);
    nona_peer_forget(&head.peer, 1);
    stop(&head);
    stop(&node);
}

/* All bytes of an address count, and so does its size. */
static void test_addresses(void)
{
    static struct node head;
    start(&head, true, 64, 64, 1, 0);
    nona_address longest = {.size = NONA_MAX_ADDRESS_SIZE};
    memset(longest.bytes, 7, sizeof longest.bytes);
    head.peer.given = longest;
    head.peer.seen = longest;
    sent(&head, START);
    CHECK(nona_peer_ask(&head.peer, GET) == NONA_PEER_OK);
    CHECK(sent(&head, START).size > 0);
    nona_address other = longest, shorter = longest;
    other.bytes[NONA_MAX_ADDRESS_SIZE - 1] = 8;
    shorter.size--;
    const nona_bytes acknowledgement = BYTES("\x60\x00\x00\x00");
    nona_peer_received result;
    const nona_buffer out = {inside, sizeof inside};
    CHECK(nona_peer_receive(&head.peer, START, &other, acknowledgement, out, &result) ==
          NONA_PEER_UNEXPECTED);
    CHECK(nona_peer_receive(&head.peer, START, &shorter, acknowledgement, out, &result) ==
          NONA_PEER_UNEXPECTED);
    CHECK(nona_peer_receive(&head.peer, START, &longest, acknowledgement, out, &result) ==
          NONA_PEER_OK);
    stop(&head);
}

/* Parameters that make no context, and a conversation without one. */
static void test_without_a_key(void)
{
    static struct node head;
    start(&head, true, 64, 64, 1, 0);
    sent(&head, START);
    nona_oscore_parameters bad = parameters_of(true);
    bad.recipient_id = bad.sender_id;
    CHECK(nona_peer_ask(&head.peer, GET) == NONA_PEER_OK);
    nona_peer_health health;
    CHECK(nona_peer_get_health(&head.peer, &health) && health.is_asking);
    CHECK(nona_peer_replace_key(&head.peer, &bad, 0) ==
          NONA_PEER_OSCORE + NONA_OSCORE_BAD_PARAMETER);
    CHECK(!nona_peer_get_health(&head.peer, &health));
    nona_peer_due due;
    nona_peer_poll(&head.peer, START, &due);
    CHECK(due.kind == NONA_PEER_NO_ANSWER);
    CHECK(nona_peer_ask(&head.peer, GET) == NONA_PEER_OSCORE + NONA_OSCORE_FAILED);
    CHECK(sent(&head, START).size == 0);
    const nona_oscore_parameters good = parameters_of(true);
    CHECK(nona_peer_replace_key(&head.peer, &good, 0) == NONA_PEER_OK);
    CHECK(sent(&head, START).size == 0 && nona_peer_ask(&head.peer, GET) == NONA_PEER_OK);
    CHECK(sent(&head, START).size > 0);
    stop(&head);
}

/* After the end nothing goes out any more, not even a repetition or a reset. */
static void test_the_end(void)
{
    static struct node head, node;
    nona_peer_due due;
    start(&head, true, 64, 64, 1, 0);
    start(&node, false, 64, 64, 1, 0);
    sent(&head, START);
    sent(&node, START);
    CHECK(nona_peer_ask(&head.peer, FOLLOW) == NONA_PEER_OK);
    const nona_peer_received request = received(&node, START, sent(&head, START));
    CHECK(nona_peer_answer(&node.peer, request.number, 7, NEWS) == NONA_PEER_OK);
    CHECK(nona_peer_ask(&node.peer, GET) == NONA_PEER_OK);
    received(&node, START, BYTES("\x40\x00\x00\x01"));
    nona_peer_stop(&node.peer);
    const nona_moment late = {1 << 30, 0};
    nona_peer_poll(&node.peer, late, &due);
    CHECK(due.kind == NONA_PEER_IDLE);
    CHECK(nona_peer_ask(&node.peer, GET) == NONA_PEER_NO_ADDRESS);
    nona_peer_set_address(&node.peer, &HERE);
    CHECK(nona_peer_ask(&node.peer, GET) == NONA_PEER_OSCORE + NONA_OSCORE_FAILED);
    nona_peer_set_address(&node.peer, NULL);
    CHECK(nona_peer_tell(&node.peer, 7, NEWS) == NONA_PEER_NOBODY);
    CHECK(nona_peer_answer(&node.peer, request.number, 7, NEWS) == NONA_PEER_GONE);
    CHECK(!nona_peer_is_for(&node.peer, &HERE, BYTES("\x40\x00\x00\x01")));
    stop(&head);
    stop(&node);
}

/*
 * Anybody can copy a request and change what stands outside its protection. The answer goes
 * out behind the header of the copy. If the other node may choose its tokens, that can be
 * longer. Otherwise the token of the copy does not matter.
 */
static void test_copies(nona_peer_tokens tokens)
{
    static struct node head, node;
    /* The answer without its header, and where that ends: after the ID and the number. */
    enum { ANSWER_SIZE = 1 + 1 + 1 + 2 + CONTENT_SIZE + 8, BEGIN = 4 + 1 + 1 };
    start(&head, true, 64, 64, 1, 0);
    start_with(&node, false, 64, NONA_COAP_HEADROOM + ANSWER_SIZE, 1, 0, tokens);
    sent(&head, START);
    sent(&node, START);
    CHECK(nona_peer_ask(&head.peer, GET) == NONA_PEER_OK);
    const nona_bytes request = sent(&head, START);
    const uint64_t ticket = received(&node, START, request).number;
    CHECK(nona_peer_answer(&node.peer, ticket, 0, CONTENT) == NONA_PEER_OK);
    uint8_t first[64];
    const nona_bytes answer = sent(&node, START);
    CHECK(answer.size == BEGIN + ANSWER_SIZE - 1 && answer.size <= sizeof first);
    memcpy(first, answer.data, answer.size);
    for (size_t size = 0; size <= NONA_COAP_MAX_TOKEN_SIZE; size++) {
        const nona_moment moment = {1000 * (size + 1), 0};
        const uint8_t header[] = {(uint8_t)(0x40 | size), request.data[1], 0xab, (uint8_t)size};
        uint8_t copy[64];
        memcpy(copy, header, sizeof header);
        memset(copy + 4, 0xee, size);
        memcpy(copy + 4 + size, request.data + BEGIN, request.size - BEGIN);
        const nona_bytes datagram = {copy, 4 + size + request.size - BEGIN};
        CHECK(received(&node, moment, datagram).kind == NONA_PEER_NOTHING);
        const nona_bytes again = sent(&node, moment);
        const bool is_known = tokens == NONA_PEER_KNOWN_TOKENS;
        const size_t end = 4 + (is_known ? 2 : size);
        CHECK(again.size == end + ANSWER_SIZE - 1);
        CHECK(again.data[0] == 0x60 + end - 4 && again.data[1] == first[1]);
        CHECK(memcmp(again.data + 2, copy + 2, 2) == 0);
        CHECK(memcmp(again.data + 4, is_known ? first + 4 : copy + 4, end - 4) == 0);
        CHECK(memcmp(again.data + end, first + BEGIN, ANSWER_SIZE - 1) == 0);
    }
    stop(&head);
    stop(&node);
}

/* The token is the ID of the other node and the number, and never longer than it may be. */
static void test_tokens(void)
{
    static struct node head;
    const nona_address where = THERE;
    for (size_t size = 0; size <= NONA_OSCORE_MAX_ID_SIZE; size++) {
        const nona_bytes id = {(const uint8_t *)"another", size};
        nona_oscore_parameters parameters = parameters_of(true);
        parameters.recipient_id = id;
        start(&head, true, 64, 64, 1, 0);
        nona_peer_stop(&head.peer);
        /* The highest number that a key has makes the longest token. */
        const nona_peer_status started =
            nona_peer_start(&head.peer, &head.memory, &parameters, (1 << 20) - 1, &where, 0,
                            NONA_PEER_KNOWN_TOKENS);
        CHECK(started == NONA_PEER_OK);
        sent(&head, START);
        const nona_peer_status status = nona_peer_ask(&head.peer, GET);
        if (size <= 5) {
            CHECK(status == NONA_PEER_OK);
            const nona_bytes datagram = sent(&head, START);
            CHECK(datagram.data[0] == (0x40 | (size + 3)));
            CHECK(memcmp(datagram.data + 4, id.data, size) == 0);
            CHECK(memcmp(datagram.data + 4 + size, "\x0f\xff\xff", 3) == 0);
        } else {
            CHECK(status == NONA_PEER_OSCORE + NONA_OSCORE_BAD_PARAMETER);
            CHECK(sent(&head, START).size == 0);
        }
        stop(&head);
    }
}

/* With fewer than 20 numbers left, a new one is stored that is good for another hundred. */
static void test_a_long_conversation(void)
{
    static struct node head, node;
    start(&head, true, 64, 64, 1, 0);
    start(&node, false, 64, 64, 1, 0);
    sent(&head, START);
    sent(&node, START);
    uint64_t stored = 100;
    for (uint64_t used = 1; used <= 1000; used++) {
        CHECK(head.peer.stored == stored);
        CHECK(nona_peer_ask(&head.peer, GET) == NONA_PEER_OK);
        const nona_peer_received request = received(&node, START, sent(&head, START));
        CHECK(says(request, NONA_PEER_REQUEST, GET) && request.number == used);
        CHECK(nona_peer_answer(&node.peer, request.number, 0, CONTENT) == NONA_PEER_OK);
        CHECK(says(received(&head, START, sent(&node, START)), NONA_PEER_ANSWER, CONTENT));
        stored = stored - used < 20 ? used + 100 : stored;
    }
    stop(&head);
    stop(&node);
}

/* A library has room for few keys. The old ones are given back. */
static void test_many_keys(void)
{
    static struct node head;
    start(&head, true, 64, 64, 1, 0);
    const nona_oscore_parameters parameters = parameters_of(true);
    for (int i = 0; i < 1000; i++) {
        CHECK(nona_peer_replace_key(&head.peer, &parameters, 0) == NONA_PEER_OK);
    }
    stop(&head);
}

/* Time ends where the numbers do, and nothing overflows. */
static void test_the_end_of_time(void)
{
    static struct node head;
    start(&head, true, 64, 64, 1, 0);
    sent(&head, START);
    const nona_moment end = {UINT64_MAX - 1, UINT32_MAX};
    CHECK(nona_peer_ask(&head.peer, GET) == NONA_PEER_OK);
    CHECK(sent(&head, end).size > 0);
    nona_peer_due due;
    nona_peer_poll(&head.peer, end, &due);
    CHECK(due.kind == NONA_PEER_WAIT && due.number == UINT64_MAX);
    stop(&head);
}

int main(void)
{
    if (!nona_crypto_start()) {
        fputs("the library does not start\n", stderr);
        return 1;
    }
    test_memory();
    test_no_room_for_a_second_version();
    test_no_room_for_a_proof();
    test_no_room_for_the_content();
    test_no_places();
    test_addresses();
    test_without_a_key();
    test_a_long_conversation();
    test_many_keys();
    test_the_end_of_time();
    test_the_end();
    test_copies(NONA_PEER_KNOWN_TOKENS);
    test_copies(NONA_PEER_ANY_TOKENS);
    test_tokens();
    return failures == 0 ? 0 : 1;
}
