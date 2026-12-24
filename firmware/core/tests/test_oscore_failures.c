/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * What happens when the borrowed cryptography fails, as it may with a busy
 * hardware engine or no space for another key. Each call to it fails in turn, and
 * the rules have to hold: no number protects two messages, no key stays behind,
 * nothing is given out, and the next try succeeds. The same goes for a whole
 * conversation, in which nobody has to try again but the nodes themselves.
 */

#include <stdio.h>
#include <string.h>

#include "nona/peer.h"

static int failures;

#define CHECK(condition)                                                                           \
    do {                                                                                           \
        if (!(condition)) {                                                                        \
            fprintf(stderr, "%s:%d: %s, when call %d fails\n", __FILE__, __LINE__, #condition,     \
                    failing);                                                                      \
            failures++;                                                                            \
        }                                                                                          \
    } while (0)

static int failing; /* the call that fails */
static int calls;   /* the calls so far */
static int keys;    /* the keys that there are now */

/* Under which keys and nonces something was encrypted, also if it failed. */
static struct {
    nona_key key;
    uint8_t nonce[NONA_AEAD_MAX_NONCE_SIZE];
} used[32];
static size_t used_count;

static bool fails(void)
{
    return ++calls == failing;
}

/* The port itself. CMake compiles it a second time, under these names. */
bool real_derive_key(nona_hash hash, nona_bytes salt, nona_bytes secret, nona_bytes info,
                     nona_aead aead, nona_key_use use, nona_key *key);
bool real_derive_bytes(nona_hash hash, nona_bytes salt, nona_bytes secret, nona_bytes info,
                       nona_buffer output);
bool real_seal(nona_aead aead, nona_key key, nona_bytes nonce, nona_bytes associated,
               nona_bytes plaintext, nona_buffer sealed);
nona_open_result real_open(nona_aead aead, nona_key key, nona_bytes nonce, nona_bytes associated,
                           nona_bytes sealed, nona_buffer plaintext);
void real_destroy(nona_key key);

bool nona_crypto_derive_key(nona_hash hash, nona_bytes salt, nona_bytes secret, nona_bytes info,
                            nona_aead aead, nona_key_use use, nona_key *key)
{
    *key = 0;
    if (fails() || !real_derive_key(hash, salt, secret, info, aead, use, key)) {
        return false;
    }
    keys++;
    return true;
}

bool nona_crypto_derive_bytes(nona_hash hash, nona_bytes salt, nona_bytes secret, nona_bytes info,
                              nona_buffer output)
{
    return real_derive_bytes(hash, salt, secret, info, output) && !fails();
}

bool nona_crypto_seal(nona_aead aead, nona_key key, nona_bytes nonce, nona_bytes associated,
                      nona_bytes plaintext, nona_buffer sealed)
{
    CHECK(used_count < sizeof used / sizeof used[0]);
    for (size_t i = 0; i < used_count; i++) {
        CHECK(used[i].key != key || memcmp(used[i].nonce, nonce.data, nonce.size) != 0);
    }
    used[used_count].key = key;
    memcpy(used[used_count++].nonce, nonce.data, nonce.size);
    return real_seal(aead, key, nonce, associated, plaintext, sealed) && !fails();
}

nona_open_result nona_crypto_open(nona_aead aead, nona_key key, nona_bytes nonce,
                                  nona_bytes associated, nona_bytes sealed, nona_buffer plaintext)
{
    if (fails()) {
        memset(plaintext.data, 0, plaintext.size);
        return NONA_OPEN_FAILED;
    }
    return real_open(aead, key, nonce, associated, sealed, plaintext);
}

void nona_crypto_destroy(nona_key key)
{
    keys -= key != 0;
    real_destroy(key);
}

#define BYTES(literal) ((nona_bytes){(const uint8_t *)(literal), sizeof(literal) - 1})

/* Does a step, and once more if the library failed in it. */
#define TRY(step)                                                                                  \
    do {                                                                                           \
        nona_oscore_status outcome = (step);                                                       \
        if (outcome == NONA_OSCORE_FAILED) {                                                       \
            CHECK(calls == failing);                                                               \
            CHECK(result.encoded.data == NULL && result.encoded.size == 0);                        \
            outcome = (step);                                                                      \
        }                                                                                          \
        CHECK(outcome == NONA_OSCORE_OK);                                                          \
    } while (0)

static void start(nona_oscore_context *context, bool is_a, uint64_t stored)
{
    const nona_oscore_parameters parameters = {
        .aead = NONA_AEAD_AES_CCM_16_64_128,
        .hash = NONA_HASH_SHA_256,
        .master_secret = BYTES("sixteen bytes!!!"),
        .sender_id = is_a ? BYTES("a") : BYTES("b"),
        .recipient_id = is_a ? BYTES("b") : BYTES("a"),
    };
    const int before = keys;
    if (nona_oscore_start(context, &parameters, stored) != NONA_OSCORE_OK) {
        static const nona_oscore_context zero;
        CHECK(calls == failing && keys == before);
        CHECK(memcmp(context, &zero, sizeof zero) == 0);
        CHECK(nona_oscore_start(context, &parameters, stored) == NONA_OSCORE_OK);
    }
    CHECK(keys == before + 2);
    nona_oscore_stored(context, stored + 10);
}

/* A command and its answer, with a challenge in between. */
static void talk(void)
{
    static const uint8_t zeros[100];
    nona_oscore_context a, b;
    start(&a, true, 0);
    start(&b, false, 7);

    uint8_t wire[100], inside[100];
    const nona_buffer to_wire = {wire, sizeof wire}, to_inside = {inside, sizeof inside};
    nona_coap_message command, challenge, sent, result;
    nona_coap_options none = {0};
    nona_oscore_exchange exchange;
    nona_oscore_origin origin;
    /* PUT with the answer to the challenge that will come, and 4.01 with the Echo option. */
    CHECK(nona_coap_read(BYTES("\x03\xd1\xef\x07\xff\x01"), &command) == NONA_COAP_OK);
    CHECK(nona_coap_read(BYTES("\x81\xd1\xef\x07"), &challenge) == NONA_COAP_OK);
    const nona_bytes question = BYTES("\x01"), changed = BYTES("\x44");

    TRY(nona_oscore_protect_request(&a, question, none, to_wire, &result, &exchange));
    sent = result;
    memset(inside, 0, sizeof inside);
    nona_oscore_status status =
        nona_oscore_verify_request(&b, sent, to_inside, &result, &origin);
    if (status == NONA_OSCORE_FAILED) {
        status = nona_oscore_verify_request(&b, sent, to_inside, &result, &origin);
    }
    CHECK(status == NONA_OSCORE_UNPROVEN && memcmp(inside, zeros, sizeof inside) == 0);
    TRY(nona_oscore_challenge(&b, &origin, to_wire, &result));
    sent = result;
    TRY(nona_oscore_verify_response(&a, &exchange, sent, to_inside, &result));
    CHECK(result.encoded.size == challenge.encoded.size &&
          memcmp(inside, challenge.encoded.data, challenge.encoded.size) == 0);

    TRY(nona_oscore_protect_request(&a, command.encoded, none, to_wire, &result, &exchange));
    sent = result;
    TRY(nona_oscore_verify_request(&b, sent, to_inside, &result, &origin));
    CHECK(result.code == NONA_COAP_PUT && result.payload.size == 1);
    TRY(nona_oscore_protect_response(&b, &origin, changed, to_wire, &result));
    sent = result;
    TRY(nona_oscore_verify_response(&a, &exchange, sent, to_inside, &result));
    CHECK(result.code == NONA_COAP_CHANGED && !nona_oscore_is_open(&exchange));

    /* The other node is not to blame for a failure of the library. */
    CHECK(a.numbers.failures == 0 && b.numbers.failures == 0);
    nona_oscore_stop(&a);
    nona_oscore_stop(&b);
    CHECK(keys == 0);
}

/* A node with a conversation, on a network without losses. */
struct node {
    nona_peer peer;
    nona_address here;
    uint8_t content[64], messages[3][128];
    nona_peer_follow follow;
    nona_peer_follower follower;
    uint64_t next;  /* it has nothing to do before */
    int unanswered; /* requests that are over, and nobody knows what came of them */
    int answers;    /* and those that were answered */
};

static uint64_t now;

static void begin(struct node *node, bool is_a, uint64_t stored)
{
    *node = (struct node){.here = {.bytes = {is_a}, .size = 1}};
    const nona_address there = {.bytes = {!is_a}, .size = 1};
    const nona_peer_memory memory = {
        .content = {node->content, sizeof node->content},
        .request = {node->messages[0], sizeof node->messages[0]},
        .answer = {node->messages[1], sizeof node->messages[1]},
        .news = {node->messages[2], sizeof node->messages[2]},
        .follows = &node->follow,
        .followers = &node->follower,
        .places = 1,
    };
    const nona_oscore_parameters parameters = {
        .aead = NONA_AEAD_AES_CCM_16_64_128,
        .hash = NONA_HASH_SHA_256,
        .master_secret = BYTES("sixteen bytes!!!"),
        .sender_id = is_a ? BYTES("a") : BYTES("b"),
        .recipient_id = is_a ? BYTES("b") : BYTES("a"),
    };
    if (nona_peer_start(&node->peer, &memory, &parameters, stored, &there, 0,
                        NONA_PEER_KNOWN_TOKENS) != NONA_PEER_OK) {
        CHECK(calls == failing);
        CHECK(nona_peer_start(&node->peer, &memory, &parameters, stored, &there, 0,
                              NONA_PEER_KNOWN_TOKENS) == NONA_PEER_OK);
    }
}

/* A datagram arrives, and the application answers at once. */
static void arrives(struct node *node, const struct node *from, nona_bytes datagram)
{
    uint8_t inside[128];
    nona_peer_received received;
    const nona_moment moment = {now, 0};
    nona_peer_receive(&node->peer, moment, &from->here, datagram,
                      (nona_buffer){inside, sizeof inside}, &received);
    node->next = now;
    node->answers += received.kind == NONA_PEER_ANSWER;
    node->unanswered += received.kind == NONA_PEER_RESTARTED;
    if (received.kind == NONA_PEER_REQUEST) {
        const nona_bytes answer = BYTES("\x45\xff\x07");
        if (nona_peer_answer(&node->peer, received.number, 0, answer) != NONA_PEER_OK) {
            CHECK(calls == failing);
            CHECK(nona_peer_answer(&node->peer, received.number, 0, answer) == NONA_PEER_OK);
        }
    }
}

/* Does what is due. What goes out arrives. */
static void does_what_is_due(struct node *node, struct node *other)
{
    nona_peer_due due;
    do {
        const nona_moment moment = {now, 0};
        nona_peer_poll(&node->peer, moment, &due);
        switch (due.kind) {
        case NONA_PEER_SEND: arrives(other, node, due.datagram); break;
        case NONA_PEER_STORE: nona_peer_stored(&node->peer, due.key, due.number); break;
        case NONA_PEER_NO_ANSWER: node->unanswered++; break;
        default: break;
        }
    } while (due.kind != NONA_PEER_WAIT && due.kind != NONA_PEER_IDLE);
    CHECK(due.kind == NONA_PEER_IDLE || due.number > now);
    node->next = due.kind == NONA_PEER_WAIT ? due.number : UINT64_MAX;
}

/* One node asks, and time goes on until it knows what came of it. */
static void asks(struct node *node, struct node *other, nona_bytes request)
{
    const int before = node->answers + node->unanswered;
    if (nona_peer_ask(&node->peer, request) != NONA_PEER_OK) {
        CHECK(calls == failing);
        CHECK(nona_peer_ask(&node->peer, request) == NONA_PEER_OK);
    }
    node->next = now;
    while (node->answers + node->unanswered == before) {
        const uint64_t next = node->next < other->next ? node->next : other->next;
        CHECK(next != UINT64_MAX);
        if (next == UINT64_MAX) {
            return;
        }
        now = next > now ? next : now;
        does_what_is_due(node->next <= now ? node : other, node->next <= now ? other : node);
    }
}

static int slow_stories; /* that took ten seconds or more */

/* The second node has been restarted, so it challenges the first request. */
static void converse(void)
{
    static struct node a, b;
    now = 0;
    begin(&a, true, 0);
    begin(&b, false, 100);
    does_what_is_due(&a, &b);
    does_what_is_due(&b, &a);
    asks(&a, &b, BYTES("\x01"));
    if (a.unanswered == 1) {
        /* The one case in which the application hears of it: the node cannot protect the
         * second version of its request. */
        CHECK(calls == failing);
        asks(&a, &b, BYTES("\x01"));
    }
    asks(&b, &a, BYTES("\x01"));
    asks(&a, &b, BYTES("\x02"));
    /* Otherwise a failure costs some time, but nobody goes without an answer. */
    CHECK(a.answers == 2 && b.answers == 1 && a.unanswered <= 1 && b.unanswered == 0);
    slow_stories += now >= 10000;
    nona_peer_stop(&a.peer);
    nona_peer_stop(&b.peer);
    CHECK(keys == 0);
}

/* Lets each call to the library fail once. Some calls may come once more because of it. */
static void fail_everywhere(void (*story)(void), int expected)
{
    calls = failing = 0;
    used_count = 0;
    story();
    const int all = calls;
    CHECK(all == expected);
    for (failing = 1; failing <= all; failing++) {
        calls = 0;
        used_count = 0;
        story();
        CHECK(calls >= all - 1 && calls <= all + 3);
    }
}

int main(void)
{
    if (!nona_crypto_start()) {
        fputs("the library does not start\n", stderr);
        return 1;
    }
    fail_everywhere(talk, 14);
    fail_everywhere(converse, 22);
    /* A node has one try in ten seconds to protect a challenge. Nothing else takes so long. */
    CHECK(slow_stories == 1);
    return failures == 0 ? 0 : 1;
}
