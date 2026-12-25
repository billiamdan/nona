/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * What happens to a handshake when the borrowed cryptography fails, as it may with a busy
 * hardware engine or no space for another key. Each call to it fails in turn, and the rules
 * have to hold: nothing is given out, no key stays behind, nobody is blamed for it, and the
 * same step succeeds when it is tried again.
 */

#include <stdio.h>
#include <string.h>

#include "failing.h"
#include "nona/edhoc.h"

static int failures;

#define CHECK(condition)                                                                           \
    do {                                                                                           \
        if (!(condition)) {                                                                        \
            fprintf(stderr, "%s:%d: %s, when call %d fails\n", __FILE__, __LINE__, #condition,     \
                    failing);                                                                      \
            failures++;                                                                            \
        }                                                                                          \
    } while (0)

#define BYTES(literal) ((nona_bytes){(const uint8_t *)(literal), sizeof(literal) - 1})

/*
 * Does a step of one node, and once more if the library has failed in it. Then the first try
 * must have left the node as it says here. If this step says something, it must have said
 * nothing.
 */
#define TRY(edhoc, left, says, call)                                                               \
    do {                                                                                           \
        const nona_edhoc as_it_says = left;                                                        \
        const int keys_before = keys;                                                              \
        message = BYTES("none");                                                                   \
        nona_edhoc_status status = (call);                                                         \
        if (status == NONA_EDHOC_FAILED) {                                                         \
            CHECK(calls == failing && keys == keys_before);                                        \
            CHECK(memcmp(&as_it_says, (edhoc), sizeof as_it_says) == 0);                           \
            CHECK(!(says) || message.size == 0);                                                   \
            status = (call);                                                                       \
        }                                                                                          \
        CHECK(status == NONA_EDHOC_OK);                                                            \
    } while (0)

/* Does a step that says something, with one byte more space each time until that is enough. */
#define SAY(call)                                                                                  \
    do {                                                                                           \
        const int keys_before = keys;                                                              \
        nona_edhoc_status status = NONA_EDHOC_NO_SPACE;                                            \
        for (out.size = 0; status == NONA_EDHOC_NO_SPACE; out.size++) {                            \
            CHECK(keys == keys_before);                                                            \
            message = BYTES("none");                                                               \
            status = (call);                                                                       \
            CHECK((status == NONA_EDHOC_OK) == (message.size > 0));                                \
        }                                                                                          \
        CHECK(status == NONA_EDHOC_OK && out.size > 9);                                            \
    } while (0)

static uint8_t ones[32], twos[32];
static const nona_edhoc_key key = {{(const uint8_t *)"\x07\x31", 2},
                                   {(const uint8_t *)"sixteen bytes!!!", 16}};
static const nona_edhoc_credentials who = {{(const uint8_t *)"\x01", 1},
                                           {(const uint8_t *)"\x02", 1}};

/* Accepts message 3 and goes on with what comes after that. */
static nona_edhoc_status accept_3(nona_edhoc *head, const nona_edhoc_message_3 *message_3,
                                  const nona_edhoc_key *key, const nona_edhoc_credentials *who)
{
    nona_edhoc accepted;
    const nona_edhoc_status status = nona_edhoc_accept_3(head, message_3, key, who, &accepted);
    if (status == NONA_EDHOC_OK) {
        nona_edhoc_stop(head);
        *head = accepted;
    }
    return status;
}

static void shake_hands(void)
{
    static nona_edhoc node, head;
    const nona_edhoc nothing = {0};
    /* Whatever was there before must not matter. */
    memset(&node, 0xa5, sizeof node);
    memset(&head, 0xa5, sizeof head);
    uint8_t wires[4][NONA_EDHOC_MAX_MESSAGE_SIZE];
    const nona_buffer out[4] = {{wires[0], sizeof wires[0]},
                                {wires[1], sizeof wires[1]},
                                {wires[2], sizeof wires[2]},
                                {wires[3], sizeof wires[3]}};
    nona_bytes message, sent;
    TRY(&node, nothing, true,
        nona_edhoc_begin(&node, NONA_EDHOC_SUITE_2, BYTES("\x0a"), (nona_bytes){ones, 32}, out[0],
                         &message));
    CHECK(keys == 1); /* the private key */
    sent = message;
    TRY(&head, nothing, false, nona_edhoc_receive_1(&head, NONA_EDHOC_SUITE_2, sent));
    TRY(&head, head, true,
        nona_edhoc_answer_1(&head, BYTES("\x0b"), (nona_bytes){twos, 32}, out[1], &message));
    CHECK(keys == 2); /* from here on each node has one secret */
    sent = message;
    TRY(&node, node, false, nona_edhoc_receive_2(&node, sent));
    CHECK(keys == 2);
    TRY(&node, node, true, nona_edhoc_answer_2(&node, &key, &who, out[2], &message));
    sent = message;
    nona_edhoc_message_3 message_3;
    TRY(&head, head, false, nona_edhoc_receive_3(&head, sent, &message_3));
    TRY(&head, head, false, accept_3(&head, &message_3, &key, &who));
    TRY(&head, head, true, nona_edhoc_answer_3(&head, out[3], &message));
    sent = message;
    TRY(&node, node, false, nona_edhoc_receive_4(&node, sent));
    CHECK(keys == 2);
    uint8_t one[32], other[32];
    TRY(&node, node, false,
        nona_edhoc_export(&node, 0, BYTES(""), (nona_buffer){one, sizeof one}));
    TRY(&head, head, false,
        nona_edhoc_export(&head, 0, BYTES(""), (nona_buffer){other, sizeof other}));
    CHECK(memcmp(one, other, sizeof one) == 0);
    /* The other node is not to blame for a failure of the library. */
    CHECK(node.failures == 0 && head.failures == 0);
    nona_edhoc_stop(&node);
    nona_edhoc_stop(&head);
    CHECK(keys == 0);
}

/* A step that finds no space for its message leaves no key behind either. */
static void find_no_space(void)
{
    static nona_edhoc node, head, accepted;
    static uint8_t wire[NONA_EDHOC_MAX_MESSAGE_SIZE];
    nona_buffer out = {wire, 0};
    nona_bytes message;
    nona_edhoc_message_3 message_3;
    SAY(nona_edhoc_begin(&node, NONA_EDHOC_SUITE_2, BYTES("\x0a"), (nona_bytes){ones, 32}, out,
                         &message));
    CHECK(nona_edhoc_receive_1(&head, NONA_EDHOC_SUITE_2, message) == NONA_EDHOC_OK);
    SAY(nona_edhoc_answer_1(&head, BYTES("\x0b"), (nona_bytes){twos, 32}, out, &message));
    CHECK(nona_edhoc_receive_2(&node, message) == NONA_EDHOC_OK);
    SAY(nona_edhoc_answer_2(&node, &key, &who, out, &message));
    CHECK(nona_edhoc_receive_3(&head, message, &message_3) == NONA_EDHOC_OK);
    CHECK(nona_edhoc_accept_3(&head, &message_3, &key, &who, &accepted) == NONA_EDHOC_OK);
    SAY(nona_edhoc_answer_3(&accepted, out, &message));
    CHECK(nona_edhoc_receive_4(&node, message) == NONA_EDHOC_OK);
    nona_edhoc_stop(&node);
    nona_edhoc_stop(&head);
    nona_edhoc_stop(&accepted);
    CHECK(keys == 0);
}

int main(void)
{
    if (!nona_crypto_start()) {
        fputs("the library does not start\n", stderr);
        return 1;
    }
    memset(ones, 1, sizeof ones);
    memset(twos, 2, sizeof twos);
    find_no_space();
    calls = 0;
    shake_hands();
    const int all = calls;
    CHECK(all == 40);
    for (failing = 1; failing <= all; failing++) {
        calls = 0;
        shake_hands();
        CHECK(calls > all);
    }
    return failures == 0 ? 0 : 1;
}
