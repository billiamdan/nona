/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/* What the test vectors for the handshake do not cover: sizes, limits, and misuse. */

#include <stdio.h>
#include <string.h>

#include "nona/edhoc.h"

static int failures;

#define CHECK(condition)                                                                           \
    do {                                                                                           \
        if (!(condition)) {                                                                        \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition);                        \
            failures++;                                                                            \
        }                                                                                          \
    } while (0)

#define BYTES(literal) ((nona_bytes){(const uint8_t *)(literal), sizeof(literal) - 1})
#define SUITE NONA_EDHOC_SUITE_2

static const nona_edhoc_key KEY = {
    {(const uint8_t *)"\x07\x31", 2},
    {(const uint8_t *)"thirty-two bytes nobody can guess", 32},
};
static const nona_edhoc_credentials WHO = {
    {(const uint8_t *)"\xa1\x02\x61n", 4},
    {(const uint8_t *)"\xa1\x02\x61h", 4},
};

static uint8_t ones[32], twos[32];

static bool same(nona_bytes a, nona_bytes b)
{
    return a.size == b.size && memcmp(a.data, b.data, a.size) == 0;
}

/* A message on its way, in memory of its own, so that a read behind its end is noticed. */
struct wire {
    uint8_t memory[NONA_EDHOC_MAX_MESSAGE_SIZE];
    nona_bytes message;
};

static nona_buffer memory_of(struct wire *wire)
{
    return (nona_buffer){wire->memory, sizeof wire->memory};
}

/*
 * Does a step that writes a message: first with every buffer that is too small, which must
 * have no effect, and then with one that is just large enough.
 */
#define STEP(wire, needed, call)                                                                   \
    do {                                                                                           \
        for (size_t size = 0; size <= (needed); size++) {                                          \
            const nona_buffer out = {(wire)->memory, size};                                        \
            nona_bytes *message = &(wire)->message;                                                \
            const nona_edhoc_status status = (call);                                               \
            CHECK(status == (size < (needed) ? NONA_EDHOC_NO_SPACE : NONA_EDHOC_OK));              \
            CHECK(message->size == (size < (needed) ? 0 : (needed)));                              \
        }                                                                                          \
    } while (0)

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

/* Both nodes up to message 3, which has arrived but has not been accepted. */
static void go_to_message_3(nona_edhoc *node, nona_edhoc *head, struct wire *wire)
{
    STEP(wire, 37, nona_edhoc_begin(node, SUITE, BYTES("\x0a"), (nona_bytes){ones, 32}, out,
                                    message));
    CHECK(nona_edhoc_receive_1(head, SUITE, wire->message) == NONA_EDHOC_OK);
    STEP(wire, 37, nona_edhoc_answer_1(head, BYTES("\x0b\x0c"), (nona_bytes){twos, 32}, out,
                                       message));
    CHECK(nona_edhoc_receive_2(node, wire->message) == NONA_EDHOC_OK);
    STEP(wire, 13, nona_edhoc_answer_2(node, &KEY, &WHO, out, message));
}

static void test_a_buffer_that_is_too_small_changes_nothing(void)
{
    static nona_edhoc node, head;
    struct wire wire;
    nona_edhoc_message_3 message_3;
    go_to_message_3(&node, &head, &wire);
    CHECK(nona_edhoc_receive_3(&head, wire.message, &message_3) == NONA_EDHOC_OK);
    CHECK(same(nona_edhoc_name_in(&message_3), KEY.name));
    CHECK(accept_3(&head, &message_3, &KEY, &WHO) == NONA_EDHOC_OK);
    STEP(&wire, 9, nona_edhoc_answer_3(&head, out, message));
    CHECK(nona_edhoc_receive_4(&node, wire.message) == NONA_EDHOC_OK);

    uint8_t one[100] = {0}, other[100] = {1};
    CHECK(nona_edhoc_export(&node, 0, BYTES("context"), (nona_buffer){one, sizeof one}) ==
          NONA_EDHOC_OK);
    CHECK(nona_edhoc_export(&head, 0, BYTES("context"), (nona_buffer){other, sizeof other}) ==
          NONA_EDHOC_OK);
    CHECK(memcmp(one, other, sizeof one) == 0);
    CHECK(node.own_id.size == 1 && head.own_id.size == 2);
    CHECK(memcmp(&node.own_id, &head.other_id, sizeof node.own_id) == 0);
    CHECK(memcmp(&node.other_id, &head.own_id, sizeof node.own_id) == 0);

    /* Too long a context, and more than HKDF gives. */
    static uint8_t much[255 * 32 + 1];
    CHECK(nona_edhoc_export(&node, 0, (nona_bytes){much, 33}, (nona_buffer){one, 1}) ==
          NONA_EDHOC_BAD_PARAMETER);
    CHECK(nona_edhoc_export(&node, 0, (nona_bytes){much, 32}, (nona_buffer){one, 1}) ==
          NONA_EDHOC_OK);
    CHECK(nona_edhoc_export(&node, 0, BYTES(""), (nona_buffer){much, sizeof much}) ==
          NONA_EDHOC_BAD_PARAMETER);
    CHECK(nona_edhoc_export(&node, 0, BYTES(""), (nona_buffer){much, sizeof much - 1}) ==
          NONA_EDHOC_OK);
    nona_edhoc_stop(&node);
    nona_edhoc_stop(&head);
}

static void test_forged_messages_wear_out_a_handshake(void)
{
    static nona_edhoc node, head;
    struct wire wire, forged;
    nona_edhoc_message_3 good, bad;
    go_to_message_3(&node, &head, &wire);
    forged = wire;
    forged.memory[wire.message.size - 1] ^= 1;
    CHECK(nona_edhoc_receive_3(&head, wire.message, &good) == NONA_EDHOC_OK);
    CHECK(nona_edhoc_receive_3(&head, (nona_bytes){forged.memory, wire.message.size}, &bad) ==
          NONA_EDHOC_OK);
    int refused = 0;
    for (int i = 0; i < 1 << 14; i++) {
        refused += accept_3(&head, &bad, &KEY, &WHO) == NONA_EDHOC_NOT_AUTHENTIC;
        refused += nona_edhoc_receive_4(&node, BYTES("\x48 a tag? ")) ==
                   NONA_EDHOC_NOT_AUTHENTIC;
    }
    CHECK(refused == 2 << 14);
    /* Now not even the right message is accepted. What needs no key is still checked first. */
    CHECK(accept_3(&head, &good, &KEY, &WHO) == NONA_EDHOC_WORN_OUT);
    const nona_edhoc_key another = {BYTES("another"), KEY.secret};
    CHECK(accept_3(&head, &good, &another, &WHO) == NONA_EDHOC_UNKNOWN_KEY);
    CHECK(nona_edhoc_receive_4(&node, BYTES("\x48 a tag? ")) == NONA_EDHOC_WORN_OUT);
    CHECK(nona_edhoc_receive_4(&node, BYTES("\x01")) == NONA_EDHOC_MALFORMED);
    nona_edhoc_stop(&node);
    nona_edhoc_stop(&head);
}

static void test_random_bytes_have_to_make_a_key(void)
{
    static uint8_t zeros[32], large[33];
    static nona_edhoc node, head;
    struct wire wire, other;
    memset(large, 0xff, sizeof large);
    /* Too few, too many, none, zero, and a number above the order of the curve. */
    const nona_bytes bad[] = {{ones, 31}, {large, 33}, {NULL, 0}, {zeros, 32}, {large, 32}};
    CHECK(nona_edhoc_begin(&node, SUITE, BYTES("\x0a"), (nona_bytes){ones, 32}, memory_of(&wire),
                           &wire.message) == NONA_EDHOC_OK);
    CHECK(nona_edhoc_receive_1(&head, SUITE, wire.message) == NONA_EDHOC_OK);
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        nona_edhoc begun;
        CHECK(nona_edhoc_begin(&begun, SUITE, BYTES("\x0a"), bad[i], memory_of(&other),
                               &other.message) == NONA_EDHOC_FAILED);
        CHECK(begun.step == 0 && begun.private_key == 0 && other.message.size == 0);
        CHECK(nona_edhoc_answer_1(&head, BYTES("\x0b"), bad[i], memory_of(&other),
                                  &other.message) == NONA_EDHOC_FAILED);
        CHECK(other.message.size == 0);
    }
    CHECK(nona_edhoc_answer_1(&head, BYTES("\x0b"), (nona_bytes){twos, 32}, memory_of(&other),
                              &other.message) == NONA_EDHOC_OK);
    nona_edhoc_stop(&node);
    nona_edhoc_stop(&head);
}

static void test_what_cannot_be_used(void)
{
    static uint8_t long_item[129] = {0x58, 0x7f};
    static nona_edhoc node, head;
    struct wire wire, other;
    nona_edhoc_message_3 message_3;
    CHECK(nona_edhoc_algorithms_of((nona_edhoc_suite)0) == NULL);
    CHECK(nona_edhoc_algorithms_of((nona_edhoc_suite)3) == NULL);
    CHECK(nona_edhoc_begin(&node, (nona_edhoc_suite)3, BYTES("\x0a"), (nona_bytes){ones, 32},
                           memory_of(&wire), &wire.message) == NONA_EDHOC_BAD_PARAMETER);
    CHECK(nona_edhoc_begin(&node, SUITE, BYTES("8 bytes!"), (nona_bytes){ones, 32},
                           memory_of(&wire), &wire.message) == NONA_EDHOC_BAD_PARAMETER);
    CHECK(nona_edhoc_receive_1(&head, (nona_edhoc_suite)3, BYTES("")) ==
          NONA_EDHOC_BAD_PARAMETER);

    go_to_message_3(&node, &head, &wire);
    CHECK(nona_edhoc_receive_3(&head, wire.message, &message_3) == NONA_EDHOC_OK);
    const nona_bytes good = WHO.responder;
    const nona_edhoc_credentials bad[] = {
        {good, good},                     /* the same */
        {{long_item, 129}, good},         /* too long */
        {BYTES(""), good},                /* no item */
        {BYTES("\x01\x02"), good},        /* two */
        {good, BYTES("\x18\x01")},        /* not in the strict form */
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        CHECK(accept_3(&head, &message_3, &KEY, &bad[i]) == NONA_EDHOC_BAD_PARAMETER);
    }
    const nona_edhoc_key keys[] = {
        {KEY.name, {KEY.secret.data, 15}},
        {{long_item, 116}, KEY.secret},
    };
    for (size_t i = 0; i < 2; i++) {
        CHECK(accept_3(&head, &message_3, &keys[i], &WHO) ==
              NONA_EDHOC_BAD_PARAMETER);
    }
    CHECK(accept_3(&head, &message_3, &KEY, &WHO) == NONA_EDHOC_OK);
    CHECK(nona_edhoc_answer_3(&head, memory_of(&other), &other.message) == NONA_EDHOC_OK);
    nona_edhoc_stop(&node);
    nona_edhoc_stop(&head);
}

/* The caller can find out something about the other node and then decide not to go on. */
static void test_message_3_can_be_accepted_again(void)
{
    static nona_edhoc node, head;
    struct wire wire, first, second;
    nona_edhoc_message_3 message_3;
    nona_edhoc once, again;
    go_to_message_3(&node, &head, &wire);
    CHECK(nona_edhoc_receive_3(&head, wire.message, &message_3) == NONA_EDHOC_OK);
    const nona_edhoc before = head;
    CHECK(nona_edhoc_accept_3(&head, &message_3, &KEY, &WHO, &once) == NONA_EDHOC_OK);
    CHECK(memcmp(&before, &head, sizeof before) == 0);
    CHECK(nona_edhoc_accept_3(&head, &message_3, &KEY, &WHO, &again) == NONA_EDHOC_OK);
    CHECK(nona_edhoc_answer_3(&once, memory_of(&first), &first.message) == NONA_EDHOC_OK);
    nona_edhoc_stop(&once);
    nona_edhoc_stop(&head);
    CHECK(nona_edhoc_answer_3(&again, memory_of(&second), &second.message) == NONA_EDHOC_OK);
    CHECK(same(first.message, second.message));
    CHECK(nona_edhoc_receive_4(&node, second.message) == NONA_EDHOC_OK);
    nona_edhoc_stop(&again);
    nona_edhoc_stop(&node);
}

static void test_the_longest_name_and_the_longest_credentials_fit(void)
{
    static uint8_t one[128], another[128], name[115];
    static nona_edhoc node, head;
    struct wire wire;
    nona_edhoc_message_3 message_3;
    memset(one, 7, sizeof one);
    memset(another, 8, sizeof another);
    memset(name, 9, sizeof name);
    one[0] = another[0] = 0x58;
    one[1] = another[1] = 126;
    const nona_edhoc_key key = {{name, sizeof name}, {ones, 16}};
    const nona_edhoc_credentials who = {{one, sizeof one}, {another, sizeof another}};
    CHECK(nona_edhoc_begin(&node, SUITE, BYTES("seven b"), (nona_bytes){ones, 32},
                           memory_of(&wire), &wire.message) == NONA_EDHOC_OK);
    CHECK(nona_edhoc_receive_1(&head, SUITE, wire.message) == NONA_EDHOC_OK);
    CHECK(nona_edhoc_answer_1(&head, BYTES("another"), (nona_bytes){twos, 32}, memory_of(&wire),
                              &wire.message) == NONA_EDHOC_OK);
    CHECK(nona_edhoc_receive_2(&node, wire.message) == NONA_EDHOC_OK);
    CHECK(nona_edhoc_answer_2(&node, &key, &who, memory_of(&wire), &wire.message) ==
          NONA_EDHOC_OK);
    CHECK(wire.message.size == NONA_EDHOC_MOST_BESIDES_KEY);
    CHECK(nona_edhoc_receive_3(&head, wire.message, &message_3) == NONA_EDHOC_OK);
    CHECK(accept_3(&head, &message_3, &key, &who) == NONA_EDHOC_OK);
    CHECK(nona_edhoc_answer_3(&head, memory_of(&wire), &wire.message) == NONA_EDHOC_OK);
    CHECK(nona_edhoc_receive_4(&node, wire.message) == NONA_EDHOC_OK);
    nona_edhoc_stop(&node);
    nona_edhoc_stop(&head);
}

/*
 * Every call at every moment. A call whose time it is not is refused, and the handshake still
 * succeeds. A new beginning is always possible, so those two calls are not among them.
 */
static void test_only_what_comes_next_has_an_effect(void)
{
    static nona_edhoc node, head;
    struct wire wire, nowhere;
    nona_edhoc_message_3 message_3 = {0}, no_message;
    nona_edhoc_begin(&node, SUITE, BYTES("\x0a"), (nona_bytes){ones, 32}, memory_of(&wire),
                     &wire.message);
    nona_edhoc_receive_1(&head, SUITE, wire.message);
    /* What each node does, in this order: 0 is the node that began. */
    enum {
        ANSWER_1,
        RECEIVE_2,
        ANSWER_2,
        RECEIVE_3,
        ACCEPT_3,
        ANSWER_3,
        RECEIVE_4,
        EXPORT,
        CALLS
    };
    /* From when to when each can succeed, or be refused because of a message. */
    static const struct {
        int first, last;
    } times[CALLS] = {
        [ANSWER_1] = {ANSWER_1, ANSWER_1}, [RECEIVE_2] = {ANSWER_1, RECEIVE_2},
        [ANSWER_2] = {ANSWER_2, ANSWER_2}, [RECEIVE_3] = {RECEIVE_2, ACCEPT_3},
        [ACCEPT_3] = {RECEIVE_2, ACCEPT_3}, [ANSWER_3] = {ANSWER_3, ANSWER_3},
        [RECEIVE_4] = {RECEIVE_3, RECEIVE_4}, [EXPORT] = {EXPORT, EXPORT},
    };
    for (int next = ANSWER_1; next <= EXPORT; next++) {
        for (int call = ANSWER_1; call < 2 * CALLS; call++) {
            nona_edhoc *edhoc = call < CALLS ? &node : &head;
            const int what = call % CALLS;
            const bool of_node = what == RECEIVE_2 || what == ANSWER_2 || what == RECEIVE_4;
            const bool is_right_node = what == EXPORT || of_node == (edhoc == &node);
            /* The head has finished before the node. */
            const int first = what == EXPORT && edhoc == &head ? RECEIVE_4 : times[what].first;
            if (is_right_node && first <= next && next <= times[what].last) {
                continue;
            }
            const nona_edhoc before = *edhoc;
            const nona_buffer out = memory_of(&nowhere);
            nona_edhoc_status status = NONA_EDHOC_OK;
            uint8_t byte;
            switch (what) {
            case ANSWER_1:
                status = nona_edhoc_answer_1(edhoc, BYTES("\x0b"), (nona_bytes){twos, 32}, out,
                                             &nowhere.message);
                break;
            case RECEIVE_2: status = nona_edhoc_receive_2(edhoc, wire.message); break;
            case ANSWER_2:
                status = nona_edhoc_answer_2(edhoc, &KEY, &WHO, out, &nowhere.message);
                break;
            case RECEIVE_3: status = nona_edhoc_receive_3(edhoc, wire.message, &no_message); break;
            case ACCEPT_3: status = accept_3(edhoc, &message_3, &KEY, &WHO); break;
            case ANSWER_3: status = nona_edhoc_answer_3(edhoc, out, &nowhere.message); break;
            case RECEIVE_4: status = nona_edhoc_receive_4(edhoc, wire.message); break;
            default:
                status = nona_edhoc_export(edhoc, 0, BYTES(""), (nona_buffer){&byte, 1});
                break;
            }
            CHECK(status == NONA_EDHOC_FAILED);
            CHECK(memcmp(&before, edhoc, sizeof before) == 0);
        }
        nona_edhoc_status status = NONA_EDHOC_FAILED;
        switch (next) {
        case ANSWER_1:
            status = nona_edhoc_answer_1(&head, BYTES("\x0b"), (nona_bytes){twos, 32},
                                         memory_of(&wire), &wire.message);
            break;
        case RECEIVE_2: status = nona_edhoc_receive_2(&node, wire.message); break;
        case ANSWER_2:
            status = nona_edhoc_answer_2(&node, &KEY, &WHO, memory_of(&wire), &wire.message);
            break;
        case RECEIVE_3: status = nona_edhoc_receive_3(&head, wire.message, &message_3); break;
        case ACCEPT_3: status = accept_3(&head, &message_3, &KEY, &WHO); break;
        case ANSWER_3:
            status = nona_edhoc_answer_3(&head, memory_of(&wire), &wire.message);
            break;
        case RECEIVE_4: status = nona_edhoc_receive_4(&node, wire.message); break;
        default: status = NONA_EDHOC_OK; break;
        }
        CHECK(status == NONA_EDHOC_OK);
    }
    nona_edhoc_stop(&node);
    nona_edhoc_stop(&head);
    static const nona_edhoc zero;
    CHECK(memcmp(&node, &zero, sizeof zero) == 0);
    /* One time too often does no harm. */
    nona_edhoc_stop(&node);
}

int main(void)
{
    if (!nona_crypto_start()) {
        fputs("the library does not start\n", stderr);
        return 1;
    }
    memset(ones, 1, sizeof ones);
    memset(twos, 2, sizeof twos);
    test_a_buffer_that_is_too_small_changes_nothing();
    test_forged_messages_wear_out_a_handshake();
    test_random_bytes_have_to_make_a_key();
    test_what_cannot_be_used();
    test_message_3_can_be_accepted_again();
    test_the_longest_name_and_the_longest_credentials_fit();
    test_only_what_comes_next_has_an_effect();
    return failures == 0 ? 0 : 1;
}
