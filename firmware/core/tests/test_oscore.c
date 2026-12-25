/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/* What the test vectors for OSCORE do not cover: sizes, limits, and misuse. */

#include <stdio.h>
#include <string.h>

#include "nona/oscore.h"

static int failures;

#define CHECK(condition)                                                                           \
    do {                                                                                           \
        if (!(condition)) {                                                                        \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition);                        \
            failures++;                                                                            \
        }                                                                                          \
    } while (0)

#define BYTES(literal) ((nona_bytes){(const uint8_t *)(literal), sizeof(literal) - 1})

static const nona_coap_options NO_OPTIONS;

static nona_oscore_parameters parameters(nona_bytes sender_id, nona_bytes recipient_id)
{
    return (nona_oscore_parameters){
        .aead = NONA_AEAD_AES_CCM_16_64_128,
        .hash = NONA_HASH_SHA_256,
        .master_secret = BYTES("sixteen bytes!!!"),
        .master_salt = BYTES("a salt"),
        .sender_id = sender_id,
        .recipient_id = recipient_id,
    };
}

/* A node that has just started with this number and has stored a higher one. */
static nona_oscore_context node(nona_bytes sender_id, nona_bytes recipient_id, uint64_t stored)
{
    const nona_oscore_parameters given = parameters(sender_id, recipient_id);
    nona_oscore_context context;
    uint64_t number = 0;
    CHECK(nona_oscore_start(&context, &given, stored) == NONA_OSCORE_OK);
    CHECK(nona_oscore_reserve(&context, 10, &number) == NONA_OSCORE_OK && number == stored + 10);
    nona_oscore_stored(&context, number);
    return context;
}

#define A BYTES("\x01")
#define B BYTES("\x02")

static nona_coap_message read(nona_bytes encoded)
{
    nona_coap_message message;
    CHECK(nona_coap_read(encoded, &message) == NONA_COAP_OK);
    return message;
}

/* Memory for one protected message. */
struct wire {
    uint8_t memory[5000];
    nona_coap_message message;
};

static nona_buffer memory_of(struct wire *wire)
{
    return (nona_buffer){wire->memory, sizeof wire->memory};
}

static nona_oscore_exchange ask(nona_oscore_context *from, nona_bytes request, struct wire *wire)
{
    nona_oscore_exchange exchange = {0};
    CHECK(nona_oscore_protect_request(from, request, NO_OPTIONS, memory_of(wire), &wire->message,
                                      &exchange) == NONA_OSCORE_OK);
    return exchange;
}

static void test_the_largest_message(void)
{
    static uint8_t content[4089];
    static struct wire wire, answer;
    static uint8_t inside[4088];
    memset(content, 7, sizeof content);
    content[0] = NONA_COAP_PUT;
    content[1] = 0xff;
    nona_oscore_context a = node(A, B, 0);
    nona_oscore_context b = node(B, A, 0);

    nona_oscore_exchange exchange = ask(&a, (nona_bytes){content, 4088}, &wire);
    nona_coap_message result;
    nona_oscore_origin origin;
    CHECK(nona_oscore_verify_request(&b, wire.message, (nona_buffer){inside, sizeof inside},
                                     &result, &origin) == NONA_OSCORE_OK);
    CHECK(result.encoded.size == 4088 && memcmp(inside, content, 4088) == 0);

    content[0] = NONA_COAP_CONTENT;
    CHECK(nona_oscore_protect_response(&b, &origin, (nona_bytes){content, 4088},
                                       memory_of(&answer), &answer.message) == NONA_OSCORE_OK);
    CHECK(nona_oscore_verify_response(&a, &exchange, answer.message,
                                      (nona_buffer){inside, sizeof inside},
                                      &result) == NONA_OSCORE_OK);
    CHECK(result.encoded.size == 4088 && memcmp(inside, content, 4088) == 0);
    content[0] = NONA_COAP_PUT;

    CHECK(nona_oscore_protect_request(&a, (nona_bytes){content, 4089}, NO_OPTIONS,
                                      memory_of(&wire), &wire.message,
                                      &exchange) == NONA_OSCORE_TOO_LONG);
    CHECK(wire.message.encoded.size == 0);
    nona_oscore_stop(&a);
    nona_oscore_stop(&b);
}

static void test_forged_messages_wear_out_a_key(void)
{
    static struct wire old, good, forged;
    uint8_t memory[100];
    const nona_buffer inside = {memory, sizeof memory};
    nona_coap_message result;
    nona_oscore_origin origin;
    nona_oscore_context a = node(A, B, 0);
    nona_oscore_context b = node(B, A, 0);
    nona_oscore_exchange exchange = ask(&a, BYTES("\x01"), &old);
    ask(&a, BYTES("\x01"), &good);
    CHECK(nona_oscore_verify_request(&b, old.message, inside, &result, &origin) == NONA_OSCORE_OK);

    const size_t size = good.message.encoded.size;
    memcpy(forged.memory, good.memory, size);
    forged.memory[size - 1] ^= 1;
    const nona_coap_message bad = read((nona_bytes){forged.memory, size});
    int refused = 0;
    for (int i = 0; i < 1 << 14; i++) {
        CHECK(nona_oscore_is_half_worn(&b) == (i >= 1 << 13) && !nona_oscore_is_worn_out(&b));
        refused += nona_oscore_verify_request(&b, bad, inside, &result, &origin) ==
                   NONA_OSCORE_NOT_AUTHENTIC;
    }
    CHECK(refused == 1 << 14 && nona_oscore_is_half_worn(&b) && nona_oscore_is_worn_out(&b));

    /* Now not even a good one is opened, or an answer. */
    CHECK(nona_oscore_verify_request(&b, good.message, inside, &result, &origin) ==
          NONA_OSCORE_WORN_OUT);
    /* What has been here before is still known by its number. */
    CHECK(nona_oscore_verify_request(&b, old.message, inside, &result, &origin) ==
          NONA_OSCORE_NOT_NEW);
    CHECK(nona_oscore_verify_response(&b, &exchange, read(BYTES("\x44\x90\xffnine bytes")), inside,
                                      &result) == NONA_OSCORE_WORN_OUT);
    /* Nothing is asked either, because nobody would hear the answer. */
    CHECK(nona_oscore_protect_request(&b, BYTES("\x01"), NO_OPTIONS, inside, &result, &exchange) ==
          NONA_OSCORE_WORN_OUT);
    /* It can still answer and notify: the limit is about the key of the other node. */
    const uint64_t left = nona_oscore_left(&b);
    CHECK(nona_oscore_protect_response(&b, &origin, BYTES("\x45"), inside, &result) ==
          NONA_OSCORE_OK);
    CHECK(nona_oscore_left(&b) == left - 1);
    nona_oscore_stop(&b);

    b = node(B, A, 10);
    CHECK(nona_oscore_verify_request(&b, good.message, inside, &result, &origin) ==
          NONA_OSCORE_UNPROVEN);
    nona_oscore_stop(&a);
    nona_oscore_stop(&b);
}

/* The other limit: a key protects 2^20 messages, and after half of them it is time for another. */
static void test_a_key_without_numbers(void)
{
    static const uint64_t half = 1 << 19, all = 1 << 20;
    static struct wire wire;
    for (uint64_t limit = half; limit <= all; limit += half) {
        const nona_oscore_parameters given = parameters(A, B);
        nona_oscore_context a;
        CHECK(nona_oscore_start(&a, &given, limit - 1) == NONA_OSCORE_OK);
        nona_oscore_stored(&a, all);
        CHECK(nona_oscore_is_half_worn(&a) == (limit == all) && !nona_oscore_is_worn_out(&a));
        ask(&a, BYTES("\x01"), &wire);
        CHECK(nona_oscore_is_half_worn(&a) && nona_oscore_is_worn_out(&a) == (limit == all));
        nona_oscore_stop(&a);
        CHECK(!nona_oscore_is_half_worn(&a) && !nona_oscore_is_worn_out(&a)); /* there is no key */
    }
}

/*
 * A caller that saved an exchange through a restart must not bring back what the
 * restart is there to forget.
 */
static void test_an_exchange_from_an_earlier_start(void)
{
    static struct wire question, answer, command;
    uint8_t memory[100];
    const nona_buffer inside = {memory, sizeof memory};
    nona_coap_message result;
    nona_oscore_origin origin;
    nona_oscore_context a = node(A, B, 0);
    nona_oscore_context b = node(B, A, 0);

    /* b asks, a answers, and then a sends a command, which b accepts. */
    nona_oscore_exchange exchange = ask(&b, BYTES("\x01"), &question);
    CHECK(nona_oscore_verify_request(&a, question.message, inside, &result, &origin) ==
          NONA_OSCORE_OK);
    CHECK(nona_oscore_protect_response(&a, &origin, BYTES("\x45"), memory_of(&answer),
                                       &answer.message) == NONA_OSCORE_OK);
    ask(&a, BYTES("\x02"), &command);
    CHECK(nona_oscore_verify_request(&b, command.message, inside, &result, &origin) ==
          NONA_OSCORE_OK);
    nona_oscore_stop(&b);

    /* b is restarted. The answer comes late, and then the command once more. */
    b = node(B, A, 10);
    CHECK(nona_oscore_is_open(&exchange));
    CHECK(nona_oscore_verify_response(&b, &exchange, answer.message, inside, &result) ==
          NONA_OSCORE_OK);
    CHECK(!nona_oscore_is_open(&exchange));
    CHECK(nona_oscore_verify_request(&b, command.message, inside, &result, &origin) ==
          NONA_OSCORE_UNPROVEN);

    /* An unproven request can be challenged, but not answered. */
    CHECK(nona_oscore_protect_response(&b, &origin, BYTES("\x45"), inside, &result) ==
          NONA_OSCORE_UNPROVEN);
    CHECK(nona_oscore_challenge(&b, &origin, inside, &result) == NONA_OSCORE_OK);
    nona_oscore_stop(&a);
    nona_oscore_stop(&b);
}

/*
 * Every start has to cost numbers. Otherwise whoever can cut the power could try
 * out forged answers without end.
 */
static void test_a_start_without_a_new_number(void)
{
    static struct wire question, answer;
    uint8_t memory[100];
    const nona_buffer inside = {memory, sizeof memory};
    nona_coap_message result;
    nona_oscore_origin origin;
    nona_oscore_context a = node(A, B, 0);
    nona_oscore_context b = node(B, A, 0);
    nona_oscore_exchange exchange = ask(&b, BYTES("\x01"), &question);
    CHECK(nona_oscore_verify_request(&a, question.message, inside, &result, &origin) ==
          NONA_OSCORE_OK);
    CHECK(nona_oscore_protect_response(&a, &origin, BYTES("\x45"), memory_of(&answer),
                                       &answer.message) == NONA_OSCORE_OK);
    nona_oscore_stop(&b);

    /* b is restarted, but its caller has saved the exchange. */
    const nona_oscore_parameters given = parameters(B, A);
    uint8_t *last = &answer.memory[answer.message.encoded.size - 1];
    uint64_t number = 0;
    CHECK(nona_oscore_start(&b, &given, 10) == NONA_OSCORE_OK);
    *last ^= 1;
    CHECK(nona_oscore_verify_response(&b, &exchange, answer.message, inside, &result) ==
          NONA_OSCORE_STORE_FIRST);
    CHECK(nona_oscore_reserve(&b, 1, &number) == NONA_OSCORE_OK && number == 11);
    CHECK(nona_oscore_verify_response(&b, &exchange, answer.message, inside, &result) ==
          NONA_OSCORE_STORE_FIRST);
    CHECK(b.numbers.failures == 0);
    nona_oscore_stored(&b, number);
    CHECK(nona_oscore_verify_response(&b, &exchange, answer.message, inside, &result) ==
          NONA_OSCORE_NOT_AUTHENTIC);
    *last ^= 1;
    CHECK(nona_oscore_verify_response(&b, &exchange, answer.message, inside, &result) ==
          NONA_OSCORE_OK);
    nona_oscore_stop(&a);
    nona_oscore_stop(&b);
}

/* What was never filled in stands for no request, neither one of the other node nor one's own. */
static void test_what_is_filled_with_zeros(void)
{
    static struct wire question, answer;
    uint8_t memory[100];
    const nona_buffer inside = {memory, sizeof memory};
    nona_coap_message result;
    nona_oscore_origin origin = {0};
    nona_oscore_exchange unused = {0};
    nona_oscore_context a = node(A, B, 0);
    nona_oscore_context b = node(B, A, 0);
    CHECK(nona_oscore_protect_response(&b, &origin, BYTES("\x45"), inside, &result) ==
          NONA_OSCORE_FAILED);
    CHECK(nona_oscore_challenge(&b, &origin, inside, &result) == NONA_OSCORE_FAILED);

    /* The first request has the number 0. Its answer belongs to its exchange only. */
    nona_oscore_exchange exchange = ask(&a, BYTES("\x01"), &question);
    CHECK(nona_oscore_verify_request(&b, question.message, inside, &result, &origin) ==
          NONA_OSCORE_OK);
    CHECK(nona_oscore_protect_response(&b, &origin, BYTES("\x45"), memory_of(&answer),
                                       &answer.message) == NONA_OSCORE_OK);
    CHECK(!nona_oscore_is_open(&unused));
    CHECK(nona_oscore_verify_response(&a, &unused, answer.message, inside, &result) ==
          NONA_OSCORE_NOT_NEW);
    CHECK(nona_oscore_is_open(&exchange));
    CHECK(nona_oscore_verify_response(&a, &exchange, answer.message, inside, &result) ==
          NONA_OSCORE_OK);

    /* A request that was accepted is answered, not challenged. */
    CHECK(nona_oscore_challenge(&b, &origin, inside, &result) == NONA_OSCORE_FAILED);
    CHECK(result.encoded.size == 0 && b.numbers.next == 1);
    nona_oscore_stop(&a);
    nona_oscore_stop(&b);
}

/* The library reads for itself what it is about to protect. */
static void test_bytes_that_are_no_message(void)
{
    static struct wire wire;
    nona_oscore_exchange exchange;
    nona_oscore_origin origin = {.accepted = true};
    nona_oscore_context a = node(A, B, 0);
    static const char *const bad[] = {"", "\x01\xff", "\x45\xf0", "\x01\x51"};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        const nona_bytes bytes = {(const uint8_t *)bad[i], strlen(bad[i])};
        CHECK(nona_oscore_protect_request(&a, bytes, NO_OPTIONS, memory_of(&wire), &wire.message,
                                          &exchange) == NONA_OSCORE_BAD_CONTENT);
        CHECK(nona_oscore_protect_response(&a, &origin, bytes, memory_of(&wire), &wire.message) ==
              NONA_OSCORE_BAD_CONTENT);
    }
    CHECK(a.numbers.next == 0);
    nona_oscore_stop(&a);
}

static void test_a_context_that_is_not_running(void)
{
    nona_oscore_context stopped = node(A, B, 0);
    static struct wire wire;
    nona_oscore_exchange exchange = ask(&stopped, BYTES("\x01"), &wire);
    nona_oscore_stop(&stopped);
    static const nona_oscore_context zero;
    CHECK(memcmp(&stopped, &zero, sizeof zero) == 0);

    uint8_t memory[100];
    const nona_buffer out = {memory, sizeof memory};
    nona_coap_message result;
    nona_oscore_origin origin = {.accepted = true};
    uint64_t number;
    CHECK(nona_oscore_reserve(&stopped, 1, &number) == NONA_OSCORE_FAILED);
    nona_oscore_stored(&stopped, 100);
    CHECK(nona_oscore_protect_request(&stopped, BYTES("\x01"), NO_OPTIONS, out, &result,
                                      &exchange) == NONA_OSCORE_FAILED);
    CHECK(nona_oscore_verify_request(&stopped, wire.message, out, &result, &origin) ==
          NONA_OSCORE_FAILED);
    CHECK(nona_oscore_protect_response(&stopped, &origin, BYTES("\x45"), out, &result) ==
          NONA_OSCORE_FAILED);
    origin = (nona_oscore_origin){.unproven = true};
    CHECK(nona_oscore_challenge(&stopped, &origin, out, &result) == NONA_OSCORE_FAILED);
    CHECK(nona_oscore_verify_response(&stopped, &exchange, wire.message, out, &result) ==
          NONA_OSCORE_FAILED);
    nona_oscore_stop(&stopped); /* a second time does no harm */
}

static nona_oscore_status start(nona_oscore_parameters given, uint64_t stored)
{
    nona_oscore_context context;
    memset(&context, 0xa5, sizeof context);
    const nona_oscore_status status = nona_oscore_start(&context, &given, stored);
    if (status == NONA_OSCORE_OK) {
        nona_oscore_stop(&context);
    } else {
        CHECK(context.aead == 0 && context.protecting == 0 && context.opening == 0);
    }
    return status;
}

static void test_parameters(void)
{
    static const uint8_t zeros[33];
    const nona_bytes empty = {NULL, 0};
    const nona_oscore_parameters good = parameters(A, B);
    CHECK(start(good, 0) == NONA_OSCORE_OK);
    CHECK(start(good, 1 << 20) == NONA_OSCORE_OK);
    CHECK(start(good, (1 << 20) + 1) == NONA_OSCORE_BAD_PARAMETER);
    CHECK(start(parameters(A, A), 0) == NONA_OSCORE_BAD_PARAMETER);
    CHECK(start(parameters(empty, empty), 0) == NONA_OSCORE_BAD_PARAMETER);
    CHECK(start(parameters((nona_bytes){zeros, 7}, empty), 0) == NONA_OSCORE_OK);
    CHECK(start(parameters((nona_bytes){zeros, 8}, B), 0) == NONA_OSCORE_BAD_PARAMETER);
    CHECK(start(parameters(A, (nona_bytes){zeros, 8}), 0) == NONA_OSCORE_BAD_PARAMETER);

    nona_oscore_parameters changed = good;
    changed.master_secret.size = 15;
    CHECK(start(changed, 0) == NONA_OSCORE_BAD_PARAMETER);
    changed = good;
    changed.aead = (nona_aead)0;
    CHECK(start(changed, 0) == NONA_OSCORE_BAD_PARAMETER);
    changed = good;
    changed.hash = (nona_hash)0;
    CHECK(start(changed, 0) == NONA_OSCORE_BAD_PARAMETER);
    changed.hash = (nona_hash)(NONA_HASH_SHA_256 - 1);
    CHECK(start(changed, 0) == NONA_OSCORE_BAD_PARAMETER);
    changed = good;
    nona_bytes id_context = {zeros, 32};
    changed.id_context = &id_context;
    CHECK(start(changed, 0) == NONA_OSCORE_OK);
    id_context.size = 33;
    CHECK(start(changed, 0) == NONA_OSCORE_BAD_PARAMETER);
    id_context = empty;
    CHECK(start(changed, 0) == NONA_OSCORE_OK);
}

int main(void)
{
    if (!nona_crypto_start()) {
        fputs("the library does not start\n", stderr);
        return 1;
    }
    test_the_largest_message();
    test_forged_messages_wear_out_a_key();
    test_a_key_without_numbers();
    test_an_exchange_from_an_earlier_start();
    test_a_start_without_a_new_number();
    test_what_is_filled_with_zeros();
    test_bytes_that_are_no_message();
    test_a_context_that_is_not_running();
    test_parameters();
    return failures == 0 ? 0 : 1;
}
