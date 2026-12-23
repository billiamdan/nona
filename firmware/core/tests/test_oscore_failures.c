/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * What happens when the borrowed cryptography fails, as it may with a busy
 * hardware engine or no space for another key. Each call to it fails in turn, and
 * the rules have to hold: no number protects two messages, no key stays behind,
 * nothing is given out, and the next try succeeds.
 */

#include <stdio.h>
#include <string.h>

#include "nona/oscore.h"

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
} used[16];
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

int main(void)
{
    if (!nona_crypto_start()) {
        fputs("the library does not start\n", stderr);
        return 1;
    }
    /* First without a failure, to learn how many calls there are. */
    talk();
    const int all = calls;
    CHECK(all == 14);
    for (failing = 1; failing <= all; failing++) {
        calls = 0;
        used_count = 0;
        talk();
        CHECK(calls >= all && calls <= all + 3);
    }
    return failures == 0 ? 0 : 1;
}
