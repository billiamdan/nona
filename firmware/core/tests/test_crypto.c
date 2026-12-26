/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * What nona/crypto.h promises when something cannot be done, for every port: nothing is given
 * out, whatever was there before, and what is there already still works afterwards. That the
 * results are right is a matter of the test vectors.
 */

#include <stdio.h>
#include <string.h>

#include "nona/crypto.h"

static int failures;

#define CHECK(condition)                                                                           \
    do {                                                                                           \
        if (!(condition)) {                                                                        \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition);                        \
            failures++;                                                                            \
        }                                                                                          \
    } while (0)

#define BYTES(literal) ((nona_bytes){(const uint8_t *)(literal), sizeof(literal) - 1})
#define ALL(array) ((nona_buffer){(array), sizeof(array)})
#define SAID(array) ((nona_bytes){(array), sizeof(array)})

static const nona_hash HASH = NONA_HASH_SHA_256;
static const nona_aead AEAD = NONA_AEAD_AES_CCM_16_64_128;
static const nona_kem KEM = NONA_KEM_P_256;
/* No algorithm has this number. */
enum { NONE = 99 };

/* What cannot be done must leave 0 here, and not what was there. */
#define GIVES_NONE(handle, call)                                                                   \
    do {                                                                                           \
        (handle) = 12345;                                                                          \
        CHECK(!(call));                                                                            \
        CHECK((handle) == 0);                                                                      \
    } while (0)

static const uint8_t SECRET[32] = {1, 2, 3}, RANDOM[2][32] = {{4, 5, 6}, {7, 8, 9}};

/* RFC 6979, Appendix A.2.5: a private key, its public key, and its signature of a message. */
static const nona_signature SIGNATURE = NONA_SIGNATURE_ESP256;
static const nona_bytes MESSAGE = {(const uint8_t *)"sample", 6};
static const uint8_t SIGNING[32] = {
    0xc9, 0xaf, 0xa9, 0xd8, 0x45, 0xba, 0x75, 0x16, 0x6b, 0x5c, 0x21, 0x57, 0x67, 0xb1, 0xd6, 0x93,
    0x4e, 0x50, 0xc3, 0xdb, 0x36, 0xe8, 0x9b, 0x12, 0x7b, 0x8a, 0x62, 0x2b, 0x12, 0x0f, 0x67, 0x21};
static const uint8_t SIGNED[64] = {
    0xef, 0xd4, 0x8b, 0x2a, 0xac, 0xb6, 0xa8, 0xfd, 0x11, 0x40, 0xdd, 0x9c, 0xd4, 0x5e, 0x81, 0xd6,
    0x9d, 0x2c, 0x87, 0x7b, 0x56, 0xaa, 0xf9, 0x91, 0xc3, 0x4d, 0x0e, 0xa8, 0x4e, 0xaf, 0x37, 0x16,
    0xf7, 0xcb, 0x1c, 0x94, 0x2d, 0x65, 0x7c, 0x41, 0xd4, 0x36, 0xc7, 0xa1, 0xb6, 0xe2, 0x9f, 0x65,
    0xf3, 0xe9, 0x00, 0xdb, 0xb9, 0xaf, 0xf4, 0x06, 0x4d, 0xc4, 0xab, 0x2f, 0x84, 0x3a, 0xcd, 0xa8};
static uint8_t verifying[65];

/* What the tests need that is right. A test may leave the bytes changed. */
static nona_secret secret;
static nona_private_key private_key;
static nona_public_key public_key;
static uint8_t encoded[32], ciphertext[32];

static void prepare(void)
{
    nona_crypto_destroy(secret);
    nona_crypto_destroy(private_key);
    CHECK(nona_crypto_extract_bytes(HASH, BYTES("a salt"), SAID(SECRET), &secret) && secret != 0);
    CHECK(nona_crypto_make_key_pair(KEM, SAID(RANDOM[0]), &private_key, ALL(encoded)));
    CHECK(nona_crypto_check_public_key(KEM, SAID(encoded), &public_key) == NONA_KEY_GOOD);
    nona_secret shared;
    CHECK(nona_crypto_encapsulate(&public_key, SAID(RANDOM[1]), ALL(ciphertext), &shared));
    nona_crypto_destroy(shared);
    CHECK(nona_crypto_public_key_of(SIGNATURE, SAID(SIGNING), ALL(verifying)) == NONA_KEY_GOOD);
}

static void test_signatures(void)
{
    const nona_signature_facts *facts = nona_signature_facts_of(SIGNATURE);
    CHECK(facts != NULL && facts->public_size == 65 && facts->size == 64 &&
          facts->pair_random_size == 32);
    CHECK(nona_signature_facts_of((nona_signature)NONE) == NULL);
    CHECK(nona_signature_facts_of((nona_signature)0) == NULL);
    CHECK(nona_crypto_check_verifying_key(SIGNATURE, SAID(verifying)) == NONA_KEY_GOOD);
    CHECK(nona_crypto_verify(SIGNATURE, SAID(verifying), &MESSAGE, 1, SAID(SIGNED)) ==
          NONA_VERIFIED);
    CHECK(nona_crypto_verify(SIGNATURE, SAID(verifying), &MESSAGE, 0, SAID(SIGNED)) ==
          NONA_NOT_VERIFIED);

    CHECK(nona_crypto_public_key_of((nona_signature)NONE, SAID(SIGNING), ALL(verifying)) ==
          NONA_KEY_UNKNOWN);
    CHECK(nona_crypto_check_verifying_key((nona_signature)NONE, SAID(verifying)) ==
          NONA_KEY_UNKNOWN);
    CHECK(nona_crypto_verify((nona_signature)NONE, SAID(verifying), &MESSAGE, 1, SAID(SIGNED)) ==
          NONA_VERIFY_FAILED);

    const nona_bytes no_bytes = {NULL, 0};
    CHECK(nona_crypto_check_verifying_key(SIGNATURE, no_bytes) == NONA_KEY_BAD);
    CHECK(nona_crypto_verify(SIGNATURE, no_bytes, &MESSAGE, 1, SAID(SIGNED)) == NONA_NOT_VERIFIED);
    CHECK(nona_crypto_verify(SIGNATURE, SAID(verifying), &MESSAGE, 1, no_bytes) ==
          NONA_NOT_VERIFIED);

    static uint8_t bytes[80];
    for (size_t size = 0; size <= sizeof bytes; size++) {
        const nona_bytes any = {bytes, size};
        const nona_buffer place = {bytes, size};
        memset(bytes, 4, sizeof bytes);
        CHECK(nona_crypto_check_verifying_key(SIGNATURE, any) == NONA_KEY_BAD);
        CHECK(nona_crypto_verify(SIGNATURE, any, &MESSAGE, 1, SAID(SIGNED)) == NONA_NOT_VERIFIED);
        CHECK(nona_crypto_verify(SIGNATURE, SAID(verifying), &MESSAGE, 1, any) ==
              NONA_NOT_VERIFIED);
        if (size != 65) {
            CHECK(nona_crypto_public_key_of(SIGNATURE, SAID(SIGNING), place) == NONA_KEY_UNKNOWN);
        }
        if (size != 32) {
            CHECK(nona_crypto_public_key_of(SIGNATURE, any, ALL(verifying)) == NONA_KEY_UNKNOWN);
        }
    }
}

static void test_unknown_algorithms(void)
{
    const nona_bytes info = BYTES("info"), salt = BYTES("a salt");
    uint8_t bytes[32], sealed[4 + 8], opened[4];
    uint32_t handle;

    GIVES_NONE(handle, nona_crypto_derive_key((nona_hash)NONE, salt, SAID(SECRET), info, AEAD,
                                              NONA_KEY_PROTECTS, &handle));
    GIVES_NONE(handle, nona_crypto_derive_key(HASH, salt, SAID(SECRET), info, (nona_aead)NONE,
                                              NONA_KEY_PROTECTS, &handle));
    GIVES_NONE(handle, nona_crypto_extract((nona_hash)NONE, salt, secret, &handle));
    GIVES_NONE(handle,
               nona_crypto_extract_bytes((nona_hash)NONE, salt, SAID(SECRET), &handle));
    GIVES_NONE(handle, nona_crypto_expand((nona_hash)NONE, secret, info, &handle));
    GIVES_NONE(handle, nona_crypto_expand_key((nona_hash)NONE, secret, info, AEAD,
                                              NONA_KEY_PROTECTS, &handle));
    GIVES_NONE(handle, nona_crypto_expand_key(HASH, secret, info, (nona_aead)NONE,
                                              NONA_KEY_PROTECTS, &handle));
    GIVES_NONE(handle, nona_crypto_make_key_pair((nona_kem)NONE, SAID(RANDOM[0]), &handle,
                                                 ALL(bytes)));
    CHECK(!nona_crypto_derive_bytes((nona_hash)NONE, salt, SAID(SECRET), info, ALL(bytes)));
    CHECK(!nona_crypto_expand_bytes((nona_hash)NONE, secret, info, ALL(bytes)));
    CHECK(!nona_crypto_digest((nona_hash)NONE, &info, 1, ALL(bytes)));

    nona_public_key checked = public_key;
    CHECK(nona_crypto_check_public_key((nona_kem)NONE, SAID(encoded), &checked) ==
          NONA_KEY_UNKNOWN);
    CHECK(checked.kem == 0);
    checked = public_key;
    checked.kem = (nona_kem)NONE;
    GIVES_NONE(handle,
               nona_crypto_encapsulate(&checked, SAID(RANDOM[1]), ALL(bytes), &handle));
    handle = 12345;
    CHECK(nona_crypto_decapsulate((nona_kem)NONE, private_key, SAID(ciphertext), &handle) ==
          NONA_KEY_UNKNOWN);
    CHECK(handle == 0);

    nona_key key;
    CHECK(nona_crypto_expand_key(HASH, secret, info, AEAD, NONA_KEY_OPENS, &key));
    const nona_bytes nonce = BYTES("thirteen byte");
    memset(sealed, 1, sizeof sealed);
    memset(opened, 1, sizeof opened);
    CHECK(!nona_crypto_seal((nona_aead)NONE, key, nonce, info, info, ALL(sealed)));
    CHECK(nona_crypto_open((nona_aead)NONE, key, nonce, info, SAID(sealed), ALL(opened)) ==
          NONA_OPEN_FAILED);
    CHECK(memcmp(opened, "\0\0\0\0", 4) == 0);
    nona_crypto_destroy(key);
}

static void test_wrong_sizes(void)
{
    uint8_t bytes[33];
    uint32_t handle;
    for (size_t size = 0; size <= 33; size++) {
        if (size == 32) {
            continue;
        }
        const nona_bytes random = {bytes, size};
        memset(bytes, 1, sizeof bytes);
        GIVES_NONE(handle, nona_crypto_make_key_pair(KEM, random, &handle, ALL(encoded)));
        GIVES_NONE(handle, nona_crypto_make_key_pair(KEM, SAID(RANDOM[0]), &handle,
                                                     (nona_buffer){bytes, size}));
        GIVES_NONE(handle, nona_crypto_encapsulate(&public_key, random, ALL(ciphertext), &handle));
        GIVES_NONE(handle, nona_crypto_encapsulate(&public_key, SAID(RANDOM[1]),
                                                   (nona_buffer){bytes, size}, &handle));
        nona_public_key checked = public_key;
        CHECK(nona_crypto_check_public_key(KEM, random, &checked) == NONA_KEY_BAD);
        CHECK(checked.kem == 0);
        handle = 12345;
        CHECK(nona_crypto_decapsulate(KEM, private_key, random, &handle) == NONA_KEY_BAD);
        CHECK(handle == 0);
        CHECK(!nona_crypto_digest(HASH, &random, 1, (nona_buffer){bytes, size}));
    }
    GIVES_NONE(handle, nona_crypto_extract_bytes(HASH, BYTES("a salt"), BYTES(""), &handle));
}

/* A key does one thing. None of these is a secret from which anything can be made. */
static void test_wrong_use(void)
{
    const nona_bytes info = BYTES("info");
    uint8_t bytes[32];
    uint32_t handle;
    nona_key key;
    CHECK(nona_crypto_expand_key(HASH, secret, info, AEAD, NONA_KEY_PROTECTS, &key));
    const nona_secret wrong[] = {0, 12345, key, private_key};
    for (size_t i = 0; i < sizeof wrong / sizeof wrong[0]; i++) {
        GIVES_NONE(handle, nona_crypto_extract(HASH, info, wrong[i], &handle));
        GIVES_NONE(handle, nona_crypto_expand(HASH, wrong[i], info, &handle));
        GIVES_NONE(handle, nona_crypto_expand_key(HASH, wrong[i], info, AEAD, NONA_KEY_PROTECTS,
                                                  &handle));
        CHECK(!nona_crypto_expand_bytes(HASH, wrong[i], info, ALL(bytes)));
    }
    const nona_private_key wrong_pairs[] = {0, 12345, key, secret};
    for (size_t i = 0; i < sizeof wrong_pairs / sizeof wrong_pairs[0]; i++) {
        handle = 12345;
        CHECK(nona_crypto_decapsulate(KEM, wrong_pairs[i], SAID(ciphertext), &handle) ==
              NONA_KEY_UNKNOWN);
        CHECK(handle == 0);
    }
    nona_crypto_destroy(key);
}

/*
 * Keys take places, and at some point there are no more. Then each of these fails, and as soon
 * as there is a place again, it succeeds. Between the two lies at most one more place that a
 * step needs for itself.
 */
static void test_no_place_left(void)
{
    enum { MANY = 200, STEPS = 12 };
    static nona_secret others[MANY];
    const nona_bytes info = BYTES("info"), salt = BYTES("a salt");
    size_t count = 0;
    while (count < MANY && nona_crypto_expand(HASH, secret, info, &others[count])) {
        count++;
    }
    CHECK(count > 0);
    if (count == MANY) {
        printf("There is place for %d keys, so nothing was tried without any.\n", MANY);
    }
    for (size_t free = 0; free <= 2 && count < MANY; free++) {
        for (int step = 0; step < STEPS; step++) {
            uint8_t bytes[32];
            uint32_t handle = 12345;
            nona_public_key checked = public_key;
            nona_key_verdict verdict = NONA_KEY_UNKNOWN;
            bool done = false, is_given = true;
            switch (step) {
            case 0:
                done = nona_crypto_derive_key(HASH, salt, SAID(SECRET), info, AEAD,
                                              NONA_KEY_PROTECTS, &handle);
                break;
            case 1:
                done = nona_crypto_extract(HASH, salt, secret, &handle);
                CHECK(!done); /* this one is for the other half */
                done = nona_crypto_extract_bytes(HASH, salt, SAID(SECRET), &handle);
                break;
            case 2:
                done = nona_crypto_expand(HASH, secret, info, &handle);
                break;
            case 3:
                done = nona_crypto_expand_key(HASH, secret, info, AEAD, NONA_KEY_OPENS, &handle);
                break;
            case 4:
                done = nona_crypto_make_key_pair(KEM, SAID(RANDOM[0]), &handle, ALL(bytes));
                break;
            case 5:
                done = nona_crypto_encapsulate(&public_key, SAID(RANDOM[1]), ALL(bytes), &handle);
                break;
            case 6:
                verdict = nona_crypto_decapsulate(KEM, private_key, SAID(ciphertext), &handle);
                done = verdict == NONA_KEY_GOOD;
                break;
            case 7:
                verdict = nona_crypto_check_public_key(KEM, SAID(encoded), &checked);
                done = verdict == NONA_KEY_GOOD;
                CHECK((checked.kem != 0) == done);
                is_given = false;
                break;
            case 8:
                verdict = nona_crypto_check_verifying_key(SIGNATURE, SAID(verifying));
                done = verdict == NONA_KEY_GOOD;
                CHECK(done || verdict == NONA_KEY_UNKNOWN);
                is_given = false;
                break;
            case 9: {
                const nona_verify_result result =
                    nona_crypto_verify(SIGNATURE, SAID(verifying), &MESSAGE, 1, SAID(SIGNED));
                done = result == NONA_VERIFIED;
                CHECK(done || result == NONA_VERIFY_FAILED);
                is_given = false;
                break;
            }
            case 10:
                verdict = nona_crypto_public_key_of(SIGNATURE, SAID(SIGNING), ALL(verifying));
                done = verdict == NONA_KEY_GOOD;
                CHECK(done || verdict == NONA_KEY_UNKNOWN);
                is_given = false;
                break;
            default:
                done = nona_crypto_derive_bytes(HASH, salt, SAID(SECRET), info, ALL(bytes));
                is_given = false;
                break;
            }
            CHECK(free == 1 || done == (free > 1));
            if (is_given) {
                CHECK((handle != 0) == done);
                nona_crypto_destroy(handle);
            }
        }
        /* None of them has taken a place for good. */
        nona_secret more[2] = {0, 0};
        for (size_t i = 0; i < free; i++) {
            CHECK(nona_crypto_expand(HASH, secret, info, &more[i]));
        }
        nona_secret one_more;
        GIVES_NONE(one_more, nona_crypto_expand(HASH, secret, info, &one_more));
        nona_crypto_destroy(more[0]);
        nona_crypto_destroy(more[1]);
        nona_crypto_destroy(others[--count]);
    }
    while (count > 0) {
        nona_crypto_destroy(others[--count]);
    }
}

int main(void)
{
    CHECK(nona_crypto_start());
    void (*const tests[])(void) = {test_unknown_algorithms, test_wrong_sizes, test_wrong_use,
                                   test_signatures, test_no_place_left};
    for (size_t i = 0; i < sizeof tests / sizeof tests[0]; i++) {
        prepare();
        tests[i]();
    }
    if (failures > 0) {
        fprintf(stderr, "%d checks failed\n", failures);
        return 1;
    }
    return 0;
}
