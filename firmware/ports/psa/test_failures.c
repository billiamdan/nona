/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * What the port says when the library below it cannot do its work, for the functions with
 * signatures. CMake compiles the port once more for that, and lets it call the functions here in
 * the place of those of the library.
 *
 * Each call fails in turn. Then the result has to be that something has failed, and not that a
 * signature is wrong or that a key is none, and no key stays behind. And a public key of another
 * form is refused before the library is asked at all, because not every library looks at that.
 */

#include <psa/crypto.h>
#include <stdio.h>
#include <string.h>

#include "nona/crypto.h"

static int failures;
static int failing;        /* the call that fails; 0 if none does */
static psa_status_t error; /* and how */
static int calls;          /* the calls so far */
static int keys;           /* the keys that there are now */

#define CHECK(condition)                                                                           \
    do {                                                                                           \
        if (!(condition)) {                                                                        \
            fprintf(stderr, "%s:%d: %s, when call %d fails with %d\n", __FILE__, __LINE__,         \
                    #condition, failing, (int)error);                                              \
            failures++;                                                                            \
        }                                                                                          \
    } while (0)

/* Gives the result of a call, or the error in its place. */
#define UNLESS_IT_FAILS(call) (++calls == failing ? error : (call))

psa_status_t planted_import_key(const psa_key_attributes_t *attributes, const uint8_t *data,
                                size_t size, psa_key_id_t *key);
psa_status_t planted_export_public_key(psa_key_id_t key, uint8_t *data, size_t size,
                                       size_t *length);
psa_status_t planted_destroy_key(psa_key_id_t key);
psa_status_t planted_hash_setup(psa_hash_operation_t *operation, psa_algorithm_t algorithm);
psa_status_t planted_hash_update(psa_hash_operation_t *operation, const uint8_t *input,
                                 size_t length);
psa_status_t planted_hash_finish(psa_hash_operation_t *operation, uint8_t *hash, size_t size,
                                 size_t *length);
psa_status_t planted_verify_hash(psa_key_id_t key, psa_algorithm_t algorithm, const uint8_t *hash,
                                 size_t hash_length, const uint8_t *signature,
                                 size_t signature_length);

psa_status_t planted_import_key(const psa_key_attributes_t *attributes, const uint8_t *data,
                                size_t size, psa_key_id_t *key)
{
    const psa_status_t status = UNLESS_IT_FAILS(psa_import_key(attributes, data, size, key));
    keys += status == PSA_SUCCESS;
    return status;
}

psa_status_t planted_export_public_key(psa_key_id_t key, uint8_t *data, size_t size, size_t *length)
{
    return UNLESS_IT_FAILS(psa_export_public_key(key, data, size, length));
}

psa_status_t planted_destroy_key(psa_key_id_t key)
{
    keys -= key != PSA_KEY_ID_NULL;
    return psa_destroy_key(key);
}

psa_status_t planted_hash_setup(psa_hash_operation_t *operation, psa_algorithm_t algorithm)
{
    return UNLESS_IT_FAILS(psa_hash_setup(operation, algorithm));
}

psa_status_t planted_hash_update(psa_hash_operation_t *operation, const uint8_t *input,
                                 size_t length)
{
    return UNLESS_IT_FAILS(psa_hash_update(operation, input, length));
}

psa_status_t planted_hash_finish(psa_hash_operation_t *operation, uint8_t *hash, size_t size,
                                 size_t *length)
{
    return UNLESS_IT_FAILS(psa_hash_finish(operation, hash, size, length));
}

psa_status_t planted_verify_hash(psa_key_id_t key, psa_algorithm_t algorithm, const uint8_t *hash,
                                 size_t hash_length, const uint8_t *signature,
                                 size_t signature_length)
{
    return UNLESS_IT_FAILS(
        psa_verify_hash(key, algorithm, hash, hash_length, signature, signature_length));
}

/* RFC 6979, Appendix A.2.5: a private key, and its signature of a message in two parts. */
static const nona_signature ALGORITHM = NONA_SIGNATURE_ESP256;
static uint8_t private_key[32] = {
    0xc9, 0xaf, 0xa9, 0xd8, 0x45, 0xba, 0x75, 0x16, 0x6b, 0x5c, 0x21, 0x57, 0x67, 0xb1, 0xd6, 0x93,
    0x4e, 0x50, 0xc3, 0xdb, 0x36, 0xe8, 0x9b, 0x12, 0x7b, 0x8a, 0x62, 0x2b, 0x12, 0x0f, 0x67, 0x21};
static const nona_bytes MESSAGE[] = {{(const uint8_t *)"sam", 3}, {(const uint8_t *)"ple", 3}};
static uint8_t signature[64] = {
    0xef, 0xd4, 0x8b, 0x2a, 0xac, 0xb6, 0xa8, 0xfd, 0x11, 0x40, 0xdd, 0x9c, 0xd4, 0x5e, 0x81, 0xd6,
    0x9d, 0x2c, 0x87, 0x7b, 0x56, 0xaa, 0xf9, 0x91, 0xc3, 0x4d, 0x0e, 0xa8, 0x4e, 0xaf, 0x37, 0x16,
    0xf7, 0xcb, 0x1c, 0x94, 0x2d, 0x65, 0x7c, 0x41, 0xd4, 0x36, 0xc7, 0xa1, 0xb6, 0xe2, 0x9f, 0x65,
    0xf3, 0xe9, 0x00, 0xdb, 0xb9, 0xaf, 0xf4, 0x06, 0x4d, 0xc4, 0xab, 0x2f, 0x84, 0x3a, 0xcd, 0xa8};
static uint8_t point[65];

/* The three functions. Each gives the number of its result. */

static int public_key_of(void)
{
    return (int)nona_crypto_public_key_of(ALGORITHM, (nona_bytes){private_key, sizeof private_key},
                                          (nona_buffer){point, sizeof point});
}

static int check_key(void)
{
    return (int)nona_crypto_check_verifying_key(ALGORITHM, (nona_bytes){point, sizeof point});
}

static int verify(void)
{
    return (int)nona_crypto_verify(ALGORITHM, (nona_bytes){point, sizeof point}, MESSAGE, 2,
                                   (nona_bytes){signature, sizeof signature});
}

static void fail_everywhere(int (*work)(void), int right, int failed, int all)
{
    /* Everything that the library may say, except that an argument or a signature is wrong. */
    static const psa_status_t errors[] = {
        PSA_ERROR_GENERIC_ERROR,        PSA_ERROR_NOT_PERMITTED,
        PSA_ERROR_NOT_SUPPORTED,        PSA_ERROR_BAD_STATE,
        PSA_ERROR_BUFFER_TOO_SMALL,     PSA_ERROR_ALREADY_EXISTS,
        PSA_ERROR_DOES_NOT_EXIST,       PSA_ERROR_INVALID_HANDLE,
        PSA_ERROR_INSUFFICIENT_MEMORY,  PSA_ERROR_INSUFFICIENT_STORAGE,
        PSA_ERROR_INSUFFICIENT_ENTROPY, PSA_ERROR_COMMUNICATION_FAILURE,
        PSA_ERROR_STORAGE_FAILURE,      PSA_ERROR_HARDWARE_FAILURE,
        PSA_ERROR_CORRUPTION_DETECTED,  PSA_ERROR_SERVICE_FAILURE,
        PSA_ERROR_DATA_CORRUPT,         PSA_ERROR_DATA_INVALID,
    };
    calls = failing = 0;
    CHECK(work() == right && calls == all && keys == 0);
    for (size_t i = 0; i < sizeof errors / sizeof *errors; i++) {
        error = errors[i];
        for (failing = 1; failing <= all; failing++) {
            calls = 0;
            CHECK(work() == failed);
            CHECK(calls == failing && keys == 0);
        }
    }
    failing = 0;
    CHECK(work() == right && keys == 0);
}

int main(void)
{
    if (psa_crypto_init() != PSA_SUCCESS) {
        fputs("the library does not start\n", stderr);
        return 1;
    }
    /* The number behind each result says how often the port calls the library. */
    fail_everywhere(public_key_of, NONA_KEY_GOOD, NONA_KEY_UNKNOWN, 2);
    fail_everywhere(check_key, NONA_KEY_GOOD, NONA_KEY_UNKNOWN, 1);
    fail_everywhere(verify, NONA_VERIFIED, NONA_VERIFY_FAILED, 6);
    /* With a wrong signature the library goes the same way. */
    signature[63] ^= 1;
    fail_everywhere(verify, NONA_NOT_VERIFIED, NONA_VERIFY_FAILED, 6);
    /* And a key that is none is one that the library has looked at. */
    point[64] ^= 1;
    fail_everywhere(check_key, NONA_KEY_BAD, NONA_KEY_UNKNOWN, 1);
    memset(private_key, 0, sizeof private_key);
    fail_everywhere(public_key_of, NONA_KEY_BAD, NONA_KEY_UNKNOWN, 1);
    /* Another form: a short point, no point, and other sizes. */
    static const uint8_t beginnings[] = {0, 2, 3, 5, 6, 7};
    for (size_t i = 0; i < sizeof beginnings; i++) {
        point[0] = beginnings[i];
        calls = 0;
        CHECK(check_key() == NONA_KEY_BAD && calls == 0);
    }
    point[0] = 4;
    for (size_t size = 0; size < sizeof point; size++) {
        calls = 0;
        CHECK(nona_crypto_check_verifying_key(ALGORITHM, (nona_bytes){point, size}) ==
              NONA_KEY_BAD);
        CHECK(calls == 0);
    }
    return failures == 0 ? 0 : 1;
}
