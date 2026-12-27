/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * What the borrowed cryptography costs: P-256, signatures, ML-KEM-768, the cipher and the hash.
 *
 * What Nona uses is called through nona/crypto.h, so what the port adds is in the numbers. Only
 * two things are asked of the library itself: the shared secret alone, which the interface gives
 * together with the check of a key, and to sign, which a node does not do yet.
 */

#include "steps.h"

#include <psa/crypto.h>
#include <stdio.h>

#include "bytes.h"
#include "expected_test_vectors.h" /* of mlkem-native */
#include "kem.h"
#include "nona/crypto.h"
#include "published.h"

static const nona_kem P_256 = NONA_KEM_P_256;
static const nona_hash SHA_256 = NONA_HASH_SHA_256;
static const nona_aead AES_CCM = NONA_AEAD_AES_CCM_16_64_128;
static const nona_signature ES256 = NONA_SIGNATURE_ESP256;

/* P-256 */

static struct published private_i, public_i, private_r, public_r, no_point, shared_bytes;
static uint8_t encoded[32];
static nona_private_key pair;
static nona_public_key other;
static nona_secret shared;

static bool make_a_pair(size_t size)
{
    (void)size;
    return nona_crypto_make_key_pair(P_256, all_of(&private_i), &pair, BUFFER(encoded));
}

static bool pair_is_right(size_t size)
{
    (void)size;
    return is(BYTES_OF(encoded), &public_i);
}

static bool check_a_key(size_t size)
{
    (void)size;
    return nona_crypto_check_public_key(P_256, all_of(&public_r), &other) == NONA_KEY_GOOD;
}

static bool refuse_a_key(size_t size)
{
    (void)size;
    nona_public_key none;
    return nona_crypto_check_public_key(P_256, all_of(&no_point), &none) == NONA_KEY_BAD;
}

/* As the port does it after its check. */
static bool agree(size_t size)
{
    (void)size;
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, PSA_KEY_TYPE_DERIVE);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attributes, PSA_ALG_HKDF_EXTRACT(PSA_ALG_SHA_256));
    return psa_key_agreement(pair, other.point, sizeof other.point, PSA_ALG_ECDH, &attributes,
                             &shared) == PSA_SUCCESS;
}

static bool check_and_agree(size_t size)
{
    (void)size;
    return nona_crypto_decapsulate(P_256, pair, all_of(&public_r), &shared) == NONA_KEY_GOOD;
}

/* The secret does not come out itself, so this compares what is derived from it. */
static bool secret_is_right(size_t size)
{
    (void)size;
    static const nona_bytes nothing = {NULL, 0};
    uint8_t derived[32];
    nona_secret secret;
    const bool is_right =
        nona_crypto_extract(SHA_256, nothing, shared, &secret) &&
        nona_crypto_expand_bytes(SHA_256, secret, nothing, BUFFER(derived)) &&
        is(BYTES_OF(derived), &shared_bytes);
    nona_crypto_destroy(secret);
    nona_crypto_destroy(shared);
    return is_right;
}

static bool forget_the_pair(size_t size)
{
    (void)size;
    nona_crypto_destroy(pair);
    return true;
}

static const struct step CURVE[] = {
    {"make a key pair", make_a_pair, 0},
    {ASIDE, pair_is_right, 0},
    {"check a key of somebody else", check_a_key, 0},
    {"refuse one that is none", refuse_a_key, 0},
    {"compute the shared secret", agree, 0},
    {ASIDE, secret_is_right, 0},
    {"check a key, then the secret", check_and_agree, 0},
    {ASIDE, secret_is_right, 0},
    {ASIDE, forget_the_pair, 0},
};

/* Signatures */

static struct published signing, verifying, signature;
static const uint8_t SAMPLE[] = {'s', 'a', 'm', 'p', 'l', 'e'};
static uint8_t made[64];
static psa_key_id_t signing_key;

static bool take_the_signing_key(size_t size)
{
    (void)size;
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attributes, 256);
    psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_MESSAGE);
    return psa_import_key(&attributes, signing.data, signing.size, &signing_key) == PSA_SUCCESS;
}

static bool sign(size_t size)
{
    (void)size;
    size_t written = 0;
    return psa_sign_message(signing_key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), SAMPLE, sizeof SAMPLE,
                            made, sizeof made, &written) == PSA_SUCCESS &&
           written == sizeof made;
}

static bool verify(nona_bytes with)
{
    const nona_bytes message = BYTES_OF(SAMPLE);
    return nona_crypto_verify(ES256, all_of(&verifying), &message, 1, with) == NONA_VERIFIED;
}

static bool check_a_signature(size_t size)
{
    (void)size;
    return verify(all_of(&signature));
}

static bool own_signature_is_right(size_t size)
{
    (void)size;
    psa_destroy_key(signing_key);
    return verify(BYTES_OF(made));
}

static const struct step SIGNATURES[] = {
    {ASIDE, take_the_signing_key, 0},
    {"sign", sign, 0},
    {ASIDE, own_signature_is_right, 0},
    {"check a signature", check_a_signature, 0},
};

/* ML-KEM-768 */

static const struct ml_kem *kem;
static uint8_t kem_public[ML_KEM_PUBLIC_SIZE], kem_private[ML_KEM_PRIVATE_SIZE];
static uint8_t kem_ciphertext[ML_KEM_CIPHERTEXT_SIZE], kem_secret[ML_KEM_SECRET_SIZE];
static uint8_t kem_random[64];

static bool kem_make(size_t size)
{
    (void)size;
    return kem->make(kem_public, kem_private, kem_random) == 0;
}

static bool kem_pair_is_right(size_t size)
{
    (void)size;
    return memcmp(kem_public, test_vector_pk, sizeof kem_public) == 0 &&
           memcmp(kem_private, test_vector_sk, sizeof kem_private) == 0;
}

static bool kem_answer(size_t size)
{
    (void)size;
    return kem->answer(kem_ciphertext, kem_secret, kem_public, test_vector_m) == 0;
}

static bool kem_answer_is_right(size_t size)
{
    (void)size;
    const bool is_right = memcmp(kem_ciphertext, test_vector_ct, sizeof kem_ciphertext) == 0 &&
                          memcmp(kem_secret, test_vector_ss, sizeof kem_secret) == 0;
    memset(kem_secret, 0, sizeof kem_secret);
    return is_right;
}

static bool kem_take(size_t size)
{
    (void)size;
    return kem->take(kem_secret, kem_ciphertext, kem_private) == 0;
}

static const struct step KEM[] = {
    {"make a key pair", kem_make, 0},
    {ASIDE, kem_pair_is_right, 0},
    {"answer a public key", kem_answer, 0},
    {ASIDE, kem_answer_is_right, 0},
    {"take the answer", kem_take, 0},
    {ASIDE, kem_answer_is_right, 0},
};

/* The cipher, the hash and the derivation of keys */

enum { LONGEST = 1024 + ML_KEM_PUBLIC_SIZE };
static uint8_t plaintext[LONGEST], sealed[LONGEST + 8], opened[LONGEST];
static const uint8_t NONCE[13], ASSOCIATED[24]; /* about as long as in OSCORE */
static nona_key protecting, opening;
static uint8_t digest[32], bytes[32];

static bool derive_a_key(size_t size)
{
    (void)size;
    return nona_crypto_derive_key(SHA_256, all_of(&private_i), all_of(&private_r),
                                  BYTES_OF(ASSOCIATED), AES_CCM, NONA_KEY_PROTECTS, &protecting);
}

static bool derive_the_other(size_t size)
{
    (void)size;
    return nona_crypto_derive_key(SHA_256, all_of(&private_i), all_of(&private_r),
                                  BYTES_OF(ASSOCIATED), AES_CCM, NONA_KEY_OPENS, &opening);
}

static bool seal(size_t size)
{
    return nona_crypto_seal(AES_CCM, protecting, BYTES_OF(NONCE), BYTES_OF(ASSOCIATED),
                            (nona_bytes){plaintext, size}, (nona_buffer){sealed, size + 8});
}

static bool open(size_t size)
{
    return nona_crypto_open(AES_CCM, opening, BYTES_OF(NONCE), BYTES_OF(ASSOCIATED),
                            (nona_bytes){sealed, size + 8},
                            (nona_buffer){opened, size}) == NONA_OPENED;
}

static bool hash(size_t size)
{
    const nona_bytes part = {plaintext, size};
    return nona_crypto_digest(SHA_256, &part, 1, BUFFER(digest));
}

/* One extraction and one expansion, of which a handshake has several. */
static bool derive_bytes(size_t size)
{
    (void)size;
    return nona_crypto_derive_bytes(SHA_256, all_of(&private_i), all_of(&private_r),
                                    BYTES_OF(ASSOCIATED), BUFFER(bytes));
}

static bool forget_the_keys(size_t size)
{
    (void)size;
    nona_crypto_destroy(protecting);
    nona_crypto_destroy(opening);
    return memcmp(plaintext, opened, 1024) == 0;
}

static const struct step SYMMETRIC[] = {
    {"derive a key", derive_a_key, 0},
    {ASIDE, derive_the_other, 0},
    {"derive 32 bytes", derive_bytes, 0},
    /* Once without measuring, or the first of its kind would pay for the code from the flash. */
    {ASIDE, seal, 16},
    {ASIDE, open, 16},
    {"protect 16 bytes", seal, 16},
    {"open 16 bytes", open, 16},
    {"protect 64 bytes", seal, 64},
    {"open 64 bytes", open, 64},
    {"protect 256 bytes", seal, 256},
    {"open 256 bytes", open, 256},
    {"protect 1,024 bytes", seal, 1024},
    {"open 1,024 bytes", open, 1024},
    {ASIDE, hash, 64},
    {"hash 64 bytes", hash, 64},
    {"hash 256 bytes", hash, 256},
    {ASIDE, hash, 1024}, /* here the hardware reads the memory itself, which is other code */
    {"hash 1,024 bytes", hash, 1024},
    /* How much more there is to hash in both messages of a handshake with ML-KEM-768. */
    {"hash 1,184 bytes", hash, ML_KEM_PUBLIC_SIZE},
    {"hash 1,088 bytes", hash, ML_KEM_CIPHERTEXT_SIZE},
    {ASIDE, forget_the_keys, 0},
};

void measure_borrowed(void)
{
    private_i = published(PRIVATE_I);
    public_i = published(PUBLIC_I);
    private_r = published(PRIVATE_R);
    public_r = published(PUBLIC_R);
    no_point = published(NO_POINT);
    shared_bytes = published(SHARED);
    signing = published(SIGNING_KEY);
    verifying = published(VERIFYING_KEY);
    signature = published(SIGNATURE);
    for (size_t i = 0; i < sizeof plaintext; i++) {
        plaintext[i] = (uint8_t)(7 * i);
    }
    memcpy(kem_random, test_vector_d, 32);
    memcpy(kem_random + 32, test_vector_z, 32);

    measure("P-256", CURVE, COUNT(CURVE), 25);
    measure("ES256", SIGNATURES, COUNT(SIGNATURES), 25);
    kem = &ml_kem_on_stack;
    measure("ML-KEM-768, large arrays on the stack", KEM, COUNT(KEM), 100);
    kem = &ml_kem_on_heap;
    measure("ML-KEM-768, large arrays from the heap", KEM, COUNT(KEM), 100);
    printf("\n== What ML-KEM-768 needs besides, in bytes ==\n");
    printf("%-40s%8zu\n", "the private key", sizeof kem_private);
    printf("%-40s%8zu\n", "the public key, in message 1", sizeof kem_public);
    printf("%-40s%8zu\n", "the ciphertext, in message 2", sizeof kem_ciphertext);
    measure("AES-CCM-16-64-128 and SHA-256", SYMMETRIC, COUNT(SYMMETRIC), 200);
}
