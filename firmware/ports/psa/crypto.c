/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The cryptography of nona/crypto.h over the PSA Crypto API. TF-PSA-Crypto
 * offers it, which is the cryptographic half of Mbed TLS 4 and comes with
 * ESP-IDF, and so do the libraries of other chip vendors (ADR-0030).
 */

#include "nona/crypto.h"

#include <mbedtls/platform_util.h>
#include <psa/crypto.h>
#include <string.h>

_Static_assert(sizeof(nona_key) == sizeof(psa_key_id_t), "a key is what PSA calls a key ID");
_Static_assert(PSA_KEY_ID_NULL == 0, "0 is no key, on both sides");

/* What PSA calls an algorithm. */
struct psa_names {
    psa_algorithm_t algorithm;
    psa_key_type_t key_type;
};

static bool names_of(nona_aead aead, struct psa_names *names)
{
    switch (aead) {
    case NONA_AEAD_AES_CCM_16_64_128:
        names->algorithm = PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, 8);
        names->key_type = PSA_KEY_TYPE_AES;
        return true;
    }
    return false;
}

bool nona_crypto_start(void)
{
    return psa_crypto_init() == PSA_SUCCESS;
}

/* Prepares a derivation, up to the point where output can be taken. */
static bool begin(psa_key_derivation_operation_t *operation, nona_hash hash, nona_bytes salt,
                  nona_bytes secret, nona_bytes info)
{
    if (hash != NONA_HASH_SHA_256) {
        return false;
    }
    const psa_algorithm_t hkdf = PSA_ALG_HKDF(PSA_ALG_SHA_256);

    /* A key can only be derived from a secret that is a key itself. */
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, PSA_KEY_TYPE_DERIVE);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attributes, hkdf);
    psa_key_id_t key = PSA_KEY_ID_NULL;
    if (psa_import_key(&attributes, secret.data, secret.size, &key) != PSA_SUCCESS) {
        return false;
    }
    const bool ready =
        psa_key_derivation_setup(operation, hkdf) == PSA_SUCCESS &&
        psa_key_derivation_input_bytes(operation, PSA_KEY_DERIVATION_INPUT_SALT, salt.data,
                                       salt.size) == PSA_SUCCESS &&
        psa_key_derivation_input_key(operation, PSA_KEY_DERIVATION_INPUT_SECRET, key) ==
            PSA_SUCCESS &&
        psa_key_derivation_input_bytes(operation, PSA_KEY_DERIVATION_INPUT_INFO, info.data,
                                       info.size) == PSA_SUCCESS;
    psa_destroy_key(key);
    return ready;
}

bool nona_crypto_derive_key(nona_hash hash, nona_bytes salt, nona_bytes secret, nona_bytes info,
                            nona_aead aead, nona_key_use use, nona_key *key)
{
    const nona_aead_facts *facts = nona_aead_facts_of(aead);
    struct psa_names names;
    *key = PSA_KEY_ID_NULL;
    if (facts == NULL || !names_of(aead, &names)) {
        return false;
    }
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, names.key_type);
    psa_set_key_bits(&attributes, 8 * facts->key_size);
    psa_set_key_algorithm(&attributes, names.algorithm);
    psa_set_key_usage_flags(&attributes, use == NONA_KEY_PROTECTS ? PSA_KEY_USAGE_ENCRYPT
                                                                  : PSA_KEY_USAGE_DECRYPT);
    psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;
    const bool done =
        begin(&operation, hash, salt, secret, info) &&
        psa_key_derivation_output_key(&attributes, &operation, key) == PSA_SUCCESS;
    psa_key_derivation_abort(&operation);
    return done;
}

bool nona_crypto_derive_bytes(nona_hash hash, nona_bytes salt, nona_bytes secret, nona_bytes info,
                              nona_buffer output)
{
    psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;
    const bool done =
        begin(&operation, hash, salt, secret, info) &&
        psa_key_derivation_output_bytes(&operation, output.data, output.size) == PSA_SUCCESS;
    psa_key_derivation_abort(&operation);
    return done;
}

bool nona_crypto_seal(nona_aead aead, nona_key key, nona_bytes nonce, nona_bytes associated,
                      nona_bytes plaintext, nona_buffer sealed)
{
    struct psa_names names;
    size_t size = 0;
    return names_of(aead, &names) &&
           psa_aead_encrypt(key, names.algorithm, nonce.data, nonce.size, associated.data,
                            associated.size, plaintext.data, plaintext.size, sealed.data,
                            sealed.size, &size) == PSA_SUCCESS &&
           size == sealed.size;
}

nona_open_result nona_crypto_open(nona_aead aead, nona_key key, nona_bytes nonce,
                                  nona_bytes associated, nona_bytes sealed, nona_buffer plaintext)
{
    const nona_aead_facts *facts = nona_aead_facts_of(aead);
    struct psa_names names;
    size_t size = 0;
    psa_status_t status = PSA_ERROR_NOT_SUPPORTED;
    if (facts != NULL && sealed.size < facts->tag_size) {
        /* PSA calls it a mistake of the caller if there is not even a tag. */
        status = PSA_ERROR_INVALID_SIGNATURE;
    } else if (names_of(aead, &names)) {
        status = psa_aead_decrypt(key, names.algorithm, nonce.data, nonce.size, associated.data,
                                  associated.size, sealed.data, sealed.size, plaintext.data,
                                  plaintext.size, &size);
    }
    if (status == PSA_SUCCESS && size == plaintext.size) {
        return NONA_OPENED;
    }
    /* The library does this too, but not every version promises it. */
    nona_crypto_wipe(plaintext.data, plaintext.size);
    return status == PSA_ERROR_INVALID_SIGNATURE ? NONA_NOT_AUTHENTIC : NONA_OPEN_FAILED;
}

void nona_crypto_destroy(nona_key key)
{
    psa_destroy_key(key);
}

void nona_crypto_wipe(void *memory, size_t size)
{
    if (size > 0) {
        mbedtls_platform_zeroize(memory, size);
    }
}
