/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The cryptography of nona/crypto.h over the PSA Crypto API. TF-PSA-Crypto
 * offers it, which is the cryptographic half of Mbed TLS 4 and comes with
 * ESP-IDF, and so do the libraries of other chip vendors (ADR-0030).
 *
 * One thing PSA does not have: it takes whole points of a curve only, and EDHOC sends the
 * x-coordinate. The parser of public keys in Mbed TLS finds the point to it (ADR-0035).
 */

#include "nona/crypto.h"

#include <mbedtls/pk.h>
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

/* The attributes of a key that does one thing with this algorithm. */
static bool attributes_of_key(nona_aead aead, nona_key_use use, psa_key_attributes_t *attributes)
{
    const nona_aead_facts *facts = nona_aead_facts_of(aead);
    struct psa_names names;
    *attributes = (psa_key_attributes_t)PSA_KEY_ATTRIBUTES_INIT;
    if (facts == NULL || !names_of(aead, &names)) {
        return false;
    }
    psa_set_key_type(attributes, names.key_type);
    psa_set_key_bits(attributes, 8 * facts->key_size);
    psa_set_key_algorithm(attributes, names.algorithm);
    psa_set_key_usage_flags(attributes, use == NONA_KEY_PROTECTS ? PSA_KEY_USAGE_ENCRYPT
                                                                 : PSA_KEY_USAGE_DECRYPT);
    return true;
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
    psa_key_attributes_t attributes;
    *key = PSA_KEY_ID_NULL;
    if (!attributes_of_key(aead, use, &attributes)) {
        return false;
    }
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

bool nona_crypto_digest(nona_hash hash, const nona_bytes *parts, size_t count, nona_buffer digest)
{
    psa_hash_operation_t operation = PSA_HASH_OPERATION_INIT;
    bool done = hash == NONA_HASH_SHA_256 &&
                psa_hash_setup(&operation, PSA_ALG_SHA_256) == PSA_SUCCESS;
    for (size_t i = 0; done && i < count; i++) {
        done = psa_hash_update(&operation, parts[i].data, parts[i].size) == PSA_SUCCESS;
    }
    size_t size = 0;
    done = done && psa_hash_finish(&operation, digest.data, digest.size, &size) == PSA_SUCCESS &&
           size == digest.size;
    psa_hash_abort(&operation);
    return done;
}

/* The two halves of HKDF. A secret is a key of PSA that only the next half can use. */

static psa_key_attributes_t attributes_of_secret(psa_algorithm_t purpose)
{
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, PSA_KEY_TYPE_DERIVE);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attributes, purpose);
    return attributes;
}

/* Something from which others can be derived, taken out of this operation. */
static bool take_secret(psa_key_derivation_operation_t *operation, nona_hash hash,
                        nona_secret *secret)
{
    psa_key_attributes_t attributes = attributes_of_secret(PSA_ALG_HKDF_EXPAND(PSA_ALG_SHA_256));
    psa_set_key_bits(&attributes, 8 * nona_hash_size(hash));
    return psa_key_derivation_output_key(&attributes, operation, secret) == PSA_SUCCESS;
}

bool nona_crypto_extract(nona_hash hash, nona_bytes salt, nona_secret shared, nona_secret *secret)
{
    *secret = PSA_KEY_ID_NULL;
    if (hash != NONA_HASH_SHA_256) {
        return false;
    }
    psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;
    const bool done =
        psa_key_derivation_setup(&operation, PSA_ALG_HKDF_EXTRACT(PSA_ALG_SHA_256)) ==
            PSA_SUCCESS &&
        psa_key_derivation_input_bytes(&operation, PSA_KEY_DERIVATION_INPUT_SALT, salt.data,
                                       salt.size) == PSA_SUCCESS &&
        psa_key_derivation_input_key(&operation, PSA_KEY_DERIVATION_INPUT_SECRET, shared) ==
            PSA_SUCCESS &&
        take_secret(&operation, hash, secret);
    psa_key_derivation_abort(&operation);
    return done;
}

bool nona_crypto_extract_bytes(nona_hash hash, nona_bytes salt, nona_bytes shared,
                               nona_secret *secret)
{
    *secret = PSA_KEY_ID_NULL;
    const psa_key_attributes_t attributes =
        attributes_of_secret(PSA_ALG_HKDF_EXTRACT(PSA_ALG_SHA_256));
    psa_key_id_t key = PSA_KEY_ID_NULL;
    const bool done = psa_import_key(&attributes, shared.data, shared.size, &key) == PSA_SUCCESS &&
                      nona_crypto_extract(hash, salt, key, secret);
    psa_destroy_key(key);
    return done;
}

/* Prepares the second half, up to the point where output can be taken. */
static bool begin_expanding(psa_key_derivation_operation_t *operation, nona_hash hash,
                            nona_secret secret, nona_bytes info)
{
    return hash == NONA_HASH_SHA_256 &&
           psa_key_derivation_setup(operation, PSA_ALG_HKDF_EXPAND(PSA_ALG_SHA_256)) ==
               PSA_SUCCESS &&
           psa_key_derivation_input_key(operation, PSA_KEY_DERIVATION_INPUT_SECRET, secret) ==
               PSA_SUCCESS &&
           psa_key_derivation_input_bytes(operation, PSA_KEY_DERIVATION_INPUT_INFO, info.data,
                                          info.size) == PSA_SUCCESS;
}

bool nona_crypto_expand(nona_hash hash, nona_secret secret, nona_bytes info, nona_secret *next)
{
    *next = PSA_KEY_ID_NULL;
    psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;
    const bool done = begin_expanding(&operation, hash, secret, info) &&
                      take_secret(&operation, hash, next);
    psa_key_derivation_abort(&operation);
    return done;
}

bool nona_crypto_expand_key(nona_hash hash, nona_secret secret, nona_bytes info, nona_aead aead,
                            nona_key_use use, nona_key *key)
{
    psa_key_attributes_t attributes;
    *key = PSA_KEY_ID_NULL;
    if (!attributes_of_key(aead, use, &attributes)) {
        return false;
    }
    psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;
    const bool done =
        begin_expanding(&operation, hash, secret, info) &&
        psa_key_derivation_output_key(&attributes, &operation, key) == PSA_SUCCESS;
    psa_key_derivation_abort(&operation);
    return done;
}

bool nona_crypto_expand_bytes(nona_hash hash, nona_secret secret, nona_bytes info,
                              nona_buffer output)
{
    psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;
    const bool done =
        begin_expanding(&operation, hash, secret, info) &&
        psa_key_derivation_output_bytes(&operation, output.data, output.size) == PSA_SUCCESS;
    psa_key_derivation_abort(&operation);
    return done;
}

/* The key exchange on P-256 */

enum { X_SIZE = 32, POINT_SIZE = 1 + 2 * X_SIZE };
_Static_assert(POINT_SIZE == NONA_KEM_MAX_POINT_SIZE, "there is room for a whole point");

bool nona_crypto_make_key_pair(nona_kem kem, nona_bytes random, nona_private_key *private_key,
                               nona_buffer public_key)
{
    *private_key = PSA_KEY_ID_NULL;
    if (kem != NONA_KEM_P_256 || random.size != X_SIZE || public_key.size != X_SIZE) {
        return false;
    }
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attributes, 8 * X_SIZE);
    psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
    uint8_t point[POINT_SIZE];
    size_t size = 0;
    if (psa_import_key(&attributes, random.data, random.size, private_key) == PSA_SUCCESS &&
        psa_export_public_key(*private_key, point, sizeof point, &size) == PSA_SUCCESS &&
        size == sizeof point) {
        memcpy(public_key.data, point + 1, X_SIZE);
        return true;
    }
    psa_destroy_key(*private_key);
    *private_key = PSA_KEY_ID_NULL;
    return false;
}

/*
 * Finds the point that has this x-coordinate. There are two if there is one, and it makes no
 * difference which one is taken. What the parser reads is the form of X.509: the names of the
 * algorithm and the curve, and then the point, which begins with 2 if only x follows. It
 * refuses a number that is not below the prime of the curve or that belongs to no point.
 *
 * If the library has no place for another key at that moment, it says the same as for a bad one.
 * Then a good one is refused, and whoever has sent it has to try again.
 */
nona_key_verdict nona_crypto_check_public_key(nona_kem kem, nona_bytes encoded,
                                              nona_public_key *checked)
{
    static const uint8_t before_x[] = {0x30, 0x39, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48,
                                       0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
                                       0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x22, 0x00, 0x02};
    *checked = (nona_public_key){0};
    if (kem != NONA_KEM_P_256) {
        return NONA_KEY_UNKNOWN;
    }
    if (encoded.size != X_SIZE) {
        return NONA_KEY_BAD;
    }
    uint8_t wrapped[sizeof before_x + X_SIZE];
    memcpy(wrapped, before_x, sizeof before_x);
    memcpy(wrapped + sizeof before_x, encoded.data, X_SIZE);

    mbedtls_pk_context parsed;
    mbedtls_pk_init(&parsed);
    const int error = mbedtls_pk_parse_public_key(&parsed, wrapped, sizeof wrapped);
    nona_key_verdict verdict =
        error == MBEDTLS_ERR_PK_ALLOC_FAILED || error == PSA_ERROR_INSUFFICIENT_MEMORY
            ? NONA_KEY_UNKNOWN
            : NONA_KEY_BAD;
    if (error == 0) {
        psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
        psa_key_id_t key = PSA_KEY_ID_NULL;
        size_t size = 0;
        const bool done =
            mbedtls_pk_get_psa_attributes(&parsed, PSA_KEY_USAGE_VERIFY_HASH, &attributes) == 0 &&
            mbedtls_pk_import_into_psa(&parsed, &attributes, &key) == 0 &&
            psa_export_public_key(key, checked->point, sizeof checked->point, &size) ==
                PSA_SUCCESS &&
            size == POINT_SIZE;
        psa_destroy_key(key);
        if (done) {
            checked->kem = kem;
        } else {
            *checked = (nona_public_key){0};
        }
        verdict = done ? NONA_KEY_GOOD : NONA_KEY_UNKNOWN;
    }
    mbedtls_pk_free(&parsed);
    return verdict;
}

static bool agree(const nona_public_key *public_key, nona_private_key private_key,
                  nona_secret *shared)
{
    const psa_key_attributes_t attributes =
        attributes_of_secret(PSA_ALG_HKDF_EXTRACT(PSA_ALG_SHA_256));
    return public_key->kem == NONA_KEM_P_256 &&
           psa_key_agreement(private_key, public_key->point, sizeof public_key->point,
                             PSA_ALG_ECDH, &attributes, shared) == PSA_SUCCESS;
}

bool nona_crypto_encapsulate(const nona_public_key *public_key, nona_bytes random,
                             nona_buffer ciphertext, nona_secret *shared)
{
    *shared = PSA_KEY_ID_NULL;
    nona_private_key own;
    const bool done = nona_crypto_make_key_pair(public_key->kem, random, &own, ciphertext) &&
                      agree(public_key, own, shared);
    psa_destroy_key(own);
    return done;
}

nona_key_verdict nona_crypto_decapsulate(nona_kem kem, nona_private_key private_key,
                                         nona_bytes ciphertext, nona_secret *shared)
{
    *shared = PSA_KEY_ID_NULL;
    nona_public_key other;
    const nona_key_verdict verdict = nona_crypto_check_public_key(kem, ciphertext, &other);
    if (verdict != NONA_KEY_GOOD) {
        return verdict;
    }
    return agree(&other, private_key, shared) ? NONA_KEY_GOOD : NONA_KEY_UNKNOWN;
}

/* Signatures */

enum { DIGEST_SIZE = 32, UNCOMPRESSED = 4 };

static psa_key_attributes_t attributes_for_signatures(psa_key_type_t type, psa_key_usage_t use)
{
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, type);
    psa_set_key_bits(&attributes, 8 * X_SIZE);
    psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    psa_set_key_usage_flags(&attributes, use);
    return attributes;
}

/* The library checks a key when it takes it in. */
static nona_key_verdict verdict_of(psa_status_t import)
{
    switch (import) {
    case PSA_SUCCESS: return NONA_KEY_GOOD;
    case PSA_ERROR_INVALID_ARGUMENT: return NONA_KEY_BAD;
    default: return NONA_KEY_UNKNOWN;
    }
}

nona_key_verdict nona_crypto_public_key_of(nona_signature algorithm, nona_bytes random,
                                           nona_buffer public_key)
{
    if (algorithm != NONA_SIGNATURE_ESP256 || random.size != X_SIZE ||
        public_key.size != POINT_SIZE) {
        return NONA_KEY_UNKNOWN;
    }
    /* Nothing is ever signed with it here, so there is nothing that it may do. */
    const psa_key_attributes_t attributes =
        attributes_for_signatures(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), 0);
    psa_key_id_t key = PSA_KEY_ID_NULL;
    size_t size = 0;
    nona_key_verdict verdict =
        verdict_of(psa_import_key(&attributes, random.data, random.size, &key));
    if (verdict == NONA_KEY_GOOD &&
        (psa_export_public_key(key, public_key.data, public_key.size, &size) != PSA_SUCCESS ||
         size != POINT_SIZE)) {
        verdict = NONA_KEY_UNKNOWN;
    }
    psa_destroy_key(key);
    return verdict;
}

/*
 * *key is none unless it is good. The size and the first byte are looked at here, because not every
 * library behind this interface does that.
 */
static nona_key_verdict import_verifying_key(nona_signature algorithm, nona_bytes public_key,
                                             psa_key_id_t *key)
{
    *key = PSA_KEY_ID_NULL;
    if (algorithm != NONA_SIGNATURE_ESP256) {
        return NONA_KEY_UNKNOWN;
    }
    if (public_key.size != POINT_SIZE || public_key.data[0] != UNCOMPRESSED) {
        return NONA_KEY_BAD;
    }
    const psa_key_attributes_t attributes = attributes_for_signatures(
        PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1), PSA_KEY_USAGE_VERIFY_HASH);
    return verdict_of(psa_import_key(&attributes, public_key.data, public_key.size, key));
}

nona_key_verdict nona_crypto_check_verifying_key(nona_signature algorithm, nona_bytes public_key)
{
    psa_key_id_t key;
    const nona_key_verdict verdict = import_verifying_key(algorithm, public_key, &key);
    psa_destroy_key(key);
    return verdict;
}

nona_verify_result nona_crypto_verify(nona_signature algorithm, nona_bytes public_key,
                                      const nona_bytes *parts, size_t count, nona_bytes signature)
{
    psa_key_id_t key;
    const nona_key_verdict verdict = import_verifying_key(algorithm, public_key, &key);
    uint8_t digest[DIGEST_SIZE];
    nona_verify_result result = verdict == NONA_KEY_BAD ? NONA_NOT_VERIFIED : NONA_VERIFY_FAILED;
    if (verdict == NONA_KEY_GOOD &&
        nona_crypto_digest(NONA_HASH_SHA_256, parts, count,
                           (nona_buffer){digest, sizeof digest})) {
        switch (psa_verify_hash(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), digest, sizeof digest,
                                signature.data, signature.size)) {
        case PSA_SUCCESS: result = NONA_VERIFIED; break;
        case PSA_ERROR_INVALID_SIGNATURE: result = NONA_NOT_VERIFIED; break;
        default: break;
        }
    }
    psa_destroy_key(key);
    return result;
}

void nona_crypto_destroy(uint32_t key)
{
    psa_destroy_key(key);
}

void nona_crypto_wipe(void *memory, size_t size)
{
    if (size > 0) {
        mbedtls_platform_zeroize(memory, size);
    }
}
