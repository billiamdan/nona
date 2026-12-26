/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "nona/crypto.h"

const nona_aead_facts *nona_aead_facts_of(nona_aead aead)
{
    static const nona_aead_facts aes_ccm_16_64_128 = {
        .key_size = 16,
        .nonce_size = 13,
        .tag_size = 8,
        .max_size = 4096,
        .max_messages = UINT64_C(1) << 20,
        .max_failures = UINT32_C(1) << 14,
    };
    return aead == NONA_AEAD_AES_CCM_16_64_128 ? &aes_ccm_16_64_128 : NULL;
}

bool nona_hash_exists(nona_hash hash)
{
    return hash == NONA_HASH_SHA_256;
}

size_t nona_hash_size(nona_hash hash)
{
    return hash == NONA_HASH_SHA_256 ? 32 : 0;
}

const nona_kem_facts *nona_kem_facts_of(nona_kem kem)
{
    static const nona_kem_facts p_256 = {
        .public_size = 32,
        .ciphertext_size = 32,
        .pair_random_size = 32,
        .answer_random_size = 32,
    };
    return kem == NONA_KEM_P_256 ? &p_256 : NULL;
}

const nona_signature_facts *nona_signature_facts_of(nona_signature algorithm)
{
    static const nona_signature_facts esp256 = {
        .public_size = 65,
        .size = 64,
        .pair_random_size = 32,
    };
    return algorithm == NONA_SIGNATURE_ESP256 ? &esp256 : NULL;
}
