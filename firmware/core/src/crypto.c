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
