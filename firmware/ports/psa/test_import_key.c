/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/* For the tests only: see firmware/core/tests/answer.h. */

#include <psa/crypto.h>

#include "answer.h"

bool test_import_key(nona_aead aead, nona_key_use use, nona_bytes bytes, nona_key *key)
{
    if (aead != NONA_AEAD_AES_CCM_16_64_128) {
        return false;
    }
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
    psa_set_key_algorithm(&attributes, PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, 8));
    psa_set_key_usage_flags(&attributes, use == NONA_KEY_PROTECTS ? PSA_KEY_USAGE_ENCRYPT
                                                                  : PSA_KEY_USAGE_DECRYPT);
    return psa_import_key(&attributes, bytes.data, bytes.size, key) == PSA_SUCCESS;
}
