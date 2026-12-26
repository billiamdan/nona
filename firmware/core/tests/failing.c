/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "failing.h"

#include <string.h>

int failing;
int calls;
int keys;

static bool fails(void)
{
    return ++calls == failing;
}

/* What makes a key either fails before that, or there is one more afterwards. */
static bool is_made(bool done)
{
    keys += done;
    return done;
}

/* The port itself. CMake compiles it a second time, under these names. */
bool real_digest(nona_hash hash, const nona_bytes *parts, size_t count, nona_buffer digest);
bool real_extract(nona_hash hash, nona_bytes salt, nona_secret shared, nona_secret *secret);
bool real_extract_bytes(nona_hash hash, nona_bytes salt, nona_bytes shared, nona_secret *secret);
bool real_expand(nona_hash hash, nona_secret secret, nona_bytes info, nona_secret *next);
bool real_expand_key(nona_hash hash, nona_secret secret, nona_bytes info, nona_aead aead,
                     nona_key_use use, nona_key *key);
bool real_expand_bytes(nona_hash hash, nona_secret secret, nona_bytes info, nona_buffer output);
bool real_make_key_pair(nona_kem kem, nona_bytes random, nona_private_key *private_key,
                        nona_buffer public_key);
nona_key_verdict real_check_public_key(nona_kem kem, nona_bytes encoded, nona_public_key *checked);
bool real_encapsulate(const nona_public_key *public_key, nona_bytes random, nona_buffer ciphertext,
                      nona_secret *shared);
nona_key_verdict real_decapsulate(nona_kem kem, nona_private_key private_key,
                                  nona_bytes ciphertext, nona_secret *shared);
bool real_seal(nona_aead aead, nona_key key, nona_bytes nonce, nona_bytes associated,
               nona_bytes plaintext, nona_buffer sealed);
nona_open_result real_open(nona_aead aead, nona_key key, nona_bytes nonce, nona_bytes associated,
                           nona_bytes sealed, nona_buffer plaintext);
nona_key_verdict real_public_key_of(nona_signature algorithm, nona_bytes random,
                                    nona_buffer public_key);
nona_key_verdict real_check_verifying_key(nona_signature algorithm, nona_bytes public_key);
nona_verify_result real_verify(nona_signature algorithm, nona_bytes public_key,
                               const nona_bytes *parts, size_t count, nona_bytes signature);
void real_destroy(uint32_t key);

bool nona_crypto_digest(nona_hash hash, const nona_bytes *parts, size_t count, nona_buffer digest)
{
    return real_digest(hash, parts, count, digest) && !fails();
}

bool nona_crypto_extract(nona_hash hash, nona_bytes salt, nona_secret shared, nona_secret *secret)
{
    *secret = 0;
    return !fails() && is_made(real_extract(hash, salt, shared, secret));
}

bool nona_crypto_extract_bytes(nona_hash hash, nona_bytes salt, nona_bytes shared,
                               nona_secret *secret)
{
    *secret = 0;
    return !fails() && is_made(real_extract_bytes(hash, salt, shared, secret));
}

bool nona_crypto_expand(nona_hash hash, nona_secret secret, nona_bytes info, nona_secret *next)
{
    *next = 0;
    return !fails() && is_made(real_expand(hash, secret, info, next));
}

bool nona_crypto_expand_key(nona_hash hash, nona_secret secret, nona_bytes info, nona_aead aead,
                            nona_key_use use, nona_key *key)
{
    *key = 0;
    return !fails() && is_made(real_expand_key(hash, secret, info, aead, use, key));
}

bool nona_crypto_expand_bytes(nona_hash hash, nona_secret secret, nona_bytes info,
                              nona_buffer output)
{
    return real_expand_bytes(hash, secret, info, output) && !fails();
}

bool nona_crypto_make_key_pair(nona_kem kem, nona_bytes random, nona_private_key *private_key,
                               nona_buffer public_key)
{
    *private_key = 0;
    return !fails() && is_made(real_make_key_pair(kem, random, private_key, public_key));
}

nona_key_verdict nona_crypto_check_public_key(nona_kem kem, nona_bytes encoded,
                                              nona_public_key *checked)
{
    *checked = (nona_public_key){0};
    return fails() ? NONA_KEY_UNKNOWN : real_check_public_key(kem, encoded, checked);
}

bool nona_crypto_encapsulate(const nona_public_key *public_key, nona_bytes random,
                             nona_buffer ciphertext, nona_secret *shared)
{
    *shared = 0;
    return !fails() && is_made(real_encapsulate(public_key, random, ciphertext, shared));
}

nona_key_verdict nona_crypto_decapsulate(nona_kem kem, nona_private_key private_key,
                                         nona_bytes ciphertext, nona_secret *shared)
{
    *shared = 0;
    if (fails()) {
        return NONA_KEY_UNKNOWN;
    }
    const nona_key_verdict verdict = real_decapsulate(kem, private_key, ciphertext, shared);
    is_made(verdict == NONA_KEY_GOOD);
    return verdict;
}

bool nona_crypto_seal(nona_aead aead, nona_key key, nona_bytes nonce, nona_bytes associated,
                      nona_bytes plaintext, nona_buffer sealed)
{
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

nona_key_verdict nona_crypto_public_key_of(nona_signature algorithm, nona_bytes random,
                                           nona_buffer public_key)
{
    return fails() ? NONA_KEY_UNKNOWN : real_public_key_of(algorithm, random, public_key);
}

nona_key_verdict nona_crypto_check_verifying_key(nona_signature algorithm, nona_bytes public_key)
{
    return fails() ? NONA_KEY_UNKNOWN : real_check_verifying_key(algorithm, public_key);
}

nona_verify_result nona_crypto_verify(nona_signature algorithm, nona_bytes public_key,
                                      const nona_bytes *parts, size_t count, nona_bytes signature)
{
    return fails() ? NONA_VERIFY_FAILED
                   : real_verify(algorithm, public_key, parts, count, signature);
}

void nona_crypto_destroy(uint32_t key)
{
    keys -= key != 0;
    real_destroy(key);
}
