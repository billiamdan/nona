/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The cryptography that the core needs and does not contain (ADR-0030).
 *
 * The first part describes the algorithms and belongs to the core. The second
 * part is a platform interface: a port in firmware/ports/ implements it with a
 * library, or with the hardware of a chip. Five rules hold for both sides:
 *
 * - A key is made inside and never comes out. What the core holds is a number
 *   that stands for the key.
 * - A key can do one thing: protect messages, or open them.
 * - Sizes and limits are asked of the algorithm.
 * - Input and output never share memory.
 * - Two calls never overlap in time, unless the port says that they may.
 */

#ifndef NONA_CRYPTO_H
#define NONA_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nona/bytes.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * An algorithm that encrypts a message and makes any change to it noticeable.
 * The values are those of the COSE registry. 0 is none.
 */
typedef enum {
    /*
     * AES-CCM with a key of 128 bits, a nonce of 13 bytes and a tag of 64 bits.
     * Every implementation of OSCORE has to support it.
     */
    NONA_AEAD_AES_CCM_16_64_128 = 10
} nona_aead;

/* The longest nonce that any of the algorithms has. */
#define NONA_AEAD_MAX_NONCE_SIZE 13

/*
 * What is to be known about an algorithm. The limits are those of
 * draft-ietf-core-oscore-key-limits, version 08. An attacker who sees or tries
 * more than that has a chance to break the protection that is no longer
 * negligible.
 */
typedef struct {
    size_t key_size;
    size_t nonce_size;
    size_t tag_size;       /* by how many bytes a message grows */
    size_t max_size;       /* of a protected message, its tag included */
    uint64_t max_messages; /* that may be protected with one key */
    uint32_t max_failures; /* messages under one key that were not authentic */
} nona_aead_facts;

/* Returns NULL if there is no such algorithm. */
const nona_aead_facts *nona_aead_facts_of(nona_aead aead);

/* The hash function that a key derivation is built on, as in the COSE registry. */
typedef enum {
    NONA_HASH_SHA_256 = -16
} nona_hash;

bool nona_hash_exists(nona_hash hash);

/* What follows is implemented by a port. */

/* Stands for a key. 0 is none. */
typedef uint32_t nona_key;

typedef enum {
    NONA_KEY_PROTECTS,
    NONA_KEY_OPENS
} nona_key_use;

typedef enum {
    NONA_OPENED,
    NONA_NOT_AUTHENTIC,
    NONA_OPEN_FAILED /* the library could not do its work */
} nona_open_result;

/* Has to succeed once before anything else here is used. */
bool nona_crypto_start(void);

/*
 * Derives a key, or bytes, from a secret with HKDF (RFC 5869). The salt may be
 * empty; the secret may not. *key is 0 if that fails. The bytes are as secret as a
 * key, and to wipe them is up to the caller.
 */
bool nona_crypto_derive_key(nona_hash hash, nona_bytes salt, nona_bytes secret, nona_bytes info,
                            nona_aead aead, nona_key_use use, nona_key *key);
bool nona_crypto_derive_bytes(nona_hash hash, nona_bytes salt, nona_bytes secret, nona_bytes info,
                              nona_buffer output);

/*
 * Encrypts the plaintext and authenticates it together with associated, which
 * is not encrypted. sealed must have exactly the size of the plaintext and a
 * tag. A nonce must never be used for two messages under one key.
 */
bool nona_crypto_seal(nona_aead aead, nona_key key, nona_bytes nonce, nona_bytes associated,
                      nona_bytes plaintext, nona_buffer sealed);

/*
 * Decrypts a message, if it and associated are exactly what was protected with
 * this key and this nonce. plaintext must have exactly the size of the sealed
 * message without its tag. Unless the result is NONA_OPENED, it is filled with
 * zeros.
 */
nona_open_result nona_crypto_open(nona_aead aead, nona_key key, nona_bytes nonce,
                                  nona_bytes associated, nona_bytes sealed, nona_buffer plaintext);

/* Wipes a key. Does nothing if there is none. */
void nona_crypto_destroy(nona_key key);

/* Overwrites memory with zeros, even where a compiler thinks it is in vain. */
void nona_crypto_wipe(void *memory, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* NONA_CRYPTO_H */
