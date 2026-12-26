/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The cryptography that the core needs and does not contain (ADR-0030, ADR-0035, ADR-0038).
 *
 * The first part describes the algorithms and belongs to the core. The second
 * part is a platform interface: a port in firmware/ports/ implements it with a
 * library, or with the hardware of a chip. Seven rules hold for both sides:
 *
 * - A key is made inside and never comes out. What the core holds is a number
 *   that stands for the key.
 * - A key can do one thing: protect messages, open them, or take part in one key
 *   exchange.
 * - A public key that has arrived has to pass a check before anything can be
 *   computed with it.
 * - Sizes and limits are asked of the algorithm.
 * - Random numbers come from the caller.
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

/*
 * A hash function, also as the one that a key derivation is built on. The values are
 * those of the COSE registry.
 */
typedef enum {
    NONA_HASH_SHA_256 = -16
} nona_hash;

bool nona_hash_exists(nona_hash hash);

/*
 * The size of a digest, and of a secret that is made to derive others from. It is 0 if
 * there is no such hash function, and never above NONA_HASH_MAX_SIZE.
 */
#define NONA_HASH_MAX_SIZE 32
size_t nona_hash_size(nona_hash hash);

/*
 * A key exchange: two nodes that have nothing but an open channel come to a secret that
 * nobody who only listens can compute.
 *
 * It has the shape of a key encapsulation mechanism. One node makes a key pair and sends
 * the public key. The other one answers with a ciphertext and has the secret. The first one
 * gets the same secret out of the ciphertext. A Diffie-Hellman exchange fits into this, and
 * so do ML-KEM and a combination of both.
 *
 * The values are those of the curves in the COSE registry. 0 is none.
 */
typedef enum {
    /*
     * Diffie-Hellman on the curve P-256, with new keys on both sides. A public key and a
     * ciphertext are the x-coordinate of a point (RFC 9528, Appendix B).
     */
    NONA_KEM_P_256 = 1
} nona_kem;

typedef struct {
    size_t public_size;
    size_t ciphertext_size;
    size_t pair_random_size;   /* random bytes that make a key pair */
    size_t answer_random_size; /* random bytes that it takes to answer a public key */
} nona_kem_facts;

/* Returns NULL if there is no such algorithm. */
const nona_kem_facts *nona_kem_facts_of(nona_kem kem);

/*
 * An algorithm for signatures: one node signs something, and everybody who has its public key can
 * check later that it was this node and that nothing was changed. The core only checks. Nothing
 * here signs yet.
 *
 * The values are those of the COSE registry. 0 is none.
 */
typedef enum {
    /*
     * ECDSA on the curve P-256 with SHA-256 (ESP256, RFC 9864). ES256 is the same computation under
     * an older number. A public key is a point: 04, then x and y with 32 bytes each (SEC 1, section
     * 2.3.3). A signature is r and s, also with 32 bytes each.
     */
    NONA_SIGNATURE_ESP256 = -9
} nona_signature;

typedef struct {
    size_t public_size;
    size_t size;             /* of a signature */
    size_t pair_random_size; /* random bytes that make a key pair */
} nona_signature_facts;

/* Returns NULL if there is no such algorithm. */
const nona_signature_facts *nona_signature_facts_of(nona_signature algorithm);

/* What follows is implemented by a port. */

/* Stands for a key that protects or opens messages. 0 is none. */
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

/*
 * Has to succeed once before anything else here is used.
 *
 * The library holds the keys, the secrets and the private keys. Everybody else has only numbers
 * that stand for them. If the library loses its memory and is started again, as after a deep sleep,
 * it soon gives the same numbers to others. From then on nothing from before may be used any more,
 * and not even stopped, also if its own memory has survived. Otherwise a key of another session is
 * destroyed, or a message goes out under it, and there is no error.
 *
 * This goes for whatever has such numbers in it: nona_oscore_context, nona_peer, nona_edhoc,
 * nona_node_handshake, and nona_head_handshakes with its places. There are two right ways. Stop all
 * of them before the library goes. Or start each of them again in the same place after that,
 * without stopping it, and before anything else is done with any of them.
 */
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

/* The digest of these parts, one after the other. It must have exactly its size. */
bool nona_crypto_digest(nona_hash hash, const nona_bytes *parts, size_t count,
                        nona_buffer digest);

/*
 * The two halves of HKDF (RFC 5869) by themselves, for a protocol that makes one secret
 * out of another. A secret stays inside like a key. 0 is none, and so is what these give if
 * they fail.
 *
 * The first half makes a secret from which others can be derived out of one that two nodes
 * share: out of the result of a key exchange, or out of bytes, of which there has to be one
 * at least.
 */
typedef uint32_t nona_secret;
bool nona_crypto_extract(nona_hash hash, nona_bytes salt, nona_secret shared,
                         nona_secret *secret);
bool nona_crypto_extract_bytes(nona_hash hash, nona_bytes salt, nona_bytes shared,
                               nona_secret *secret);

/* The second half takes something out of it: another such secret, a key, or bytes. */
bool nona_crypto_expand(nona_hash hash, nona_secret secret, nona_bytes info, nona_secret *next);
bool nona_crypto_expand_key(nona_hash hash, nona_secret secret, nona_bytes info, nona_aead aead,
                            nona_key_use use, nona_key *key);
bool nona_crypto_expand_bytes(nona_hash hash, nona_secret secret, nona_bytes info,
                              nona_buffer output);

/* The part of a key pair that never leaves this node. It is for one exchange only. */
typedef uint32_t nona_private_key;

/*
 * A public key that has passed the check. Only nona_crypto_check_public_key fills one in.
 * The fields are for the port.
 */
#define NONA_KEM_MAX_POINT_SIZE 65
typedef struct {
    nona_kem kem; /* 0 if there is none */
    uint8_t point[NONA_KEM_MAX_POINT_SIZE];
} nona_public_key;

typedef enum {
    NONA_KEY_GOOD,
    NONA_KEY_BAD,     /* the bytes are not a key of this algorithm */
    NONA_KEY_UNKNOWN  /* the library could not do its work */
} nona_key_verdict;

/*
 * Makes a key pair from random bytes. All sizes have to be those of the algorithm.
 *
 * The bytes have to come from a cryptographic random number generator, and nobody may use
 * them again. They are the private key, so whoever has them wipes them with nona_crypto_wipe right
 * after this call. One time in four billion they do not make a key. Then others will.
 */
bool nona_crypto_make_key_pair(nona_kem kem, nona_bytes random, nona_private_key *private_key,
                               nona_buffer public_key);

/*
 * Checks a public key that has arrived. Half of all possible values are none, and computing
 * with one of those can give away a secret. *checked is empty unless the key is good.
 */
nona_key_verdict nona_crypto_check_public_key(nona_kem kem, nona_bytes encoded,
                                              nona_public_key *checked);

/*
 * Answers a public key: the ciphertext goes to the other node, and the secret is for this
 * one. What is said about the random bytes above holds here, too.
 */
bool nona_crypto_encapsulate(const nona_public_key *public_key, nona_bytes random,
                             nona_buffer ciphertext, nona_secret *shared);

/* The secret that belongs to this answer. The ciphertext is checked like a public key. */
nona_key_verdict nona_crypto_decapsulate(nona_kem kem, nona_private_key private_key,
                                         nona_bytes ciphertext, nona_secret *shared);

/*
 * The public key that belongs to a private key for signatures. All sizes have to be those of the
 * algorithm.
 *
 * The random bytes are the private key, and the same ones always give the same public key. They
 * have to come from a cryptographic random number generator. A node makes them once, stores them
 * where nobody else can read them, and wipes every other copy with nona_crypto_wipe.
 *
 * NONA_KEY_BAD means that these bytes do not make a key, which happens one time in four billion.
 * Then others will. NONA_KEY_UNKNOWN means that the library could not do its work, or that a size
 * is wrong. Then the bytes can still be right. A node that made new ones would be another node.
 */
nona_key_verdict nona_crypto_public_key_of(nona_signature algorithm, nona_bytes random,
                                           nona_buffer public_key);

/* Checks a public key for signatures that has arrived. */
nona_key_verdict nona_crypto_check_verifying_key(nona_signature algorithm, nona_bytes public_key);

typedef enum {
    NONA_VERIFIED,
    NONA_NOT_VERIFIED, /* somebody else has signed this, or something else was signed */
    NONA_VERIFY_FAILED /* the library could not do its work */
} nona_verify_result;

/*
 * Whether the owner of this public key has signed exactly these parts, one after the other. Nobody
 * can have done so with a public key that is none. Anybody can make a second valid signature out of
 * a valid one, so the bytes of a signature say nothing more than that.
 */
nona_verify_result nona_crypto_verify(nona_signature algorithm, nona_bytes public_key,
                                      const nona_bytes *parts, size_t count, nona_bytes signature);

/* Wipes a key, a secret or a private key. Does nothing if there is none. */
void nona_crypto_destroy(uint32_t key);

/* Overwrites memory with zeros, even where a compiler thinks it is in vain. */
void nona_crypto_wipe(void *memory, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* NONA_CRYPTO_H */
