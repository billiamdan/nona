/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * What TF-PSA-Crypto is built with for the tests on the host: only what the core
 * uses. ESP-IDF has a configuration of its own.
 */

#ifndef NONA_PSA_CRYPTO_CONFIG_H
#define NONA_PSA_CRYPTO_CONFIG_H

#define PSA_WANT_ALG_CCM 1
#define PSA_WANT_ALG_ECDH 1
#define PSA_WANT_ALG_ECDSA 1
#define PSA_WANT_ALG_HKDF 1
#define PSA_WANT_ALG_HKDF_EXPAND 1
#define PSA_WANT_ALG_HKDF_EXTRACT 1
#define PSA_WANT_ALG_HMAC 1
#define PSA_WANT_ALG_SHA_256 1
#define PSA_WANT_ECC_SECP_R1_256 1
#define PSA_WANT_KEY_TYPE_AES 1
#define PSA_WANT_KEY_TYPE_DERIVE 1
#define PSA_WANT_KEY_TYPE_ECC_KEY_PAIR_BASIC 1
#define PSA_WANT_KEY_TYPE_ECC_KEY_PAIR_IMPORT 1
#define PSA_WANT_KEY_TYPE_ECC_PUBLIC_KEY 1
#define PSA_WANT_KEY_TYPE_HMAC 1

/* The parser of public keys, which finds the point to an x-coordinate. */
#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_PK_C
#define MBEDTLS_PK_PARSE_C
#define MBEDTLS_PK_PARSE_EC_COMPRESSED

#define MBEDTLS_PSA_CRYPTO_C
/* The library does not start without a source of random numbers. */
#define MBEDTLS_CTR_DRBG_C
#define MBEDTLS_PSA_BUILTIN_GET_ENTROPY
/* As in ESP-IDF: the caller's buffers are used directly and must not overlap. */
#define MBEDTLS_PSA_ASSUME_EXCLUSIVE_BUFFERS
/*
 * There are 32 places for keys, as on a chip. That is enough for the tests, and for a Head with
 * 14 nodes. MBEDTLS_PSA_KEY_STORE_DYNAMIC makes room for more on a larger computer.
 */

#endif /* NONA_PSA_CRYPTO_CONFIG_H */
