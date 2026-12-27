/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * ML-KEM-768 of mlkem-native, for the measurement only. It is built twice, because the library
 * needs up to 14 KB for large arrays: once they lie on the stack, and once they come from the heap.
 */

#ifndef NONA_MEASURE_KEM_H
#define NONA_MEASURE_KEM_H

#include <stdint.h>

enum {
    ML_KEM_PUBLIC_SIZE = 1184,
    ML_KEM_PRIVATE_SIZE = 2400,
    ML_KEM_CIPHERTEXT_SIZE = 1088,
    ML_KEM_SECRET_SIZE = 32
};

/* The three operations. Each gives 0 if it has worked. The random bytes come from the caller. */
struct ml_kem {
    int (*make)(uint8_t public_key[ML_KEM_PUBLIC_SIZE], uint8_t private_key[ML_KEM_PRIVATE_SIZE],
                const uint8_t random[64]);
    int (*answer)(uint8_t ciphertext[ML_KEM_CIPHERTEXT_SIZE], uint8_t secret[ML_KEM_SECRET_SIZE],
                  const uint8_t public_key[ML_KEM_PUBLIC_SIZE], const uint8_t random[32]);
    int (*take)(uint8_t secret[ML_KEM_SECRET_SIZE],
                const uint8_t ciphertext[ML_KEM_CIPHERTEXT_SIZE],
                const uint8_t private_key[ML_KEM_PRIVATE_SIZE]);
};

extern const struct ml_kem ml_kem_on_stack;
extern const struct ml_kem ml_kem_on_heap;

#endif /* NONA_MEASURE_KEM_H */
