/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/* How mlkem-native is built for the measurement. It includes this file wherever it needs it. */

#ifndef NONA_MEASURE_MLKEM_CONFIG_H
#define NONA_MEASURE_MLKEM_CONFIG_H

#define MLK_CONFIG_PARAMETER_SET 768
/* The random bytes come from the caller, as in nona/crypto.h. */
#define MLK_CONFIG_NO_RANDOMIZED_API

#ifdef LARGE_ARRAYS_FROM_THE_HEAP
#include <stdlib.h>
#define MLK_CONFIG_NAMESPACE_PREFIX ml_kem_768_heap
#define MLK_CONFIG_CUSTOM_ALLOC_FREE
#define MLK_CUSTOM_ALLOC(v, T, N) T *v = (T *)aligned_alloc(32, (sizeof(T) * (N) + 31) / 32 * 32)
#define MLK_CUSTOM_FREE(v, T, N) free(v)
#else
#define MLK_CONFIG_NAMESPACE_PREFIX ml_kem_768_stack
#endif

#endif /* NONA_MEASURE_MLKEM_CONFIG_H */
