/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#define LARGE_ARRAYS_FROM_THE_HEAP

#include "kem.h"

#include "mlkem_native.h"

const struct ml_kem ml_kem_on_heap = {
    .make = ml_kem_768_heap_keypair_derand,
    .answer = ml_kem_768_heap_enc_derand,
    .take = ml_kem_768_heap_dec,
};

/* The whole library, in one file as its authors offer it. */
#include "mlkem_native.c"
