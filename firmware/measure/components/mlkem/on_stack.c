/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "kem.h"

#include "mlkem_native.h"

const struct ml_kem ml_kem_on_stack = {
    .make = ml_kem_768_stack_keypair_derand,
    .answer = ml_kem_768_stack_enc_derand,
    .take = ml_kem_768_stack_dec,
};

/* The whole library, in one file as its authors offer it. */
#include "mlkem_native.c"
