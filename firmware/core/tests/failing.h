/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The borrowed cryptography, of which one call fails, as it may with a busy hardware engine or
 * no space for another key. This stands between the core and the port, which CMake compiles a
 * second time under other names for that.
 */

#ifndef NONA_TESTS_FAILING_H
#define NONA_TESTS_FAILING_H

#include "nona/crypto.h"

extern int failing; /* the call that fails; 0 if none does */
extern int calls;   /* the calls so far */
extern int keys;    /* the keys and secrets that there are now */

#endif /* NONA_TESTS_FAILING_H */
