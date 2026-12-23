/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/* What the tests of the encoding share. */

#ifndef NONA_TESTS_CBOR_SUPPORT_H
#define NONA_TESTS_CBOR_SUPPORT_H

#include "support.h"

/*
 * Reads the first two words of a line, such as "item 1864": the form and the
 * bytes in hexadecimal, or "-" for no bytes. Appends the verdict on them,
 * such as "is 100" or "refused not-shortest", in the notation of
 * spec/vectors/README.md. Every accepted message is also written again from
 * its value, and the verdict says so if that gives other bytes.
 *
 * Returns where the rest of the line begins, or NULL if the line has another
 * form.
 */
const char *judge_line(const char *line, struct text *verdict);

#endif /* NONA_TESTS_CBOR_SUPPORT_H */
