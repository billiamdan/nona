/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * Runs the notation of spec/vectors/README.md for chapter 2 of the
 * specification: the borrowed cryptography, CoAP messages and datagrams, large
 * bodies, and the stories about OSCORE and about the transport.
 */

#ifndef NONA_TESTS_ANSWER_H
#define NONA_TESTS_ANSWER_H

#include <stdbool.h>

#include "nona/crypto.h"
#include "support.h"

/*
 * Does what one line says, such as "reserve node 2", and appends what comes out.
 * Nodes stay until they are replaced or forgotten. A line that makes no sense
 * ends the program.
 */
void answer(const char *line, struct text *answer);

/* Stops all nodes and forgets them. */
void forget_nodes(void);

/*
 * A key as the test vectors state it, in bytes. The interface of the core has no
 * such thing, because all its keys are derived. So each port provides this one
 * for the tests.
 */
bool test_import_key(nona_aead aead, nona_key_use use, nona_bytes bytes, nona_key *key);

#endif /* NONA_TESTS_ANSWER_H */
