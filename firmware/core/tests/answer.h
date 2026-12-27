/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * Runs the notation of spec/vectors/README.md for chapters 1 to 4 of the
 * specification: the borrowed cryptography, credentials, CoAP messages and
 * datagrams, large bodies, descriptors, and the stories about OSCORE, about the
 * transport, about the handshake and about a node that is asked something.
 */

#ifndef NONA_TESTS_ANSWER_H
#define NONA_TESTS_ANSWER_H

#include <stdbool.h>

#include "line.h"
#include "nona/coap.h"
#include "nona/crypto.h"
#include "nona/edhoc.h"
#include "nona/peer.h"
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
 * The same for the lines about EDHOC. It returns false if this is none, and then nothing has
 * happened. The first letter of the name of a node has to be another one for each.
 */
bool answer_edhoc(struct line *line, struct text *answer);
void forget_edhoc(void);

/* The same for the lines about signatures and credentials. Nothing is left behind by these. */
bool answer_credential(struct line *line, struct text *answer);

/* The same for the lines about a handshake and what is around it. */
bool answer_handshake(struct line *line, struct text *answer);
void forget_handshakes(void);

/* The same for the lines about descriptors, and about a node that offers something. */
bool answer_offering(struct line *line, struct text *answer);
void forget_offerings(void);

/* What these files share. */
const char *name_of_unreadable(nona_coap_status status);
const char *name_of_edhoc(nona_edhoc_status status);
nona_address address_at(struct line *line, size_t word);

/*
 * A key as the test vectors state it, in bytes. The interface of the core has no
 * such thing, because all its keys are derived. So each port provides this one
 * for the tests.
 */
bool test_import_key(nona_aead aead, nona_key_use use, nona_bytes bytes, nona_key *key);

#endif /* NONA_TESTS_ANSWER_H */
