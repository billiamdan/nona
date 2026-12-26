/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * Credentials: what a node is in a realm, and in which groups. The rules are in
 * spec/01-credentials.md. The root of the realm signs those of its Heads, and a Head signs those of
 * the Extensions and Clients that it admits.
 *
 * An Extension has stored the root at onboarding. With that and one number it can judge every Head,
 * without a clock and without asking anybody:
 *
 *     nona_trust trust = {.epoch = 7};
 *     nona_credential head;
 *     if (nona_root_read(stored_root, &trust.root) == NONA_RECORD_OK &&
 *         nona_credential_check_head(&trust, received, &head) == NONA_RECORD_OK) {
 *         ... whichever Head this is: if this node shares a key with it, and has no credential of
 *             it or one with a lower epoch, store what was received in that place. Otherwise, if
 *             head.epoch is higher than trust.epoch, store that number by itself ...
 *         ... if the epoch has risen, check the credentials of all other Heads again, with
 *             everything that rests on them ...
 *         if (nona_id_is(&head.id, &the_head_that_is_meant)) {
 *             ... and only now rely on it ...
 *         }
 *     }
 *
 * With the same epoch a credential of the same Head says the same (section 4.3). Anybody can show a
 * node the credential of a Head. So a node that stored it every time would let them write to its
 * flash as often as they like.
 *
 * Nothing here allocates memory, does any input or output or keeps anything between two calls. But
 * it calls the functions of nona/crypto.h, so no two calls may overlap in time. What is read points
 * into the credential, which has to stay where it is. Nothing here signs either: only a Head and
 * the program of the owner make credentials.
 */

#ifndef NONA_CREDENTIAL_H
#define NONA_CREDENTIAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nona/bytes.h"
#include "nona/cbor.h"
#include "nona/record.h"

#ifdef __cplusplus
extern "C" {
#endif

/* No credential and no root is longer. */
#define NONA_CREDENTIAL_MAX_SIZE 1024
#define NONA_ROOT_MAX_SIZE 1024

/* The name of a realm or of a node: the SHA-256 digest of its keys (section 2). */
#define NONA_ID_SIZE 32
typedef struct {
    uint8_t bytes[NONA_ID_SIZE];
} nona_id;

bool nona_id_is(const nona_id *one, const nona_id *other);

/*
 * The name of the node that has this public key for its sessions, as it stands in a record. The key
 * is checked. A node learns its own name this way. *id is empty unless the result is
 * NONA_RECORD_OK.
 */
nona_record_status nona_id_of_key(nona_bytes key, nona_id *id);

/*
 * The root public keys of a realm, and its name, which covers all of them. The keys point into the
 * encoded root, which has to stay where it is as long as this is used.
 */
typedef struct {
    nona_cbor_items keys;
    nona_id realm;
} nona_root;

/*
 * Reads a root that was stored or that has arrived, and checks its keys. *root is empty unless the
 * result is NONA_RECORD_OK.
 */
nona_record_status nona_root_read(nona_bytes encoded, nona_root *root);

/* The numbers are those in a credential. */
typedef enum {
    NONA_ROLE_HEAD = 1,
    NONA_ROLE_EXTENSION = 2,
    NONA_ROLE_CLIENT = 3
} nona_role;

/*
 * What a reader knows, and by which it judges credentials. An Extension has only the first two. It
 * leaves the others empty, and checks no Client.
 */
typedef struct {
    nona_root root;
    /*
     * The highest epoch that it has seen in the credential of a Head which it has accepted, and 0
     * before the first one.
     *
     * After a start this is the highest one of all: those in the credentials of Heads that it has
     * stored, and the number that it has stored by itself. It needs that number if it has ever
     * accepted the credential of a Head that it did not store, or has removed one. Check the stored
     * credentials with that number here at first, or with 0 if there is none, and then once more
     * with the highest. What was read has to be written once more before anybody relies on it
     * (section 4.3).
     */
    uint32_t epoch;
    /*
     * The Extensions and Clients that are withdrawn, in any order. The ID of a Head has no effect
     * here, because only the epoch withdraws a Head.
     */
    const nona_id *withdrawn;
    size_t withdrawn_count;
    /*
     * Whether it knows the time, and that in seconds since 1 January 1970, 00:00 UTC. If the clock
     * was not set since the last loss of power, it does not. Then no Client is accepted.
     */
    bool has_time;
    uint64_t time;
} nona_trust;

/* What a credential says, but not who has shown it. So compare id with the node that you mean. */
typedef struct {
    nona_id id; /* the name of the node; it follows from its key */
    nona_role role;
    nona_cose_key key;    /* the public key of the node for its sessions */
    nona_cbor_items tags; /* for nona_credential_next_tag */
    /*
     * The epoch of the Head behind it: its own if it is that of a Head, and otherwise that of the
     * Head which has signed it. If it is higher than that in nona_trust, it has to be stored before
     * anybody relies on anything in the credential. Otherwise a loss of power brings a withdrawn
     * Head back.
     */
    uint32_t epoch;
    nona_cbor_items keys; /* those with which a Head signs records, for nona_record_verify */
    uint64_t until;       /* from this second on that of a Client is not valid any more */
} nona_credential;

/*
 * Checks the credential of a Head. *head is empty unless the result is NONA_RECORD_OK. Its epoch
 * can be a new one, which has to be stored. A node that stores this credential in the place of the
 * one before has stored the epoch with it. But only one with a higher epoch may take that place
 * (section 4.3).
 *
 * A credential passes the checks at one moment. When something in *trust changes, everything that
 * rests on it has to be checked again.
 */
nona_record_status nona_credential_check_head(const nona_trust *trust, nona_bytes encoded,
                                              nona_credential *head);

/*
 * Checks the credential of an Extension or a Client, and at first that of the Head that has signed
 * it. If the credential of the Head is refused, the result is the reason for that. To know which of
 * the two it was, check that of the Head by itself. The epoch can be a new one here, too, which has
 * to be stored. *admitted is empty unless the result is NONA_RECORD_OK, so if only the second one
 * is refused, nobody learns of a new epoch here. An Extension can check its own credential like
 * this.
 */
nona_record_status nona_credential_check_admitted(const nona_trust *trust, nona_bytes head,
                                                  nona_bytes encoded, nona_credential *admitted);

/*
 * Takes the next of these tags, which is not terminated by a zero. Returns false if none is left.
 * That uses the list up, so give it a copy of the one in the credential.
 */
bool nona_credential_next_tag(nona_cbor_items *tags, nona_bytes *tag);

/*
 * Writes the small credential of a node for a handshake (section 6). Both nodes put that of each of
 * them into it, and it is never sent. first_key is the name of the first key that the two have
 * shared, so this stays the same while the shared keys are replaced. NONA_SESSION_CREDENTIAL_SIZE
 * bytes are always enough.
 */
#define NONA_SESSION_CREDENTIAL_SIZE 84
nona_record_status nona_session_credential(const nona_id *id, nona_bytes first_key,
                                           nona_buffer out, nona_bytes *credential);

#ifdef __cplusplus
}
#endif

#endif /* NONA_CREDENTIAL_H */
