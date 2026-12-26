/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * Signed records: what one node signs and others believe later, without asking it. Credentials are
 * such records (nona/credential.h), and leases, rule tables and updates will be others.
 *
 * The rules are in spec/01-credentials.md, section 1. A record is a COSE_Sign structure (RFC 9052)
 * in the strict form of CBOR. It says of which kind it is, and it can have several signatures.
 *
 * Nothing here allocates memory, does any input or output or keeps anything between two calls. What
 * is read points into the record, which has to stay where it is.
 *
 * Whatever checks a key or a signature calls the functions of nona/crypto.h. So nona_crypto_start
 * has to have succeeded before, and no two calls may overlap in time.
 */

#ifndef NONA_RECORD_H
#define NONA_RECORD_H

#include <stddef.h>
#include <stdint.h>

#include "nona/bytes.h"
#include "nona/cbor.h"
#include "nona/crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Why a record was not accepted. The names are those of spec/01-credentials.md, section 4. A
 * refused record changes nothing.
 */
typedef enum {
    NONA_RECORD_OK = 0,

    NONA_RECORD_TOO_LONG,      /* it is longer than any record of this kind */
    NONA_RECORD_MALFORMED,     /* it is no signed record, or no root, or no key */
    NONA_RECORD_KIND,          /* it is a record of another kind */
    NONA_RECORD_BAD_CONTENT,   /* what it says does not have the right form */
    NONA_RECORD_OTHER_REALM,   /* it belongs to another realm */
    NONA_RECORD_ROLE,          /* it is that of a Head where another one is expected, or not */
    NONA_RECORD_OTHER_SIGNER,  /* another Head has signed it */
    NONA_RECORD_SIGNATURES,    /* it does not have one signature for each key of its signer */
    NONA_RECORD_NOT_AUTHENTIC, /* one of the signatures is wrong */
    NONA_RECORD_BAD_KEY,       /* one of the public keys is none */
    NONA_RECORD_OLD_EPOCH,     /* the epoch of this Head is over */
    NONA_RECORD_WITHDRAWN,     /* the node has been withdrawn */
    NONA_RECORD_NO_CLOCK,      /* it ends at some time, and nobody knows what time it is */
    NONA_RECORD_EXPIRED,       /* it has ended */

    NONA_RECORD_NO_SPACE, /* the buffer for the result is too small */
    /*
     * The cryptography could not do its work, and another try can succeed. Or the caller has made a
     * mistake: it has not started the cryptography, or there is no such algorithm or key.
     */
    NONA_RECORD_FAILED
} nona_record_status;

/* A public key as it stands in a record: a COSE_Key with nothing in it that is not needed. */
#define NONA_COSE_KEY_MAX_SIZE 77
typedef struct {
    nona_signature algorithm;
    const uint8_t *x, *y; /* the coordinates, 32 bytes each */
} nona_cose_key;

/* Whether the item is a key. That it is one that can be used is another question. */
bool nona_cose_key_read(nona_cbor_item item, nona_cose_key *key);

/* Whether it can be used: NONA_RECORD_OK, NONA_RECORD_BAD_KEY or NONA_RECORD_FAILED. */
nona_record_status nona_cose_key_check(const nona_cose_key *key);

/*
 * Writes a public key, in the form of nona/crypto.h, as it stands in a record. It has to be one
 * that can be used. A node does this once, with its own, to be admitted.
 */
nona_record_status nona_cose_key_write(nona_signature algorithm, nona_bytes public_key,
                                       nona_buffer out, nona_bytes *key);

/*
 * Whether these items are the keys of one signer: one key at least, and none of them twice. The
 * order in which they stand belongs to them.
 */
bool nona_cose_keys_are(nona_cbor_items keys);
/* Whether all of them can be used, as above. They have to be a list for which that one holds. */
nona_record_status nona_cose_keys_check(nona_cbor_items keys);

/* A record that has the right form. Nobody knows yet whether its signatures are right. */
typedef struct {
    nona_bytes payload; /* what it says; not certain before nona_record_verify has succeeded */
    /* The rest is not for the caller: what the signatures cover, and they themselves. */
    nona_cbor_item header;
    nona_cbor_item content;
    nona_cbor_items signatures;
} nona_record;

/* Reads a record of this kind that has at most so many bytes. *record is empty if it is none. */
nona_record_status nona_record_read(nona_bytes encoded, const char *kind, size_t most,
                                    nona_record *record);

/*
 * Whether the record has exactly one signature for each of these keys, in this order, and all of
 * them are right. The keys are those of the signer, for which nona_cose_keys_are holds. They must
 * come from somewhere else than the record, because they decide how many signatures there have to
 * be.
 */
nona_record_status nona_record_verify(const nona_record *record, nona_cbor_items keys);

#ifdef __cplusplus
}
#endif

#endif /* NONA_RECORD_H */
