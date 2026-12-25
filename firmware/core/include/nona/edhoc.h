/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * EDHOC (RFC 9528) with a pre-shared key (draft-ietf-lake-edhoc-psk-11): two nodes that share
 * a key make a new one from it, which nobody who listens can compute, not even somebody who
 * gets hold of the shared key later.
 *
 * The rules are in spec/02-session.md, section 3. The handshake has four messages. The node
 * that begins is called the initiator, the other one the responder. This is what each calls,
 * in this order:
 *
 *     the initiator                        the responder
 *     nona_edhoc_begin         message 1 ->  nona_edhoc_receive_1
 *     nona_edhoc_receive_2  <- message 2     nona_edhoc_answer_1
 *     nona_edhoc_answer_2      message 3 ->  nona_edhoc_receive_3, nona_edhoc_accept_3
 *     nona_edhoc_receive_4  <- message 4     nona_edhoc_answer_3
 *
 * After that both can take any number of keys out of it with nona_edhoc_export.
 *
 * Nothing here allocates memory or does any input or output. A call that does not succeed
 * changes nothing, so whoever waits can go on waiting for the right message. This file knows
 * nothing about Nona.
 */

#ifndef NONA_EDHOC_H
#define NONA_EDHOC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nona/bytes.h"
#include "nona/cbor.h"
#include "nona/crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The algorithms of a handshake. The values are those of the registry. 0 is none. */
typedef enum {
    NONA_EDHOC_SUITE_2 = 2 /* AES-CCM-16-64-128, SHA-256 and P-256 */
} nona_edhoc_suite;

/* What a suite consists of. All sizes follow from that. */
typedef struct {
    nona_aead aead; /* protects messages, in the handshake and after it */
    nona_hash hash;
    nona_kem kem;
} nona_edhoc_algorithms;

/* Returns NULL if there is no such suite here. */
const nona_edhoc_algorithms *nona_edhoc_algorithms_of(nona_edhoc_suite suite);

/*
 * Why a message was not accepted, or why none was made. The names are those of
 * spec/02-session.md, section 3.12.
 */
typedef enum {
    NONA_EDHOC_OK = 0,

    NONA_EDHOC_TOO_LONG,      /* the message is longer than any that this method needs */
    NONA_EDHOC_MALFORMED,     /* it does not have the form of this message */
    NONA_EDHOC_METHOD,        /* the other node wants another method */
    NONA_EDHOC_SUITE,         /* it has chosen a suite that this node does not want */
    NONA_EDHOC_BAD_KEY,       /* the public key is none */
    NONA_EDHOC_BAD_CONTENT,   /* what was encrypted does not have the right form */
    NONA_EDHOC_BAD_ID,        /* it has chosen the ID of this node, or one that is too long */
    NONA_EDHOC_UNKNOWN_KEY,   /* it has used a shared key of another name */
    NONA_EDHOC_WORN_OUT,      /* too many messages were not authentic */
    NONA_EDHOC_NOT_AUTHENTIC, /* it has another key, or takes a node for somebody else */
    NONA_EDHOC_CRITICAL,      /* the message contains something that this node must not skip */
    NONA_EDHOC_BAD_PARAMETER, /* an ID, a credential or a shared key cannot be used here */

    NONA_EDHOC_NO_SPACE, /* the buffer for the result is too small */
    /*
     * The cryptography failed where it never should, or the random bytes were the one in
     * four billion that make no key. Another try can succeed. Or it is not the time for this
     * call.
     */
    NONA_EDHOC_FAILED
} nona_edhoc_status;

/*
 * Apart from a public key, a message has at most NONA_EDHOC_MOST_BESIDES_KEY bytes. A buffer
 * of NONA_EDHOC_MAX_MESSAGE_SIZE bytes is always large enough.
 */
#define NONA_EDHOC_MOST_BESIDES_KEY 128
#define NONA_EDHOC_MAX_KEY_SIZE 32
#define NONA_EDHOC_MAX_MESSAGE_SIZE (NONA_EDHOC_MAX_KEY_SIZE + NONA_EDHOC_MOST_BESIDES_KEY)
#define NONA_EDHOC_MAX_CREDENTIAL_SIZE 128
#define NONA_EDHOC_MIN_SECRET_SIZE 16

/* A name that a node wants to have after the handshake, as long as OSCORE permits. */
#define NONA_EDHOC_MAX_ID_SIZE 7
typedef struct {
    uint8_t bytes[NONA_EDHOC_MAX_ID_SIZE];
    uint8_t size;
} nona_edhoc_id;

/* The key that the two nodes share. */
typedef struct {
    nona_bytes name;   /* several keys can have the same one */
    nona_bytes secret; /* at least NONA_EDHOC_MIN_SECRET_SIZE bytes that nobody can guess */
} nona_edhoc_key;

/*
 * Who the two nodes are. A handshake succeeds only if both have the same two, byte for byte.
 * They are never sent. Each is one item in the strict form of CBOR, with at most
 * NONA_EDHOC_MAX_CREDENTIAL_SIZE bytes, and the two must not be the same. Otherwise a node
 * could take its own messages for those of the other one.
 */
typedef struct {
    nona_bytes initiator;
    nona_bytes responder;
} nona_edhoc_credentials;

/* Whether these two can be used. */
bool nona_edhoc_are_credentials(const nona_edhoc_credentials *credentials);

/*
 * One side of one handshake. The fields are not for the caller, except the two IDs, which are
 * there as soon as they are known.
 *
 * Its private key and its secret are in the library of the cryptography. So it must not outlive
 * that: see nona_crypto_start.
 */
typedef struct {
    uint8_t step; /* the values are in edhoc.c; 0 before the beginning */
    nona_edhoc_suite suite;
    nona_edhoc_id own_id;   /* what this node wants to be called */
    nona_edhoc_id other_id; /* what the other one wants, or what somebody claims it wants */
    nona_private_key private_key;
    nona_public_key public_key;
    nona_secret secret; /* PRK_3e2m, PRK_4e3m or PRK_exporter */
    uint8_t transcript[NONA_HASH_MAX_SIZE]; /* the digest of message 1, TH_3 or TH_4 */
    uint32_t failures; /* how many messages were not authentic */
} nona_edhoc;

/*
 * All of these write the message that has to go out into the buffer out, and *message points
 * there. It is empty if there is none.
 */

/*
 * Begins a handshake. *edhoc may hold anything before, but not a handshake that is under way,
 * unless the library of the cryptography was started again since. If the result is not
 * NONA_EDHOC_OK, there is nothing to stop.
 *
 * random has the size that the key exchange of the suite asks for. The bytes have to come from
 * a cryptographic random number generator, and nobody may use them again. They are the private key
 * of this handshake, so whoever has them wipes them with nona_crypto_wipe right after this call.
 */
nona_edhoc_status nona_edhoc_begin(nona_edhoc *edhoc, nona_edhoc_suite suite, nona_bytes own_id,
                                   nona_bytes random, nona_buffer out, nona_bytes *message);

/* Takes message 2. It does not show yet who has sent it. */
nona_edhoc_status nona_edhoc_receive_2(nona_edhoc *edhoc, nona_bytes received);

/* Makes message 3 with the shared key. */
nona_edhoc_status nona_edhoc_answer_2(nona_edhoc *edhoc, const nona_edhoc_key *key,
                                      const nona_edhoc_credentials *credentials, nona_buffer out,
                                      nona_bytes *message);

/*
 * Takes message 4. It proves that the other node has the shared key, too, and has accepted
 * message 3. Until then nothing that has come out of the handshake may be stored.
 */
nona_edhoc_status nona_edhoc_receive_4(nona_edhoc *edhoc, nona_bytes received);

/*
 * Takes message 1, which anybody can have sent. What is said about *edhoc for
 * nona_edhoc_begin holds here, too.
 */
nona_edhoc_status nona_edhoc_receive_1(nona_edhoc *edhoc, nona_edhoc_suite suite,
                                       nona_bytes received);

/*
 * Makes message 2. own_id must be another one than that of the other node. What is said about
 * the random bytes above holds here, too.
 */
nona_edhoc_status nona_edhoc_answer_1(nona_edhoc *edhoc, nona_bytes own_id, nona_bytes random,
                                      nona_buffer out, nona_bytes *message);

/* Message 3 after it has been decrypted. It is not certain yet who has sent it. */
typedef struct {
    uint8_t plaintext[NONA_EDHOC_MOST_BESIDES_KEY];
    uint8_t size;
} nona_edhoc_message_3;

/*
 * An ID or the name of a key in its short form (RFC 9528, section 3.3.2): a byte string of one
 * byte that is itself a small integer in CBOR stands as that. The ID stands like this in front
 * of message 3, too, when that travels over CoAP (Appendix A.2.1). Reading returns false if it
 * is something else, or not in its short form.
 */
void nona_edhoc_put_short(nona_cbor_writer *writer, nona_bytes bytes);
bool nona_edhoc_get_short(nona_cbor_item item, nona_bytes *bytes);

/* Reads message 3 as far as that is possible without the shared key. */
nona_edhoc_status nona_edhoc_receive_3(const nona_edhoc *edhoc, nona_bytes received,
                                       nona_edhoc_message_3 *message_3);

/* What the other node calls the key that it has used. It points into the message. */
nona_bytes nona_edhoc_name_in(const nona_edhoc_message_3 *message_3);

/*
 * Checks message 3 with one of the keys that this node has. After NONA_EDHOC_UNKNOWN_KEY and
 * NONA_EDHOC_NOT_AUTHENTIC another one can still be right.
 *
 * If the result is NONA_EDHOC_OK, the handshake goes on in *accepted, which may hold anything
 * before. *edhoc stays as it was and waits for message 3. So the caller can still find a
 * reason not to go on. In the end both have to be stopped.
 */
nona_edhoc_status nona_edhoc_accept_3(nona_edhoc *edhoc, const nona_edhoc_message_3 *message_3,
                                      const nona_edhoc_key *key,
                                      const nona_edhoc_credentials *credentials,
                                      nona_edhoc *accepted);

/* Makes message 4, in what nona_edhoc_accept_3 has filled in. */
nona_edhoc_status nona_edhoc_answer_3(nona_edhoc *accepted, nona_buffer out, nona_bytes *message);

/*
 * Fills output with secret bytes for one purpose, after the handshake: the exporter of RFC
 * 9528, section 4.2.1. Each label has a meaning of its own there. The context has at most
 * NONA_EDHOC_MAX_CONTEXT_SIZE bytes, and the output as many as HKDF can make: 255 digests. To wipe
 * the output is up to the caller.
 */
#define NONA_EDHOC_MAX_CONTEXT_SIZE 32
nona_edhoc_status nona_edhoc_export(const nona_edhoc *edhoc, uint16_t label, nona_bytes context,
                                    nona_buffer output);

/*
 * Wipes everything. This has to be the last call for a handshake, however far it has got. Only if
 * the library of the cryptography was started again since, there must be no more call at all.
 */
void nona_edhoc_stop(nona_edhoc *edhoc);

#ifdef __cplusplus
}
#endif

#endif /* NONA_EDHOC_H */
