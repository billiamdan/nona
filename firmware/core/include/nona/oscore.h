/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * OSCORE (RFC 8613): protection of CoAP messages from end to end.
 *
 * The rules are in spec/02-session.md, section 1. In short: every message takes
 * a number of its own, a node accepts rising numbers only, and after a restart
 * nothing is accepted without a proof that it is new.
 *
 * Protection turns one message into another, in a separate buffer. Nothing here
 * allocates memory or does any input or output. It says which number to store,
 * and the caller says when it is stored.
 */

#ifndef NONA_OSCORE_H
#define NONA_OSCORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nona/bytes.h"
#include "nona/coap.h"
#include "nona/crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Why a message was not protected or not accepted. The names are those of
 * spec/02-session.md, section 1.8. A refused message gets no answer.
 */
typedef enum {
    NONA_OSCORE_OK = 0,

    /*
     * The request is authentic, but it could be from before the last start of
     * this node. Its content is not given out. The answer to it is
     * nona_oscore_challenge.
     */
    NONA_OSCORE_UNPROVEN,

    NONA_OSCORE_NOT_PROTECTED,   /* it has no OSCORE option */
    NONA_OSCORE_MALFORMED,       /* the option or the ciphertext cannot have this form */
    NONA_OSCORE_UNKNOWN_CONTEXT, /* it comes from another node or belongs to another context */
    NONA_OSCORE_TOO_LONG,        /* it is longer than the algorithm allows */
    NONA_OSCORE_WORN_OUT,        /* the key has reached a limit; the nodes need a new one */
    NONA_OSCORE_STORE_FIRST,     /* a new number has to be stored; see nona_oscore_reserve */
    NONA_OSCORE_NOT_NEW,         /* it is not newer than the last one that was accepted */
    NONA_OSCORE_NOT_AUTHENTIC,   /* it is not what the other node protected */
    NONA_OSCORE_BAD_CONTENT,     /* the content may not be protected this way */
    NONA_OSCORE_BAD_PARAMETER,   /* these parameters do not make a context */

    /*
     * The buffer for the result is too small. encoded.size of the result is the
     * size that would have been enough. Nothing has changed, so the call can be
     * repeated.
     */
    NONA_OSCORE_NO_SPACE,
    /*
     * The cryptography failed where it never should, or the call was a mistake:
     * the context has not been started, or there is no such request to answer.
     * Nothing was given out.
     */
    NONA_OSCORE_FAILED
} nona_oscore_status;

/* What a context is made of. */
typedef struct {
    nona_aead aead;
    nona_hash hash;
    nona_bytes master_secret;     /* shared by the two nodes, at least as long as a key */
    nona_bytes master_salt;       /* may be empty */
    const nona_bytes *id_context; /* Nona has none: NULL. An empty one is not the same */
    nona_bytes sender_id;         /* the ID under which this node sends */
    nona_bytes recipient_id;      /* the ID of the other node, which must be different */
} nona_oscore_parameters;

/* The longest ID that fits into the nonce of any algorithm, and the longest ID Context. */
#define NONA_OSCORE_MAX_ID_SIZE (NONA_AEAD_MAX_NONCE_SIZE - 6)
#define NONA_OSCORE_MAX_ID_CONTEXT_SIZE 32

/*
 * The size of an Echo value that belongs to an application. The values that prove
 * a start are shorter, so that neither is mistaken for the other. None is longer
 * (RFC 9175, section 2.2.1).
 */
#define NONA_OSCORE_MIN_ECHO_SIZE 8
#define NONA_OSCORE_MAX_ECHO_SIZE 40

typedef struct {
    uint8_t bytes[NONA_OSCORE_MAX_ID_SIZE];
    uint8_t size;
} nona_oscore_id;

/* The numbers in a context. */
typedef struct {
    uint64_t start;    /* the stored number with which the node started */
    uint64_t reserved; /* the highest number that the caller was told to store */
    uint64_t stored;   /* the highest number known to be stored; those below may be used */
    uint64_t next;     /* the number of the next message */
    uint64_t lowest;   /* the lowest number that a request may still have */
    uint64_t fresh;    /* no message from before the start has this number or a higher one */
    uint32_t failures; /* how many messages were not authentic */
} nona_oscore_numbers;

/*
 * The security context that this node shares with one other node. Under it both
 * nodes can send requests, and both can answer them.
 *
 * It must exist only once. A copy would use the same numbers a second time,
 * which breaks the protection. For the same reason two calls with one context
 * must never overlap in time, be it from two tasks or from an interrupt. The
 * fields are not for the caller.
 *
 * It must not outlive the library of the cryptography, which holds its keys: see
 * nona_crypto_start. After a deep sleep, for example, it has to be started again
 * with the secret and the number from the storage, also if its memory has
 * survived.
 */
typedef struct {
    nona_aead aead; /* 0 unless the context has been started */
    nona_key protecting;
    nona_key opening;
    uint8_t common_iv[NONA_AEAD_MAX_NONCE_SIZE];
    nona_oscore_id sender_id;
    nona_oscore_id recipient_id;
    uint8_t id_context[NONA_OSCORE_MAX_ID_CONTEXT_SIZE];
    uint8_t id_context_size;
    bool has_id_context;
    nona_oscore_numbers numbers;
    uint8_t echo[NONA_OSCORE_MIN_ECHO_SIZE - 1]; /* the last short value from the other node */
    uint8_t echo_size;                           /* 0 if there was none */
} nona_oscore_context;

/* A request from the other node. Filled with zeros, this stands for none. */
typedef struct {
    uint64_t number;
    bool accepted; /* it can be answered */
    bool unproven; /* it can only be challenged */
    bool follows;  /* it asked to follow a resource, so notifications are welcome */
} nona_oscore_origin;

/*
 * A request that this node has sent, waiting for its answer. Filled with zeros,
 * it does not wait for any.
 */
typedef struct {
    uint64_t number; /* no other request under this key has the same */
    uint64_t latest; /* the latest answer that was accepted; the values are in oscore.c */
    bool follows;    /* it asked to follow a resource, so notifications are welcome */
} nona_oscore_exchange;

/*
 * Starts a context, or starts it again after a restart of the node.
 *
 * stored is the number that was stored last for this context, and 0 if the
 * context is new. If the stored number cannot be read, or if it comes from a
 * backup or a snapshot, the context must not be used again. Starting with 0 or
 * any lower number would use numbers twice, which breaks the protection.
 *
 * *context may hold anything before, but not a context that is running, unless
 * the library of the cryptography was started again since. If the result is not
 * NONA_OSCORE_OK, there is nothing to stop.
 *
 * With a new key, the caller must also forget every origin and every exchange
 * from under the old one. Under another key the same number stands for another
 * request, so they would match the wrong ones.
 */
nona_oscore_status nona_oscore_start(nona_oscore_context *context,
                                     const nona_oscore_parameters *parameters, uint64_t stored);

/* Wipes the keys. After that, every call with the context fails. */
void nona_oscore_stop(nona_oscore_context *context);

/*
 * Says which number to store so that count more messages can be protected, at
 * least one.
 *
 * The caller stores it in memory that survives a loss of power, and calls
 * nona_oscore_stored when that is done: when it is stored now, not when it soon
 * will be. This has to happen once after every start, before anything else, and
 * again whenever the numbers are used up and the answer to a call is
 * NONA_OSCORE_STORE_FIRST. Every message uses a number, answers and
 * notifications included.
 *
 * A lower number must never be written over a higher one. The results of this
 * call never go down, so it is enough to write them in the order in which they
 * came.
 *
 * A larger count means fewer writes, and more numbers that are skipped at a
 * restart. A key has about a million.
 */
nona_oscore_status nona_oscore_reserve(nona_oscore_context *context, uint32_t count,
                                       uint64_t *number);
void nona_oscore_stored(nona_oscore_context *context, uint64_t number);

/* How many messages can still be protected before another number has to be stored. */
uint64_t nona_oscore_left(const nona_oscore_context *context);

/*
 * Whether so many messages can be protected now. NONA_OSCORE_WORN_OUT means that the key has
 * too few numbers left, and NONA_OSCORE_STORE_FIRST that a higher one has to be stored before.
 */
nona_oscore_status nona_oscore_has_numbers(const nona_oscore_context *context, uint32_t count);

/*
 * Whether half of what the key can bear is used up: half of its numbers, or half of the
 * messages that may turn out not to be authentic. It is time for another key then, while this
 * one still works.
 */
bool nona_oscore_is_half_worn(const nona_oscore_context *context);

/* Whether all of it is used up. Then there can be no request any more, and no answer. */
bool nona_oscore_is_worn_out(const nona_oscore_context *context);

/*
 * The last Echo value of fewer than NONA_OSCORE_MIN_ECHO_SIZE bytes that came in an
 * answer, or nothing. It is the only one of that size that a request may contain. After
 * a challenge every request has to.
 */
nona_bytes nona_oscore_echo(const nona_oscore_context *context);

/*
 * The four calls that follow, and the challenge, turn one message into another.
 * They write the result into the buffer out, which must not overlap with the
 * message that goes in, and *result points there. Unless the status is
 * NONA_OSCORE_OK, *result is empty, apart from the size after
 * NONA_OSCORE_NO_SPACE.
 *
 * What is to be protected is given as its bytes, a whole message in the form of
 * nona/coap.h. Of a received message, only the options and the payload are used.
 *
 * An origin or an exchange belongs to the context that filled it in, and to its
 * key. It stays as it is if the message is refused.
 *
 * A refused message changes nothing, with two exceptions: a message that is not
 * authentic is counted, and a request with bad content has used up its number. So
 * has a request that is unproven.
 */

/*
 * Protects a request.
 *
 * There is room for one Echo option of at most NONA_OSCORE_MAX_ECHO_SIZE bytes. If
 * it has fewer than NONA_OSCORE_MIN_ECHO_SIZE, it may only bring back the last such
 * value that came in an answer under this context.
 *
 * outer are options that travel unprotected, for proxies: Uri-Host, Uri-Port and
 * Proxy-Scheme. Nona uses none.
 *
 * The exchange belongs to the answer and has to be kept until it arrives, or as
 * long as notifications are wanted.
 */
nona_oscore_status nona_oscore_protect_request(nona_oscore_context *context, nona_bytes request,
                                               nona_coap_options outer, nona_buffer out,
                                               nona_coap_message *result,
                                               nona_oscore_exchange *exchange);

/*
 * Whether a request states the other node of this context as its sender. This is how a node
 * with several contexts finds the right one. It proves nothing.
 */
bool nona_oscore_is_stated_in(const nona_oscore_context *context, nona_coap_message request);

/*
 * Checks a request from the other node. The origin belongs to the answer; it is
 * filled in if the status is NONA_OSCORE_OK or NONA_OSCORE_UNPROVEN.
 *
 * Only the code, the options and the payload of the result are authentic.
 * Nothing that the received message has outside its protection is.
 */
nona_oscore_status nona_oscore_verify_request(nona_oscore_context *context,
                                              nona_coap_message received, nona_buffer out,
                                              nona_coap_message *result,
                                              nona_oscore_origin *origin);

/*
 * Protects the answer to a request that was accepted, or a notification if the
 * request asked to follow. If the request is unproven, so is the status.
 *
 * If an application puts an Echo option into it, the value has to have between
 * NONA_OSCORE_MIN_ECHO_SIZE and NONA_OSCORE_MAX_ECHO_SIZE bytes. Shorter ones are
 * for the challenge.
 */
nona_oscore_status nona_oscore_protect_response(nona_oscore_context *context,
                                                const nona_oscore_origin *origin,
                                                nona_bytes response, nona_buffer out,
                                                nona_coap_message *result);

/*
 * Answers a request that is not certain to be new, with a challenge. A request
 * that brings the value of the challenge back is certain.
 *
 * Not more than one in ten seconds: every challenge uses up a number, and someone
 * may be replaying thousands of old requests. If a request comes in between, keep
 * its origin and challenge it when the time is over. Of several, only the last one
 * needs a challenge.
 *
 * A request that was accepted cannot be challenged this way. An application that
 * wants to know how old one is needs an Echo value of its own.
 */
nona_oscore_status nona_oscore_challenge(nona_oscore_context *context,
                                         const nona_oscore_origin *origin, nona_buffer out,
                                         nona_coap_message *result);

/*
 * Checks an answer to a request that this node has sent.
 *
 * A refused message does not end the wait for the right one.
 *
 * If the answer is 4.01 with an Echo option of fewer than
 * NONA_OSCORE_MIN_ECHO_SIZE bytes, it is a challenge: the other node has been
 * restarted and has not acted on the request since. Whether it did before, it
 * cannot know. A request that does no harm when it is carried out twice can be
 * sent again. Of any other, the outcome is unknown.
 *
 * From then on every request, whatever it asks for, has to contain that option,
 * until one is answered with something else. Without it, it would be challenged as
 * well.
 */
nona_oscore_status nona_oscore_verify_response(nona_oscore_context *context,
                                               nona_oscore_exchange *exchange,
                                               nona_coap_message received, nona_buffer out,
                                               nona_coap_message *result);

/*
 * Whether an answer can still be accepted. For a request that asked to follow a
 * resource, this holds until an answer that is not a notification ends it.
 */
bool nona_oscore_is_open(const nona_oscore_exchange *exchange);

/*
 * Whether all that has been accepted for this request is older than this message, which was
 * accepted for another one. Their numbers show that. A message without a number of its own
 * counts as the newest.
 */
bool nona_oscore_is_older(const nona_oscore_exchange *exchange, nona_coap_message message);

#ifdef __cplusplus
}
#endif

#endif /* NONA_OSCORE_H */
