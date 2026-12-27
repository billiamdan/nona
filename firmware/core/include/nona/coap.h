/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * CoAP messages (RFC 7252), read and written.
 *
 * A message has no transport header here, that is, no version, type, message ID
 * and token. What remains is the code in one byte, the options, and a marker with
 * the payload if there is one. OSCORE encrypts a message in this form and gives
 * one back in the same form (spec/02-session.md, section 1.2).
 *
 * A datagram is a message with that header, as it travels over UDP (section 2.1).
 * What a node does with it is in nona/peer.h.
 *
 * Nothing here allocates memory, copies what it reads or keeps anything between
 * calls. No input can make it read or write out of bounds or run without end.
 */

#ifndef NONA_COAP_H
#define NONA_COAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nona/bytes.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * What a message asks for or what a response says: a class from 0 to 7 and a
 * detail from 0 to 31, written as 2.05.
 */
#define NONA_COAP_CODE(class, detail) ((uint8_t)((class) << 5 | (detail)))

enum {
    NONA_COAP_EMPTY = 0, /* no message but an acknowledgement, a reset or a ping */
    NONA_COAP_GET = NONA_COAP_CODE(0, 1),
    NONA_COAP_POST = NONA_COAP_CODE(0, 2),
    NONA_COAP_PUT = NONA_COAP_CODE(0, 3),
    NONA_COAP_DELETE = NONA_COAP_CODE(0, 4),
    NONA_COAP_FETCH = NONA_COAP_CODE(0, 5),  /* RFC 8132 */
    NONA_COAP_IPATCH = NONA_COAP_CODE(0, 7), /* RFC 8132 */
    NONA_COAP_CHANGED = NONA_COAP_CODE(2, 4),
    NONA_COAP_CONTENT = NONA_COAP_CODE(2, 5),
    NONA_COAP_CONTINUE = NONA_COAP_CODE(2, 31), /* RFC 7959 */
    NONA_COAP_BAD_REQUEST = NONA_COAP_CODE(4, 0),
    NONA_COAP_UNAUTHORIZED = NONA_COAP_CODE(4, 1),
    NONA_COAP_BAD_OPTION = NONA_COAP_CODE(4, 2),
    NONA_COAP_NOT_FOUND = NONA_COAP_CODE(4, 4),
    NONA_COAP_NOT_ALLOWED = NONA_COAP_CODE(4, 5),
    NONA_COAP_INCOMPLETE = NONA_COAP_CODE(4, 8), /* RFC 7959 */
    NONA_COAP_TOO_LARGE = NONA_COAP_CODE(4, 13),
    NONA_COAP_INTERNAL_ERROR = NONA_COAP_CODE(5, 0),
    NONA_COAP_UNAVAILABLE = NONA_COAP_CODE(5, 3)
};

/* The numbers of the options that Nona's own code has to know. */
enum {
    NONA_COAP_URI_HOST = 3,
    NONA_COAP_ETAG = 4,
    NONA_COAP_OBSERVE = 6, /* RFC 7641 */
    NONA_COAP_URI_PORT = 7,
    NONA_COAP_OSCORE = 9, /* RFC 8613 */
    NONA_COAP_URI_PATH = 11,
    NONA_COAP_CONTENT_FORMAT = 12,
    NONA_COAP_MAX_AGE = 14,
    NONA_COAP_BLOCK2 = 23, /* RFC 7959: part of an answer */
    NONA_COAP_BLOCK1 = 27, /* RFC 7959: part of a request */
    NONA_COAP_PROXY_URI = 35,
    NONA_COAP_PROXY_SCHEME = 39,
    NONA_COAP_ECHO = 252,       /* RFC 9175 */
    NONA_COAP_REQUEST_TAG = 292 /* RFC 9175 */
};

typedef enum {
    NONA_COAP_OK = 0,

    /* Why bytes are not a message (spec/02-session.md, section 1.9). */
    NONA_COAP_TRUNCATED,     /* it ends too early */
    NONA_COAP_RESERVED,      /* an option begins with a value that CoAP reserves */
    NONA_COAP_NUMBER,        /* the number of an option is above 65,535 */
    NONA_COAP_EMPTY_PAYLOAD, /* it announces a payload and has none */

    /* Why bytes are not a datagram (section 2.1), besides the reasons above. */
    NONA_COAP_TOO_LONG,   /* it is longer than 1,152 bytes */
    NONA_COAP_VERSION,    /* it has another version than 1 */
    NONA_COAP_TOKEN_SIZE, /* the token is longer than 8 bytes */
    NONA_COAP_TYPE,       /* the code does not go with the type */
    NONA_COAP_NOT_EMPTY,  /* an empty message has something after its message ID */

    /* Why a writer could not finish. */
    NONA_COAP_NO_SPACE,  /* the buffer is too small */
    NONA_COAP_IMPOSSIBLE /* the calls did not add up to a message */
} nona_coap_status;

/* Options in a row that have passed the check. */
typedef struct {
    nona_bytes left;
    uint16_t number; /* of the option before */
} nona_coap_options;

typedef struct {
    uint16_t number;
    nona_bytes value;
} nona_coap_option;

/* A message that has passed the check. Everything points into the bytes it was read from. */
typedef struct {
    nona_bytes encoded; /* all of it, as it arrived */
    uint8_t code;
    nona_coap_options options; /* in ascending order of their numbers */
    nona_bytes payload;        /* empty if there is none */
} nona_coap_message;

/* Checks a whole message. *message is empty unless the result is NONA_COAP_OK. */
nona_coap_status nona_coap_read(nona_bytes encoded, nona_coap_message *message);

/* Checks options that stand alone, without a code before them or a payload behind. */
nona_coap_status nona_coap_read_options(nona_bytes encoded, nona_coap_options *options);

/*
 * Takes the next option out of the list. Returns false when none is left. The
 * list gets shorter by that, so whoever needs it again goes through a copy.
 */
bool nona_coap_next(nona_coap_options *options, nona_coap_option *option);

/*
 * Counts the options with this number. *value becomes the value of the first
 * one, and stays as it is if there is none.
 */
size_t nona_coap_find(nona_coap_options options, uint16_t number, nona_bytes *value);

/*
 * Finds the first critical option, one with an odd number, that is not among these
 * (RFC 7252, section 5.4.1), and returns 0 if there is none. A node must not act on a
 * request with such an option, and cannot use an answer with one.
 */
uint16_t nona_coap_unknown_critical(nona_coap_options options, const uint16_t *known,
                                    size_t count);

/* True for 0.01 to 0.31, also for methods that nobody has defined yet. */
bool nona_coap_is_request(uint8_t code);
/* True for the classes 2 (success), 4 (client error) and 5 (server error). */
bool nona_coap_is_response(uint8_t code);

/*
 * Writing: options in ascending order of their numbers, then the payload.
 * Nothing fails on the way. nona_coap_finish says whether everything fitted and
 * whether the result is a message.
 */
typedef struct {
    nona_buffer buffer;
    size_t size;     /* what the message needs, which can be more than there is */
    uint16_t number; /* of the last option */
    bool impossible;
    bool closed; /* the payload has been written */
} nona_coap_writer;

void nona_coap_begin(nona_coap_writer *writer, nona_buffer buffer, uint8_t code);

void nona_coap_put_option(nona_coap_writer *writer, uint16_t number, nona_bytes value);

/* If the payload is empty, nothing is appended. */
void nona_coap_put_payload(nona_coap_writer *writer, nona_bytes payload);

/*
 * Appends a payload of this size, at least one byte, and returns the place where
 * the caller has to write it. Returns NULL if it does not fit.
 */
uint8_t *nona_coap_put_payload_space(nona_coap_writer *writer, size_t size);

/* After NONA_COAP_NO_SPACE, writer->size is the size that would have been enough. */
nona_coap_status nona_coap_finish(const nona_coap_writer *writer, nona_coap_message *message);

/* Datagrams */

/* The size of the longest one, and of the longest token. */
#define NONA_COAP_MAX_DATAGRAM_SIZE 1152
#define NONA_COAP_MAX_TOKEN_SIZE 8

/* The type of a message. */
typedef enum {
    NONA_COAP_CON = 0, /* confirmable: it is repeated until it is acknowledged */
    NONA_COAP_NON = 1, /* not confirmable: it is sent once */
    NONA_COAP_ACK = 2, /* a confirmable message has arrived */
    NONA_COAP_RST = 3  /* nobody here can use that message */
} nona_coap_type;

/* A datagram that has passed the check. Everything points into it. */
typedef struct {
    nona_coap_type type;
    uint16_t id;
    nona_bytes token;
    /* message.encoded is empty, because the code stands in another place here. */
    nona_coap_message message;
} nona_coap_datagram;

/* Checks a whole datagram. *datagram is empty unless the result is NONA_COAP_OK. */
nona_coap_status nona_coap_read_datagram(nona_bytes encoded, nona_coap_datagram *datagram);

/*
 * Puts a header in front of a message, which turns it into a datagram, and returns
 * that. The message has this size, at least one byte. There have to be
 * NONA_COAP_HEADROOM bytes in front of it, and they are written over. So is its code,
 * because it moves into the header. The token has at most NONA_COAP_MAX_TOKEN_SIZE
 * bytes and lies somewhere else.
 */
#define NONA_COAP_HEADROOM (4 + NONA_COAP_MAX_TOKEN_SIZE - 1)
nona_bytes nona_coap_put_header(uint8_t *message, size_t size, nona_coap_type type, uint16_t id,
                                nona_bytes token);

/* Writes a message without anything in it: an acknowledgement, a reset or a ping. */
#define NONA_COAP_EMPTY_SIZE 4
void nona_coap_write_empty(uint8_t datagram[NONA_COAP_EMPTY_SIZE], nona_coap_type type,
                           uint16_t id);

#ifdef __cplusplus
}
#endif

#endif /* NONA_COAP_H */
