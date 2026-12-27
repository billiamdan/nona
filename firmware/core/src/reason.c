/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "nona/reason.h"

uint8_t nona_reason_code(nona_reason reason)
{
    switch (reason) {
    case NONA_REASON_STALE: return NONA_COAP_UNAUTHORIZED;
    case NONA_REASON_BAD_OPTION:
    case NONA_REASON_BLOCK_LENGTH: return NONA_COAP_BAD_OPTION;
    case NONA_REASON_NO_RESOURCE:
    case NONA_REASON_OTHER_DESCRIPTOR:
    case NONA_REASON_NO_CAPABILITY: return NONA_COAP_NOT_FOUND;
    case NONA_REASON_METHOD: return NONA_COAP_NOT_ALLOWED;
    case NONA_REASON_INCOMPLETE: return NONA_COAP_INCOMPLETE;
    case NONA_REASON_TOO_LARGE: return NONA_COAP_TOO_LARGE;
    case NONA_REASON_FAILED: return NONA_COAP_INTERNAL_ERROR;
    case NONA_REASON_UNAVAILABLE: return NONA_COAP_UNAVAILABLE;
    default: return NONA_COAP_BAD_REQUEST;
    }
}

nona_bytes nona_refuse(nona_reason reason, nona_buffer out)
{
    /* An integer below 24 is a single byte in the strict form of CBOR. */
    const uint8_t number = (uint8_t)reason;
    nona_coap_writer writer;
    nona_coap_message message;
    nona_coap_begin(&writer, out, nona_reason_code(reason));
    nona_coap_put_payload(&writer, (nona_bytes){&number, 1});
    nona_coap_finish(&writer, &message);
    return message.encoded;
}
