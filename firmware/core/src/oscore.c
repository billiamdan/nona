/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The sections named here without a document are those of spec/02-session.md.
 */

#include "nona/oscore.h"

#include <string.h>

#include "nona/cbor.h"

enum {
    /* The most bytes that a number can have in a message and in a nonce. */
    MAX_NUMBER_SIZE = 5,
    /* The bytes of a nonce that are not for the ID: its length and the number. */
    NOT_FOR_ID = 1 + MAX_NUMBER_SIZE,
    /*
     * Room for the structures of spec/02-session.cddl, and to spare. They grow
     * with the IDs, which are bounded.
     */
    STRUCTURE_SIZE = 64,
    /*
     * Room for the value of the OSCORE option: flags, number, the size of the ID
     * Context, the ID Context, the ID.
     */
    HEADER_SIZE = 1 + MAX_NUMBER_SIZE + 1 + NONA_OSCORE_MAX_ID_CONTEXT_SIZE + NONA_OSCORE_MAX_ID_SIZE
};

/* Numbers and bytes */

static bool same(nona_bytes a, nona_bytes b)
{
    return a.size == b.size && (a.size == 0 || memcmp(a.data, b.data, a.size) == 0);
}

static nona_bytes id_bytes(const nona_oscore_id *id)
{
    return (nona_bytes){id->bytes, id->size};
}

/* A number with the highest byte first and without leading zeros. */
struct shortest {
    uint8_t bytes[8];
    uint8_t size;
};

/* As a CoAP integer (RFC 7252, section 3.2): 0 is no bytes at all. */
static struct shortest integer(uint64_t number)
{
    struct shortest result = {{0}, 0};
    for (unsigned shift = 64; shift > 0; shift -= 8) {
        const uint8_t byte = (uint8_t)(number >> (shift - 8) & 0xff);
        if (byte != 0 || result.size > 0) {
            result.bytes[result.size++] = byte;
        }
    }
    return result;
}

/* As a Partial IV (RFC 8613, section 5): 0 is one byte. */
static struct shortest partial_iv(uint64_t number)
{
    struct shortest result = integer(number);
    if (result.size == 0) {
        result.size = 1;
    }
    return result;
}

static nona_bytes shortest_bytes(const struct shortest *shortest)
{
    return (nona_bytes){shortest->bytes, shortest->size};
}

/* The numbers of a context (sections 1.3 to 1.5 and 1.7) */

/* Whether so many of the next numbers may be used. */
static nona_oscore_status has_numbers(const nona_oscore_numbers *numbers,
                                      const nona_aead_facts *facts, uint32_t count)
{
    const uint64_t end = numbers->next + count;
    if (end > facts->max_messages) {
        return NONA_OSCORE_WORN_OUT;
    }
    return end <= numbers->stored ? NONA_OSCORE_OK : NONA_OSCORE_STORE_FIRST;
}

/*
 * The same for a request, or for the answer to one that has just come in. This node protects
 * the one and opens the other, so both have to be possible. Otherwise somebody would act on
 * the request, and nobody would hear the answer.
 */
static nona_oscore_status may_exchange(const nona_oscore_numbers *numbers,
                                       const nona_aead_facts *facts)
{
    return numbers->failures < facts->max_failures ? has_numbers(numbers, facts, 1)
                                                   : NONA_OSCORE_WORN_OUT;
}

/* From now on, a request needs a higher number than this one. */
static void accept_above(nona_oscore_numbers *numbers, uint64_t number)
{
    if (numbers->lowest <= number) {
        numbers->lowest = number + 1;
    }
}

nona_oscore_status nona_oscore_reserve(nona_oscore_context *context, uint32_t count,
                                       uint64_t *number)
{
    nona_oscore_numbers *numbers = &context->numbers;
    const nona_aead_facts *facts = nona_aead_facts_of(context->aead);
    if (facts == NULL) {
        return NONA_OSCORE_FAILED;
    }
    if (numbers->next >= facts->max_messages) {
        return NONA_OSCORE_WORN_OUT;
    }
    const uint64_t left = facts->max_messages - numbers->next;
    const uint64_t wanted = count > 0 ? count : 1;
    const uint64_t end = numbers->next + (wanted < left ? wanted : left);
    /* What came out before may be on its way to the storage, so nothing lower follows. */
    if (end > numbers->reserved) {
        numbers->reserved = end;
    }
    *number = numbers->reserved;
    return NONA_OSCORE_OK;
}

void nona_oscore_stored(nona_oscore_context *context, uint64_t number)
{
    const nona_aead_facts *facts = nona_aead_facts_of(context->aead);
    if (facts == NULL) {
        return;
    }
    if (number > facts->max_messages) {
        number = facts->max_messages;
    }
    if (number > context->numbers.stored) {
        context->numbers.stored = number;
    }
    if (number > context->numbers.reserved) {
        context->numbers.reserved = number;
    }
}

nona_oscore_status nona_oscore_has_numbers(const nona_oscore_context *context, uint32_t count)
{
    const nona_aead_facts *facts = nona_aead_facts_of(context->aead);
    return facts != NULL ? has_numbers(&context->numbers, facts, count) : NONA_OSCORE_FAILED;
}

bool nona_oscore_is_half_worn(const nona_oscore_context *context)
{
    const nona_aead_facts *facts = nona_aead_facts_of(context->aead);
    return facts != NULL && (context->numbers.next >= facts->max_messages / 2 ||
                             context->numbers.failures >= facts->max_failures / 2);
}

bool nona_oscore_is_worn_out(const nona_oscore_context *context)
{
    const nona_aead_facts *facts = nona_aead_facts_of(context->aead);
    return facts != NULL && (context->numbers.next >= facts->max_messages ||
                             context->numbers.failures >= facts->max_failures);
}

uint64_t nona_oscore_left(const nona_oscore_context *context)
{
    const nona_oscore_numbers *numbers = &context->numbers;
    return numbers->stored > numbers->next ? numbers->stored - numbers->next : 0;
}

nona_bytes nona_oscore_echo(const nona_oscore_context *context)
{
    return (nona_bytes){context->echo, context->echo_size};
}

/* The start of a context (section 1.1) */

/*
 * Writes what a key or the Common IV is derived from: info in
 * spec/02-session.cddl.
 */
static nona_bytes write_info(const nona_oscore_parameters *parameters, nona_bytes id,
                             const char *kind, size_t size, uint8_t buffer[STRUCTURE_SIZE])
{
    nona_cbor_writer writer;
    nona_cbor_item item;
    nona_cbor_begin(&writer, buffer, STRUCTURE_SIZE);
    nona_cbor_put_array(&writer, 5);
    nona_cbor_put_bytes(&writer, id.data, id.size);
    if (parameters->id_context != NULL) {
        nona_cbor_put_bytes(&writer, parameters->id_context->data, parameters->id_context->size);
    } else {
        nona_cbor_put_null(&writer);
    }
    nona_cbor_put_int(&writer, parameters->aead);
    nona_cbor_put_text(&writer, kind, strlen(kind));
    nona_cbor_put_int(&writer, (int64_t)size);
    if (nona_cbor_finish(&writer, &item) != NONA_CBOR_OK) {
        return (nona_bytes){NULL, 0}; /* the buffer is large enough, so this does not happen */
    }
    return (nona_bytes){item.data, item.size};
}

static bool derive_key(const nona_oscore_parameters *parameters, nona_bytes id, size_t size,
                       nona_key_use use, nona_key *key)
{
    uint8_t buffer[STRUCTURE_SIZE];
    const nona_bytes info = write_info(parameters, id, "Key", size, buffer);
    return info.size > 0 &&
           nona_crypto_derive_key(parameters->hash, parameters->master_salt,
                                  parameters->master_secret, info, parameters->aead, use, key);
}

static bool derive_common_iv(const nona_oscore_parameters *parameters, nona_buffer common_iv)
{
    uint8_t buffer[STRUCTURE_SIZE];
    const nona_bytes no_id = {NULL, 0};
    const nona_bytes info = write_info(parameters, no_id, "IV", common_iv.size, buffer);
    return info.size > 0 && nona_crypto_derive_bytes(parameters->hash, parameters->master_salt,
                                                     parameters->master_secret, info, common_iv);
}

static nona_oscore_id copy_id(nona_bytes id)
{
    nona_oscore_id copy = {{0}, (uint8_t)id.size};
    if (id.size > 0) {
        memcpy(copy.bytes, id.data, id.size);
    }
    return copy;
}

nona_oscore_status nona_oscore_start(nona_oscore_context *context,
                                     const nona_oscore_parameters *parameters, uint64_t stored)
{
    *context = (nona_oscore_context){0};
    const nona_aead_facts *facts = nona_aead_facts_of(parameters->aead);
    if (facts == NULL || !nona_hash_exists(parameters->hash) ||
        parameters->master_secret.size < facts->key_size ||
        parameters->sender_id.size > facts->nonce_size - NOT_FOR_ID ||
        parameters->recipient_id.size > facts->nonce_size - NOT_FOR_ID ||
        same(parameters->sender_id, parameters->recipient_id) ||
        stored > facts->max_messages) {
        return NONA_OSCORE_BAD_PARAMETER;
    }
    if (parameters->id_context != NULL) {
        const nona_bytes id_context = *parameters->id_context;
        if (id_context.size > sizeof context->id_context) {
            return NONA_OSCORE_BAD_PARAMETER;
        }
        if (id_context.size > 0) {
            memcpy(context->id_context, id_context.data, id_context.size);
        }
        context->id_context_size = (uint8_t)id_context.size;
        context->has_id_context = true;
    }
    context->sender_id = copy_id(parameters->sender_id);
    context->recipient_id = copy_id(parameters->recipient_id);
    context->numbers = (nona_oscore_numbers){
        .start = stored,
        .reserved = stored,
        .stored = stored,
        .next = stored,
        /* A node that never stored a number has never accepted anything. */
        .fresh = stored == 0 ? 0 : UINT64_MAX,
    };
    context->aead = parameters->aead;
    if (!derive_key(parameters, parameters->sender_id, facts->key_size, NONA_KEY_PROTECTS,
                    &context->protecting) ||
        !derive_key(parameters, parameters->recipient_id, facts->key_size, NONA_KEY_OPENS,
                    &context->opening) ||
        !derive_common_iv(parameters, (nona_buffer){context->common_iv, facts->nonce_size})) {
        nona_oscore_stop(context);
        return NONA_OSCORE_FAILED;
    }
    return NONA_OSCORE_OK;
}

void nona_oscore_stop(nona_oscore_context *context)
{
    nona_crypto_destroy(context->protecting);
    nona_crypto_destroy(context->opening);
    nona_crypto_wipe(context, sizeof *context);
}

/* The value of the OSCORE option (RFC 8613, section 6.1) */

enum {
    HEADER_NUMBER_SIZE = 0x07,
    HEADER_KID = 0x08,
    HEADER_ID_CONTEXT = 0x10,
    HEADER_RESERVED = 0xe0
};

struct header {
    uint64_t number;
    nona_bytes id_context;
    nona_bytes kid; /* the ID of the node that protected the message */
    bool has_number;
    bool has_id_context;
    bool has_kid;
};

/* Takes bytes off the front. Returns false if there are not so many. */
static bool take(nona_bytes *from, size_t size, nona_bytes *taken)
{
    if (size > from->size) {
        return false;
    }
    *taken = (nona_bytes){from->data, size};
    *from = (nona_bytes){size > 0 ? from->data + size : from->data, from->size - size};
    return true;
}

/* Returns false if the value does not have the right form. */
static bool read_header(nona_bytes value, struct header *header)
{
    *header = (struct header){0};
    if (value.size == 0) {
        return true;
    }
    nona_bytes part = {0};
    take(&value, 1, &part);
    const uint8_t flags = part.data[0];
    /* If nothing is stated, the value has to be empty. */
    if (flags == 0 || (flags & HEADER_RESERVED) != 0) {
        return false;
    }

    const size_t number_size = flags & HEADER_NUMBER_SIZE;
    if (number_size > MAX_NUMBER_SIZE || !take(&value, number_size, &part)) {
        return false;
    }
    if (number_size > 1 && part.data[0] == 0) {
        return false; /* there is a shorter form */
    }
    for (size_t i = 0; i < number_size; i++) {
        header->number = header->number << 8 | part.data[i];
    }
    header->has_number = number_size > 0;

    if ((flags & HEADER_ID_CONTEXT) != 0) {
        if (!take(&value, 1, &part) || !take(&value, part.data[0], &header->id_context)) {
            return false;
        }
        header->has_id_context = true;
    }

    /* The kid is all that is left. */
    header->has_kid = (flags & HEADER_KID) != 0;
    header->kid = value;
    return header->has_kid || value.size == 0;
}

static nona_bytes write_header(const struct header *header, uint8_t buffer[HEADER_SIZE])
{
    uint8_t flags = 0;
    size_t size = 1;
    if (header->has_number) {
        const struct shortest number = partial_iv(header->number);
        flags = number.size;
        memcpy(buffer + size, number.bytes, number.size);
        size += number.size;
    }
    if (header->has_id_context) {
        flags |= HEADER_ID_CONTEXT;
        buffer[size++] = (uint8_t)header->id_context.size;
        if (header->id_context.size > 0) {
            memcpy(buffer + size, header->id_context.data, header->id_context.size);
        }
        size += header->id_context.size;
    }
    if (header->has_kid) {
        flags |= HEADER_KID;
        if (header->kid.size > 0) {
            memcpy(buffer + size, header->kid.data, header->kid.size);
        }
        size += header->kid.size;
    }
    buffer[0] = flags;
    return (nona_bytes){buffer, size};
}

/* Encryption */

/*
 * Which request a message belongs to: the node that sent it, and its number. A
 * request belongs to itself.
 */
struct asked {
    nona_bytes by;
    uint64_t number;
};

/*
 * RFC 8613, section 5.2: the length of the ID, the ID and the number, each filled
 * up with zeros from the left, and combined with the Common IV.
 */
static nona_bytes write_nonce(const nona_oscore_context *context, const nona_aead_facts *facts,
                              nona_bytes id, uint64_t number,
                              uint8_t nonce[NONA_AEAD_MAX_NONCE_SIZE])
{
    memcpy(nonce, context->common_iv, NONA_AEAD_MAX_NONCE_SIZE);
    nonce[0] ^= (uint8_t)id.size;
    const size_t number_at = facts->nonce_size - MAX_NUMBER_SIZE;
    for (size_t i = 0; i < id.size; i++) {
        nonce[number_at - id.size + i] ^= id.data[i];
    }
    for (size_t i = 0; i < MAX_NUMBER_SIZE; i++) {
        nonce[number_at + i] ^= (uint8_t)(number >> (8 * (MAX_NUMBER_SIZE - 1 - i)) & 0xff);
    }
    return (nona_bytes){nonce, facts->nonce_size};
}

/*
 * Writes what is authenticated together with the ciphertext: enc-structure in
 * spec/02-session.cddl.
 */
static nona_bytes write_associated(nona_aead aead, struct asked asked,
                                   uint8_t buffer[STRUCTURE_SIZE])
{
    static const char context[] = "Encrypt0";
    const struct shortest number = partial_iv(asked.number);
    uint8_t inner[STRUCTURE_SIZE];
    nona_cbor_writer writer;
    nona_cbor_item item;
    nona_cbor_begin(&writer, inner, sizeof inner);
    nona_cbor_put_array(&writer, 5);
    nona_cbor_put_int(&writer, 1);
    nona_cbor_put_array(&writer, 1);
    nona_cbor_put_int(&writer, aead);
    nona_cbor_put_bytes(&writer, asked.by.data, asked.by.size);
    nona_cbor_put_bytes(&writer, number.bytes, number.size);
    nona_cbor_put_bytes(&writer, NULL, 0);
    if (nona_cbor_finish(&writer, &item) != NONA_CBOR_OK) {
        return (nona_bytes){NULL, 0}; /* neither this one nor the next can happen */
    }
    nona_cbor_begin(&writer, buffer, STRUCTURE_SIZE);
    nona_cbor_put_array(&writer, 3);
    nona_cbor_put_text(&writer, context, strlen(context));
    nona_cbor_put_bytes(&writer, NULL, 0);
    nona_cbor_put_bytes(&writer, item.data, item.size);
    if (nona_cbor_finish(&writer, &item) != NONA_CBOR_OK) {
        return (nona_bytes){NULL, 0};
    }
    return (nona_bytes){item.data, item.size};
}

/* The part of a protected message that is not encrypted. */
struct envelope {
    uint8_t code;
    bool has_observe;
    nona_bytes observe;
    struct header header;
    nona_coap_options outer;
};

/*
 * Writes a protected message, under the next number, which is used up by it. The
 * number is part of the envelope already.
 */
static nona_oscore_status seal(nona_oscore_context *context, const nona_aead_facts *facts,
                               const struct envelope *envelope, struct asked asked,
                               nona_bytes plaintext, nona_buffer out, nona_coap_message *result)
{
    uint8_t structure[STRUCTURE_SIZE];
    const nona_bytes associated = write_associated(context->aead, asked, structure);
    if (associated.size == 0) {
        return NONA_OSCORE_FAILED;
    }

    /* The options in the order of their numbers. */
    uint8_t header[HEADER_SIZE];
    nona_coap_writer writer;
    nona_coap_begin(&writer, out, envelope->code);
    nona_coap_options outer = envelope->outer;
    nona_coap_option option;
    bool more = nona_coap_next(&outer, &option);
    for (; more && option.number < NONA_COAP_OBSERVE; more = nona_coap_next(&outer, &option)) {
        nona_coap_put_option(&writer, option.number, option.value);
    }
    if (envelope->has_observe) {
        nona_coap_put_option(&writer, NONA_COAP_OBSERVE, envelope->observe);
    }
    for (; more && option.number < NONA_COAP_OSCORE; more = nona_coap_next(&outer, &option)) {
        nona_coap_put_option(&writer, option.number, option.value);
    }
    nona_coap_put_option(&writer, NONA_COAP_OSCORE, write_header(&envelope->header, header));
    for (; more; more = nona_coap_next(&outer, &option)) {
        nona_coap_put_option(&writer, option.number, option.value);
    }

    const size_t size = plaintext.size + facts->tag_size;
    uint8_t *place = nona_coap_put_payload_space(&writer, size);
    if (place != NULL) {
        const uint64_t number = context->numbers.next;
        context->numbers.next = number + 1;
        uint8_t nonce[NONA_AEAD_MAX_NONCE_SIZE];
        const bool done = nona_crypto_seal(
            context->aead, context->protecting,
            write_nonce(context, facts, id_bytes(&context->sender_id), number, nonce), associated,
            plaintext, (nona_buffer){place, size});
        nona_crypto_wipe(nonce, sizeof nonce);
        if (!done) {
            return NONA_OSCORE_FAILED;
        }
    }
    switch (nona_coap_finish(&writer, result)) {
    case NONA_COAP_OK:
        return NONA_OSCORE_OK;
    case NONA_COAP_NO_SPACE:
        result->encoded.size = writer.size;
        return NONA_OSCORE_NO_SPACE;
    default:
        return NONA_OSCORE_FAILED;
    }
}

/*
 * Decrypts a message that was protected by the node with this ID under this
 * number. If the buffer is too small, *plaintext gets the size that is needed.
 */
static nona_oscore_status unseal(nona_oscore_context *context, const nona_aead_facts *facts,
                                 nona_bytes id, uint64_t number, struct asked asked,
                                 nona_bytes sealed, nona_buffer out, nona_bytes *plaintext)
{
    const nona_buffer place = {out.data, sealed.size - facts->tag_size};
    *plaintext = (nona_bytes){place.data, place.size};
    if (out.size < place.size) {
        return NONA_OSCORE_NO_SPACE;
    }
    uint8_t structure[STRUCTURE_SIZE];
    const nona_bytes associated = write_associated(context->aead, asked, structure);
    if (associated.size == 0) {
        return NONA_OSCORE_FAILED;
    }
    uint8_t nonce[NONA_AEAD_MAX_NONCE_SIZE];
    const nona_open_result opened =
        nona_crypto_open(context->aead, context->opening,
                         write_nonce(context, facts, id, number, nonce), associated, sealed, place);
    nona_crypto_wipe(nonce, sizeof nonce);
    if (opened == NONA_NOT_AUTHENTIC) {
        context->numbers.failures++;
        return NONA_OSCORE_NOT_AUTHENTIC;
    }
    return opened == NONA_OPENED ? NONA_OSCORE_OK : NONA_OSCORE_FAILED;
}

/* Content that may be protected, and content that may be given out (sections 1.2 and 1.8) */

static bool may_be_outside(uint16_t number)
{
    return number == NONA_COAP_URI_HOST || number == NONA_COAP_URI_PORT ||
           number == NONA_COAP_PROXY_SCHEME;
}

static bool may_be_inside(uint16_t number)
{
    return !may_be_outside(number) && number != NONA_COAP_OSCORE && number != NONA_COAP_PROXY_URI;
}

/* Whether every option passes the test. */
static bool all_options(nona_coap_options options, bool (*passes)(uint16_t number))
{
    nona_coap_option option;
    while (nona_coap_next(&options, &option)) {
        if (!passes(option.number)) {
            return false;
        }
    }
    return true;
}

/* Whether this can be the Echo value of an application. */
static bool is_of_application(nona_bytes echo)
{
    return echo.size >= NONA_OSCORE_MIN_ECHO_SIZE && echo.size <= NONA_OSCORE_MAX_ECHO_SIZE;
}

/*
 * Whether a request may contain this Echo value (section 1.5). Under another key,
 * or before it was asked for, a short one could prove an old request later.
 */
static bool may_go_back(const nona_oscore_context *context, nona_bytes echo)
{
    const nona_bytes last = {context->echo, context->echo_size};
    return is_of_application(echo) || (echo.size > 0 && same(echo, last));
}

/* Neither Observe nor Echo may be there twice. */

static bool is_good_request(const nona_oscore_context *context, nona_coap_message request,
                            nona_coap_options outer)
{
    nona_bytes observe = {0}, echo = {0};
    const size_t observes = nona_coap_find(request.options, NONA_COAP_OBSERVE, &observe);
    const size_t echoes = nona_coap_find(request.options, NONA_COAP_ECHO, &echo);
    const bool follow_or_stop = observe.size == 0 || (observe.size == 1 && observe.data[0] == 1);
    return nona_coap_is_request(request.code) && all_options(outer, may_be_outside) &&
           all_options(request.options, may_be_inside) && observes <= 1 && follow_or_stop &&
           (echoes == 0 || (echoes == 1 && may_go_back(context, echo)));
}

static bool is_good_response(nona_coap_message response, bool follows)
{
    nona_bytes observe = {0}, echo = {0};
    const size_t observes = nona_coap_find(response.options, NONA_COAP_OBSERVE, &observe);
    const size_t echoes = nona_coap_find(response.options, NONA_COAP_ECHO, &echo);
    return nona_coap_is_response(response.code) && all_options(response.options, may_be_inside) &&
           observes <= (follows ? 1 : 0) && observe.size == 0 &&
           (echoes == 0 || (echoes == 1 && is_of_application(echo)));
}

/*
 * Whether an accepted request asks to follow. An option of the wrong length
 * counts as if it was not there, and an integer may have leading zeros (RFC 7252,
 * sections 5.4.3 and 3.2).
 */
static bool asks_to_follow(nona_coap_message request)
{
    nona_bytes observe = {0};
    if (nona_coap_find(request.options, NONA_COAP_OBSERVE, &observe) == 0 || observe.size > 3) {
        return false;
    }
    for (size_t i = 0; i < observe.size; i++) {
        if (observe.data[i] != 0) {
            return false;
        }
    }
    return true;
}

static bool has_oscore_option(nona_coap_message message)
{
    nona_bytes ignored;
    return nona_coap_find(message.options, NONA_COAP_OSCORE, &ignored) > 0;
}

/*
 * The latest answer that an exchange has accepted, in ascending order: an answer
 * has to be greater than the one before. An exchange that is filled with zeros is
 * a closed one.
 */
enum {
    LATEST_CLOSED = 0,     /* no other can follow */
    LATEST_NONE = 1,       /* there was none yet */
    LATEST_UNNUMBERED = 2, /* it had no number; it counts as the oldest */
    LATEST_NUMBER_ZERO = 3 /* and so on for the numbers above */
};

/* Sending */

/* Whether this content is short enough for the algorithm. */
static bool is_short(const nona_aead_facts *facts, nona_bytes content)
{
    return content.size <= facts->max_size - facts->tag_size;
}

nona_oscore_status nona_oscore_protect_request(nona_oscore_context *context, nona_bytes request,
                                               nona_coap_options outer, nona_buffer out,
                                               nona_coap_message *result,
                                               nona_oscore_exchange *exchange)
{
    *result = (nona_coap_message){0};
    const nona_aead_facts *facts = nona_aead_facts_of(context->aead);
    if (facts == NULL) {
        return NONA_OSCORE_FAILED;
    }
    nona_coap_message message;
    if (nona_coap_read(request, &message) != NONA_COAP_OK ||
        !is_good_request(context, message, outer)) {
        return NONA_OSCORE_BAD_CONTENT;
    }
    nona_oscore_status status =
        is_short(facts, request) ? may_exchange(&context->numbers, facts) : NONA_OSCORE_TOO_LONG;
    if (status != NONA_OSCORE_OK) {
        return status;
    }
    const uint64_t number = context->numbers.next;
    struct envelope envelope = {
        .header = {.number = number,
                   .has_number = true,
                   .id_context = {context->id_context, context->id_context_size},
                   .has_id_context = context->has_id_context,
                   .kid = id_bytes(&context->sender_id),
                   .has_kid = true},
        .outer = outer,
    };
    envelope.has_observe =
        nona_coap_find(message.options, NONA_COAP_OBSERVE, &envelope.observe) > 0;
    envelope.code = envelope.has_observe ? NONA_COAP_FETCH : NONA_COAP_POST;
    const struct asked asked = {id_bytes(&context->sender_id), number};
    status = seal(context, facts, &envelope, asked, request, out, result);
    if (status == NONA_OSCORE_OK) {
        *exchange = (nona_oscore_exchange){
            .number = number,
            .latest = LATEST_NONE,
            .follows = envelope.has_observe && envelope.observe.size == 0,
        };
    }
    return status;
}

static nona_oscore_status respond(nona_oscore_context *context, const nona_aead_facts *facts,
                                  uint64_t request, nona_bytes response, bool is_notification,
                                  nona_buffer out, nona_coap_message *result)
{
    const nona_oscore_status status =
        is_short(facts, response) ? has_numbers(&context->numbers, facts, 1) : NONA_OSCORE_TOO_LONG;
    if (status != NONA_OSCORE_OK) {
        return status;
    }
    /* The three lowest bytes, by which others can order notifications. */
    const struct shortest observe = integer(context->numbers.next & 0xffffff);
    const struct envelope envelope = {
        .code = is_notification ? NONA_COAP_CONTENT : NONA_COAP_CHANGED,
        .has_observe = is_notification,
        .observe = shortest_bytes(&observe),
        .header = {.number = context->numbers.next, .has_number = true},
    };
    const struct asked asked = {id_bytes(&context->recipient_id), request};
    return seal(context, facts, &envelope, asked, response, out, result);
}

nona_oscore_status nona_oscore_protect_response(nona_oscore_context *context,
                                                const nona_oscore_origin *origin,
                                                nona_bytes response, nona_buffer out,
                                                nona_coap_message *result)
{
    *result = (nona_coap_message){0};
    const nona_aead_facts *facts = nona_aead_facts_of(context->aead);
    if (facts == NULL) {
        return NONA_OSCORE_FAILED;
    }
    if (!origin->accepted) {
        return origin->unproven ? NONA_OSCORE_UNPROVEN : NONA_OSCORE_FAILED;
    }
    nona_coap_message message;
    if (nona_coap_read(response, &message) != NONA_COAP_OK ||
        !is_good_response(message, origin->follows)) {
        return NONA_OSCORE_BAD_CONTENT;
    }
    nona_bytes ignored;
    const bool is_notification =
        nona_coap_find(message.options, NONA_COAP_OBSERVE, &ignored) > 0;
    return respond(context, facts, origin->number, response, is_notification, out, result);
}

nona_oscore_status nona_oscore_challenge(nona_oscore_context *context,
                                         const nona_oscore_origin *origin, nona_buffer out,
                                         nona_coap_message *result)
{
    *result = (nona_coap_message){0};
    const nona_aead_facts *facts = nona_aead_facts_of(context->aead);
    if (facts == NULL) {
        return NONA_OSCORE_FAILED;
    }
    if (!origin->unproven) {
        return NONA_OSCORE_FAILED;
    }
    const struct shortest echo = integer(context->numbers.start);
    uint8_t buffer[16];
    nona_coap_writer writer;
    nona_coap_message challenge;
    nona_coap_begin(&writer, (nona_buffer){buffer, sizeof buffer}, NONA_COAP_UNAUTHORIZED);
    nona_coap_put_option(&writer, NONA_COAP_ECHO, shortest_bytes(&echo));
    if (nona_coap_finish(&writer, &challenge) != NONA_COAP_OK) {
        return NONA_OSCORE_FAILED;
    }
    return respond(context, facts, origin->number, challenge.encoded, false, out, result);
}

/* Receiving */

/*
 * Takes a protected message apart into what its OSCORE option states and its
 * ciphertext.
 */
static nona_oscore_status take_apart(const nona_aead_facts *facts, nona_coap_message received,
                                     struct header *header)
{
    nona_bytes value = {0};
    const size_t count = nona_coap_find(received.options, NONA_COAP_OSCORE, &value);
    if (count == 0) {
        return NONA_OSCORE_NOT_PROTECTED;
    }
    if (count > 1 || received.payload.size <= facts->tag_size || !read_header(value, header)) {
        return NONA_OSCORE_MALFORMED;
    }
    return NONA_OSCORE_OK;
}

/*
 * Whether the sender and the ID Context that a message states are the right ones.
 * A response may leave out both, and a request the second.
 */
static bool names_this_context(const nona_oscore_context *context, const struct header *header)
{
    const nona_bytes id_context = {context->id_context, context->id_context_size};
    return (!header->has_kid || same(header->kid, id_bytes(&context->recipient_id))) &&
           (!header->has_id_context ||
            (context->has_id_context && same(header->id_context, id_context)));
}

/* Whether an answer from the other node may be opened. */
static nona_oscore_status may_open(const nona_oscore_numbers *numbers,
                                   const nona_aead_facts *facts)
{
    if (numbers->failures >= facts->max_failures) {
        return NONA_OSCORE_WORN_OUT;
    }
    /*
     * Every start has to cost numbers. Otherwise two of them could look the same,
     * and forged messages could be tried out without end.
     */
    return numbers->stored == numbers->start ? NONA_OSCORE_STORE_FIRST : NONA_OSCORE_OK;
}

/* The message with this number was protected after the start, and so were all later ones. */
static void note_fresh(nona_oscore_numbers *numbers, uint64_t number)
{
    if (number < numbers->fresh) {
        numbers->fresh = number;
    }
}

/* Wipes what was decrypted, because the caller must not see it. */
static nona_oscore_status keep_back(nona_buffer out, nona_bytes plaintext,
                                    nona_oscore_status status)
{
    nona_crypto_wipe(out.data, plaintext.size);
    return status;
}

/* Whether an authentic request is certain to be from after the start (section 1.5). */
static bool is_proven(nona_oscore_numbers *numbers, uint64_t number, nona_coap_message request)
{
    const struct shortest expected = integer(numbers->start);
    nona_bytes echo;
    if (nona_coap_find(request.options, NONA_COAP_ECHO, &echo) > 0 &&
        same(echo, shortest_bytes(&expected))) {
        note_fresh(numbers, number);
    }
    return number >= numbers->fresh;
}

/* Reads what a request states: the first three checks of section 1.8. */
static nona_oscore_status take_request_apart(const nona_oscore_context *context,
                                             const nona_aead_facts *facts,
                                             nona_coap_message received, struct header *header)
{
    const nona_oscore_status status = take_apart(facts, received, header);
    if (status != NONA_OSCORE_OK) {
        return status;
    }
    if (!header->has_number || !header->has_kid) {
        return NONA_OSCORE_MALFORMED;
    }
    return names_this_context(context, header) ? NONA_OSCORE_OK : NONA_OSCORE_UNKNOWN_CONTEXT;
}

bool nona_oscore_is_stated_in(const nona_oscore_context *context, nona_coap_message request)
{
    const nona_aead_facts *facts = nona_aead_facts_of(context->aead);
    struct header header;
    return facts != NULL &&
           take_request_apart(context, facts, request, &header) == NONA_OSCORE_OK;
}

nona_oscore_status nona_oscore_verify_request(nona_oscore_context *context,
                                              nona_coap_message received, nona_buffer out,
                                              nona_coap_message *result,
                                              nona_oscore_origin *origin)
{
    *result = (nona_coap_message){0};
    const nona_aead_facts *facts = nona_aead_facts_of(context->aead);
    if (facts == NULL) {
        return NONA_OSCORE_FAILED;
    }
    struct header header;
    nona_oscore_status status = take_request_apart(context, facts, received, &header);
    if (status != NONA_OSCORE_OK) {
        return status;
    }
    if (received.payload.size > facts->max_size) {
        return NONA_OSCORE_TOO_LONG;
    }
    if (header.number < context->numbers.lowest) {
        return NONA_OSCORE_NOT_NEW;
    }
    status = may_exchange(&context->numbers, facts);
    if (status != NONA_OSCORE_OK) {
        return status;
    }

    nona_bytes plaintext;
    const nona_bytes sender = id_bytes(&context->recipient_id);
    const struct asked asked = {sender, header.number};
    status =
        unseal(context, facts, sender, header.number, asked, received.payload, out, &plaintext);
    if (status != NONA_OSCORE_OK) {
        result->encoded.size = status == NONA_OSCORE_NO_SPACE ? plaintext.size : 0;
        return status;
    }
    accept_above(&context->numbers, header.number);

    nona_coap_message request;
    if (nona_coap_read(plaintext, &request) != NONA_COAP_OK ||
        !nona_coap_is_request(request.code) || has_oscore_option(request)) {
        return keep_back(out, plaintext, NONA_OSCORE_BAD_CONTENT);
    }
    *origin = (nona_oscore_origin){.number = header.number};
    if (!is_proven(&context->numbers, header.number, request)) {
        origin->unproven = true;
        return keep_back(out, plaintext, NONA_OSCORE_UNPROVEN);
    }
    origin->accepted = true;
    origin->follows = asks_to_follow(request);
    *result = request;
    return NONA_OSCORE_OK;
}

bool nona_oscore_is_open(const nona_oscore_exchange *exchange)
{
    return exchange->latest != LATEST_CLOSED;
}

bool nona_oscore_is_older(const nona_oscore_exchange *exchange, nona_coap_message message)
{
    nona_bytes value;
    struct header header;
    const bool has_number = nona_coap_find(message.options, NONA_COAP_OSCORE, &value) > 0 &&
                            read_header(value, &header) && header.has_number;
    return !has_number || exchange->latest < LATEST_NUMBER_ZERO + header.number;
}

nona_oscore_status nona_oscore_verify_response(nona_oscore_context *context,
                                               nona_oscore_exchange *exchange,
                                               nona_coap_message received, nona_buffer out,
                                               nona_coap_message *result)
{
    *result = (nona_coap_message){0};
    const nona_aead_facts *facts = nona_aead_facts_of(context->aead);
    if (facts == NULL) {
        return NONA_OSCORE_FAILED;
    }
    struct header header;
    nona_oscore_status status = take_apart(facts, received, &header);
    if (status != NONA_OSCORE_OK) {
        return status;
    }
    if (!names_this_context(context, &header)) {
        return NONA_OSCORE_UNKNOWN_CONTEXT;
    }
    if (received.payload.size > facts->max_size) {
        return NONA_OSCORE_TOO_LONG;
    }
    const uint64_t position =
        header.has_number ? LATEST_NUMBER_ZERO + header.number : LATEST_UNNUMBERED;
    if (!nona_oscore_is_open(exchange) || position <= exchange->latest) {
        return NONA_OSCORE_NOT_NEW;
    }
    status = may_open(&context->numbers, facts);
    if (status != NONA_OSCORE_OK) {
        return status;
    }

    /* Without a number of its own it has the nonce of the request. */
    const struct asked asked = {id_bytes(&context->sender_id), exchange->number};
    const nona_bytes id = header.has_number ? id_bytes(&context->recipient_id) : asked.by;
    const uint64_t number = header.has_number ? header.number : asked.number;
    nona_bytes plaintext;
    status = unseal(context, facts, id, number, asked, received.payload, out, &plaintext);
    if (status != NONA_OSCORE_OK) {
        result->encoded.size = status == NONA_OSCORE_NO_SPACE ? plaintext.size : 0;
        return status;
    }

    nona_coap_message response;
    nona_bytes ignored;
    if (nona_coap_read(plaintext, &response) != NONA_COAP_OK ||
        !nona_coap_is_response(response.code) || has_oscore_option(response)) {
        return keep_back(out, plaintext, NONA_OSCORE_BAD_CONTENT);
    }
    const bool is_notification =
        nona_coap_find(response.options, NONA_COAP_OBSERVE, &ignored) > 0;
    if (is_notification && !exchange->follows) {
        return keep_back(out, plaintext, NONA_OSCORE_BAD_CONTENT);
    }
    exchange->latest = is_notification ? position : LATEST_CLOSED;

    /* If the request was sent after the start, so was the response (section 1.5). */
    if (header.has_number && exchange->number >= context->numbers.start) {
        note_fresh(&context->numbers, header.number);
    }

    /* A short Echo value may go back from now on, and only this one (section 1.5). */
    nona_bytes echo = {0};
    nona_coap_find(response.options, NONA_COAP_ECHO, &echo);
    if (echo.size > 0 && echo.size <= sizeof context->echo) {
        memcpy(context->echo, echo.data, echo.size);
        context->echo_size = (uint8_t)echo.size;
    }
    *result = response;
    return NONA_OSCORE_OK;
}
