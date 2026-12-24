/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The proof that src/coap.c reads and writes nothing out of bounds, that nothing in
 * it overflows and that it always comes to an end. CBMC checks that by itself in
 * everything that runs here. What is claimed besides is in the calls of CLAIM.
 *
 * It holds for messages, values and buffers of any size. For the loops that go
 * through a message, prove.py says what is true each time one begins, and CBMC
 * shows that it is.
 */

#include "claims.h"
#include "nona/coap.h"

static bool is_inside(nona_bytes part, nona_bytes whole)
{
    return part.data >= whole.data && part.size <= whole.size &&
           (size_t)(part.data - whole.data) <= whole.size - part.size;
}

/* Reading */

void step_read(void)
{
    const nona_bytes encoded = any_bytes();
    nona_coap_message message;
    if (nona_coap_read(encoded, &message) != NONA_COAP_OK) {
        CLAIM(message.encoded.size == 0 && message.options.left.size == 0 &&
                  message.payload.size == 0,
              "what cannot be read is empty");
        return;
    }
    const nona_bytes options = message.options.left, payload = message.payload;
    CLAIM(message.encoded.data == encoded.data && message.encoded.size == encoded.size,
          "it is the whole message");
    CLAIM(message.code == encoded.data[0] && options.data == encoded.data + 1,
          "it begins with the code, and then come the options");
    if (payload.size > 0) {
        REACHED("a message with a payload");
        CLAIM(payload.data == options.data + options.size + 1 &&
                  options.size + payload.size + 2 == encoded.size,
              "after the options come a marker and the payload, and nothing else");
    } else {
        REACHED("a message without one");
        CLAIM(options.size + 1 == encoded.size, "there is nothing after the options");
    }
}

void step_read_options(void)
{
    const nona_bytes encoded = any_bytes();
    nona_coap_options options;
    if (nona_coap_read_options(encoded, &options) == NONA_COAP_OK) {
        REACHED("options");
        CLAIM(options.left.data == encoded.data && options.left.size == encoded.size,
              "they are all there");
    } else {
        CLAIM(options.left.size == 0, "what cannot be read is empty");
    }
}

/* Even if the options have not been checked. */
void step_next(void)
{
    const nona_bytes left = any_bytes();
    nona_coap_options options = {left, nondet_uint16()};
    const uint16_t before = options.number;
    nona_coap_option option;
    if (nona_coap_next(&options, &option)) {
        REACHED("an option");
        CLAIM(is_inside(option.value, left) && is_inside(options.left, left),
              "it stays inside the message");
        CLAIM(options.left.size < left.size, "the list gets shorter");
        CLAIM(option.value.data + option.value.size == options.left.data,
              "the next option begins where this one ends");
        CLAIM(option.number >= before && options.number == option.number, "the numbers ascend");
    } else {
        CLAIM(options.left.data == left.data && options.left.size == left.size,
              "nothing is taken");
    }
}

void step_find(void)
{
    const nona_bytes left = any_bytes();
    const nona_coap_options options = {left, 0};
    nona_bytes value = {0};
    if (nona_coap_find(options, nondet_uint16(), &value) > 0) {
        REACHED("it is found");
        CLAIM(is_inside(value, left), "the value is inside the message");
    } else {
        CLAIM(value.data == NULL, "without one the value stays as it is");
    }
}

/* Writing: one call after any others */

void step_begin(void)
{
    const nona_buffer buffer = any_buffer();
    nona_coap_writer writer;
    nona_coap_begin(&writer, buffer, nondet_byte());
    REACHED("a message is begun");
    CLAIM(writer.size == 1 && writer.buffer.size == buffer.size, "it has the code so far");
}

static nona_coap_writer writer, before;

static void any_writer(void)
{
    writer = (nona_coap_writer){
        .buffer = any_buffer(),
        .size = nondet_size(),
        .number = nondet_uint16(),
        .impossible = nondet_bool(),
        .closed = nondet_bool(),
    };
    before = writer;
}

static void has_written(void)
{
    if (writer.size > before.size && writer.size <= writer.buffer.size) {
        REACHED("something is written");
    }
    CLAIM(writer.size >= before.size, "what did not fit never fits later");
    CLAIM(writer.impossible || !before.impossible, "what is impossible stays impossible");
    CLAIM(writer.closed || !before.closed, "a payload stays where it is");
    CLAIM(writer.impossible || !before.closed, "nothing follows it");
    CLAIM(writer.number >= before.number, "the numbers ascend");
    CLAIM(writer.buffer.data == before.buffer.data && writer.buffer.size == before.buffer.size,
          "it stays in the same buffer");
}

void step_put_option(void)
{
    any_writer();
    const uint16_t number = nondet_uint16();
    nona_coap_put_option(&writer, number, any_bytes());
    CLAIM(writer.impossible || writer.number == number, "the next one goes on from here");
    has_written();
}

void step_put_payload(void)
{
    any_writer();
    nona_coap_put_payload(&writer, any_bytes());
    has_written();
}

void step_put_payload_space(void)
{
    any_writer();
    const size_t size = nondet_size();
    uint8_t *place = nona_coap_put_payload_space(&writer, size);
    if (place != NULL) {
        CLAIM(is_inside((nona_bytes){place, size},
                        (nona_bytes){writer.buffer.data, writer.buffer.size}),
              "the place is inside the buffer");
        CLAIM(writer.size <= writer.buffer.size, "everything before it has fitted");
    }
    has_written();
}

void step_finish(void)
{
    any_writer();
    nona_coap_message message;
    const nona_coap_status status = nona_coap_finish(&writer, &message);
    if (status == NONA_COAP_OK) {
        REACHED("a message is complete");
        CLAIM(message.encoded.data == writer.buffer.data && message.encoded.size == writer.size,
              "it is what was written");
        CLAIM(!writer.impossible, "it is possible");
    } else {
        CLAIM(message.encoded.size == 0, "otherwise there is none");
        CLAIM((status == NONA_COAP_NO_SPACE) ==
                  (!writer.impossible && writer.size > writer.buffer.size),
              "too little space is a reason of its own");
    }
}

/* Both together: what is written can be read, and it is the same */

void step_there_and_back(void)
{
    const uint16_t earlier = nondet_uint16(), number = nondet_uint16();
    const nona_bytes value = any_bytes();
    writer = (nona_coap_writer){.buffer = any_buffer(), .number = earlier};
    nona_coap_put_option(&writer, number, value);
    if (writer.impossible) {
        CLAIM(number < earlier || value.size > 269 + UINT16_MAX, "every other option is possible");
        return;
    }
    if (writer.size > writer.buffer.size) {
        return;
    }

    REACHED("an option is written");
    nona_coap_options options = {{writer.buffer.data, writer.size}, earlier};
    nona_coap_option option = {0};
    CLAIM(nona_coap_next(&options, &option), "it can be read");
    CLAIM(options.left.size == 0, "there is nothing else");
    CLAIM(option.number == number && option.value.size == value.size,
          "number and size are the same");
    const size_t any = nondet_size();
    ASSUME(any < value.size);
    CLAIM(option.value.data[any] == value.data[any], "and so is every byte");
}

/* Datagrams */

/* The second table of section 2.1, which says what goes with a type. */
static bool goes_with(uint8_t type, uint8_t code)
{
    const uint8_t class = code >> 5;
    const bool is_empty = code == 0, is_request = class == 0 && code > 0,
               is_answer = class == 2 || class == 4 || class == 5;
    return type == NONA_COAP_CON   ? is_empty || is_request || is_answer
           : type == NONA_COAP_NON ? is_request || is_answer
           : type == NONA_COAP_ACK ? is_empty || is_answer
                                   : is_empty;
}

/* The last table of that section, without its last line. */
static nona_coap_status verdict_on_header(nona_bytes encoded)
{
    if (encoded.size > 1152) {
        return NONA_COAP_TOO_LONG;
    }
    if (encoded.size < 4) {
        return NONA_COAP_TRUNCATED;
    }
    const uint8_t first = encoded.data[0], code = encoded.data[1], token_size = first % 16;
    return first / 64 != 1                       ? NONA_COAP_VERSION
           : token_size > 8                      ? NONA_COAP_TOKEN_SIZE
           : encoded.size < 4u + token_size      ? NONA_COAP_TRUNCATED
           : !goes_with(first / 16 % 4, code)    ? NONA_COAP_TYPE
           : code == 0 && encoded.size > 4       ? NONA_COAP_NOT_EMPTY
                                                 : NONA_COAP_OK;
}

void step_read_datagram(void)
{
    const nona_bytes encoded = any_bytes();
    nona_coap_datagram datagram;
    const nona_coap_status status = nona_coap_read_datagram(encoded, &datagram);
    const nona_coap_status verdict = verdict_on_header(encoded);
    CLAIM(verdict == NONA_COAP_OK ? status <= NONA_COAP_EMPTY_PAYLOAD : status == verdict,
          "the header decides first, and in this order");
    if (status != NONA_COAP_OK) {
        CLAIM(datagram.token.size == 0 && datagram.message.options.left.size == 0 &&
                  datagram.message.payload.size == 0,
              "what cannot be read is empty");
        return;
    }
    CLAIM(datagram.type == encoded.data[0] / 16 % 4 &&
              datagram.id == encoded.data[2] * 256 + encoded.data[3],
          "the type and the message ID stand in the header");
    const nona_bytes token = datagram.token, options = datagram.message.options.left;
    const nona_bytes payload = datagram.message.payload;
    CLAIM(encoded.size >= 4 && encoded.size <= NONA_COAP_MAX_DATAGRAM_SIZE, "it has a size");
    CLAIM(token.data == encoded.data + 4 && token.size <= NONA_COAP_MAX_TOKEN_SIZE &&
              token.size == (encoded.data[0] & 15),
          "the token comes after the header");
    CLAIM(options.data == token.data + token.size, "and then come the options");
    CLAIM(datagram.message.code == encoded.data[1] && datagram.message.encoded.size == 0,
          "the code stands in the header");
    if (payload.size > 0) {
        REACHED("a datagram with a payload");
        CLAIM(payload.data == options.data + options.size + 1 &&
                  payload.data + payload.size == encoded.data + encoded.size,
              "the payload is the end");
    } else {
        CLAIM(options.data + options.size == encoded.data + encoded.size,
              "or the options are the end");
    }
    const bool is_request = nona_coap_is_request(datagram.message.code);
    if (datagram.message.code == NONA_COAP_EMPTY) {
        REACHED("an empty message");
        CLAIM(encoded.size == 4 && datagram.type != NONA_COAP_NON, "there is nothing in it");
    } else if (datagram.type == NONA_COAP_ACK) {
        REACHED("an answer in an acknowledgement");
        CLAIM(!is_request && nona_coap_is_response(datagram.message.code),
              "an acknowledgement is no request");
    } else {
        CLAIM(datagram.type != NONA_COAP_RST, "a reset is empty");
        CLAIM(is_request || nona_coap_is_response(datagram.message.code), "it is one of the two");
    }
}

/* The header takes up the room in front of the message, and reads back as it was written. */
void step_put_header(void)
{
    const size_t size = nondet_size();
    ASSUME(size >= 1 && size <= NONA_COAP_MAX_DATAGRAM_SIZE);
    uint8_t *memory = any_memory(NONA_COAP_HEADROOM + size);
    uint8_t *message = memory + NONA_COAP_HEADROOM;
    const size_t token_size = nondet_size();
    ASSUME(token_size <= NONA_COAP_MAX_TOKEN_SIZE);
    const nona_bytes token = {any_memory(token_size), token_size};
    const nona_coap_type type = nondet_byte() % 4;
    const uint16_t id = nondet_uint16();
    const uint8_t code = message[0];
    const size_t at = nondet_size();
    const bool is_in_message = at > 0 && at < size, is_in_token = at < token_size;
    const uint8_t before = is_in_message ? message[at] : 0;

    const nona_bytes datagram = nona_coap_put_header(message, size, type, id, token);
    REACHED("a header");
    CLAIM(is_inside(datagram, (nona_bytes){memory, NONA_COAP_HEADROOM + size}),
          "it stays inside the memory");
    CLAIM(datagram.size == 3 + token_size + size, "it has the size of both");
    CLAIM(datagram.data[0] == (0x40 | type << 4 | token_size) && datagram.data[1] == code &&
              (datagram.data[2] << 8 | datagram.data[3]) == id,
          "the header says what it should");
    CLAIM(!is_in_token || datagram.data[4 + at] == token.data[at], "so does the token");
    CLAIM(!is_in_message || datagram.data[3 + token_size + at] == before,
          "the message is the same");
}

void step_write_empty(void)
{
    uint8_t memory[NONA_COAP_EMPTY_SIZE];
    const nona_coap_type type = nondet_byte() % 4;
    const uint16_t id = nondet_uint16();
    nona_coap_write_empty(memory, type, id);
    REACHED("an empty message");
    CLAIM(memory[0] == (0x40 | type << 4) && memory[1] == 0 && (memory[2] << 8 | memory[3]) == id,
          "it says what it should");
}

void step_unknown_critical(void)
{
    const nona_bytes left = any_bytes();
    const nona_coap_options options = {left, 0};
    uint16_t known[3];
    const size_t count = nondet_size();
    ASSUME(count <= 3);
    const uint16_t number = nona_coap_unknown_critical(options, known, count);
    if (number != 0) {
        REACHED("one that is not known");
        CLAIM(number % 2 == 1, "it is critical");
        for (size_t i = 0; i < count; i++) {
            CLAIM(known[i] != number, "and it is not known");
        }
    }
}
