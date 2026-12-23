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
