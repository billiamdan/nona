/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * What the test vectors for CoAP messages and blocks do not cover: the writer, options alone,
 * and what is left of a result after a refusal.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nona/block.h"
#include "nona/coap.h"

static int failures;

#define CHECK(condition)                                                                           \
    do {                                                                                           \
        if (!(condition)) {                                                                        \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition);                        \
            failures++;                                                                            \
        }                                                                                          \
    } while (0)

#define BYTES(literal) ((nona_bytes){(const uint8_t *)(literal), sizeof(literal) - 1})

static void test_space(void)
{
    /* Every size up to the right one, each in memory of its own. */
    for (size_t size = 0; size <= 13; size++) {
        uint8_t *memory = malloc(size > 0 ? size : 1);
        CHECK(memory != NULL);
        nona_coap_writer writer;
        nona_coap_message message;
        nona_coap_begin(&writer, (nona_buffer){memory, size}, NONA_COAP_GET);
        nona_coap_put_option(&writer, NONA_COAP_URI_PATH, BYTES("temp"));
        nona_coap_put_option(&writer, 300, BYTES(""));
        nona_coap_put_payload(&writer, BYTES("abc"));
        const nona_coap_status status = nona_coap_finish(&writer, &message);
        CHECK(status == (size < 13 ? NONA_COAP_NO_SPACE : NONA_COAP_OK));
        CHECK(writer.size == 13);
        CHECK(message.encoded.size == (size < 13 ? 0 : 13));
        free(memory);
    }
}

static nona_coap_status written(void (*steps)(nona_coap_writer *), size_t *size)
{
    static uint8_t memory[70000];
    nona_coap_writer writer;
    nona_coap_message message;
    nona_coap_begin(&writer, (nona_buffer){memory, sizeof memory}, NONA_COAP_GET);
    steps(&writer);
    const nona_coap_status status = nona_coap_finish(&writer, &message);
    *size = message.encoded.size;
    return status;
}

static const uint8_t zeros[65805];

static void nothing(nona_coap_writer *writer)
{
    (void)writer;
}

static void out_of_order(nona_coap_writer *writer)
{
    nona_coap_put_option(writer, 11, BYTES(""));
    nona_coap_put_option(writer, 6, BYTES(""));
}

static void option_after_payload(nona_coap_writer *writer)
{
    nona_coap_put_payload(writer, BYTES("a"));
    nona_coap_put_option(writer, 6, BYTES(""));
}

static void two_payloads(nona_coap_writer *writer)
{
    nona_coap_put_payload(writer, BYTES("a"));
    nona_coap_put_payload(writer, BYTES("b"));
}

static void payload_after_an_empty_one(nona_coap_writer *writer)
{
    nona_coap_put_payload(writer, BYTES(""));
    nona_coap_put_payload(writer, BYTES("b"));
}

static void empty_payload_after_one(nona_coap_writer *writer)
{
    nona_coap_put_payload(writer, BYTES("a"));
    nona_coap_put_payload(writer, BYTES(""));
}

static void no_space_for_a_payload(nona_coap_writer *writer)
{
    CHECK(nona_coap_put_payload_space(writer, 0) == NULL);
}

static void longest_option(nona_coap_writer *writer)
{
    nona_coap_put_option(writer, 1, (nona_bytes){zeros, 65804});
}

static void too_long_option(nona_coap_writer *writer)
{
    nona_coap_put_option(writer, 1, (nona_bytes){zeros, 65805});
}

static void huge_payload(nona_coap_writer *writer)
{
    CHECK(nona_coap_put_payload_space(writer, SIZE_MAX) == NULL);
}

static void test_impossible(void)
{
    size_t size;
    CHECK(written(nothing, &size) == NONA_COAP_OK && size == 1);
    CHECK(written(out_of_order, &size) == NONA_COAP_IMPOSSIBLE && size == 0);
    CHECK(written(option_after_payload, &size) == NONA_COAP_IMPOSSIBLE);
    CHECK(written(two_payloads, &size) == NONA_COAP_IMPOSSIBLE);
    CHECK(written(payload_after_an_empty_one, &size) == NONA_COAP_IMPOSSIBLE);
    CHECK(written(empty_payload_after_one, &size) == NONA_COAP_IMPOSSIBLE);
    CHECK(written(no_space_for_a_payload, &size) == NONA_COAP_IMPOSSIBLE);
    CHECK(written(longest_option, &size) == NONA_COAP_OK && size == 65808);
    CHECK(written(too_long_option, &size) == NONA_COAP_IMPOSSIBLE);
    CHECK(written(huge_payload, &size) == NONA_COAP_NO_SPACE);
}

/* Every size that changes how an option begins, for its number and for its value. */
static void test_every_size(void)
{
    static uint8_t memory[2000];
    for (uint16_t number = 0; number < 800; number++) {
        for (size_t size = 0; size < 800; size += number < 20 || number > 260 ? 1 : 50) {
            nona_coap_writer writer;
            nona_coap_message message;
            nona_coap_option option;
            nona_coap_begin(&writer, (nona_buffer){memory, sizeof memory}, NONA_COAP_GET);
            nona_coap_put_option(&writer, number, (nona_bytes){zeros, size});
            CHECK(nona_coap_finish(&writer, &message) == NONA_COAP_OK);
            nona_coap_options options = message.options;
            CHECK(nona_coap_next(&options, &option) && option.number == number &&
                  option.value.size == size && options.left.size == 0);
        }
    }
}

/* A message that is refused leaves nothing in the result that somebody could use. */
static void test_refusals(void)
{
    static const uint8_t many[2000];
    nona_coap_message message;
    memset(&message, 7, sizeof message);
    CHECK(nona_coap_read(BYTES("\x01\xf0"), &message) == NONA_COAP_RESERVED);
    CHECK(message.encoded.size == 0 && message.code == 0 && message.options.left.size == 0 &&
          message.payload.size == 0);
    nona_coap_datagram datagram;
    memset(&datagram, 7, sizeof datagram);
    CHECK(nona_coap_read_datagram(BYTES("\x41\x01\x12\x34\x07\xf0"), &datagram) ==
          NONA_COAP_RESERVED);
    CHECK(datagram.token.size == 0 && datagram.id == 0 && datagram.message.code == 0 &&
          datagram.message.options.left.size == 0 && datagram.message.payload.size == 0);
    memset(&datagram, 7, sizeof datagram);
    CHECK(nona_coap_read_datagram((nona_bytes){many, sizeof many}, &datagram) ==
          NONA_COAP_TOO_LONG);
    CHECK(datagram.token.size == 0 && datagram.message.options.left.size == 0);
}

static void test_blocks(void)
{
    static const nona_block none;
    const nona_block first = {0, 16, true}, last = {1, 16, false}, far = {99, 16, false};
    nona_block block = first;
    CHECK(nona_block_read(BYTES("\x01\x02\x03\x04"), &block) == NONA_BLOCK_LENGTH);
    CHECK(block.number == none.number && block.size == 0 && !block.more);
    block = first;
    CHECK(nona_block_after(first, last, &block) == NONA_BLOCK_OTHER && block.size == 0);
    nona_part part = {true, first, 5, 5};
    CHECK(nona_block_cut(16, 16, &far, &part) == NONA_BLOCK_NO_SUCH);
    CHECK(!part.has_block && part.begin == 0 && part.size == 0);
    nona_body body;
    nona_body_begin(&body, 100);
    size_t begin = 5;
    bool is_complete = true;
    CHECK(nona_body_put(&body, &last, NULL, 1, &begin, &is_complete) == NONA_BLOCK_INCOMPLETE);
    CHECK(begin == 0 && !is_complete);

    CHECK(nona_block_answer(NONA_BLOCK_LENGTH) == NONA_COAP_CODE(4, 2));
    CHECK(nona_block_answer(NONA_BLOCK_SIZE) == NONA_COAP_CODE(4, 0));
    CHECK(nona_block_answer(NONA_BLOCK_PAYLOAD) == NONA_COAP_CODE(4, 0));
    CHECK(nona_block_answer(NONA_BLOCK_INCOMPLETE) == NONA_COAP_CODE(4, 8));
    CHECK(nona_block_answer(NONA_BLOCK_TOO_LARGE) == NONA_COAP_CODE(4, 13));
    CHECK(nona_block_answer(NONA_BLOCK_NO_SUCH) == NONA_COAP_CODE(4, 0));
}

static void test_options_alone(void)
{
    nona_coap_options options;
    nona_coap_option option;
    CHECK(nona_coap_read_options(BYTES("\x31\x61\xb3tv1"), &options) == NONA_COAP_OK);
    CHECK(nona_coap_next(&options, &option) && option.number == 3 && option.value.size == 1);
    CHECK(nona_coap_next(&options, &option) && option.number == 14 && option.value.size == 3);
    CHECK(!nona_coap_next(&options, &option) && option.number == 14);
    CHECK(nona_coap_read_options((nona_bytes){NULL, 0}, &options) == NONA_COAP_OK);
    CHECK(!nona_coap_next(&options, &option));
    /* There is no payload here, so its marker is only a wrong option. */
    CHECK(nona_coap_read_options(BYTES("\xff"), &options) == NONA_COAP_RESERVED);
    CHECK(nona_coap_read_options(BYTES("\x31\x61\xff\x01"), &options) == NONA_COAP_RESERVED);
    CHECK(nona_coap_read_options(BYTES("\x31"), &options) == NONA_COAP_TRUNCATED);
    CHECK(nona_coap_read_options(BYTES("\xe0\xff\xff"), &options) == NONA_COAP_NUMBER);
    CHECK(!nona_coap_next(&options, &option));
}

static void test_find(void)
{
    nona_coap_message message;
    nona_bytes value = BYTES("untouched");
    CHECK(nona_coap_read(BYTES("\x01\xb1\x61\x01\x62\x10"), &message) == NONA_COAP_OK);
    CHECK(nona_coap_find(message.options, 10, &value) == 0 && value.size == 9);
    CHECK(nona_coap_find(message.options, 11, &value) == 2 && value.size == 1);
    CHECK(value.data[0] == 'a');
    CHECK(nona_coap_find(message.options, 12, &value) == 1 && value.size == 0);
}

/* Every size of the token, each message in memory of exactly its size. */
static void test_headers(void)
{
    const nona_bytes message = BYTES("\x45\x11\xaa\xff\x07");
    for (size_t size = 0; size <= NONA_COAP_MAX_TOKEN_SIZE; size++) {
        const nona_bytes token = {(const uint8_t *)"\1\2\3\4\5\6\7\10", size};
        uint8_t *memory = malloc(NONA_COAP_HEADROOM + message.size);
        CHECK(memory != NULL);
        memcpy(memory + NONA_COAP_HEADROOM, message.data, message.size);
        const nona_bytes whole = nona_coap_put_header(memory + NONA_COAP_HEADROOM, message.size,
                                                      NONA_COAP_ACK, 0x1234, token);
        nona_coap_datagram datagram;
        CHECK(whole.size == 3 + size + message.size && whole.data >= memory);
        CHECK(nona_coap_read_datagram(whole, &datagram) == NONA_COAP_OK);
        CHECK(datagram.type == NONA_COAP_ACK && datagram.id == 0x1234);
        CHECK(datagram.token.size == size && memcmp(datagram.token.data, token.data, size) == 0);
        CHECK(datagram.message.code == 0x45 && datagram.message.encoded.size == 0);
        CHECK(datagram.message.options.left.size == 2 && datagram.message.payload.size == 1);
        free(memory);
    }
}

static void test_unknown_critical(void)
{
    static const uint16_t known[] = {1, 11, 23};
    nona_coap_message message;
    /* The options 1, 6, 11, 11, 23 and 60 */
    CHECK(nona_coap_read(BYTES("\x01\x10\x50\x50\x00\xc0\xd0\x18"), &message) == NONA_COAP_OK);
    CHECK(nona_coap_unknown_critical(message.options, NULL, 0) == 1);
    CHECK(nona_coap_unknown_critical(message.options, known, 1) == 11);
    CHECK(nona_coap_unknown_critical(message.options, known, 2) == 23);
    CHECK(nona_coap_unknown_critical(message.options, known, 3) == 0);
}

static void test_codes(void)
{
    int requests = 0;
    int responses = 0;
    for (int code = 0; code <= UINT8_MAX; code++) {
        requests += nona_coap_is_request((uint8_t)code);
        responses += nona_coap_is_response((uint8_t)code);
        CHECK(!nona_coap_is_request((uint8_t)code) || !nona_coap_is_response((uint8_t)code));
    }
    CHECK(requests == 31 && responses == 96);
    CHECK(NONA_COAP_CONTENT == 0x45 && NONA_COAP_UNAUTHORIZED == 0x81);
}

int main(void)
{
    test_space();
    test_impossible();
    test_every_size();
    test_refusals();
    test_blocks();
    test_options_alone();
    test_find();
    test_headers();
    test_unknown_critical();
    test_codes();
    return failures == 0 ? 0 : 1;
}
