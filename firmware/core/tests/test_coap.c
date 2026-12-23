/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/* What the test vectors for CoAP messages do not cover: the writer, and options alone. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
    test_options_alone();
    test_find();
    test_codes();
    return failures == 0 ? 0 : 1;
}
