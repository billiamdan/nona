/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The proof that no two secrets of a handshake are made from the same thing, unless they are
 * meant for the same purpose. Each of the nine purposes in the key schedule has a label that none
 * of the others has. And from what a secret is derived from (kdf-info in spec/02-session.cddl) its
 * label, its context and its size can all be read. That each place in the code uses the label for
 * its own purpose is up to the test vectors.
 *
 * What is proved is write_info in src/edhoc.c, together with the writer in src/cbor.c. Only the
 * last check of the writer is a model here. cbor.c in this folder is about that one.
 */

#include "../src/edhoc.c"
#include "claims.h"

/* An integer below 65,536 has one, two or three bytes, and the first one says which. */
static uint32_t integer_at(const uint8_t *data, size_t *size)
{
    *size = data[0] < 24 ? 1 : data[0] == 0x18 ? 2 : 3;
    return *size == 1 ? data[0] : *size == 2 ? data[1] : (uint32_t)(data[1] << 8 | data[2]);
}

/*
 * Those of the key schedule: RFC 9528, figure 6, and that of the draft at the end. What is exported
 * has labels of its own, but it comes out of a secret that serves nothing else.
 */
static const uint16_t labels[] = {
    LABEL_KEYSTREAM_2, LABEL_KEY_3,   LABEL_NONCE_3,  LABEL_SALT_4,      LABEL_OUT,
    LABEL_KEY_4,       LABEL_NONCE_4, LABEL_EXPORTER, LABEL_KEYSTREAM_3,
};

void step_labels(void)
{
    const size_t one = nondet_size(), other = nondet_size();
    ASSUME(one < sizeof labels / sizeof labels[0] && other < one);
    REACHED("two purposes");
    CLAIM(labels[one] != labels[other], "they have different labels");
}

void step_write_info(void)
{
    uint8_t digest[NONA_HASH_MAX_SIZE], buffer[INFO_SIZE];
    const uint16_t label = nondet_uint16();
    /* The digest of a transcript, or what an application gives, which is not longer. */
    const nona_bytes context = {digest, nondet_size()};
    const size_t length = nondet_size();
    ASSUME(context.size <= sizeof digest && length <= UINT16_MAX);
    const nona_bytes info = write_info(label, context, length, buffer);
    if (info.size == 0) {
        return;
    }
    REACHED("something to derive from");
    size_t at, size;
    CLAIM(info.data == buffer && integer_at(buffer, &at) == label, "the label comes first");
    const size_t head = context.size < 24 ? 1 : 2;
    CLAIM(buffer[at] == (head == 1 ? 0x40 + context.size : 0x58) &&
              (head == 1 || buffer[at + 1] == context.size),
          "then the size of the context");
    const size_t place = nondet_size();
    ASSUME(place < context.size || context.size == 0);
    CLAIM(context.size == 0 || buffer[at + head + place] == digest[place], "and the context");
    const size_t end = at + head + context.size;
    CLAIM(integer_at(buffer + end, &size) == length && end + size == info.size,
          "and in the end the size of the secret");
}

/* It checks nothing here but whether everything has fitted. */
nona_cbor_status model_nona_cbor_finish_sequence(const nona_cbor_writer *writer,
                                                 nona_cbor_items *items)
{
    const bool fits = writer->size <= writer->capacity;
    *items = fits ? (nona_cbor_items){writer->data, writer->size} : (nona_cbor_items){NULL, 0};
    return fits ? NONA_CBOR_OK : NONA_CBOR_NO_SPACE;
}
