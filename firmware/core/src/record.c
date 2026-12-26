/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/* The structures are in spec/01-credentials.cddl. */

#include "nona/record.h"

#include <string.h>

/* The labels of the two header parameters: the type of a record, and an algorithm. */
enum { TYP = 16, ALG = 1 };

/* What a COSE_Key says about its type and its curve, and the labels in it. */
enum { KTY = 1, KEY_ALG = 3, CRV = -1, X = -2, Y = -3 };
enum { EC2 = 2, P_256 = 1 };

enum { COORDINATE_SIZE = 32, POINT_SIZE = 1 + 2 * COORDINATE_SIZE, UNCOMPRESSED = 4 };

/* Taking items apart, from the first to the last */

/* The next entry of a map, if it has this label. */
static bool next_entry(nona_cbor_items *entries, int64_t label, nona_cbor_item *value)
{
    nona_cbor_item key;
    int64_t found;
    return nona_cbor_next(entries, &key) && nona_cbor_get_int(key, &found) && found == label &&
           nona_cbor_next(entries, value);
}

static bool next_entry_is(nona_cbor_items *entries, int64_t label, int64_t wanted)
{
    nona_cbor_item value;
    int64_t found;
    return next_entry(entries, label, &value) && nona_cbor_get_int(value, &found) &&
           found == wanted;
}

static bool next_bytes(nona_cbor_items *items, nona_cbor_item *item, nona_bytes *content)
{
    return nona_cbor_next(items, item) &&
           nona_cbor_get_bytes(*item, &content->data, &content->size);
}

static bool next_is_empty_map(nona_cbor_items *items)
{
    nona_cbor_item item;
    nona_cbor_items entries;
    return nona_cbor_next(items, &item) && nona_cbor_get_map(item, &entries) && entries.size == 0;
}

/* The only parameter in a protected header, if it has this label. */
static bool read_header(nona_bytes header, int64_t label, nona_cbor_item *value)
{
    nona_cbor_item map;
    nona_cbor_items entries;
    return nona_cbor_read_item(header.data, header.size, &map) == NONA_CBOR_OK &&
           nona_cbor_get_map(map, &entries) && next_entry(&entries, label, value) &&
           entries.size == 0;
}

/* Keys */

static bool next_coordinate(nona_cbor_items *entries, int64_t label, const uint8_t **coordinate)
{
    nona_cbor_item value;
    size_t size;
    return next_entry(entries, label, &value) && nona_cbor_get_bytes(value, coordinate, &size) &&
           size == COORDINATE_SIZE;
}

bool nona_cose_key_read(nona_cbor_item item, nona_cose_key *key)
{
    nona_cbor_items entries;
    key->algorithm = NONA_SIGNATURE_ESP256;
    return nona_cbor_get_map(item, &entries) && next_entry_is(&entries, KTY, EC2) &&
           next_entry_is(&entries, KEY_ALG, NONA_SIGNATURE_ESP256) &&
           next_entry_is(&entries, CRV, P_256) && next_coordinate(&entries, X, &key->x) &&
           next_coordinate(&entries, Y, &key->y) && entries.size == 0;
}

/* The same key in the form of nona/crypto.h. */
static nona_bytes point_of(const nona_cose_key *key, uint8_t point[POINT_SIZE])
{
    point[0] = UNCOMPRESSED;
    memcpy(point + 1, key->x, COORDINATE_SIZE);
    memcpy(point + 1 + COORDINATE_SIZE, key->y, COORDINATE_SIZE);
    return (nona_bytes){point, POINT_SIZE};
}

static nona_record_status status_of(nona_key_verdict verdict)
{
    switch (verdict) {
    case NONA_KEY_GOOD: return NONA_RECORD_OK;
    case NONA_KEY_BAD: return NONA_RECORD_BAD_KEY;
    default: return NONA_RECORD_FAILED;
    }
}

nona_record_status nona_cose_key_check(const nona_cose_key *key)
{
    uint8_t point[POINT_SIZE];
    return status_of(nona_crypto_check_verifying_key(key->algorithm, point_of(key, point)));
}

nona_record_status nona_cose_key_write(nona_signature algorithm, nona_bytes public_key,
                                       nona_buffer out, nona_bytes *key)
{
    *key = (nona_bytes){NULL, 0};
    const nona_record_status status =
        status_of(nona_crypto_check_verifying_key(algorithm, public_key));
    if (status != NONA_RECORD_OK) {
        return status;
    }
    nona_cbor_writer writer;
    nona_cbor_item written;
    nona_cbor_begin(&writer, out.data, out.size);
    nona_cbor_put_map(&writer, 5);
    nona_cbor_put_int(&writer, KTY);
    nona_cbor_put_int(&writer, EC2);
    nona_cbor_put_int(&writer, KEY_ALG);
    nona_cbor_put_int(&writer, algorithm);
    nona_cbor_put_int(&writer, CRV);
    nona_cbor_put_int(&writer, P_256);
    nona_cbor_put_int(&writer, X);
    nona_cbor_put_bytes(&writer, public_key.data + 1, COORDINATE_SIZE);
    nona_cbor_put_int(&writer, Y);
    nona_cbor_put_bytes(&writer, public_key.data + 1 + COORDINATE_SIZE, COORDINATE_SIZE);
    if (nona_cbor_finish(&writer, &written) != NONA_CBOR_OK) {
        return NONA_RECORD_NO_SPACE;
    }
    *key = (nona_bytes){written.data, written.size};
    return NONA_RECORD_OK;
}

/* Whether one of these items has the same bytes. */
static bool is_among(nona_cbor_item item, nona_cbor_items items)
{
    nona_cbor_item other;
    while (nona_cbor_next(&items, &other)) {
        if (item.size == other.size && memcmp(item.data, other.data, item.size) == 0) {
            return true;
        }
    }
    return false;
}

bool nona_cose_keys_are(nona_cbor_items keys)
{
    nona_cbor_item item;
    nona_cose_key key;
    if (keys.size == 0) {
        return false;
    }
    while (nona_cbor_next(&keys, &item)) {
        /* What is left are the keys behind this one. */
        if (!nona_cose_key_read(item, &key) || is_among(item, keys)) {
            return false;
        }
    }
    return true;
}

nona_record_status nona_cose_keys_check(nona_cbor_items keys)
{
    nona_record_status status = NONA_RECORD_OK;
    nona_cbor_item item;
    nona_cose_key key;
    while (status == NONA_RECORD_OK && nona_cbor_next(&keys, &item)) {
        status = nona_cose_key_read(item, &key) ? nona_cose_key_check(&key) : NONA_RECORD_FAILED;
    }
    return status;
}

/* Records */

/* One signature with its header. */
struct signature {
    nona_cbor_item header;
    int64_t algorithm;
    nona_bytes bytes;
};

static bool next_signature(nona_cbor_items *signatures, struct signature *signature)
{
    nona_cbor_item item, value;
    nona_cbor_items parts;
    nona_bytes header;
    return nona_cbor_next(signatures, &item) && nona_cbor_get_array(item, &parts) &&
           next_bytes(&parts, &signature->header, &header) && read_header(header, ALG, &value) &&
           nona_cbor_get_int(value, &signature->algorithm) && next_is_empty_map(&parts) &&
           next_bytes(&parts, &item, &signature->bytes) && parts.size == 0;
}

/* Reads everything but the signatures one by one, and the name of the kind. */
static bool read_parts(nona_bytes encoded, nona_record *record, nona_bytes *kind)
{
    nona_cbor_item item;
    nona_cbor_items parts;
    nona_bytes header;
    const char *text;
    if (nona_cbor_read_item(encoded.data, encoded.size, &item) != NONA_CBOR_OK ||
        !nona_cbor_get_array(item, &parts) || !next_bytes(&parts, &record->header, &header) ||
        !read_header(header, TYP, &item) || !nona_cbor_get_text(item, &text, &kind->size) ||
        !next_is_empty_map(&parts) || !next_bytes(&parts, &record->content, &record->payload) ||
        !nona_cbor_next(&parts, &item) || !nona_cbor_get_array(item, &record->signatures)) {
        return false;
    }
    kind->data = (const uint8_t *)text;
    return parts.size == 0;
}

nona_record_status nona_record_read(nona_bytes encoded, const char *kind, size_t most,
                                    nona_record *record)
{
    nona_record read;
    nona_bytes found;
    *record = (nona_record){0};
    if (encoded.size > most) {
        return NONA_RECORD_TOO_LONG;
    }
    if (!read_parts(encoded, &read, &found) || read.signatures.size == 0) {
        return NONA_RECORD_MALFORMED;
    }
    nona_cbor_items signatures = read.signatures;
    struct signature signature;
    while (signatures.size > 0) {
        if (!next_signature(&signatures, &signature)) {
            return NONA_RECORD_MALFORMED;
        }
    }
    if (found.size != strlen(kind) || memcmp(found.data, kind, found.size) != 0) {
        return NONA_RECORD_KIND;
    }
    *record = read;
    return NONA_RECORD_OK;
}

/* Takes a signature and the key that belongs to it. Returns false if they do not fit. */
static bool next_pair(nona_cbor_items *signatures, nona_cbor_items *keys,
                      struct signature *signature, nona_cose_key *key)
{
    nona_cbor_item item;
    return next_signature(signatures, signature) && nona_cbor_next(keys, &item) &&
           nona_cose_key_read(item, key) && signature->algorithm == (int64_t)key->algorithm;
}

/*
 * What a signature covers is an array of five items: a word, the two headers, data from outside, of
 * which there are none, and the payload. An item in the strict form stands in that array just as it
 * stands in the record.
 */
static nona_record_status verify_one(const nona_record *record, const struct signature *signature,
                                     const nona_cose_key *key)
{
    static const uint8_t beginning[] = {0x85, 0x69, 'S', 'i', 'g', 'n', 'a', 't', 'u', 'r', 'e'};
    static const uint8_t no_bytes[] = {0x40};
    const nona_bytes parts[] = {{beginning, sizeof beginning},
                                {record->header.data, record->header.size},
                                {signature->header.data, signature->header.size},
                                {no_bytes, sizeof no_bytes},
                                {record->content.data, record->content.size}};
    uint8_t point[POINT_SIZE];
    switch (nona_crypto_verify(key->algorithm, point_of(key, point), parts,
                               sizeof parts / sizeof *parts, signature->bytes)) {
    case NONA_VERIFIED: return NONA_RECORD_OK;
    case NONA_NOT_VERIFIED: return NONA_RECORD_NOT_AUTHENTIC;
    default: return NONA_RECORD_FAILED;
    }
}

nona_record_status nona_record_verify(const nona_record *record, nona_cbor_items keys)
{
    struct signature signature;
    nona_cose_key key;
    /*
     * Twice through both lists: first to see whether they fit together, and then whether the
     * signatures are right. As long as something is left in one of them, both have to go on. So
     * nothing is right without a signature or without a key.
     */
    for (int round = 0; round < 2; round++) {
        nona_cbor_items signatures = record->signatures, rest = keys;
        do {
            if (!next_pair(&signatures, &rest, &signature, &key)) {
                return NONA_RECORD_SIGNATURES;
            }
            const nona_record_status status =
                round == 0 ? NONA_RECORD_OK : verify_one(record, &signature, &key);
            if (status != NONA_RECORD_OK) {
                return status;
            }
        } while (signatures.size > 0 || rest.size > 0);
    }
    return NONA_RECORD_OK;
}
