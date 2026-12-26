/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The proof that src/record.c keeps the rules for signed records (spec/01-credentials.md, section
 * 1), whatever arrives and however long it is:
 *
 * - A record is right only if every key of the signer has signed it, and nobody else.
 * - A signature is checked over the headers and the payload that the caller gets, with the key that
 *   stands at the same place.
 * - Nothing is read out of bounds, and every loop ends.
 *
 * What is proved is the code as it is. CBOR is a model (any_cbor.h), and so is the cryptography, at
 * the end of this file: each call can have any result.
 */

#include "../src/record.c"
#include "any_cbor.h"

/* The numbers of the specification, once more, so that nobody changes them by accident. */
enum { PUBLIC_SIZE = 65, LONGEST_KEY = 77 };

/* What the models have seen. */
static struct {
    nona_record record;         /* the one that is checked, ... */
    struct signature signature; /* ... the signature whose turn it is, ... */
    nona_cose_key key;          /* ... and the key at the same place */
    unsigned pairs;             /* how many there have been since the beginning of the lists, ... */
    unsigned verified;          /* ... and how many of these signatures were right */
    bool at_end;                /* both lists have come to an end together */
    nona_verify_result result;
    nona_key_verdict verdict;
} seen;

/* Taking items apart. Each of these takes something from the front, and leaves the rest. */

/* Takes any part of what is left, and so many bytes at least. */
static void take(nona_cbor_items *items, size_t least)
{
    const size_t size = nondet_size();
    ASSUME(size >= least && size <= items->size);
    items->data += size;
    items->size -= size;
    items_left = items->size;
}

/* The entries of a key that were found, one after the other, and what their values had to be. */
static struct {
    int64_t label, wanted;
    const uint8_t *coordinate;
} found[5];
static unsigned found_count;

static void note(int64_t label, int64_t wanted, const uint8_t *coordinate)
{
    if (found_count < 5) {
        found[found_count].label = label;
        found[found_count].wanted = wanted;
        found[found_count].coordinate = coordinate;
    }
    found_count++;
}

/* Whether something was taken from the front and nothing else has changed. */
static bool is_rest_of(nona_cbor_items rest, nona_cbor_items before)
{
    return rest.size < before.size && rest.data + rest.size == before.data + before.size;
}

void step_next_entry_is(void)
{
    nona_cbor_items entries = any_items();
    const nona_cbor_items before = entries;
    const int64_t label = nondet_int64(), wanted = nondet_int64();
    if (next_entry_is(&entries, label, wanted)) {
        REACHED("an entry");
        CLAIM(int_before == label && last_int == wanted, "it has this label and this value");
        CLAIM(is_rest_of(entries, before), "the others come behind it");
    }
}

bool model_next_entry_is(nona_cbor_items *entries, int64_t label, int64_t wanted)
{
    check_items(*entries);
    if (entries->size == 0 || nondet_bool()) {
        return false;
    }
    take(entries, 1);
    note(label, wanted, NULL);
    return true;
}

void step_next_coordinate(void)
{
    nona_cbor_items entries = any_items();
    const nona_cbor_items before = entries;
    const uint8_t *coordinate;
    const int64_t label = nondet_int64();
    if (next_coordinate(&entries, label, &coordinate)) {
        REACHED("a coordinate");
        CLAIM(last_int == label, "it has this label");
        CLAIM(is_rest_of(entries, before), "the others come behind it");
        CLAIM(before.size - entries.size > COORDINATE_SIZE &&
                  coordinate + COORDINATE_SIZE == entries.data,
              "it is the end of what was taken");
    }
}

bool model_next_coordinate(nona_cbor_items *entries, int64_t label, const uint8_t **coordinate)
{
    check_items(*entries);
    if (entries->size <= COORDINATE_SIZE || nondet_bool()) {
        return false;
    }
    take(entries, 1 + COORDINATE_SIZE);
    *coordinate = entries->data - COORDINATE_SIZE; /* the end of what was taken */
    note(label, 0, *coordinate);
    return true;
}

void step_next_bytes(void)
{
    nona_cbor_items items = any_items();
    const nona_cbor_items before = items;
    nona_cbor_item item;
    nona_bytes content;
    if (next_bytes(&items, &item, &content)) {
        REACHED("a byte string");
        CLAIM(is_rest_of(items, before), "the others come behind it");
        CLAIM(item.data == before.data && item.size == before.size - items.size,
              "it is what was taken");
        CLAIM(content.size < item.size && content.data + content.size == items.data,
              "its content is the end of it");
    }
}

bool model_next_bytes(nona_cbor_items *items, nona_cbor_item *item, nona_bytes *content)
{
    check_items(*items);
    if (items->size == 0 || nondet_bool()) {
        return false;
    }
    item->data = items->data;
    item->size = items->size;
    take(items, 1);
    item->size -= items->size;
    content->size = nondet_size();
    ASSUME(content->size < item->size);
    content->data = items->data - content->size;
    return true;
}

void step_next_is_empty_map(void)
{
    nona_cbor_items items = any_items();
    const nona_cbor_items before = items;
    if (next_is_empty_map(&items)) {
        REACHED("an empty map");
        CLAIM(last_map_size == 0, "there is nothing in it");
        CLAIM(is_rest_of(items, before), "the others come behind it");
    }
}

/* How many of them were found. */
static unsigned empty_maps;

bool model_next_is_empty_map(nona_cbor_items *items)
{
    if (!model_next_entry_is(items, 0, 0)) {
        return false;
    }
    empty_maps++;
    return true;
}

void step_read_header(void)
{
    const nona_bytes header = any_bytes_or_none();
    const int64_t label = nondet_int64();
    nona_cbor_item value;
    if (read_header(header, label, &value)) {
        REACHED("a header");
        CLAIM(last_int == label, "its parameter has this label");
        CLAIM(value.size > 0 && is_inside(header.data, header.size, value.data, value.size),
              "the parameter is in there");
        CLAIM(items_left == 0, "and nothing else");
    }
}

bool model_read_header(nona_bytes header, int64_t label, nona_cbor_item *value)
{
    (void)label;
    CLAIM(header.size == 0 || __CPROVER_r_ok(header.data, header.size), "the header is there");
    if (header.size == 0 || nondet_bool()) {
        return false;
    }
    value->size = nondet_size();
    ASSUME(value->size > 0 && value->size <= header.size);
    value->data = header.data + (header.size - value->size);
    return true;
}

/* Keys */

/* One of the things that were looked at was not as it should be. */
static bool is_one_bad;

static nona_cose_key any_key(void)
{
    return (nona_cose_key){NONA_SIGNATURE_ESP256, any_memory(COORDINATE_SIZE),
                           any_memory(COORDINATE_SIZE)};
}

void step_cose_key_read(void)
{
    const nona_cbor_item item = any_item();
    nona_cose_key key;
    found_count = 0;
    if (nona_cose_key_read(item, &key)) {
        REACHED("a key");
        CLAIM(key.algorithm == NONA_SIGNATURE_ESP256, "it is one for this algorithm");
        /* These are the numbers of the specification. */
        CLAIM(found_count == 5 && items_left == 0, "it has these five entries and no other one");
        CLAIM(found[0].label == 1 && found[0].wanted == 2 && found[1].label == 3 &&
                  found[1].wanted == -9 && found[2].label == -1 && found[2].wanted == 1,
              "it names its type, its algorithm and its curve");
        CLAIM(found[3].label == -2 && found[3].coordinate == key.x && found[4].label == -3 &&
                  found[4].coordinate == key.y,
              "x and y are what is called that");
        CLAIM(is_inside(item.data, item.size, key.x, COORDINATE_SIZE) &&
                  is_inside(item.data, item.size, key.y, COORDINATE_SIZE),
              "its coordinates are in there");
    }
}

/*
 * How far a list of keys was looked at, and how far the keys in it were checked. Both go from the
 * first key to the last.
 */
static const uint8_t *looked_until, *checked_until;

/* The coordinates are somewhere in the item. Where they are is up to the step above. */
bool model_nona_cose_key_read(nona_cbor_item item, nona_cose_key *key)
{
    check_item(item);
    if (looked_until == item.data) {
        looked_until = item.data + item.size;
    }
    if (item.size < 2 * COORDINATE_SIZE || nondet_bool()) {
        is_one_bad = true;
        return false;
    }
    *key = (nona_cose_key){NONA_SIGNATURE_ESP256, item.data,
                           item.data + (item.size - COORDINATE_SIZE)};
    return true;
}

void step_cose_key_check(void)
{
    seen.key = any_key();
    const nona_record_status status = nona_cose_key_check(&seen.key);
    CLAIM((status == NONA_RECORD_OK) == (seen.verdict == NONA_KEY_GOOD), "only a good one passes");
    CLAIM((status == NONA_RECORD_BAD_KEY) == (seen.verdict == NONA_KEY_BAD),
          "the library is not to blame for a bad one, and nobody for a failure of the library");
    if (status == NONA_RECORD_OK) {
        REACHED("a good key");
    }
}

void step_cose_key_write(void)
{
    const nona_bytes public_key = any_bytes_or_none();
    const nona_buffer out = any_buffer();
    nona_bytes key;
    const nona_record_status status =
        nona_cose_key_write(NONA_SIGNATURE_ESP256, public_key, out, &key);
    if (status == NONA_RECORD_OK) {
        REACHED("a key is written");
        CLAIM(seen.verdict == NONA_KEY_GOOD && public_key.size == PUBLIC_SIZE, "it is a good one");
        CLAIM(key.data == out.data && key.size <= out.size && key.size <= LONGEST_KEY,
              "it is in the buffer, and not longer than the header says");
    } else {
        CLAIM(key.size == 0, "nothing is given out");
    }
}

/*
 * Compares any number of bytes, with any result. The real one can do no more, and all that can go
 * wrong is that the bytes are not there.
 */
int model_memcmp(const void *a, const void *b, size_t size)
{
    CLAIM(__CPROVER_r_ok(a, size) && __CPROVER_r_ok(b, size), "the compared bytes are there");
    if (nondet_bool()) {
        return nondet_bool() ? 1 : -1;
    }
    is_one_bad = true;
    return 0;
}

void step_is_among(void)
{
    checked_count = 0;
    is_one_bad = false;
    if (is_among(any_item(), any_items())) {
        REACHED("it is there");
        CLAIM(is_one_bad, "one of them has the same bytes");
    } else {
        CLAIM(!is_one_bad, "none of them has the same bytes");
    }
}

/* The end of the list of keys that is looked at. */
static const uint8_t *end_of_keys;

bool model_is_among(nona_cbor_item item, nona_cbor_items items)
{
    check_item(item);
    CLAIM(items.size == 0 || __CPROVER_r_ok(items.data, items.size), "the others are there");
    CLAIM(items.data == item.data + item.size && items.data + items.size == end_of_keys,
          "it is compared with all that come behind it");
    const bool is_there = nondet_bool();
    is_one_bad = is_one_bad || is_there;
    return is_there;
}

void step_cose_keys_are(void)
{
    checked_count = 0;
    const nona_cbor_items keys = any_items();
    is_one_bad = false;
    end_of_keys = keys.data + keys.size;
    looked_until = keys.data;
    if (nona_cose_keys_are(keys)) {
        REACHED("a list of keys");
        CLAIM(keys.size > 0, "there is one at least");
        CLAIM(looked_until == end_of_keys, "none of them is left out");
        CLAIM(!is_one_bad, "each of them is a key, and none is there twice");
    }
}

nona_record_status model_nona_cose_key_check(const nona_cose_key *key)
{
    CLAIM(__CPROVER_r_ok(key->x, COORDINATE_SIZE) && __CPROVER_r_ok(key->y, COORDINATE_SIZE),
          "the key is there");
    checked_until = looked_until;
    if (nondet_bool()) {
        return NONA_RECORD_OK;
    }
    is_one_bad = true;
    return nondet_bool() ? NONA_RECORD_BAD_KEY : NONA_RECORD_FAILED;
}

void step_cose_keys_check(void)
{
    checked_count = 0;
    const nona_cbor_items keys = any_items();
    is_one_bad = false;
    looked_until = checked_until = keys.data;
    if (nona_cose_keys_check(keys) == NONA_RECORD_OK && keys.size > 0) {
        REACHED("all of them are good");
        CLAIM(!is_one_bad, "none of them is bad");
        CLAIM(checked_until == keys.data + keys.size, "and none is left out");
    }
}

/* Records */

static bool holds_signature(const struct signature *signature, nona_cbor_items from)
{
    return is_inside(from.data, from.size, signature->header.data, signature->header.size) &&
           signature->header.size > 0 &&
           is_inside(from.data, from.size, signature->bytes.data, signature->bytes.size);
}

void step_next_signature(void)
{
    nona_cbor_items signatures = any_items();
    const nona_cbor_items before = signatures;
    struct signature signature;
    empty_maps = 0;
    if (next_signature(&signatures, &signature)) {
        REACHED("a signature");
        CLAIM(empty_maps == 1, "its unprotected header is empty");
        CLAIM(holds_signature(&signature, before), "it is in there");
        CLAIM(items_left == 0, "and nothing else");
        CLAIM(is_rest_of(signatures, before), "the others come behind it");
    }
}

bool model_next_signature(nona_cbor_items *signatures, struct signature *signature)
{
    if (!model_next_bytes(signatures, &signature->header, &signature->bytes)) {
        return false;
    }
    signature->algorithm = nondet_int64();
    return true;
}

void step_read_parts(void)
{
    const nona_bytes encoded = any_bytes_or_none();
    nona_record record;
    nona_bytes kind;
    empty_maps = 0;
    if (read_parts(encoded, &record, &kind)) {
        REACHED("the parts of a record");
        CLAIM(empty_maps == 1, "its unprotected header is empty");
        CLAIM(record.header.size > 0 && record.content.size > 0, "none of them is missing");
        CLAIM(items_left == 0, "and nothing else is in there");
        CLAIM(is_inside(encoded.data, encoded.size, record.header.data, record.header.size) &&
                  is_inside(encoded.data, encoded.size, record.content.data, record.content.size) &&
                  is_inside(encoded.data, encoded.size, record.signatures.data,
                            record.signatures.size),
              "all of them are in there");
        CLAIM(is_inside(record.content.data, record.content.size, record.payload.data,
                        record.payload.size),
              "what the caller gets is what the signatures cover");
        CLAIM(is_inside(record.header.data, record.header.size, kind.data, kind.size),
              "and the kind is, too");
    }
}

static nona_bytes kind_found;

/* Four parts one behind the other. The kind stands in the first one, and the payload in the next. */
bool model_read_parts(nona_bytes encoded, nona_record *record, nona_bytes *kind)
{
    nona_cbor_items parts = {encoded.data, encoded.size};
    is_checked_now(encoded.data);
    if (!model_next_bytes(&parts, &record->header, kind) ||
        !model_next_bytes(&parts, &record->content, &record->payload)) {
        return false;
    }
    record->signatures = parts;
    kind_found = *kind;
    return nondet_bool();
}

void step_record_read(void)
{
    static const char kind[] = "application/x.nona.credential";
    checked_count = 0;
    const nona_bytes encoded = any_bytes_or_none();
    const size_t most = nondet_size();
    nona_record record;
    const nona_record_status status = nona_record_read(encoded, kind, most, &record);
    if (status == NONA_RECORD_OK) {
        REACHED("a record");
        CLAIM(encoded.size <= most, "it is not too long");
        CLAIM(kind_found.size == sizeof kind - 1, "its kind has this length");
        const size_t at = nondet_size();
        ASSUME(at < sizeof kind - 1);
        CLAIM(kind_found.data[at] == kind[at], "and it is the one that is wanted");
        CLAIM(is_inside(encoded.data, encoded.size, record.header.data, record.header.size) &&
                  is_inside(encoded.data, encoded.size, record.content.data, record.content.size) &&
                  is_inside(encoded.data, encoded.size, record.signatures.data,
                            record.signatures.size),
              "all of its parts are in there");
        CLAIM(record.header.size > 0 && record.content.size > 0 && record.signatures.size > 0,
              "none of them is missing");
        CLAIM(is_inside(record.content.data, record.content.size, record.payload.data,
                        record.payload.size),
              "what the caller gets is what the signatures cover");
    } else {
        CLAIM(record.payload.data == NULL && record.payload.size == 0 &&
                  record.header.data == NULL && record.content.data == NULL &&
                  record.signatures.data == NULL && record.signatures.size == 0,
              "nothing is given out");
        CLAIM(status != NONA_RECORD_TOO_LONG || encoded.size > most, "it was too long");
    }
}

void step_next_pair(void)
{
    nona_cbor_items signatures = any_items(), keys = any_items();
    const nona_cbor_items before = signatures, keys_before = keys;
    struct signature signature;
    nona_cose_key key;
    if (next_pair(&signatures, &keys, &signature, &key)) {
        REACHED("a signature and its key");
        CLAIM(signatures.size < before.size && keys.size < keys_before.size,
              "one of each is taken");
        CLAIM(signature.algorithm == key.algorithm, "they have the same algorithm");
        CLAIM(is_inside(keys_before.data, keys_before.size, key.x, COORDINATE_SIZE) &&
                  is_inside(keys_before.data, keys_before.size, key.y, COORDINATE_SIZE),
              "the key is one of the list");
    }
}

/* What is taken counts from the beginning of the lists. */
bool model_next_pair(nona_cbor_items *signatures, nona_cbor_items *keys,
                     struct signature *signature, nona_cose_key *key)
{
    if (signatures->data == seen.record.signatures.data) {
        seen.pairs = 0;
        seen.verified = 0;
    }
    if (signatures->size == 0 || keys->size == 0 || nondet_bool()) {
        return false;
    }
    take(signatures, 1);
    take(keys, 1);
    /* Two that belong together, so that nobody mixes them up. */
    signature->algorithm = nondet_int64();
    key->x = any_memory(COORDINATE_SIZE);
    seen.signature = *signature;
    seen.key = *key;
    seen.pairs++;
    seen.at_end = signatures->size == 0 && keys->size == 0;
    return true;
}

nona_record_status model_verify_one(const nona_record *record, const struct signature *signature,
                                    const nona_cose_key *key)
{
    CLAIM(record == &seen.record, "it is this record");
    CLAIM(signature->algorithm == seen.signature.algorithm && key->x == seen.key.x,
          "the signature and the key stand at the same place");
    if (nondet_bool()) {
        return nondet_bool() ? NONA_RECORD_NOT_AUTHENTIC : NONA_RECORD_FAILED;
    }
    seen.verified++;
    return NONA_RECORD_OK;
}

/* With up to 13 signatures and 13 keys. A root of 1,024 bytes has no room for more keys. */
void step_record_verify(void)
{
    const nona_cbor_items keys = any_items();
    seen.record.signatures = any_items();
    ASSUME(keys.size <= 13 && seen.record.signatures.size <= 13);
    const nona_record_status status = nona_record_verify(&seen.record, keys);
    if (status == NONA_RECORD_OK) {
        REACHED("everybody has signed");
        CLAIM(seen.pairs > 0 && seen.at_end, "each key has its signature, and none is left");
        CLAIM(seen.verified == seen.pairs, "and every one of them is right");
    }
    if (status == NONA_RECORD_SIGNATURES) {
        REACHED("the signatures do not fit the keys");
    }
    CLAIM(keys.size > 0 || status == NONA_RECORD_SIGNATURES, "nobody has signed without a key");
    CLAIM(seen.record.signatures.size > 0 || status == NONA_RECORD_SIGNATURES,
          "and nothing is signed without a signature");
}

void step_verify_one(void)
{
    const nona_cbor_item header = any_item(), content = any_item(), own = any_item();
    seen.record = (nona_record){.header = header, .content = content};
    seen.key = any_key();
    seen.signature = (struct signature){own, nondet_int64(), any_bytes_or_none()};
    const nona_record_status status = verify_one(&seen.record, &seen.signature, &seen.key);
    CLAIM((status == NONA_RECORD_OK) == (seen.result == NONA_VERIFIED), "only a right one passes");
    CLAIM((status == NONA_RECORD_NOT_AUTHENTIC) == (seen.result == NONA_NOT_VERIFIED),
          "the signer is not to blame for a failure of the library");
    if (status == NONA_RECORD_OK) {
        REACHED("a right signature");
    }
}

/* Cryptography */

/* Whether this is the key whose turn it is: 04, x and y. */
static bool is_point_of_key(nona_bytes public_key)
{
    const size_t at = nondet_size();
    ASSUME(at < COORDINATE_SIZE);
    return public_key.size == PUBLIC_SIZE && public_key.data[0] == 4 &&
           public_key.data[1 + at] == seen.key.x[at] && public_key.data[33 + at] == seen.key.y[at];
}

nona_key_verdict nona_crypto_check_verifying_key(nona_signature algorithm, nona_bytes public_key)
{
    CLAIM(algorithm == NONA_SIGNATURE_ESP256, "it is this algorithm");
    CLAIM(public_key.size == 0 || __CPROVER_r_ok(public_key.data, public_key.size),
          "the key is there");
    CLAIM(seen.key.x == NULL || is_point_of_key(public_key), "it is this key");
    seen.verdict = nondet_bool() ? NONA_KEY_BAD : NONA_KEY_UNKNOWN;
    if (public_key.size == PUBLIC_SIZE && nondet_bool()) {
        seen.verdict = NONA_KEY_GOOD;
    }
    return seen.verdict;
}

static bool is_item(nona_bytes part, nona_cbor_item item)
{
    return part.data == item.data && part.size == item.size;
}

nona_verify_result nona_crypto_verify(nona_signature algorithm, nona_bytes public_key,
                                      const nona_bytes *parts, size_t count, nona_bytes signature)
{
    static const uint8_t word[] = "\x85\x69Signature";
    CLAIM(algorithm == NONA_SIGNATURE_ESP256 && is_point_of_key(public_key), "it is this key");
    CLAIM(count == 5, "an array of five items");
    const size_t at = nondet_size();
    ASSUME(at < 11);
    CLAIM(parts[0].size == 11 && parts[0].data[at] == word[at], "it begins with the word");
    CLAIM(is_item(parts[1], seen.record.header), "the header of the record");
    CLAIM(is_item(parts[2], seen.signature.header), "the header of this signature");
    CLAIM(parts[3].size == 1 && parts[3].data[0] == 0x40, "nothing from outside");
    CLAIM(is_item(parts[4], seen.record.content), "the payload");
    CLAIM(signature.data == seen.signature.bytes.data &&
              signature.size == seen.signature.bytes.size,
          "and this signature");
    seen.result = nondet_bool()   ? NONA_VERIFIED
                  : nondet_bool() ? NONA_NOT_VERIFIED
                                  : NONA_VERIFY_FAILED;
    return seen.result;
}
