/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The structures are in spec/01-credentials.cddl. This reader goes through the claims from the
 * first to the last. The one in crates/nona-credential looks for what it needs and compares
 * everything afterwards: the two are meant to differ (ADR-0029).
 */

#include "nona/credential.h"

#include <string.h>

static const char KIND[] = "application/x.nona.credential";

/* The labels of the claims, ... */
enum { EXP = 4, CNF = 8, COSE_KEY = 1, SUB = 2 };
static const int64_t NONA = -65537;
/* ... of the entries in Nona's own one, ... */
enum { REALM = 1, ROLE = 2, TAGS = 3, EPOCH = 4, KEYS = 5, SIGNER = 6 };
/* ... and of what the small credential says about a shared key. */
enum { KTY = 1, KID = 2, SYMMETRIC = 4 };

enum { MOST_TAGS = 8, LONGEST_TAG = 32, LONGEST_KEY_NAME = 8 };

static const nona_bytes NONE = {NULL, 0};

/* Names */

bool nona_id_is(const nona_id *one, const nona_id *other)
{
    return memcmp(one->bytes, other->bytes, sizeof one->bytes) == 0;
}

static nona_record_status digest(nona_bytes encoded, nona_id *id)
{
    return nona_crypto_digest(NONA_HASH_SHA_256, &encoded, 1,
                              (nona_buffer){id->bytes, sizeof id->bytes})
               ? NONA_RECORD_OK
               : NONA_RECORD_FAILED;
}

nona_record_status nona_id_of_key(nona_bytes encoded, nona_id *id)
{
    nona_cbor_item item;
    nona_cose_key key;
    nona_id found;
    *id = (nona_id){{0}};
    if (nona_cbor_read_item(encoded.data, encoded.size, &item) != NONA_CBOR_OK ||
        !nona_cose_key_read(item, &key)) {
        return NONA_RECORD_MALFORMED;
    }
    nona_record_status status = nona_cose_key_check(&key);
    if (status == NONA_RECORD_OK) {
        status = digest(encoded, &found);
    }
    if (status == NONA_RECORD_OK) {
        *id = found;
    }
    return status;
}

nona_record_status nona_root_read(nona_bytes encoded, nona_root *root)
{
    nona_cbor_item item;
    nona_root read;
    *root = (nona_root){0};
    if (encoded.size > NONA_ROOT_MAX_SIZE) {
        return NONA_RECORD_TOO_LONG;
    }
    if (nona_cbor_read_item(encoded.data, encoded.size, &item) != NONA_CBOR_OK ||
        !nona_cbor_get_array(item, &read.keys) || !nona_cose_keys_are(read.keys)) {
        return NONA_RECORD_MALFORMED;
    }
    nona_record_status status = nona_cose_keys_check(read.keys);
    if (status == NONA_RECORD_OK) {
        status = digest(encoded, &read.realm);
    }
    if (status == NONA_RECORD_OK) {
        *root = read;
    }
    return status;
}

/* Claims */

/* What the claims say, as it stands there. */
struct claims {
    nona_credential said; /* without the name of the node */
    nona_cbor_item key;   /* its key as it stands there, because its name is made from that */
    const uint8_t *realm;
    const uint8_t *signer; /* NULL in the credential of a Head */
};

/* Takes the next entry of a map, if it has this label. Otherwise the entry stays. */
static bool next_entry(nona_cbor_items *entries, int64_t label, nona_cbor_item *value)
{
    nona_cbor_items rest = *entries;
    nona_cbor_item key;
    int64_t found;
    if (!nona_cbor_next(&rest, &key) || !nona_cbor_get_int(key, &found) || found != label ||
        !nona_cbor_next(&rest, value)) {
        return false;
    }
    *entries = rest;
    return true;
}

static bool is_number(nona_cbor_item value, int64_t highest, int64_t *number)
{
    return nona_cbor_get_int(value, number) && *number >= 0 && *number <= highest;
}

static bool next_number(nona_cbor_items *entries, int64_t label, int64_t highest, int64_t *number)
{
    nona_cbor_item value;
    return next_entry(entries, label, &value) && is_number(value, highest, number);
}

static bool next_id(nona_cbor_items *entries, int64_t label, const uint8_t **id)
{
    nona_cbor_item value;
    size_t size;
    return next_entry(entries, label, &value) && nona_cbor_get_bytes(value, id, &size) &&
           size == NONA_ID_SIZE;
}

/* The next entry is a map again. */
static bool next_map(nona_cbor_items *entries, int64_t label, nona_cbor_items *map)
{
    nona_cbor_item value;
    return next_entry(entries, label, &value) && nona_cbor_get_map(value, map);
}

static bool is_tag(nona_bytes text)
{
    for (size_t i = 0; i < text.size && i < LONGEST_TAG; i++) {
        const uint8_t c = text.data[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) {
            return false;
        }
    }
    /* On a command line, a hyphen at the beginning would make an option of it. */
    return text.size > 0 && text.size <= LONGEST_TAG && text.data[0] != '-';
}

bool nona_credential_next_tag(nona_cbor_items *tags, nona_bytes *tag)
{
    nona_cbor_item key, value;
    const char *text;
    bool is_there;
    if (!nona_cbor_next(tags, &key) || !nona_cbor_get_text(key, &text, &tag->size) ||
        !nona_cbor_next(tags, &value) || !nona_cbor_get_bool(value, &is_there) || !is_there) {
        return false;
    }
    tag->data = (const uint8_t *)text;
    return true;
}

static bool are_tags(nona_cbor_items tags)
{
    nona_bytes tag;
    for (int count = 0; tags.size > 0; count++) {
        if (count == MOST_TAGS || !nona_credential_next_tag(&tags, &tag) || !is_tag(tag)) {
            return false;
        }
    }
    return true;
}

/* The keys for records of a Head. That for its sessions must not be one of them. */
static bool are_other_keys(nona_cbor_items keys, nona_cbor_item key)
{
    nona_cbor_item item;
    if (!nona_cose_keys_are(keys)) {
        return false;
    }
    while (nona_cbor_next(&keys, &item)) {
        if (item.size == key.size && memcmp(item.data, key.data, key.size) == 0) {
            return false;
        }
    }
    return true;
}

/* The entries that a Head has. */
static bool read_head(nona_cbor_items *about, struct claims *claims)
{
    nona_cbor_item keys;
    int64_t epoch;
    if (!next_number(about, EPOCH, UINT32_MAX, &epoch) || !next_entry(about, KEYS, &keys) ||
        !nona_cbor_get_array(keys, &claims->said.keys)) {
        return false;
    }
    claims->said.epoch = (uint32_t)epoch;
    return are_other_keys(claims->said.keys, claims->key);
}

static bool read_claims(nona_bytes payload, struct claims *claims)
{
    nona_cbor_item item;
    nona_cbor_items entries, confirmation, about;
    int64_t until = 0, role;
    *claims = (struct claims){0};
    if (nona_cbor_read_item(payload.data, payload.size, &item) != NONA_CBOR_OK ||
        !nona_cbor_get_map(item, &entries)) {
        return false;
    }
    /* Whether there is an end is one question, and whether it is a time is another one. */
    const bool has_end = next_entry(&entries, EXP, &item);
    if ((has_end && !is_number(item, INT64_MAX, &until)) ||
        !next_map(&entries, CNF, &confirmation) ||
        !next_entry(&confirmation, COSE_KEY, &claims->key) || confirmation.size > 0 ||
        !nona_cose_key_read(claims->key, &claims->said.key) || !next_map(&entries, NONA, &about) ||
        entries.size > 0) {
        return false;
    }
    if (!next_id(&about, REALM, &claims->realm) ||
        !next_number(&about, ROLE, NONA_ROLE_CLIENT, &role) ||
        !next_map(&about, TAGS, &claims->said.tags) || !are_tags(claims->said.tags)) {
        return false;
    }
    claims->said.role = (nona_role)role;
    claims->said.until = (uint64_t)until;
    switch (role) {
    case NONA_ROLE_HEAD:
        return !has_end && read_head(&about, claims) && about.size == 0;
    case NONA_ROLE_EXTENSION:
        return !has_end && next_id(&about, SIGNER, &claims->signer) && about.size == 0;
    case NONA_ROLE_CLIENT:
        return has_end && next_id(&about, SIGNER, &claims->signer) && about.size == 0;
    default: return false;
    }
}

/* Checks. The numbers are the rows of the table in spec/01-credentials.md, section 4.2. */

/* 6, 7: whether the role is the right one, and the signer. The signer is NULL for the root. */
static nona_record_status check_signer(const struct claims *claims, const nona_id *signer)
{
    if ((claims->said.role == NONA_ROLE_HEAD) != (signer == NULL)) {
        return NONA_RECORD_ROLE;
    }
    return signer == NULL || memcmp(claims->signer, signer->bytes, NONA_ID_SIZE) == 0
               ? NONA_RECORD_OK
               : NONA_RECORD_OTHER_SIGNER;
}

/* 10: whether all public keys in it can be used. */
static nona_record_status check_keys(const nona_credential *said)
{
    const nona_record_status status = nona_cose_key_check(&said->key);
    return status == NONA_RECORD_OK ? nona_cose_keys_check(said->keys) : status;
}

/* 11 to 14: what depends on the reader and on the moment. */
static nona_record_status check_validity(const nona_trust *trust, const nona_credential *said)
{
    if (said->role == NONA_ROLE_HEAD) {
        return said->epoch < trust->epoch ? NONA_RECORD_OLD_EPOCH : NONA_RECORD_OK;
    }
    for (size_t i = 0; i < trust->withdrawn_count; i++) {
        if (nona_id_is(&trust->withdrawn[i], &said->id)) {
            return NONA_RECORD_WITHDRAWN;
        }
    }
    if (said->role != NONA_ROLE_CLIENT) {
        return NONA_RECORD_OK;
    }
    if (!trust->has_time) {
        return NONA_RECORD_NO_CLOCK;
    }
    return trust->time < said->until ? NONA_RECORD_OK : NONA_RECORD_EXPIRED;
}

/* The signer is NULL if it is the root, and keys are those of the signer. */
static nona_record_status check(const nona_trust *trust, nona_bytes encoded, const nona_id *signer,
                                nona_cbor_items keys, nona_credential *credential)
{
    nona_record record;
    struct claims claims;
    *credential = (nona_credential){0};
    nona_record_status status = /* 1, 2, 3 */
        nona_record_read(encoded, KIND, NONA_CREDENTIAL_MAX_SIZE, &record);
    if (status != NONA_RECORD_OK) {
        return status;
    }
    if (!read_claims(record.payload, &claims)) { /* 4 */
        return NONA_RECORD_BAD_CONTENT;
    }
    if (memcmp(claims.realm, trust->root.realm.bytes, NONA_ID_SIZE) != 0) { /* 5 */
        return NONA_RECORD_OTHER_REALM;
    }
    status = check_signer(&claims, signer);
    if (status == NONA_RECORD_OK) {
        status = nona_record_verify(&record, keys); /* 8, 9 */
    }
    if (status == NONA_RECORD_OK) {
        status = check_keys(&claims.said);
    }
    if (status == NONA_RECORD_OK) {
        status = digest((nona_bytes){claims.key.data, claims.key.size}, &claims.said.id);
    }
    if (status == NONA_RECORD_OK) {
        status = check_validity(trust, &claims.said);
    }
    if (status == NONA_RECORD_OK) {
        *credential = claims.said;
    }
    return status;
}

nona_record_status nona_credential_check_head(const nona_trust *trust, nona_bytes encoded,
                                              nona_credential *head)
{
    return check(trust, encoded, NULL, trust->root.keys, head);
}

nona_record_status nona_credential_check_admitted(const nona_trust *trust, nona_bytes head,
                                                  nona_bytes encoded, nona_credential *admitted)
{
    nona_credential signer;
    *admitted = (nona_credential){0};
    nona_record_status status = nona_credential_check_head(trust, head, &signer);
    if (status == NONA_RECORD_OK) {
        status = check(trust, encoded, &signer.id, signer.keys, admitted);
    }
    if (status == NONA_RECORD_OK) {
        admitted->epoch = signer.epoch;
    }
    return status;
}

/* The credential and the session */

nona_record_status nona_session_credential(const nona_id *id, nona_bytes first_key,
                                           nona_buffer out, nona_bytes *credential)
{
    static const char digits[] = "0123456789abcdef";
    char name[2 * NONA_ID_SIZE];
    *credential = NONE;
    if (first_key.size > LONGEST_KEY_NAME) {
        return NONA_RECORD_BAD_CONTENT;
    }
    for (size_t i = 0; i < NONA_ID_SIZE; i++) {
        name[2 * i] = digits[id->bytes[i] >> 4];
        name[2 * i + 1] = digits[id->bytes[i] & 0x0f];
    }
    nona_cbor_writer writer;
    nona_cbor_item written;
    nona_cbor_begin(&writer, out.data, out.size);
    nona_cbor_put_map(&writer, 2);
    nona_cbor_put_int(&writer, SUB);
    nona_cbor_put_text(&writer, name, sizeof name);
    nona_cbor_put_int(&writer, CNF);
    nona_cbor_put_map(&writer, 1);
    nona_cbor_put_int(&writer, COSE_KEY);
    nona_cbor_put_map(&writer, 2);
    nona_cbor_put_int(&writer, KTY);
    nona_cbor_put_int(&writer, SYMMETRIC);
    nona_cbor_put_int(&writer, KID);
    nona_cbor_put_bytes(&writer, first_key.data, first_key.size);
    if (nona_cbor_finish(&writer, &written) != NONA_CBOR_OK) {
        return NONA_RECORD_NO_SPACE;
    }
    *credential = (nona_bytes){written.data, written.size};
    return NONA_RECORD_OK;
}
