/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The proof that src/credential.c keeps the rules of spec/01-credentials.md, section 4, whatever
 * arrives and however long it is. If a credential is accepted, then
 *
 * - all keys of its signer have signed it. For a Head these are the root keys of the reader, and
 *   for any other node those of a Head whose own credential was accepted just before;
 * - it belongs to the realm of the reader, has the expected role and the claims of that role and no
 *   other ones, and names that Head;
 * - every public key in it can be used, and its name is the digest of its key;
 * - the epoch of that Head is not below the one of the reader, and it is given out, so that the
 *   reader can store it;
 * - an Extension or a Client is not withdrawn, and the time of a Client is not over.
 *
 * If it is refused, nothing is given out. And whatever is refused because of the epoch, the
 * withdrawn nodes or the time had right signatures.
 *
 * What is proved is the code as it is. CBOR is a model (any_cbor.h), and so are src/record.c, which
 * record.c in this folder is about, and the cryptography, at the end of this file.
 */

#include "../src/credential.c"
#include "any_cbor.h"

enum { MOST_WITHDRAWN = 3 };

nona_id nondet_id(void);
nona_trust nondet_trust(void);
nona_credential nondet_credential(void);
struct claims nondet_claims(void);

/* What the models have seen. */
static struct {
    nona_bytes payload;     /* of the record that was read last */
    nona_cbor_items signers; /* the keys with which the last signatures were checked */
    bool is_signed;         /* and whether all of them were right */
    bool is_bad_key;        /* one of the public keys was none */
    unsigned key_checks;    /* how often a key or a list of keys was checked */
    nona_cose_key key;      /* the last key that was checked, ... */
    nona_cbor_items keys;   /* ... and the last list of keys */
    nona_bytes digested;    /* what was digested last, ... */
    nona_id digest;         /* ... the result, ... */
    bool is_digested;       /* ... and whether that could be done */
    struct claims claims;   /* the last ones that were read */
    int64_t number;         /* the last one that was taken from a map */
    nona_bytes tag;         /* the last one that was taken from a list, ... */
    unsigned tags;          /* ... how many there have been, ... */
    unsigned looked_at;     /* ... how many of them were looked at, ... */
    bool is_one_no_tag;     /* ... and whether one of them was none */
} seen;

/*
 * The entries that were found, one after the other: in which map, and under which label. A map gets
 * the next number when something is found in it for the first time.
 */
enum { MAPS = 3, ENTRIES = 8 };
static struct {
    const nona_cbor_items *maps[MAPS];
    size_t left[MAPS]; /* how much of each is left behind the last entry */
    unsigned map_count;
    const uint8_t *newest; /* where the map begins that was found last */
    unsigned map[ENTRIES];
    int64_t label[ENTRIES];
    unsigned count;
} found;

/* The map is as it was before the entry was taken, and so much is left of it. */
static void note(const nona_cbor_items *map, const uint8_t *begin, size_t left, int64_t label)
{
    unsigned number = 0;
    while (number < found.map_count && number < MAPS && found.maps[number] != map) {
        number++;
    }
    if (number == found.map_count && number < MAPS) {
        CLAIM(number == 0 || begin == found.newest, "it is the map that was found just before");
        found.maps[number] = map;
        found.map_count++;
    }
    if (number < MAPS) {
        found.left[number] = left;
    }
    if (found.count < ENTRIES) {
        found.map[found.count] = number;
        found.label[found.count] = label;
    }
    found.count++;
}

static bool is_same_id(const uint8_t *one, const uint8_t *other)
{
    const size_t at = nondet_size();
    ASSUME(at < NONA_ID_SIZE);
    return one[at] == other[at];
}

/* Nothing in it, looked at in any place. */
static bool is_empty(const nona_credential *credential)
{
    const size_t at = nondet_size();
    ASSUME(at < sizeof credential->id.bytes);
    return credential->role == 0 && credential->id.bytes[at] == 0 && credential->key.x == NULL &&
           credential->key.y == NULL && credential->tags.data == NULL &&
           credential->tags.size == 0 && credential->epoch == 0 && credential->keys.data == NULL &&
           credential->keys.size == 0 && credential->until == 0;
}

/* Entries. Each of these takes something from the front, and leaves the rest. */

static bool is_rest_of(nona_cbor_items rest, nona_cbor_items before)
{
    return rest.size < before.size && rest.data + rest.size == before.data + before.size;
}

static bool is_same(nona_cbor_items one, nona_cbor_items other)
{
    return one.data == other.data && one.size == other.size;
}

void step_next_entry(void)
{
    nona_cbor_items entries = any_items();
    const nona_cbor_items before = entries;
    const int64_t label = nondet_int64();
    nona_cbor_item value;
    if (next_entry(&entries, label, &value)) {
        REACHED("an entry");
        CLAIM(last_int == label, "it has this label");
        CLAIM(is_rest_of(entries, before), "the others come behind it");
        CLAIM(value.size > 0 && value.size < before.size - entries.size &&
                  value.data + value.size == entries.data,
              "its value is the end of what was taken");
    } else {
        CLAIM(is_same(entries, before), "if it is another one, it stays");
    }
}

bool model_next_entry(nona_cbor_items *entries, int64_t label, nona_cbor_item *value)
{
    check_items(*entries);
    if (entries->size < 2 || nondet_bool()) {
        return false;
    }
    const size_t taken = nondet_size();
    ASSUME(taken >= 2 && taken <= entries->size);
    note(entries, entries->data, entries->size - taken, label);
    entries->data += taken;
    entries->size -= taken;
    value->size = nondet_size();
    ASSUME(value->size > 0 && value->size < taken);
    value->data = entries->data - value->size;
    return true;
}

void step_next_number(void)
{
    nona_cbor_items entries = any_items();
    const nona_cbor_items before = entries;
    const int64_t highest = nondet_int64();
    int64_t number;
    if (next_number(&entries, nondet_int64(), highest, &number)) {
        REACHED("a number");
        CLAIM(is_rest_of(entries, before), "the others come behind it");
        CLAIM(number >= 0 && number <= highest, "it is in its range");
    }
}

bool model_next_number(nona_cbor_items *entries, int64_t label, int64_t highest, int64_t *number)
{
    nona_cbor_item value;
    if (!model_next_entry(entries, label, &value) || nondet_bool()) {
        return false;
    }
    *number = nondet_int64();
    ASSUME(*number >= 0 && *number <= highest);
    seen.number = *number;
    return true;
}

void step_next_id(void)
{
    nona_cbor_items entries = any_items();
    const nona_cbor_items before = entries;
    const uint8_t *id;
    if (next_id(&entries, nondet_int64(), &id)) {
        REACHED("an ID");
        CLAIM(is_rest_of(entries, before), "the others come behind it");
        CLAIM(id + NONA_ID_SIZE == entries.data && before.size - entries.size > NONA_ID_SIZE,
              "it is the end of what was taken");
    }
}

bool model_next_id(nona_cbor_items *entries, int64_t label, const uint8_t **id)
{
    check_items(*entries);
    if (entries->size <= NONA_ID_SIZE || nondet_bool()) {
        return false;
    }
    const size_t taken = nondet_size();
    ASSUME(taken > NONA_ID_SIZE && taken <= entries->size);
    note(entries, entries->data, entries->size - taken, label);
    entries->data += taken;
    entries->size -= taken;
    *id = entries->data - NONA_ID_SIZE;
    return true;
}

void step_next_map(void)
{
    nona_cbor_items entries = any_items();
    const nona_cbor_items before = entries;
    nona_cbor_items map;
    if (next_map(&entries, nondet_int64(), &map)) {
        REACHED("a map");
        CLAIM(is_rest_of(entries, before), "the others come behind it");
        CLAIM(map.size < before.size - entries.size && map.data + map.size == entries.data,
              "its content is the end of what was taken");
    }
}

bool model_next_map(nona_cbor_items *entries, int64_t label, nona_cbor_items *map)
{
    nona_cbor_item value;
    if (!model_next_entry(entries, label, &value)) {
        return false;
    }
    map->size = nondet_size();
    ASSUME(map->size < value.size);
    map->data = value.data + (value.size - map->size);
    found.newest = map->data;
    return nondet_bool();
}

/* Tags and keys */

void step_is_tag(void)
{
    const nona_bytes text = any_bytes_or_none();
    if (is_tag(text)) {
        REACHED("a tag");
        CLAIM(text.size >= 1 && text.size <= 32, "it has 1 to 32 characters");
        CLAIM(text.data[0] != 0x2d, "it does not begin with a hyphen");
        const size_t at = nondet_size();
        ASSUME(at < text.size);
        const uint8_t c = text.data[at];
        CLAIM((c >= 0x61 && c <= 0x7a) || (c >= 0x30 && c <= 0x39) || c == 0x2d,
              "each of them is allowed");
    }
}

bool model_is_tag(nona_bytes text)
{
    CLAIM(text.size == 0 || __CPROVER_r_ok(text.data, text.size), "the text is there");
    CLAIM(text.data == seen.tag.data && text.size == seen.tag.size, "it is the one just taken");
    const bool is_one = nondet_bool();
    seen.looked_at++;
    seen.is_one_no_tag = seen.is_one_no_tag || !is_one;
    return is_one;
}

void step_next_tag(void)
{
    nona_cbor_items tags = any_items();
    const nona_cbor_items before = tags;
    nona_bytes tag;
    if (nona_credential_next_tag(&tags, &tag)) {
        REACHED("a tag");
        CLAIM(is_rest_of(tags, before), "the others come behind it");
        CLAIM(tag.size < before.size - tags.size &&
                  is_inside(before.data, before.size - tags.size, tag.data, tag.size),
              "it is in what was taken");
        CLAIM(last_bool, "and its value is true");
    }
}

bool model_nona_credential_next_tag(nona_cbor_items *tags, nona_bytes *tag)
{
    nona_cbor_item value;
    if (!model_next_entry(tags, 0, &value)) {
        return false;
    }
    *tag = (nona_bytes){value.data, value.size - 1};
    seen.tag = *tag;
    seen.tags++;
    return true;
}

void step_are_tags(void)
{
    const nona_cbor_items tags = any_items();
    seen.tags = 0;
    seen.looked_at = 0;
    seen.is_one_no_tag = false;
    if (are_tags(tags)) {
        REACHED("some tags");
        CLAIM(seen.tags <= 8, "there are eight at most");
        CLAIM(tags.size == 0 || (seen.tags > 0 && found.left[0] == 0), "none is left out");
        CLAIM(seen.looked_at == seen.tags && !seen.is_one_no_tag, "each of them is a tag");
    }
}

bool model_are_tags(nona_cbor_items tags)
{
    check_items(tags);
    return nondet_bool();
}

static bool are_keys;
static bool is_one_the_same;

/* Compares any number of bytes, with any result. */
int model_memcmp(const void *a, const void *b, size_t size)
{
    CLAIM(__CPROVER_r_ok(a, size) && __CPROVER_r_ok(b, size), "the compared bytes are there");
    if (nondet_bool()) {
        return nondet_bool() ? 1 : -1;
    }
    is_one_the_same = true;
    return 0;
}

void step_are_other_keys(void)
{
    checked_count = 0;
    is_one_the_same = false;
    if (are_other_keys(any_items(), any_item())) {
        REACHED("other keys");
        CLAIM(are_keys, "they are keys, and none is there twice");
        CLAIM(!is_one_the_same, "and none of them is that for sessions");
    }
}

/* What was compared last, and whether they were other keys. */
static struct {
    nona_cbor_items keys;
    nona_cbor_item key;
    bool are_other;
} compared;

bool model_are_other_keys(nona_cbor_items keys, nona_cbor_item key)
{
    check_items(keys);
    check_item(key);
    compared.keys = keys;
    compared.key = key;
    compared.are_other = keys.size > 0 && nondet_bool();
    return compared.are_other;
}

/* Claims */

/* What is true of claims that have been read from this payload. */
static bool are_claims(const struct claims *claims, nona_bytes payload)
{
    const nona_credential *said = &claims->said;
    const bool is_head = said->role == NONA_ROLE_HEAD;
    return (is_head || said->role == NONA_ROLE_EXTENSION || said->role == NONA_ROLE_CLIENT) &&
           is_inside(payload.data, payload.size, claims->realm, NONA_ID_SIZE) &&
           claims->key.size > 0 &&
           is_inside(payload.data, payload.size, claims->key.data, claims->key.size) &&
           is_inside(claims->key.data, claims->key.size, said->key.x, 32) &&
           is_inside(claims->key.data, claims->key.size, said->key.y, 32) &&
           is_inside(payload.data, payload.size, said->tags.data, said->tags.size) &&
           (claims->signer == NULL) == is_head &&
           (is_head || is_inside(payload.data, payload.size, claims->signer, NONA_ID_SIZE)) &&
           (said->keys.size > 0) == is_head &&
           (!is_head || is_inside(payload.data, payload.size, said->keys.data, said->keys.size)) &&
           (is_head || (said->epoch == 0 && said->keys.data == NULL)) &&
           (said->role == NONA_ROLE_CLIENT || said->until == 0);
}

void step_read_head(void)
{
    nona_cbor_items about = any_items();
    const nona_cbor_items before = about;
    struct claims claims = nondet_claims();
    claims.key = any_item();
    if (read_head(&about, &claims)) {
        REACHED("the entries of a Head");
        CLAIM(is_rest_of(about, before), "whatever is left comes behind them");
        CLAIM(found.count == 2 && found.map_count == 1 && found.label[0] == 4 &&
                  found.label[1] == 5,
              "they are its epoch and its keys for records");
        CLAIM(claims.said.epoch == seen.number, "the epoch is the number that stands there");
        CLAIM(compared.are_other && is_same(compared.keys, claims.said.keys) &&
                  compared.key.data == claims.key.data && compared.key.size == claims.key.size,
              "none of these is the one for sessions");
        CLAIM(claims.said.keys.size > 0 &&
                  is_inside(before.data, before.size - about.size, claims.said.keys.data,
                            claims.said.keys.size),
              "it has keys, and they are in what was taken");
    }
}

bool model_read_head(nona_cbor_items *about, struct claims *claims)
{
    check_item(claims->key);
    nona_cbor_item keys;
    /* It finds both, and what is left stands behind the second one. */
    note(about, about->data, about->size, 4);
    if (!model_next_entry(about, 5, &keys) || nondet_bool()) {
        return false;
    }
    claims->said.epoch = nondet_uint32();
    claims->said.keys = (nona_cbor_items){keys.data, keys.size};
    return true;
}

/*
 * The entries of each role in the numbers of the specification, and in which map each stands: 0 for
 * the claims, 1 for the one with the key for sessions, and 2 for Nona's own.
 */
struct entry {
    unsigned map;
    int64_t label;
};
static const struct entry OF_A_HEAD[] = {{0, 8}, {1, 1}, {0, -65537}, {2, 1},
                                         {2, 2}, {2, 3}, {2, 4},      {2, 5}};
static const struct entry OF_AN_EXTENSION[] = {{0, 8}, {1, 1}, {0, -65537}, {2, 1},
                                               {2, 2}, {2, 3}, {2, 6}};
static const struct entry OF_A_CLIENT[] = {{0, 4}, {0, 8}, {1, 1}, {0, -65537},
                                           {2, 1}, {2, 2}, {2, 3}, {2, 6}};

static bool were_found(const struct entry *entries, unsigned count)
{
    const size_t any = nondet_size();
    ASSUME(any < count);
    return found.count == count && found.map[any] == entries[any].map &&
           found.label[any] == entries[any].label;
}

void step_read_claims(void)
{
    const nona_bytes payload = any_bytes_or_none();
    struct claims claims = nondet_claims();
    if (read_claims(payload, &claims)) {
        REACHED("the claims of some node");
        CLAIM(are_claims(&claims, payload), "each role has what belongs to it");
        CLAIM(claims.said.role == seen.number, "the role is the number that stands there");
        CLAIM(claims.said.role != NONA_ROLE_CLIENT || claims.said.until == (uint64_t)last_int,
              "and so is the end");
        switch (claims.said.role) {
        case NONA_ROLE_HEAD: CLAIM(were_found(OF_A_HEAD, 8), "a Head has these entries"); break;
        case NONA_ROLE_EXTENSION:
            CLAIM(were_found(OF_AN_EXTENSION, 7), "an Extension has these entries");
            break;
        case NONA_ROLE_CLIENT:
            CLAIM(were_found(OF_A_CLIENT, 8), "a Client has these entries");
            break;
        }
        CLAIM(found.map_count == 3 && found.left[0] == 0 && found.left[1] == 0 &&
                  found.left[2] == 0,
              "and there is nothing else");
    }
}

bool model_read_claims(nona_bytes payload, struct claims *claims)
{
    CLAIM(is_same((nona_cbor_items){payload.data, payload.size},
                  (nona_cbor_items){seen.payload.data, seen.payload.size}),
          "it is the payload of the record");
    if (payload.size < 200 || nondet_bool()) {
        return false;
    }
    is_checked_now(payload.data);
    /* Where these stand does not matter for the checks, as long as they are in there. */
    const uint8_t role = nondet_byte();
    ASSUME(role >= NONA_ROLE_HEAD && role <= NONA_ROLE_CLIENT);
    *claims = (struct claims){
        .said = {.role = (nona_role)role,
                 .key = {NONA_SIGNATURE_ESP256, payload.data + 1, payload.data + 33},
                 .tags = {payload.data + 65, 3},
                 .until = role == NONA_ROLE_CLIENT ? nondet_uint64() : 0},
        .key = {payload.data, 65},
        .realm = payload.data + 70};
    ASSUME(claims->said.until <= INT64_MAX);
    if (role == NONA_ROLE_HEAD) {
        claims->said.epoch = nondet_uint32();
        claims->said.keys = (nona_cbor_items){payload.data + 102, 40};
    } else {
        claims->signer = payload.data + 102;
    }
    CLAIM(are_claims(claims, payload), "this is what is promised");
    seen.claims = *claims;
    return true;
}

/* Checks */

/* Any reader. Its withdrawn nodes are bytes in a row, and there are up to three. */
static nona_trust any_trust(void)
{
    nona_trust trust = nondet_trust();
    trust.root.keys = any_items();
    ASSUME(trust.withdrawn_count <= MOST_WITHDRAWN);
    trust.withdrawn = (const nona_id *)any_memory(MOST_WITHDRAWN * sizeof(nona_id));
    trust.has_time = nondet_bool();
    return trust;
}

static void begin(void)
{
    seen.is_signed = false;
    seen.is_bad_key = false;
    seen.key_checks = 0;
    seen.is_digested = false;
}

/* What an accepted credential has gone through. The signer is NULL for the root. */
static void check_accepted(const nona_trust *trust, nona_bytes encoded, const nona_id *signer,
                           nona_cbor_items keys, const nona_credential *found)
{
    CLAIM(encoded.size <= 1024, "it is not too long");
    CLAIM(seen.is_signed && is_same(seen.signers, keys), "all keys of the signer have signed it");
    CLAIM(keys.size > 0, "without a key of a signer nobody is accepted");
    CLAIM(is_same_id(seen.claims.realm, trust->root.realm.bytes), "it is of this realm");
    CLAIM((found->role == NONA_ROLE_HEAD) == (signer == NULL), "it has the expected role");
    CLAIM(signer == NULL || is_same_id(seen.claims.signer, signer->bytes), "it is of this Head");
    CLAIM(!seen.is_bad_key && seen.key_checks == 2 && seen.key.x == seen.claims.said.key.x &&
              seen.key.y == seen.claims.said.key.y && is_same(seen.keys, seen.claims.said.keys),
          "its key and the others can be used");
    CLAIM(seen.is_digested && seen.digested.data == seen.claims.key.data &&
              seen.digested.size == seen.claims.key.size,
          "its name comes from its key");
    CLAIM(is_same_id(found->id.bytes, seen.digest.bytes), "and it is that name");
    CLAIM(found->key.x == seen.claims.said.key.x && found->key.y == seen.claims.said.key.y &&
              is_same(found->tags, seen.claims.said.tags) &&
              is_same(found->keys, seen.claims.said.keys) &&
              found->epoch == seen.claims.said.epoch && found->until == seen.claims.said.until &&
              found->role == seen.claims.said.role,
          "what is given out is what it says");
    if (found->role == NONA_ROLE_HEAD) {
        CLAIM(found->epoch >= trust->epoch, "its epoch is not over");
        return;
    }
    const size_t any = nondet_size();
    ASSUME(any < trust->withdrawn_count);
    const uint8_t *withdrawn = (const uint8_t *)trust->withdrawn + any * NONA_ID_SIZE;
    bool is_withdrawn = true;
    for (size_t i = 0; i < NONA_ID_SIZE; i++) {
        is_withdrawn = is_withdrawn && withdrawn[i] == found->id.bytes[i];
    }
    CLAIM(!is_withdrawn, "it is not withdrawn");
}

static void check_result(const nona_trust *trust, nona_record_status status,
                         const nona_credential *found)
{
    if (status != NONA_RECORD_OK) {
        CLAIM(is_empty(found), "nothing is given out");
    } else if (found->role == NONA_ROLE_CLIENT) {
        CLAIM(trust->has_time && trust->time < found->until, "its time is not over");
    }
    if (status == NONA_RECORD_OLD_EPOCH || status == NONA_RECORD_WITHDRAWN ||
        status == NONA_RECORD_NO_CLOCK || status == NONA_RECORD_EXPIRED) {
        REACHED("it is genuine, and not valid any more");
        CLAIM(seen.is_signed && !seen.is_bad_key, "it was genuine");
    }
}

void step_check_head(void)
{
    const nona_trust trust = any_trust();
    const nona_bytes encoded = any_bytes_or_none();
    nona_credential found = nondet_credential();
    begin();
    const nona_record_status status = nona_credential_check_head(&trust, encoded, &found);
    check_result(&trust, status, &found);
    CLAIM(status != NONA_RECORD_WITHDRAWN && status != NONA_RECORD_NO_CLOCK &&
              status != NONA_RECORD_EXPIRED,
          "nothing but the epoch ends it");
    if (status == NONA_RECORD_OK) {
        REACHED("a Head");
        check_accepted(&trust, encoded, NULL, trust.root.keys, &found);
    }
}

/* The same for an Extension or a Client, with any Head as its signer. */
void step_check_admitted(void)
{
    const nona_trust trust = any_trust();
    const nona_bytes encoded = any_bytes_or_none();
    const nona_credential signer = nondet_credential();
    const nona_cbor_items keys = any_items();
    nona_credential found = nondet_credential();
    begin();
    const nona_record_status status = check(&trust, encoded, &signer.id, keys, &found);
    check_result(&trust, status, &found);
    CLAIM(status != NONA_RECORD_OLD_EPOCH, "it has no epoch of its own");
    if (status == NONA_RECORD_OK) {
        REACHED("an Extension or a Client");
        check_accepted(&trust, encoded, &signer.id, keys, &found);
    }
}

/* Both credentials, one after the other */

static struct {
    unsigned calls;
    nona_bytes encoded[2];
    nona_credential found[2];
    nona_record_status status[2];
} asked;

nona_record_status model_check(const nona_trust *trust, nona_bytes encoded, const nona_id *signer,
                               nona_cbor_items keys, nona_credential *credential)
{
    CLAIM(asked.calls < 2, "there are two at most");
    if (asked.calls == 0) {
        CLAIM(signer == NULL && is_same(keys, trust->root.keys), "the root has signed the first");
    } else {
        CLAIM(asked.status[0] == NONA_RECORD_OK, "the Head was accepted");
        CLAIM(signer != NULL && is_same_id(signer->bytes, asked.found[0].id.bytes) &&
                  is_same(keys, asked.found[0].keys),
              "this Head has signed the second one, with its own keys");
    }
    asked.encoded[asked.calls] = encoded;
    *credential = (nona_credential){0};
    const nona_record_status status = nondet_bool() ? NONA_RECORD_OK : nondet_bool()
                                          ? NONA_RECORD_NOT_AUTHENTIC
                                          : NONA_RECORD_WITHDRAWN;
    if (status == NONA_RECORD_OK) {
        *credential = nondet_credential();
    }
    asked.found[asked.calls] = *credential;
    asked.status[asked.calls] = status;
    asked.calls++;
    return status;
}

void step_both(void)
{
    const nona_trust trust = any_trust();
    const nona_bytes head = any_bytes_or_none(), encoded = any_bytes_or_none();
    nona_credential found = nondet_credential();
    const nona_record_status status =
        nona_credential_check_admitted(&trust, head, encoded, &found);
    CLAIM(asked.calls > 0 && asked.encoded[0].data == head.data &&
              asked.encoded[0].size == head.size,
          "the Head comes first");
    CLAIM(status == asked.status[asked.calls - 1], "the result is that of the last one");
    if (status == NONA_RECORD_OK) {
        REACHED("both are accepted");
        CLAIM(asked.calls == 2 && asked.encoded[1].data == encoded.data &&
                  asked.encoded[1].size == encoded.size,
              "and the other one was looked at, too");
        CLAIM(found.epoch == asked.found[0].epoch, "the epoch is that of the Head");
        const nona_credential *last = &asked.found[1];
        CLAIM(is_same_id(found.id.bytes, last->id.bytes) && found.role == last->role &&
                  found.key.x == last->key.x && found.key.y == last->key.y &&
                  is_same(found.tags, last->tags) && is_same(found.keys, last->keys) &&
                  found.until == last->until,
              "and the rest is what the other one says");
    } else {
        CLAIM(is_empty(&found), "nothing is given out");
    }
}

/* Names and roots */

void step_id_of_key(void)
{
    const nona_bytes key = any_bytes_or_none();
    nona_id id;
    begin();
    if (nona_id_of_key(key, &id) == NONA_RECORD_OK) {
        REACHED("the name of a node");
        CLAIM(seen.key_checks == 1 && !seen.is_bad_key, "its key can be used");
        CLAIM(seen.is_digested && seen.digested.data == key.data && seen.digested.size == key.size &&
                  is_same_id(id.bytes, seen.digest.bytes),
              "the name comes from all of it");
    } else {
        const size_t at = nondet_size();
        ASSUME(at < NONA_ID_SIZE);
        CLAIM(id.bytes[at] == 0, "nothing is given out");
    }
}

void step_root_read(void)
{
    const nona_bytes encoded = any_bytes_or_none();
    nona_root root;
    begin();
    if (nona_root_read(encoded, &root) == NONA_RECORD_OK) {
        REACHED("a root");
        CLAIM(encoded.size <= 1024, "it is not too long");
        CLAIM(root.keys.size > 0 && are_keys && seen.key_checks == 1 && !seen.is_bad_key,
              "it has keys, none of them twice, and all of them can be used");
        CLAIM(is_inside(encoded.data, encoded.size, root.keys.data, root.keys.size),
              "they are in there");
        CLAIM(seen.is_digested && seen.digested.data == encoded.data &&
                  seen.digested.size == encoded.size && is_same_id(root.realm.bytes, seen.digest.bytes),
              "the name of the realm covers all of them");
    } else {
        const size_t at = nondet_size();
        ASSUME(at < NONA_ID_SIZE);
        CLAIM(root.keys.data == NULL && root.keys.size == 0 && root.realm.bytes[at] == 0,
              "nothing is given out");
    }
}

void step_session_credential(void)
{
    const nona_id id = nondet_id();
    const nona_bytes first_key = any_bytes_or_none();
    const nona_buffer out = any_buffer();
    nona_bytes credential;
    const nona_record_status status = nona_session_credential(&id, first_key, out, &credential);
    if (status == NONA_RECORD_OK) {
        REACHED("a small credential");
        CLAIM(credential.data == out.data && credential.size <= out.size, "it is in the buffer");
        CLAIM(credential.size <= NONA_SESSION_CREDENTIAL_SIZE, "it is as short as promised");
        CLAIM(first_key.size <= 8, "and so is the name of the key");
    } else {
        CLAIM(credential.size == 0, "nothing is given out");
    }
}

/* Records (what is promised here is proved in record.c). They can fail in every way. */

nona_record_status nondet_status(void);

static nona_record_status any_refusal(void)
{
    const nona_record_status status = nondet_status();
    ASSUME(status > NONA_RECORD_OK && status <= NONA_RECORD_FAILED);
    return status;
}

nona_record_status nona_record_read(nona_bytes encoded, const char *kind, size_t most,
                                    nona_record *record)
{
    CLAIM(kind == KIND && most == 1024, "it is a credential that is expected");
    *record = (nona_record){0};
    if (encoded.size > most || encoded.size == 0 || nondet_bool()) {
        const nona_record_status status = any_refusal();
        ASSUME(status <= NONA_RECORD_KIND);
        return status;
    }
    record->payload.size = nondet_size();
    ASSUME(record->payload.size < encoded.size);
    record->payload.data = encoded.data + (encoded.size - record->payload.size);
    seen.payload = record->payload;
    return NONA_RECORD_OK;
}

nona_record_status nona_record_verify(const nona_record *record, nona_cbor_items keys)
{
    CLAIM(record->payload.data == seen.payload.data, "it is this record");
    check_items(keys);
    seen.signers = keys;
    /* That nobody has signed without a key is one of the claims there. */
    seen.is_signed = keys.size > 0 && nondet_bool();
    if (seen.is_signed) {
        return NONA_RECORD_OK;
    }
    const nona_record_status status = any_refusal();
    ASSUME(status == NONA_RECORD_SIGNATURES || status == NONA_RECORD_NOT_AUTHENTIC ||
           status == NONA_RECORD_FAILED);
    return status;
}

bool nona_cose_key_read(nona_cbor_item item, nona_cose_key *key)
{
    check_item(item);
    if (item.size < 65 || nondet_bool()) {
        return false;
    }
    *key = (nona_cose_key){NONA_SIGNATURE_ESP256, item.data + 1, item.data + 33};
    return true;
}

static nona_record_status any_verdict(void)
{
    seen.key_checks++;
    if (nondet_bool()) {
        return NONA_RECORD_OK;
    }
    seen.is_bad_key = true;
    return nondet_bool() ? NONA_RECORD_BAD_KEY : NONA_RECORD_FAILED;
}

nona_record_status nona_cose_key_check(const nona_cose_key *key)
{
    CLAIM(__CPROVER_r_ok(key->x, 32) && __CPROVER_r_ok(key->y, 32), "the key is there");
    seen.key = *key;
    return any_verdict();
}

nona_record_status nona_cose_keys_check(nona_cbor_items keys)
{
    check_items(keys);
    seen.keys = keys;
    return any_verdict();
}

bool nona_cose_keys_are(nona_cbor_items keys)
{
    check_items(keys);
    are_keys = keys.size > 0 && nondet_bool();
    return are_keys;
}

/* Cryptography */

bool nona_crypto_digest(nona_hash hash, const nona_bytes *parts, size_t count, nona_buffer digest)
{
    CLAIM(hash == NONA_HASH_SHA_256 && count == 1 && digest.size == NONA_ID_SIZE,
          "this is the hash function");
    CLAIM(parts[0].size > 0 && __CPROVER_r_ok(parts[0].data, parts[0].size), "the input is there");
    seen.digested = parts[0];
    seen.digest = nondet_id();
    memcpy(digest.data, seen.digest.bytes, NONA_ID_SIZE);
    seen.is_digested = nondet_bool();
    return seen.is_digested;
}
