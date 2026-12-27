/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "nona/extension.h"

#include <string.h>

#include "nona/cbor.h"
#include "nona/crypto.h"
#include "nona/record.h"

/*
 * What is in the storage. Each record is an array in the strict form of CBOR, and is written as a
 * whole. Its first part says in which form it is.
 *
 *     identity     [1, the random bytes of which the key pair of the node is made]
 *     realm        [1, root, credential of the Head, own credential, name of the first shared key,
 *                   address of the Head]
 *     session      [1, name of the shared key, the key, count, session or null, seen, other]
 *     number-COUNT [1, number]
 *
 * The shared key and the session belong into one record, because the Head takes the use of the
 * session for a sign that the node has the key (chapter 2, section 3.6). A session is
 * [secret, salt, own ID, other ID]. Its number has a place of its own that no other session has
 * ever had, because the count goes up with each of them (section 2.10). A 0 stands there before the
 * session is stored. So if there is a session and no number, that is gone, and the session with it
 * (section 1.3).
 *
 * If there is a record "realm", the node is admitted. It comes last.
 */
enum { FORM = 1 };
static const char IDENTITY[] = "identity", REALM[] = "realm", SESSION[] = "session";

/* Times are in milliseconds. */
enum {
    AGAIN = 1000,              /* until the next try, if the storage or the library has failed */
    BETWEEN_ADDRESSES = 60000, /* whoever passes on messages can change them with each one */
    SECRET_SIZE = 32           /* that is a private key */
};
static const nona_signature SIGNATURE = NONA_SIGNATURE_ESP256;

/* What is in the record "session". */
typedef struct {
    nona_shared_key key;
    uint64_t count;
    bool has_session;
    nona_session session;
    nona_address seen, other;
} session_record;

static uint64_t sooner(uint64_t one, uint64_t other)
{
    return one < other ? one : other;
}

static bool same_address(const nona_address *one, const nona_address *other)
{
    return one->size == other->size && memcmp(one->bytes, other->bytes, one->size) == 0;
}

/* Reading and writing records */

/* The parts of a record. After one that is something else, nothing in it is right any more. */
typedef struct {
    nona_cbor_items items;
    bool is_right;
} parts;

static nona_cbor_item next_part(parts *record)
{
    nona_cbor_item item = {NULL, 0};
    record->is_right = record->is_right && nona_cbor_next(&record->items, &item);
    return item;
}

static uint64_t next_number(parts *record)
{
    int64_t number = 0;
    const nona_cbor_item item = next_part(record);
    record->is_right = record->is_right && nona_cbor_get_int(item, &number) && number >= 0;
    return record->is_right ? (uint64_t)number : 0;
}

/* Bytes, so many at least and at most. */
static nona_bytes next_bytes(parts *record, size_t least, size_t most)
{
    nona_bytes bytes = {NULL, 0};
    const nona_cbor_item item = next_part(record);
    record->is_right = record->is_right && nona_cbor_get_bytes(item, &bytes.data, &bytes.size) &&
                       least <= bytes.size && bytes.size <= most;
    return record->is_right ? bytes : (nona_bytes){NULL, 0};
}

/* A copy of such bytes. Returns how many there are. */
static uint8_t copy_bytes(parts *record, size_t least, uint8_t *to, size_t most)
{
    const nona_bytes bytes = next_bytes(record, least, most);
    if (bytes.size > 0) {
        memcpy(to, bytes.data, bytes.size);
    }
    return (uint8_t)bytes.size;
}

static nona_address next_address(parts *record)
{
    nona_address address = {.size = 0};
    address.size = copy_bytes(record, 0, address.bytes, sizeof address.bytes);
    return address;
}

static parts read_record(nona_bytes content)
{
    nona_cbor_item item;
    parts record = {.is_right = nona_cbor_read_item(content.data, content.size, &item) ==
                                NONA_CBOR_OK};
    record.is_right = record.is_right && nona_cbor_get_array(item, &record.items);
    record.is_right = next_number(&record) == FORM && record.is_right;
    return record;
}

static bool is_whole(const parts *record)
{
    return record->is_right && record->items.size == 0;
}

static nona_cbor_writer begin_record(uint8_t *space, size_t size, size_t count)
{
    nona_cbor_writer writer;
    nona_cbor_begin(&writer, space, size);
    nona_cbor_put_array(&writer, 1 + count);
    nona_cbor_put_int(&writer, FORM);
    return writer;
}

static void put_bytes(nona_cbor_writer *writer, nona_bytes bytes)
{
    nona_cbor_put_bytes(writer, bytes.data, bytes.size);
}

static void put_address(nona_cbor_writer *writer, const nona_address *address)
{
    nona_cbor_put_bytes(writer, address->bytes, address->size);
}

static bool store_record(const nona_surroundings *around, const char *name,
                         const nona_cbor_writer *writer)
{
    nona_cbor_item item;
    return nona_cbor_finish(writer, &item) == NONA_CBOR_OK &&
           around->store(around->context, name, (nona_bytes){item.data, item.size});
}

/* Large enough for a shared key of any size, a session and two addresses. */
enum { SESSION_RECORD_SIZE = 256 };

static bool store_session(const nona_surroundings *around, const session_record *record)
{
    uint8_t space[SESSION_RECORD_SIZE];
    nona_cbor_writer writer = begin_record(space, sizeof space, 6);
    nona_cbor_put_bytes(&writer, record->key.name, record->key.name_size);
    nona_cbor_put_bytes(&writer, record->key.secret, record->key.size);
    nona_cbor_put_int(&writer, (int64_t)record->count);
    if (record->has_session) {
        const nona_session *session = &record->session;
        nona_cbor_put_array(&writer, 4);
        nona_cbor_put_bytes(&writer, session->master_secret, sizeof session->master_secret);
        nona_cbor_put_bytes(&writer, session->master_salt, sizeof session->master_salt);
        nona_cbor_put_bytes(&writer, session->own_id.bytes, session->own_id.size);
        nona_cbor_put_bytes(&writer, session->other_id.bytes, session->other_id.size);
    } else {
        nona_cbor_put_null(&writer);
    }
    put_address(&writer, &record->seen);
    put_address(&writer, &record->other);
    const bool is_stored = store_record(around, SESSION, &writer);
    nona_crypto_wipe(space, sizeof space);
    return is_stored;
}

static nona_extension_status load_session(const nona_surroundings *around, session_record *record)
{
    uint8_t space[SESSION_RECORD_SIZE];
    nona_bytes content;
    memset(record, 0, sizeof *record);
    if (!around->load(around->context, SESSION, (nona_buffer){space, sizeof space}, &content)) {
        nona_crypto_wipe(space, sizeof space); /* there can be a part of it */
        return NONA_EXTENSION_DAMAGED;
    }
    if (content.size == 0) {
        return NONA_EXTENSION_NOT_ADMITTED;
    }
    parts all = read_record(content);
    nona_shared_key *key = &record->key;
    key->name_size = copy_bytes(&all, 1, key->name, sizeof key->name);
    key->size = copy_bytes(&all, NONA_SHARED_KEY_MIN_SIZE, key->secret, sizeof key->secret);
    record->count = next_number(&all);
    const nona_cbor_item item = next_part(&all);
    if (all.is_right && !nona_cbor_is_null(item)) {
        nona_session *session = &record->session;
        parts one = {.is_right = false};
        one.is_right = nona_cbor_get_array(item, &one.items);
        copy_bytes(&one, sizeof session->master_secret, session->master_secret,
                   sizeof session->master_secret);
        copy_bytes(&one, sizeof session->master_salt, session->master_salt,
                   sizeof session->master_salt);
        session->own_id.size =
            copy_bytes(&one, 1, session->own_id.bytes, sizeof session->own_id.bytes);
        /* Another implementation of a Head may choose an empty one (chapter 2, section 3.4). */
        session->other_id.size =
            copy_bytes(&one, 0, session->other_id.bytes, sizeof session->other_id.bytes);
        record->has_session = true;
        all.is_right = is_whole(&one);
    }
    record->seen = next_address(&all);
    record->other = next_address(&all);
    const bool is_right = is_whole(&all);
    nona_crypto_wipe(space, sizeof space);
    if (!is_right) {
        nona_crypto_wipe(record, sizeof *record);
    }
    return is_right ? NONA_EXTENSION_OK : NONA_EXTENSION_DAMAGED;
}

/* The place for the number of the session with this count. It never belongs to another one. */
typedef struct {
    char text[NONA_EXTENSION_NAME_SIZE];
} place_name;

static place_name number_place(uint64_t count)
{
    place_name name = {"number-"};
    char digits[NONA_EXTENSION_NAME_SIZE];
    size_t size = 0, end = strlen(name.text);
    do {
        digits[size++] = (char)('0' + count % 10);
        count /= 10;
    } while (count > 0 && size < sizeof digits);
    /* One session in a second would take three years to need more digits. */
    while (size > 0 && end < sizeof name.text - 1) {
        name.text[end++] = digits[--size];
    }
    name.text[end] = '\0';
    return name;
}

static bool store_number(const nona_surroundings *around, uint64_t count, uint64_t number)
{
    uint8_t space[16];
    const place_name name = number_place(count);
    nona_cbor_writer writer = begin_record(space, sizeof space, 1);
    nona_cbor_put_int(&writer, (int64_t)number);
    return store_record(around, name.text, &writer);
}

/* Returns false if there is none, or if it cannot be read. */
static bool load_number(const nona_surroundings *around, uint64_t count, uint64_t *number)
{
    uint8_t space[16];
    nona_bytes content;
    const place_name name = number_place(count);
    *number = 0;
    if (!around->load(around->context, name.text, (nona_buffer){space, sizeof space}, &content)) {
        return false;
    }
    parts record = read_record(content);
    *number = next_number(&record);
    return is_whole(&record);
}

/* Who the node is */

/* The random bytes of which the key pair is made. *is_there is false if there are none yet. */
static nona_extension_status load_identity(const nona_surroundings *around,
                                           uint8_t secret[SECRET_SIZE], bool *is_there)
{
    uint8_t space[SECRET_SIZE + 8];
    nona_bytes content;
    bool is_right =
        around->load(around->context, IDENTITY, (nona_buffer){space, sizeof space}, &content);
    *is_there = is_right && content.size > 0;
    if (*is_there) {
        parts record = read_record(content);
        copy_bytes(&record, SECRET_SIZE, secret, SECRET_SIZE);
        is_right = is_whole(&record);
    }
    nona_crypto_wipe(space, sizeof space);
    return is_right ? NONA_EXTENSION_OK : NONA_EXTENSION_DAMAGED;
}

static bool store_identity(const nona_surroundings *around, const uint8_t secret[SECRET_SIZE])
{
    uint8_t space[SECRET_SIZE + 8];
    nona_cbor_writer writer = begin_record(space, sizeof space, 1);
    nona_cbor_put_bytes(&writer, secret, SECRET_SIZE);
    const bool is_stored = store_record(around, IDENTITY, &writer);
    nona_crypto_wipe(space, sizeof space);
    return is_stored;
}

/*
 * The public key, as it stands in a record. A node that is about to be admitted makes the pair if
 * there is none, and stores it before anybody sees the public one. It also writes once more one
 * that it has read, because that can have come from a cache. After that the pair never changes. So
 * if a node that is admitted finds none, it must not make another one. It would be another node.
 */
static nona_extension_status take_identity(const nona_surroundings *around, bool is_about_to_join,
                                           nona_buffer space, nona_bytes *key)
{
    uint8_t secret[SECRET_SIZE], public_key[65];
    bool is_there;
    nona_key_verdict verdict = NONA_KEY_BAD;
    *key = (nona_bytes){NULL, 0};
    nona_extension_status status = load_identity(around, secret, &is_there);
    if (status == NONA_EXTENSION_OK && !is_there && !is_about_to_join) {
        status = NONA_EXTENSION_DAMAGED;
    }
    if (status == NONA_EXTENSION_OK) {
        /* One time in four billion random bytes are no key. If that happens again and again, they
         * are not random. */
        for (int i = 0; i < 3 && verdict == NONA_KEY_BAD; i++) {
            if (!is_there) {
                around->random(around->context, secret, sizeof secret);
            }
            verdict = nona_crypto_public_key_of(SIGNATURE, (nona_bytes){secret, sizeof secret},
                                                (nona_buffer){public_key, sizeof public_key});
        }
        status = verdict == NONA_KEY_GOOD              ? NONA_EXTENSION_OK
                 : verdict == NONA_KEY_BAD && is_there ? NONA_EXTENSION_DAMAGED
                                                       : NONA_EXTENSION_FAILED;
    }
    if (status == NONA_EXTENSION_OK && is_about_to_join && !store_identity(around, secret)) {
        status = NONA_EXTENSION_NOT_STORED;
    }
    nona_crypto_wipe(secret, sizeof secret);
    if (status != NONA_EXTENSION_OK) {
        return status;
    }
    const nona_bytes bytes = {public_key, sizeof public_key};
    return nona_cose_key_write(SIGNATURE, bytes, space, key) == NONA_RECORD_OK
               ? NONA_EXTENSION_OK
               : NONA_EXTENSION_FAILED;
}

static nona_extension_status own_id(const nona_surroundings *around, nona_id *id)
{
    uint8_t space[NONA_COSE_KEY_MAX_SIZE];
    nona_bytes key;
    const nona_extension_status status =
        take_identity(around, false, (nona_buffer){space, sizeof space}, &key);
    if (status != NONA_EXTENSION_OK) {
        return status;
    }
    return nona_id_of_key(key, id) == NONA_RECORD_OK ? NONA_EXTENSION_OK : NONA_EXTENSION_FAILED;
}

/* Whether the root vouches for this Head, and the Head for this node. */
static nona_extension_status check_membership(const nona_admission *admission, const nona_id *own,
                                              nona_id *head)
{
    nona_trust trust = {.epoch = 0};
    nona_credential checked;
    nona_record_status status = nona_root_read(admission->root, &trust.root);
    if (status == NONA_RECORD_OK) {
        status = nona_credential_check_head(&trust, admission->head, &checked);
    }
    if (status == NONA_RECORD_OK) {
        *head = checked.id;
        /* This is the only Head that the node knows, so its epoch is the highest. */
        trust.epoch = checked.epoch;
        status = nona_credential_check_admitted(&trust, admission->head, admission->credential,
                                                &checked);
    }
    if (status == NONA_RECORD_FAILED) {
        return NONA_EXTENSION_FAILED; /* that says nothing about the credentials */
    }
    if (status != NONA_RECORD_OK) {
        return (nona_extension_status)(NONA_EXTENSION_REFUSED + (int)status);
    }
    const bool is_mine = nona_id_is(&checked.id, own) && checked.role == NONA_ROLE_EXTENSION;
    return is_mine ? NONA_EXTENSION_OK : NONA_EXTENSION_NOT_MINE;
}

static bool store_realm(const nona_surroundings *around, const nona_admission *admission,
                        nona_buffer space)
{
    nona_cbor_writer writer = begin_record(space.data, space.size, 5);
    put_bytes(&writer, admission->root);
    put_bytes(&writer, admission->head);
    put_bytes(&writer, admission->credential);
    put_bytes(&writer, admission->key_name);
    put_address(&writer, &admission->address);
    return store_record(around, REALM, &writer);
}

/* The shared key is not in there. What is read points into the space, and so does *content, which
 * is the whole record. */
static nona_extension_status load_realm(const nona_surroundings *around, nona_buffer space,
                                        nona_admission *admission, nona_bytes *content)
{
    memset(admission, 0, sizeof *admission);
    if (!around->load(around->context, REALM, space, content)) {
        return NONA_EXTENSION_DAMAGED;
    }
    if (content->size == 0) {
        return NONA_EXTENSION_NOT_ADMITTED;
    }
    parts record = read_record(*content);
    admission->root = next_bytes(&record, 1, NONA_ROOT_MAX_SIZE);
    admission->head = next_bytes(&record, 1, NONA_CREDENTIAL_MAX_SIZE);
    admission->credential = next_bytes(&record, 1, NONA_CREDENTIAL_MAX_SIZE);
    admission->key_name = next_bytes(&record, 1, NONA_SHARED_KEY_MAX_NAME_SIZE);
    admission->address = next_address(&record);
    return is_whole(&record) ? NONA_EXTENSION_OK : NONA_EXTENSION_DAMAGED;
}

/*
 * NONA_EXTENSION_OK if it belongs to no realm yet. If it does, that is written once more before
 * anybody hears of it, because it can have come from a cache.
 */
static nona_extension_status is_free(nona_extension *node, const nona_surroundings *around)
{
    nona_admission before;
    nona_bytes content;
    const nona_extension_status status = load_realm(
        around, (nona_buffer){node->messages, sizeof node->messages}, &before, &content);
    if (status == NONA_EXTENSION_OK) {
        return around->store(around->context, REALM, content) ? NONA_EXTENSION_ADMITTED
                                                              : NONA_EXTENSION_NOT_STORED;
    }
    return status == NONA_EXTENSION_NOT_ADMITTED ? NONA_EXTENSION_OK : status;
}

nona_extension_status nona_extension_identity(nona_extension *node,
                                              const nona_surroundings *around, nona_buffer space,
                                              nona_bytes *key)
{
    *key = (nona_bytes){NULL, 0};
    const nona_extension_status status = is_free(node, around);
    return status == NONA_EXTENSION_OK ? take_identity(around, true, space, key) : status;
}

nona_extension_status nona_extension_admit(nona_extension *node, const nona_surroundings *around,
                                           const nona_admission *admission)
{
    const nona_buffer space = {node->messages, sizeof node->messages};
    nona_id own, head;
    nona_extension_status status = is_free(node, around);
    if (status == NONA_EXTENSION_OK) {
        status = own_id(around, &own);
    }
    if (status == NONA_EXTENSION_OK) {
        status = check_membership(admission, &own, &head);
    }
    if (status != NONA_EXTENSION_OK) {
        return status;
    }
    session_record record = {.count = 0};
    if (admission->key_name.size == 0 || admission->key_name.size > sizeof record.key.name ||
        admission->key.size < NONA_SHARED_KEY_MIN_SIZE ||
        admission->key.size > sizeof record.key.secret) {
        return NONA_EXTENSION_NOT_MINE;
    }
    record.key.name_size = (uint8_t)admission->key_name.size;
    memcpy(record.key.name, admission->key_name.data, admission->key_name.size);
    record.key.size = (uint8_t)admission->key.size;
    memcpy(record.key.secret, admission->key.data, admission->key.size);
    /* The realm comes last. Until it is there, the node is not admitted, and all of this can be
     * written over. */
    const bool is_stored = store_session(around, &record) && store_realm(around, admission, space);
    nona_crypto_wipe(&record, sizeof record);
    return is_stored ? NONA_EXTENSION_OK : NONA_EXTENSION_NOT_STORED;
}

/* The session */

static uint64_t time_of(const nona_extension *node)
{
    return node->around.now(node->around.context);
}

static nona_moment moment(const nona_extension *node)
{
    nona_moment now = {.now = time_of(node)};
    node->around.random(node->around.context, (uint8_t *)&now.random, sizeof now.random);
    return now;
}

/* The Head has to hear from this node, and to answer. Only a question counts that goes out now. */
static void wants_answer(nona_extension *node)
{
    node->question.is_due = true;
    node->question.counts = false;
}

/* There is no session any more, and nothing that belonged to it may still happen. */
static void end_session(nona_extension *node)
{
    nona_peer_stop(&node->peer);
    node->number.waits = false;
    node->answer.waits = false;
    node->question.is_open = false;
}

/*
 * The conversation goes on with this session, and with this stored number. Whatever was open under
 * the one before is over.
 */
static void use_session(nona_extension *node, const nona_session *session, uint64_t count,
                        uint64_t number)
{
    nona_peer_health health;
    const nona_oscore_parameters parameters = nona_session_parameters(session);
    nona_peer_status status;
    if (nona_peer_get_health(&node->peer, &health)) {
        status = nona_peer_replace_key(&node->peer, &parameters, number);
    } else {
        const nona_peer_memory memory = {
            .content = {node->content, sizeof node->content},
            .request = {node->messages, NONA_COAP_MAX_DATAGRAM_SIZE},
            .answer = {node->messages + NONA_COAP_MAX_DATAGRAM_SIZE, NONA_COAP_MAX_DATAGRAM_SIZE},
            .news = {node->messages + 2 * NONA_COAP_MAX_DATAGRAM_SIZE,
                     NONA_COAP_MAX_DATAGRAM_SIZE},
            .follows = node->follows,
            .followers = node->followers,
            .places = NONA_EXTENSION_PLACES,
        };
        status = nona_peer_start(&node->peer, &memory, &parameters, number,
                                 node->given.size > 0 ? &node->given : NULL,
                                 (uint16_t)moment(node).random, NONA_PEER_KNOWN_TOKENS);
        /* A conversation that begins learns what the storage holds, the older address first. */
        const nona_address *const learned[] = {&node->other, &node->seen};
        for (size_t i = 0; i < 2 && status == NONA_PEER_OK; i++) {
            if (learned[i]->size > 0) {
                nona_peer_came_from(&node->peer, learned[i]);
            }
        }
    }
    if (status != NONA_PEER_OK) {
        /* Then there is none, and the handshake makes another one. */
        end_session(node);
        return;
    }
    if (session->address.size > 0) {
        nona_peer_came_from(&node->peer, &session->address);
    }
    node->count = count;
    node->begun++;
    node->given_up = 0;
    node->number.waits = false; /* a late write for the old key must not happen any more */
    node->answer.waits = false;
    /* The handshake wants a question right away, and keep_a_session sees to that. */
    node->question.is_open = false;
    node->question.waits = false;
    node->has_changed = true;
    /* Whatever the Head followed is over with the old session (chapter 2, section 2.10). */
    for (size_t i = 0; i < node->node.descriptor->count; i++) {
        nona_node_unfollow(&node->node, node->node.descriptor->capabilities[i].number);
    }
}

/*
 * A handshake has ended well. The node stores the next key and the session, in one record, and uses
 * them only when that has worked. Until then it has no session, because the Head has ended the old
 * one.
 */
static void take_result(nona_extension *node, const nona_handshake_result *result)
{
    nona_peer_health health;
    session_record record = {
        .key = result->next_key,
        .count = node->count + 1,
        .has_session = true,
        .session = result->session,
        .seen = result->session.address,
    };
    /* The address before that becomes the other one (chapter 2, section 2.2). */
    if (nona_peer_get_health(&node->peer, &health) && health.seen.size > 0) {
        node->seen = health.seen;
        node->other = health.other;
    }
    record.other = node->seen.size > 0 && !same_address(&node->seen, &record.seen) ? node->seen
                                                                                   : node->other;
    const uint64_t count = node->count;
    const bool is_stored = store_number(&node->around, record.count, 0) &&
                           store_session(&node->around, &record);
    if (is_stored) {
        node->seen = record.seen;
        node->other = record.other;
        node->addresses_at = time_of(node);
        use_session(node, &record.session, record.count, 0);
        const place_name old = number_place(count);
        node->around.erase(node->around.context, old.text);
    } else {
        end_session(node);
    }
    nona_crypto_wipe(&record, sizeof record);
    nona_node_handshake_stored(&node->handshake, time_of(node), is_stored);
    node->has_changed = true;
}

static void begin_handshake(nona_extension *node, const nona_peer_health *health)
{
    session_record record;
    uint8_t random[NONA_NODE_HANDSHAKE_RANDOM_SIZE], id[1];
    if (load_session(&node->around, &record) != NONA_EXTENSION_OK) {
        return; /* it comes again after a minute */
    }
    node->around.random(node->around.context, id, sizeof id);
    if (health != NULL && id[0] == health->recipient_id.bytes[0]) {
        id[0]++; /* it must not be the one of the present session */
    }
    /* If the library fails, or there is no key in the random bytes, others can do at once. After
     * that it also comes again after a minute. */
    bool has_begun = false;
    for (int i = 0; i < 3 && !has_begun; i++) {
        node->around.random(node->around.context, random, sizeof random);
        has_begun = nona_node_handshake_begin(&node->handshake, &record.key,
                                              (nona_bytes){id, sizeof id},
                                              random) == NONA_HANDSHAKE_OK;
    }
    nona_crypto_wipe(&record, sizeof record);
}

/* Does what is due for the handshake. */
static uint64_t keep_a_session(nona_extension *node)
{
    for (;;) {
        nona_peer_health now;
        const nona_peer_health *health = nona_peer_get_health(&node->peer, &now) ? &now : NULL;
        nona_node_handshake_due due;
        nona_node_handshake_poll(&node->handshake, moment(node), health, &due);
        switch (due.kind) {
        case NONA_NODE_HANDSHAKE_IDLE: return UINT64_MAX;
        case NONA_NODE_HANDSHAKE_WAIT: return due.until;
        case NONA_NODE_HANDSHAKE_SEND:
            node->around.send(node->around.context, &due.address, due.datagram);
            break;
        case NONA_NODE_HANDSHAKE_BEGIN: begin_handshake(node, health); break;
        case NONA_NODE_HANDSHAKE_STORE: take_result(node, due.result); break;
        case NONA_NODE_HANDSHAKE_ASK:
            /* It wants to know now, also if the last question got no answer. */
            wants_answer(node);
            node->question.waits = false;
            break;
        }
    }
}

/* Questions */

/* A GET without options. Any request will do, because a Head offers nothing so far. */
static void ask(nona_extension *node, uint64_t now)
{
    static const nona_bytes question = {(const uint8_t *)"\x01", 1};
    nona_peer_health health;
    if (!node->question.is_due || node->question.is_open || now < node->question.at ||
        !nona_peer_get_health(&node->peer, &health) || health.is_asking ||
        !nona_node_handshake_may_ask(&node->handshake) ||
        (node->question.waits && node->question.accepted == health.accepted)) {
        return;
    }
    if (nona_peer_ask(&node->peer, question) != NONA_PEER_OK) {
        node->question.at = now + AGAIN;
        return;
    }
    node->question.at = 0;
    node->question.is_open = true;
    node->question.counts = true;
    node->question.waits = false;
}

/* The question that was open has ended. If it got no answer, the next one goes out as soon as the
 * node has accepted anything from the Head. */
static void question_ends(nona_extension *node, bool is_answered)
{
    nona_peer_health health;
    if (!node->question.is_open) {
        return; /* it was asked in a session that is over */
    }
    node->question.is_open = false;
    if (is_answered) {
        node->question.is_due = node->question.is_due && !node->question.counts;
    } else if (nona_peer_get_health(&node->peer, &health)) {
        node->question.waits = true;
        node->question.accepted = health.accepted;
    }
    node->has_changed = true;
}

/* Requests of the Head */

/* If the library fails, the same answer goes out once more a little later. The request must not be
 * served again for that, because then a command would be carried out twice. */
static nona_peer_status give_answer(nona_extension *node, uint64_t ticket,
                                    const nona_node_answer *answer)
{
    const nona_peer_status status =
        nona_peer_answer(&node->peer, ticket, answer->follows, answer->message);
    node->answer.waits = status != NONA_PEER_OK && status != NONA_PEER_GONE &&
                         status != NONA_PEER_NO_ROOM;
    node->answer.ticket = ticket;
    node->answer.follows = answer->follows;
    node->answer.message = answer->message;
    node->answer.at = time_of(node) + AGAIN;
    return status;
}

static void serve(nona_extension *node, uint64_t ticket, nona_coap_message request)
{
    static const uint8_t changed[] = {NONA_COAP_CHANGED};
    const nona_buffer out = {node->out, sizeof node->out};
    nona_node_answer answer = {.message = {changed, sizeof changed}};
    if (nona_handshake_is_wish(request)) {
        nona_node_handshake_asked(&node->handshake);
        give_answer(node, ticket, &answer);
        return;
    }
    nona_node_serve(&node->node, time_of(node), request, true, out, &answer);
    if (give_answer(node, ticket, &answer) == NONA_PEER_NO_ROOM) {
        /* That was a request to follow something, so it does no harm to serve it again. */
        nona_node_unfollow(&node->node, answer.follows);
        nona_node_serve(&node->node, time_of(node), request, false, out, &answer);
        give_answer(node, ticket, &answer);
    }
}

/* Reports */

static void tell(nona_extension *node, const nona_node_due *due, uint64_t time)
{
    const nona_peer_status status = nona_peer_tell(&node->peer, due->number, due->message);
    if (status == NONA_PEER_NOBODY) {
        /* The follow has ended, and the Head does not know that. */
        nona_node_unfollow(&node->node, due->number);
        wants_answer(node);
        node->question.waits = false;
        node->has_changed = true;
    } else if (status != NONA_PEER_OK) {
        /* If it only has to wait, NONA_PEER_BEHIND comes sooner than that. But if the follow ends
         * before, nothing comes, and the next try finds out that nobody follows any more. */
        nona_node_report_at(&node->node, due->number, time + AGAIN);
    }
}

/* The turn of this capability has come. The report says how things are now. */
static void report_late(nona_extension *node, uint8_t number)
{
    const uint64_t time = time_of(node);
    nona_node_due due;
    if (node->answer.waits) {
        nona_node_report_at(&node->node, number, time);
        return;
    }
    nona_node_report(&node->node, time, number, (nona_buffer){node->out, sizeof node->out}, &due);
    if (due.kind == NONA_NODE_REPORT) {
        tell(node, &due, time);
    }
}

static uint64_t report(nona_extension *node)
{
    /* Once for all of it, or what changes quickly would keep the node busy without end. */
    const uint64_t time = time_of(node);
    nona_node_due due;
    if (node->answer.waits) {
        /* It can be the one with which a follow begins, and a report before it would get lost. */
        return node->answer.at;
    }
    do {
        nona_node_poll(&node->node, time, (nona_buffer){node->out, sizeof node->out}, &due);
        if (due.kind == NONA_NODE_REPORT) {
            tell(node, &due, time);
        }
    } while (due.kind == NONA_NODE_REPORT);
    return due.kind == NONA_NODE_WAIT ? due.until : UINT64_MAX;
}

/* The conversation */

static void take_number(nona_extension *node, uint64_t key, uint64_t number)
{
    node->number.waits = !store_number(&node->around, node->count, number);
    if (node->number.waits) {
        node->number.key = key;
        node->number.number = number;
        node->number.at = time_of(node) + AGAIN;
    } else {
        nona_peer_stored(&node->peer, key, number);
    }
}

/* Does what is due in the conversation. */
static uint64_t converse(nona_extension *node)
{
    for (;;) {
        nona_peer_due due;
        nona_peer_health health;
        nona_peer_poll(&node->peer, moment(node), &due);
        if (nona_peer_get_health(&node->peer, &health) && health.given_up != node->given_up) {
            /* The Head has not acknowledged something. The handshake wants a question then. */
            node->given_up = health.given_up;
            node->has_changed = true;
        }
        switch (due.kind) {
        case NONA_PEER_IDLE: return UINT64_MAX;
        case NONA_PEER_WAIT: return due.number;
        case NONA_PEER_SEND:
            node->around.send(node->around.context, &due.address, due.datagram);
            break;
        case NONA_PEER_STORE: take_number(node, due.key, due.number); break;
        case NONA_PEER_NO_ANSWER: question_ends(node, false); break;
        case NONA_PEER_BEHIND: report_late(node, (uint8_t)due.number); break;
        case NONA_PEER_SILENT: break; /* this node follows nothing */
        }
    }
}

/* Stores where the Head is now, if that is somewhere else. */
static uint64_t keep_addresses(nona_extension *node)
{
    nona_peer_health health;
    session_record record;
    if (!nona_peer_get_health(&node->peer, &health) || health.seen.size == 0 ||
        (same_address(&health.seen, &node->seen) && same_address(&health.other, &node->other))) {
        return UINT64_MAX;
    }
    const uint64_t now = time_of(node), due = node->addresses_at + BETWEEN_ADDRESSES;
    if (now < due) {
        return due;
    }
    node->addresses_at = now;
    bool is_stored = false;
    if (load_session(&node->around, &record) == NONA_EXTENSION_OK) {
        record.seen = health.seen;
        record.other = health.other;
        is_stored = store_session(&node->around, &record);
        nona_crypto_wipe(&record, sizeof record);
    }
    if (!is_stored) {
        return now + BETWEEN_ADDRESSES;
    }
    node->seen = health.seen;
    node->other = health.other;
    return UINT64_MAX;
}

/* What the storage or the library did not do the last time. */
static void try_again(nona_extension *node)
{
    const uint64_t now = time_of(node);
    if (node->number.waits && now >= node->number.at) {
        take_number(node, node->number.key, node->number.number);
    }
    if (node->answer.waits && now >= node->answer.at) {
        const nona_node_answer answer = {.message = node->answer.message,
                                         .follows = node->answer.follows};
        if (give_answer(node, node->answer.ticket, &answer) == NONA_PEER_NO_ROOM) {
            nona_node_unfollow(&node->node, answer.follows);
        }
    }
}

/*
 * When the next try is due. now is the time that ask has got. With a later one a question that was
 * too early for it, and is due by now, would be left out. If its time is over, it waits for
 * something else.
 */
static uint64_t next_try(const nona_extension *node, uint64_t now)
{
    const uint64_t question =
        node->question.is_due && node->question.at > now ? node->question.at : UINT64_MAX;
    return sooner(question, sooner(node->number.waits ? node->number.at : UINT64_MAX,
                                   node->answer.waits ? node->answer.at : UINT64_MAX));
}

uint64_t nona_extension_go_on(nona_extension *node)
{
    uint64_t until;
    do {
        node->has_changed = false;
        const uint64_t now = time_of(node);
        /* The conversation comes first, because a new one has a number to store before it can ask
         * anything, and a report that has waited goes before the others. */
        try_again(node);
        converse(node);
        until = keep_a_session(node);
        if (node->has_changed) {
            continue; /* perhaps there is a new session, and it has not stored its first number yet */
        }
        ask(node, now);
        converse(node);
        until = sooner(until, report(node));
        /* And it comes last, to send what the others have given it. */
        until = sooner(until, converse(node));
        until = sooner(until, keep_addresses(node));
        until = sooner(until, next_try(node, now));
    } while (node->has_changed);
    node->until = until;
    return until;
}

void nona_extension_receive(nona_extension *node, const nona_address *from, nona_bytes datagram)
{
    /* The reply to the datagram before this one goes out first. But if the time for something else
     * has come, that waits until everything is taken in that has arrived. */
    if (time_of(node) < node->until) {
        nona_extension_go_on(node);
    }
    if (!nona_peer_is_for(&node->peer, from, datagram)) {
        const nona_handshake_result *result = NULL;
        nona_node_handshake_receive(&node->handshake, time_of(node), from, datagram, &result);
        if (result != NULL) {
            take_result(node, result);
        }
        return;
    }
    nona_peer_received received;
    if (nona_peer_receive(&node->peer, moment(node), from, datagram,
                          (nona_buffer){node->in, sizeof node->in}, &received) != NONA_PEER_OK) {
        return;
    }
    switch (received.kind) {
    case NONA_PEER_REQUEST: serve(node, received.number, received.message); break;
    case NONA_PEER_ANSWER: question_ends(node, true); break;
    case NONA_PEER_RESTARTED: question_ends(node, false); break;
    case NONA_PEER_NOTHING:
    case NONA_PEER_FOLLOW:
    case NONA_PEER_NEWS:
    case NONA_PEER_END: break; /* this node follows nothing */
    }
}

void nona_extension_happened(nona_extension *node, uint8_t number,
                             const nona_value values[NONA_MOST_VALUES])
{
    nona_node_happened(&node->node, time_of(node), number, values);
}

uint32_t nona_extension_sessions(const nona_extension *node)
{
    return node->begun;
}

/* The start */

static nona_extension_status start_node(nona_extension *node, const nona_descriptor *offer,
                                        const nona_board *board)
{
    uint64_t random;
    if (offer->count > NONA_EXTENSION_PLACES) {
        return NONA_EXTENSION_BAD_OFFER;
    }
    node->around.random(node->around.context, (uint8_t *)&random, sizeof random);
    switch (nona_node_start(&node->node, offer, board,
                            (nona_buffer){node->descriptor, sizeof node->descriptor},
                            node->reported, random)) {
    case NONA_DESCRIPTOR_OK: return NONA_EXTENSION_OK;
    case NONA_DESCRIPTOR_FAILED: return NONA_EXTENSION_FAILED;
    default: return NONA_EXTENSION_BAD_OFFER;
    }
}

nona_extension_status nona_extension_start(nona_extension *node, const nona_surroundings *around,
                                           const nona_descriptor *offer, const nona_board *board,
                                           const nona_address *head)
{
    nona_admission realm;
    nona_bytes content;
    nona_id own, other;
    memset(node, 0, sizeof *node);
    node->around = *around;

    /* The memory for messages is free before there is a session. */
    const nona_buffer space = {node->messages, sizeof node->messages};
    nona_extension_status status = load_realm(around, space, &realm, &content);
    if (status == NONA_EXTENSION_OK) {
        status = own_id(around, &own);
    }
    if (status == NONA_EXTENSION_OK) {
        status = check_membership(&realm, &own, &other);
    }
    if (status != NONA_EXTENSION_OK) {
        return status;
    }
    /* Who the two are does not change, as long as every shared key comes from the one before. */
    nona_bytes one, two;
    const nona_buffer first = {node->credentials[0], sizeof node->credentials[0]};
    const nona_buffer second = {node->credentials[1], sizeof node->credentials[1]};
    if (nona_session_credential(&own, realm.key_name, first, &one) != NONA_RECORD_OK ||
        nona_session_credential(&other, realm.key_name, second, &two) != NONA_RECORD_OK) {
        return NONA_EXTENSION_DAMAGED;
    }
    node->pair = (nona_edhoc_credentials){.initiator = one, .responder = two};
    node->given = head != NULL ? *head : realm.address;

    /* What was read can come from a cache, and be gone after the next loss of power. So it is
     * written once more, and only then anybody relies on it (chapter 1, section 4.3, and chapter 2,
     * section 3.6). */
    session_record record;
    status = load_session(around, &record);
    if (status != NONA_EXTENSION_OK) {
        return status == NONA_EXTENSION_NOT_ADMITTED ? NONA_EXTENSION_DAMAGED : status;
    }
    if (!around->store(around->context, REALM, content) || !store_session(around, &record)) {
        nona_crypto_wipe(&record, sizeof record);
        return NONA_EXTENSION_NOT_STORED;
    }

    node->seen = record.seen;
    node->other = record.other;
    node->count = record.count;
    node->addresses_at = around->now(around->context);
    if (record.count > 0) {
        /* The power may have failed before this was erased. */
        const place_name old = number_place(record.count - 1);
        around->erase(around->context, old.text);
    }
    const nona_known_addresses known = {
        .given = node->given, .seen = node->seen, .other = node->other};
    status = start_node(node, offer, board);
    if (status == NONA_EXTENSION_OK &&
        !nona_node_handshake_start(&node->handshake, &node->pair, &known, NULL)) {
        status = NONA_EXTENSION_DAMAGED;
    }
    uint64_t number;
    /* Without its number the session must not be used any more, and the node makes another one. */
    if (status == NONA_EXTENSION_OK && record.has_session &&
        load_number(around, record.count, &number)) {
        record.session.address = record.seen;
        use_session(node, &record.session, record.count, number);
    }
    nona_crypto_wipe(&record, sizeof record);
    return status;
}

void nona_extension_stop(nona_extension *node)
{
    nona_node_handshake_stop(&node->handshake);
    nona_peer_stop(&node->peer);
}
