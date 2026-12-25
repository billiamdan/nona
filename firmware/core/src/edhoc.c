/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The names of the secrets and of the digests in the comments, such as PRK_2e and TH_3, are
 * those of RFC 9528, section 4, and of draft-ietf-lake-edhoc-psk-11, section 4. The structures
 * are in spec/02-session.cddl.
 */

#include "nona/edhoc.h"

#include <string.h>

#include "nona/cbor.h"

/* The number of the method with a pre-shared key. The draft suggests it. */
enum { METHOD = 4 };

/* edhoc->step: what has happened last. */
enum {
    NOTHING = 0,
    SENT_1,
    GOT_2,
    SENT_3,
    GOT_1,
    SENT_2,
    GOT_3,
    FINISHED
};

/* What a secret or some bytes are derived for (RFC 9528, figure 6, and the draft, figure 2). */
enum {
    LABEL_KEYSTREAM_2 = 0,
    LABEL_KEY_3 = 3,
    LABEL_NONCE_3 = 4,
    LABEL_SALT_4 = 5,
    LABEL_OUT = 7,
    LABEL_KEY_4 = 8,
    LABEL_NONCE_4 = 9,
    LABEL_EXPORTER = 10,
    LABEL_KEYSTREAM_3 = 12
};

enum {
    MOST_BESIDES_KEY = NONA_EDHOC_MOST_BESIDES_KEY,
    /* Room for a digest, a public key or a ciphertext as an item. */
    STRING_SIZE = 3 + NONA_EDHOC_MAX_KEY_SIZE,
    /* Room for what is derived from: a label, a context and a size. */
    INFO_SIZE = 64,
    /* Room for what is authenticated together with message 3 ... */
    EXTERNAL_SIZE = MOST_BESIDES_KEY + STRING_SIZE + 2 * NONA_EDHOC_MAX_CREDENTIAL_SIZE,
    /* ... and for the same as an item in an array, next to a word. */
    STRUCTURE_SIZE = 16 + EXTERNAL_SIZE,
    MAX_TAG_SIZE = 8,
    /* The rest of message 3 is the tag, and the sizes of these two and of the whole. */
    MAX_NAME_SIZE = MOST_BESIDES_KEY - MAX_TAG_SIZE - 5
};

_Static_assert(NONA_HASH_MAX_SIZE <= NONA_EDHOC_MAX_KEY_SIZE, "a digest fits where a key does");

static const nona_bytes NONE = {NULL, 0};

const nona_edhoc_algorithms *nona_edhoc_algorithms_of(nona_edhoc_suite suite)
{
    static const nona_edhoc_algorithms suite_2 = {
        .aead = NONA_AEAD_AES_CCM_16_64_128,
        .hash = NONA_HASH_SHA_256,
        .kem = NONA_KEM_P_256,
    };
    return suite == NONA_EDHOC_SUITE_2 ? &suite_2 : NULL;
}

/* Forms (spec/02-session.cddl) */

static bool same(nona_bytes a, nona_bytes b)
{
    return a.size == b.size && (a.size == 0 || memcmp(a.data, b.data, a.size) == 0);
}

static nona_bytes id_bytes(const nona_edhoc_id *id)
{
    return (nona_bytes){id->bytes, id->size};
}

static nona_edhoc_id copy_id(nona_bytes id)
{
    nona_edhoc_id copy = {.size = (uint8_t)id.size};
    if (id.size > 0) {
        memcpy(copy.bytes, id.data, id.size);
    }
    return copy;
}

/*
 * Whether these bytes are themselves the encoding of an integer from -24 to 23. Then they stand
 * in a message as they are, and not as a byte string (RFC 9528, section 3.3.2).
 */
static bool is_small_integer(nona_bytes bytes)
{
    return bytes.size == 1 && (bytes.data[0] & 0xdf) < 24;
}

void nona_edhoc_put_short(nona_cbor_writer *writer, nona_bytes bytes)
{
    if (is_small_integer(bytes)) {
        nona_cbor_put_item(writer, (nona_cbor_item){bytes.data, bytes.size});
    } else {
        nona_cbor_put_bytes(writer, bytes.data, bytes.size);
    }
}

bool nona_edhoc_get_short(nona_cbor_item item, nona_bytes *bytes)
{
    const nona_bytes itself = {item.data, item.size};
    if (is_small_integer(itself)) {
        *bytes = itself;
        return true;
    }
    return nona_cbor_get_bytes(item, &bytes->data, &bytes->size) && !is_small_integer(*bytes);
}

/*
 * Goes through external authorization data: labels, each with a byte string or without. This
 * node does not know any, so it skips what is not critical. Returns false if the form is wrong.
 */
static bool read_data(nona_cbor_items items, bool *is_critical)
{
    bool may_have_value = false;
    *is_critical = false;
    nona_cbor_item item;
    while (nona_cbor_next(&items, &item)) {
        int64_t label;
        nona_bytes value;
        if (nona_cbor_get_int(item, &label)) {
            *is_critical = *is_critical || label < 0;
            may_have_value = true;
        } else if (may_have_value && nona_cbor_get_bytes(item, &value.data, &value.size)) {
            may_have_value = false;
        } else {
            return false;
        }
    }
    return true;
}

/*
 * Reads which suites the other node offers: the one that it has chosen, or a list in which that
 * one is the last, and those before it are the ones that it would have preferred. If the wanted
 * one is there as well, somebody has tampered with the list. Returns false if it is no list.
 */
static bool read_suites(nona_cbor_item item, nona_edhoc_suite wanted, bool *is_chosen)
{
    int64_t suite = 0;
    if (nona_cbor_get_int(item, &suite)) {
        *is_chosen = suite == (int64_t)wanted;
        return true;
    }
    nona_cbor_items list;
    if (!nona_cbor_get_array(item, &list)) {
        return false;
    }
    size_t count = 0;
    bool is_before = false, is_last = false;
    while (nona_cbor_next(&list, &item)) {
        if (!nona_cbor_get_int(item, &suite)) {
            return false;
        }
        is_before = is_before || is_last;
        is_last = suite == (int64_t)wanted;
        count++;
    }
    *is_chosen = is_last && !is_before;
    return count >= 2; /* a single one stands without an array */
}

struct message_1 {
    int64_t method;
    bool is_chosen; /* the suite of this node */
    nona_bytes public_key;
    nona_bytes id;
    bool is_critical;
};

static bool read_message_1(nona_bytes received, nona_edhoc_suite wanted, struct message_1 *read)
{
    nona_cbor_items items;
    nona_cbor_item item;
    return nona_cbor_read_sequence(received.data, received.size, &items) == NONA_CBOR_OK &&
           nona_cbor_next(&items, &item) && nona_cbor_get_int(item, &read->method) &&
           nona_cbor_next(&items, &item) && read_suites(item, wanted, &read->is_chosen) &&
           nona_cbor_next(&items, &item) &&
           nona_cbor_get_bytes(item, &read->public_key.data, &read->public_key.size) &&
           nona_cbor_next(&items, &item) && nona_edhoc_get_short(item, &read->id) &&
           read_data(items, &read->is_critical);
}

/* Reads message 2, 3 or 4, which is one byte string. */
static nona_edhoc_status read_string(nona_bytes received, size_t most, nona_bytes *content)
{
    nona_cbor_item item;
    if (received.size > most) {
        return NONA_EDHOC_TOO_LONG;
    }
    return nona_cbor_read_item(received.data, received.size, &item) == NONA_CBOR_OK &&
                   nona_cbor_get_bytes(item, &content->data, &content->size)
               ? NONA_EDHOC_OK
               : NONA_EDHOC_MALFORMED;
}

/* Reads what stands encrypted in message 2, and checks the ID in it. */
static nona_edhoc_status read_plaintext_2(nona_bytes plaintext, const nona_edhoc_id *own_id,
                                          nona_bytes *id)
{
    nona_cbor_items items;
    nona_cbor_item item;
    bool is_critical;
    if (nona_cbor_read_sequence(plaintext.data, plaintext.size, &items) != NONA_CBOR_OK ||
        !nona_cbor_next(&items, &item) || !nona_edhoc_get_short(item, id) ||
        !read_data(items, &is_critical)) {
        return NONA_EDHOC_BAD_CONTENT;
    }
    if (id->size > NONA_EDHOC_MAX_ID_SIZE || same(*id, id_bytes(own_id))) {
        return NONA_EDHOC_BAD_ID;
    }
    return is_critical ? NONA_EDHOC_CRITICAL : NONA_EDHOC_OK;
}

/* Reads what stands encrypted in message 3: the name of a key, and a ciphertext once more. */
static bool read_plaintext_3(const nona_edhoc_message_3 *message_3, nona_bytes *name,
                             nona_bytes *sealed)
{
    nona_cbor_items items;
    nona_cbor_item item;
    return nona_cbor_read_sequence(message_3->plaintext, message_3->size, &items) ==
               NONA_CBOR_OK &&
           nona_cbor_next(&items, &item) && nona_edhoc_get_short(item, name) &&
           nona_cbor_next(&items, &item) &&
           nona_cbor_get_bytes(item, &sealed->data, &sealed->size) && items.size == 0;
}

nona_bytes nona_edhoc_name_in(const nona_edhoc_message_3 *message_3)
{
    nona_bytes name, sealed;
    return read_plaintext_3(message_3, &name, &sealed) ? name : NONE;
}

/* Checks what stands protected in messages 3 and 4: external authorization data or nothing. */
static nona_edhoc_status check_rest(nona_bytes plaintext)
{
    nona_cbor_items items;
    bool is_critical;
    if (nona_cbor_read_sequence(plaintext.data, plaintext.size, &items) != NONA_CBOR_OK ||
        !read_data(items, &is_critical)) {
        return NONA_EDHOC_BAD_CONTENT;
    }
    return is_critical ? NONA_EDHOC_CRITICAL : NONA_EDHOC_OK;
}

static bool is_credential(nona_bytes credential)
{
    nona_cbor_item item;
    return credential.size <= NONA_EDHOC_MAX_CREDENTIAL_SIZE &&
           nona_cbor_read_item(credential.data, credential.size, &item) == NONA_CBOR_OK;
}

bool nona_edhoc_are_credentials(const nona_edhoc_credentials *credentials)
{
    return is_credential(credentials->initiator) && is_credential(credentials->responder) &&
           !same(credentials->initiator, credentials->responder);
}

static bool are_usable(const nona_edhoc_key *key, const nona_edhoc_credentials *credentials)
{
    return key->secret.size >= NONA_EDHOC_MIN_SECRET_SIZE && key->name.size <= MAX_NAME_SIZE &&
           nona_edhoc_are_credentials(credentials);
}

/* Ends a message of any number of items. The result is empty if it does not fit. */
static nona_bytes finish(const nona_cbor_writer *writer)
{
    nona_cbor_items items;
    return nona_cbor_finish_sequence(writer, &items) == NONA_CBOR_OK
               ? (nona_bytes){items.data, items.size}
               : NONE;
}

/* Writes one byte string. */
static nona_bytes write_string(nona_bytes content, nona_buffer out)
{
    nona_cbor_writer writer;
    nona_cbor_begin(&writer, out.data, out.size);
    nona_cbor_put_bytes(&writer, content.data, content.size);
    return finish(&writer);
}

/* What is derived and hashed */

/* The algorithms of a handshake, and their sizes. */
struct tools {
    const nona_edhoc_algorithms *algorithms;
    const nona_aead_facts *aead;
    const nona_kem_facts *kem;
    size_t digest_size;
};

static bool tools_of(nona_edhoc_suite suite, struct tools *tools)
{
    const nona_edhoc_algorithms *algorithms = nona_edhoc_algorithms_of(suite);
    if (algorithms == NULL) {
        return false;
    }
    *tools = (struct tools){algorithms, nona_aead_facts_of(algorithms->aead),
                            nona_kem_facts_of(algorithms->kem), nona_hash_size(algorithms->hash)};
    return true;
}

static nona_bytes digest_bytes(const struct tools *tools, const uint8_t *digest)
{
    return (nona_bytes){digest, tools->digest_size};
}

static bool make_digest(const struct tools *tools, const nona_bytes *parts, size_t count,
                        uint8_t digest[NONA_HASH_MAX_SIZE])
{
    return nona_crypto_digest(tools->algorithms->hash, parts, count,
                              (nona_buffer){digest, tools->digest_size});
}

/* Hashes this byte string as an item, and these parts behind it. */
static bool continue_digest(const struct tools *tools, nona_bytes before, const nona_bytes *more,
                            size_t count, uint8_t digest[NONA_HASH_MAX_SIZE])
{
    uint8_t item[STRING_SIZE];
    nona_bytes parts[5] = {write_string(before, (nona_buffer){item, sizeof item})};
    if (parts[0].size == 0 || count > 4) {
        return false;
    }
    for (size_t i = 0; i < count; i++) {
        parts[1 + i] = more[i];
    }
    return make_digest(tools, parts, 1 + count, digest);
}

/* What a secret is derived from: kdf-info. It is empty if the context is too long. */
static nona_bytes write_info(uint16_t label, nona_bytes context, size_t size,
                             uint8_t buffer[INFO_SIZE])
{
    nona_cbor_writer writer;
    nona_cbor_begin(&writer, buffer, INFO_SIZE);
    nona_cbor_put_int(&writer, label);
    nona_cbor_put_bytes(&writer, context.data, context.size);
    nona_cbor_put_int(&writer, (int64_t)size);
    return finish(&writer);
}

static bool expand(const struct tools *tools, nona_secret secret, uint16_t label,
                   nona_bytes context, nona_buffer output)
{
    uint8_t buffer[INFO_SIZE];
    const nona_bytes info = write_info(label, context, output.size, buffer);
    return info.size > 0 &&
           nona_crypto_expand_bytes(tools->algorithms->hash, secret, info, output);
}

static bool expand_secret(const struct tools *tools, nona_secret secret, uint16_t label,
                          nona_bytes context, nona_secret *next)
{
    uint8_t buffer[INFO_SIZE];
    const nona_bytes info = write_info(label, context, tools->digest_size, buffer);
    *next = 0;
    return info.size > 0 && nona_crypto_expand(tools->algorithms->hash, secret, info, next);
}

/* TH_2 and PRK_2e, which is PRK_3e2m as well, from the result of the key exchange. */
static bool begin_schedule(const struct tools *tools, nona_bytes ciphertext,
                           const uint8_t *message_1, nona_secret shared,
                           uint8_t th_2[NONA_HASH_MAX_SIZE], nona_secret *secret)
{
    uint8_t item[STRING_SIZE];
    const nona_bytes digest = write_string(digest_bytes(tools, message_1),
                                           (nona_buffer){item, sizeof item});
    *secret = 0;
    return digest.size > 0 && continue_digest(tools, ciphertext, &digest, 1, th_2) &&
           nona_crypto_extract(tools->algorithms->hash, digest_bytes(tools, th_2), shared, secret);
}

/* PRK_4e3m. From here on the shared key is in it. */
static bool add_shared_key(const struct tools *tools, nona_secret before, const uint8_t *th_3,
                           nona_bytes shared_key, nona_secret *secret)
{
    uint8_t salt[NONA_HASH_MAX_SIZE];
    const nona_buffer place = {salt, tools->digest_size};
    *secret = 0;
    const bool done =
        expand(tools, before, LABEL_SALT_4, digest_bytes(tools, th_3), place) &&
        nona_crypto_extract_bytes(tools->algorithms->hash, digest_bytes(tools, salt), shared_key,
                                  secret);
    nona_crypto_wipe(salt, sizeof salt);
    return done;
}

/* PRK_exporter, by way of PRK_out. */
static bool end_schedule(const struct tools *tools, nona_secret before, const uint8_t *th_4,
                         nona_secret *secret)
{
    nona_secret out;
    const bool done = expand_secret(tools, before, LABEL_OUT, digest_bytes(tools, th_4), &out) &&
                      expand_secret(tools, out, LABEL_EXPORTER, NONE, secret);
    nona_crypto_destroy(out);
    return done;
}

/*
 * Encrypts or decrypts by combining a text of at most MOST_BESIDES_KEY bytes with as many
 * secret ones. That does not make a change noticeable. The next digest does.
 */
static bool apply_keystream(const struct tools *tools, nona_secret secret, uint16_t label,
                            const uint8_t *transcript, nona_buffer text)
{
    uint8_t keystream[MOST_BESIDES_KEY];
    if (text.size == 0) {
        return true;
    }
    const bool done = expand(tools, secret, label, digest_bytes(tools, transcript),
                             (nona_buffer){keystream, text.size});
    for (size_t i = 0; done && i < text.size; i++) {
        text.data[i] ^= keystream[i];
    }
    nona_crypto_wipe(keystream, sizeof keystream);
    return done;
}

/* The two messages with a tag */

/* What is authenticated together with one of them. */
struct associated {
    uint8_t bytes[STRUCTURE_SIZE];
    size_t size; /* 0 if it did not fit */
};

static void write_structure(nona_bytes external, struct associated *associated)
{
    static const char context[] = "Encrypt0";
    nona_cbor_writer writer;
    nona_cbor_begin(&writer, associated->bytes, sizeof associated->bytes);
    nona_cbor_put_array(&writer, 3);
    nona_cbor_put_text(&writer, context, strlen(context));
    nona_cbor_put_bytes(&writer, NULL, 0);
    nona_cbor_put_bytes(&writer, external.data, external.size);
    /* There is always something. If not, it did not fit, and then nobody may go on without it. */
    associated->size = external.size > 0 ? finish(&writer).size : 0;
}

/*
 * enc-structure-3. The name of the key stands here as in the message. The draft can be read in
 * another way, too, but its test vectors cannot.
 */
static void write_associated_3(const struct tools *tools, nona_bytes name, const uint8_t *th_3,
                               const nona_edhoc_credentials *credentials,
                               struct associated *associated)
{
    uint8_t external[EXTERNAL_SIZE];
    nona_cbor_writer writer;
    nona_cbor_begin(&writer, external, sizeof external);
    nona_edhoc_put_short(&writer, name);
    nona_cbor_put_bytes(&writer, th_3, tools->digest_size);
    nona_cbor_put_item(&writer, (nona_cbor_item){credentials->initiator.data,
                                                 credentials->initiator.size});
    nona_cbor_put_item(&writer, (nona_cbor_item){credentials->responder.data,
                                                 credentials->responder.size});
    write_structure(finish(&writer), associated);
}

/* The key and the nonce of one of the two messages. They serve this message and no other. */
struct seal {
    nona_key key;
    uint8_t nonce[NONA_AEAD_MAX_NONCE_SIZE];
};

static bool make_seal(const struct tools *tools, nona_secret secret, const uint8_t *transcript,
                      bool is_message_3, nona_key_use use, struct seal *seal)
{
    const nona_bytes context = digest_bytes(tools, transcript);
    uint8_t buffer[INFO_SIZE];
    const nona_bytes info = write_info(is_message_3 ? LABEL_KEY_3 : LABEL_KEY_4, context,
                                       tools->aead->key_size, buffer);
    seal->key = 0;
    return info.size > 0 &&
           nona_crypto_expand_key(tools->algorithms->hash, secret, info, tools->algorithms->aead,
                                  use, &seal->key) &&
           expand(tools, secret, is_message_3 ? LABEL_NONCE_3 : LABEL_NONCE_4, context,
                  (nona_buffer){seal->nonce, tools->aead->nonce_size});
}

static void break_seal(struct seal *seal)
{
    nona_crypto_destroy(seal->key);
    nona_crypto_wipe(seal, sizeof *seal);
}

/* Makes the tag of a message with nothing else in it. This node has nothing to say there. */
static bool make_tag(const struct tools *tools, nona_secret secret, const uint8_t *transcript,
                     bool is_message_3, const struct associated *associated,
                     uint8_t tag[MAX_TAG_SIZE])
{
    struct seal seal = {0};
    const bool done =
        associated->size > 0 &&
        make_seal(tools, secret, transcript, is_message_3, NONA_KEY_PROTECTS, &seal) &&
        nona_crypto_seal(tools->algorithms->aead, seal.key,
                         (nona_bytes){seal.nonce, tools->aead->nonce_size},
                         (nona_bytes){associated->bytes, associated->size}, NONE,
                         (nona_buffer){tag, tools->aead->tag_size});
    break_seal(&seal);
    return done;
}

/*
 * Opens a message of at most MOST_BESIDES_KEY bytes and checks what is in it. The plaintext
 * is filled in if the result is NONA_EDHOC_OK. A message that is not authentic is counted.
 */
static nona_edhoc_status open_message(const struct tools *tools, nona_secret secret,
                                      const uint8_t *transcript, bool is_message_3,
                                      const struct associated *associated, nona_bytes sealed,
                                      uint32_t *failures,
                                      uint8_t buffer[MOST_BESIDES_KEY], nona_bytes *plaintext)
{
    const size_t tag_size = tools->aead->tag_size;
    const nona_buffer place = {buffer, sealed.size > tag_size ? sealed.size - tag_size : 0};
    struct seal seal = {0};
    nona_open_result opened = NONA_OPEN_FAILED;
    if (associated->size > 0 &&
        make_seal(tools, secret, transcript, is_message_3, NONA_KEY_OPENS, &seal)) {
        opened = nona_crypto_open(tools->algorithms->aead, seal.key,
                                  (nona_bytes){seal.nonce, tools->aead->nonce_size},
                                  (nona_bytes){associated->bytes, associated->size}, sealed,
                                  place);
    }
    break_seal(&seal);
    if (opened == NONA_NOT_AUTHENTIC) {
        ++*failures;
        return NONA_EDHOC_NOT_AUTHENTIC;
    }
    if (opened != NONA_OPENED) {
        return NONA_EDHOC_FAILED;
    }
    *plaintext = (nona_bytes){place.data, place.size};
    return check_rest(*plaintext);
}

/* TH_4: all that has been said, and who the two nodes are. */
static bool make_transcript_4(const struct tools *tools, const uint8_t *th_3, nona_bytes name,
                              nona_bytes plaintext, const nona_edhoc_credentials *credentials,
                              uint8_t th_4[NONA_HASH_MAX_SIZE])
{
    uint8_t buffer[MOST_BESIDES_KEY];
    nona_cbor_writer writer;
    nona_cbor_begin(&writer, buffer, sizeof buffer);
    nona_edhoc_put_short(&writer, name);
    const nona_bytes parts[] = {finish(&writer), plaintext, credentials->initiator,
                                credentials->responder};
    return parts[0].size > 0 &&
           continue_digest(tools, digest_bytes(tools, th_3), parts, 4, th_4);
}

/* The steps */

/* Whether this step comes next, and with what tools. */
static bool is_after(const nona_edhoc *edhoc, uint8_t step, struct tools *tools)
{
    return edhoc->step == step && tools_of(edhoc->suite, tools);
}

/*
 * The next step has been made. The secret and the digest before it are of no use any more. At
 * the end there is no digest.
 */
static void go_on(nona_edhoc *edhoc, uint8_t step, nona_secret secret, const uint8_t *transcript)
{
    nona_crypto_destroy(edhoc->secret);
    edhoc->step = step;
    edhoc->secret = secret;
    edhoc->failures = 0;
    if (transcript != NULL) {
        memcpy(edhoc->transcript, transcript, sizeof edhoc->transcript);
    } else {
        memset(edhoc->transcript, 0, sizeof edhoc->transcript);
    }
}

nona_edhoc_status nona_edhoc_begin(nona_edhoc *edhoc, nona_edhoc_suite suite, nona_bytes own_id,
                                   nona_bytes random, nona_buffer out, nona_bytes *message)
{
    struct tools tools;
    *edhoc = (nona_edhoc){0};
    *message = NONE;
    if (!tools_of(suite, &tools) || own_id.size > NONA_EDHOC_MAX_ID_SIZE) {
        return NONA_EDHOC_BAD_PARAMETER;
    }
    uint8_t public_key[NONA_EDHOC_MAX_KEY_SIZE];
    if (!nona_crypto_make_key_pair(tools.algorithms->kem, random, &edhoc->private_key,
                                   (nona_buffer){public_key, tools.kem->public_size})) {
        return NONA_EDHOC_FAILED;
    }
    nona_cbor_writer writer;
    nona_cbor_begin(&writer, out.data, out.size);
    nona_cbor_put_int(&writer, METHOD);
    nona_cbor_put_int(&writer, suite);
    nona_cbor_put_bytes(&writer, public_key, tools.kem->public_size);
    nona_edhoc_put_short(&writer, own_id);
    const nona_bytes written = finish(&writer);
    if (written.size == 0 || !make_digest(&tools, &written, 1, edhoc->transcript)) {
        nona_edhoc_stop(edhoc);
        return written.size == 0 ? NONA_EDHOC_NO_SPACE : NONA_EDHOC_FAILED;
    }
    edhoc->step = SENT_1;
    edhoc->suite = suite;
    edhoc->own_id = copy_id(own_id);
    *message = written;
    return NONA_EDHOC_OK;
}

nona_edhoc_status nona_edhoc_receive_2(nona_edhoc *edhoc, nona_bytes received)
{
    struct tools tools;
    if (!is_after(edhoc, SENT_1, &tools)) {
        return NONA_EDHOC_FAILED;
    }
    const size_t size = tools.kem->ciphertext_size;
    nona_bytes content;
    nona_edhoc_status status = read_string(received, size + MOST_BESIDES_KEY, &content);
    if (status != NONA_EDHOC_OK) {
        return status;
    }
    if (content.size <= size) {
        return NONA_EDHOC_MALFORMED;
    }
    const nona_bytes ciphertext = {content.data, size};
    nona_secret shared;
    switch (nona_crypto_decapsulate(tools.algorithms->kem, edhoc->private_key, ciphertext,
                                    &shared)) {
    case NONA_KEY_GOOD: break;
    case NONA_KEY_BAD: return NONA_EDHOC_BAD_KEY;
    default: return NONA_EDHOC_FAILED;
    }

    uint8_t th_2[NONA_HASH_MAX_SIZE], th_3[NONA_HASH_MAX_SIZE];
    uint8_t text[MOST_BESIDES_KEY];
    const nona_bytes plaintext = {text, content.size - size};
    memcpy(text, content.data + size, plaintext.size);
    nona_secret secret;
    nona_bytes other_id = NONE;
    status = begin_schedule(&tools, ciphertext, edhoc->transcript, shared, th_2, &secret) &&
                     apply_keystream(&tools, secret, LABEL_KEYSTREAM_2, th_2,
                                     (nona_buffer){text, plaintext.size})
                 ? read_plaintext_2(plaintext, &edhoc->own_id, &other_id)
                 : NONA_EDHOC_FAILED;
    nona_crypto_destroy(shared);
    if (status == NONA_EDHOC_OK &&
        !continue_digest(&tools, digest_bytes(&tools, th_2), &plaintext, 1, th_3)) {
        status = NONA_EDHOC_FAILED;
    }
    if (status == NONA_EDHOC_OK) {
        nona_crypto_destroy(edhoc->private_key);
        edhoc->private_key = 0;
        edhoc->other_id = copy_id(other_id);
        go_on(edhoc, GOT_2, secret, th_3);
    } else {
        nona_crypto_destroy(secret);
    }
    return status;
}

nona_edhoc_status nona_edhoc_answer_2(nona_edhoc *edhoc, const nona_edhoc_key *key,
                                      const nona_edhoc_credentials *credentials, nona_buffer out,
                                      nona_bytes *message)
{
    struct tools tools;
    *message = NONE;
    if (!is_after(edhoc, GOT_2, &tools)) {
        return NONA_EDHOC_FAILED;
    }
    if (!are_usable(key, credentials)) {
        return NONA_EDHOC_BAD_PARAMETER;
    }
    const uint8_t *th_3 = edhoc->transcript;
    uint8_t th_4[NONA_HASH_MAX_SIZE], tag[MAX_TAG_SIZE];
    struct associated associated;
    write_associated_3(&tools, key->name, th_3, credentials, &associated);
    nona_secret secret;
    bool done = add_shared_key(&tools, edhoc->secret, th_3, key->secret, &secret) &&
                make_tag(&tools, secret, th_3, true, &associated, tag) &&
                make_transcript_4(&tools, th_3, key->name, NONE, credentials, th_4);

    nona_edhoc_status status = NONA_EDHOC_FAILED;
    if (done) {
        uint8_t text[MOST_BESIDES_KEY];
        nona_cbor_writer writer;
        nona_cbor_begin(&writer, text, sizeof text);
        nona_edhoc_put_short(&writer, key->name);
        nona_cbor_put_bytes(&writer, tag, tools.aead->tag_size);
        const nona_bytes plaintext = finish(&writer);
        done = plaintext.size > 0 &&
               apply_keystream(&tools, edhoc->secret, LABEL_KEYSTREAM_3, th_3,
                               (nona_buffer){text, plaintext.size});
        if (done) {
            *message = write_string(plaintext, out);
            status = message->size > 0 ? NONA_EDHOC_OK : NONA_EDHOC_NO_SPACE;
        }
    }
    if (status == NONA_EDHOC_OK) {
        go_on(edhoc, SENT_3, secret, th_4);
    } else {
        nona_crypto_destroy(secret);
    }
    return status;
}

nona_edhoc_status nona_edhoc_receive_4(nona_edhoc *edhoc, nona_bytes received)
{
    struct tools tools;
    if (!is_after(edhoc, SENT_3, &tools)) {
        return NONA_EDHOC_FAILED;
    }
    nona_bytes sealed, plaintext;
    nona_edhoc_status status = read_string(received, MOST_BESIDES_KEY, &sealed);
    if (status != NONA_EDHOC_OK) {
        return status;
    }
    if (edhoc->failures >= tools.aead->max_failures) {
        return NONA_EDHOC_WORN_OUT;
    }
    uint8_t buffer[MOST_BESIDES_KEY];
    struct associated associated;
    write_structure(digest_bytes(&tools, edhoc->transcript), &associated);
    status = open_message(&tools, edhoc->secret, edhoc->transcript, false, &associated, sealed,
                          &edhoc->failures, buffer, &plaintext);
    nona_secret secret;
    if (status == NONA_EDHOC_OK) {
        if (end_schedule(&tools, edhoc->secret, edhoc->transcript, &secret)) {
            go_on(edhoc, FINISHED, secret, NULL);
        } else {
            status = NONA_EDHOC_FAILED;
        }
    }
    return status;
}

nona_edhoc_status nona_edhoc_receive_1(nona_edhoc *edhoc, nona_edhoc_suite suite,
                                       nona_bytes received)
{
    struct tools tools;
    *edhoc = (nona_edhoc){0};
    if (!tools_of(suite, &tools)) {
        return NONA_EDHOC_BAD_PARAMETER;
    }
    if (received.size > tools.kem->public_size + MOST_BESIDES_KEY) {
        return NONA_EDHOC_TOO_LONG;
    }
    struct message_1 read;
    if (!read_message_1(received, suite, &read)) {
        return NONA_EDHOC_MALFORMED;
    }
    if (read.method != METHOD) {
        return NONA_EDHOC_METHOD;
    }
    if (!read.is_chosen) {
        return NONA_EDHOC_SUITE;
    }
    nona_public_key public_key;
    switch (nona_crypto_check_public_key(tools.algorithms->kem, read.public_key, &public_key)) {
    case NONA_KEY_GOOD: break;
    case NONA_KEY_BAD: return NONA_EDHOC_BAD_KEY;
    default: return NONA_EDHOC_FAILED;
    }
    if (read.id.size > NONA_EDHOC_MAX_ID_SIZE) {
        return NONA_EDHOC_BAD_ID;
    }
    if (read.is_critical) {
        return NONA_EDHOC_CRITICAL;
    }
    uint8_t digest[NONA_HASH_MAX_SIZE];
    if (!make_digest(&tools, &received, 1, digest)) {
        return NONA_EDHOC_FAILED;
    }
    edhoc->suite = suite;
    edhoc->other_id = copy_id(read.id);
    edhoc->public_key = public_key;
    go_on(edhoc, GOT_1, 0, digest);
    return NONA_EDHOC_OK;
}

nona_edhoc_status nona_edhoc_answer_1(nona_edhoc *edhoc, nona_bytes own_id, nona_bytes random,
                                      nona_buffer out, nona_bytes *message)
{
    struct tools tools;
    *message = NONE;
    if (!is_after(edhoc, GOT_1, &tools)) {
        return NONA_EDHOC_FAILED;
    }
    if (own_id.size > NONA_EDHOC_MAX_ID_SIZE || same(own_id, id_bytes(&edhoc->other_id))) {
        return NONA_EDHOC_BAD_PARAMETER;
    }
    const size_t size = tools.kem->ciphertext_size;
    uint8_t content[NONA_EDHOC_MAX_KEY_SIZE + 1 + NONA_EDHOC_MAX_ID_SIZE];
    nona_secret shared;
    if (!nona_crypto_encapsulate(&edhoc->public_key, random, (nona_buffer){content, size},
                                 &shared)) {
        return NONA_EDHOC_FAILED;
    }
    nona_cbor_writer writer;
    nona_cbor_begin(&writer, content + size, sizeof content - size);
    nona_edhoc_put_short(&writer, own_id);
    const nona_bytes plaintext = finish(&writer);

    uint8_t th_2[NONA_HASH_MAX_SIZE], th_3[NONA_HASH_MAX_SIZE];
    nona_secret secret;
    const bool done =
        begin_schedule(&tools, (nona_bytes){content, size}, edhoc->transcript, shared, th_2,
                       &secret) &&
        plaintext.size > 0 &&
        continue_digest(&tools, digest_bytes(&tools, th_2), &plaintext, 1, th_3) &&
        apply_keystream(&tools, secret, LABEL_KEYSTREAM_2, th_2,
                        (nona_buffer){content + size, plaintext.size});
    nona_crypto_destroy(shared);
    nona_edhoc_status status = NONA_EDHOC_FAILED;
    if (done) {
        *message = write_string((nona_bytes){content, size + plaintext.size}, out);
        status = message->size > 0 ? NONA_EDHOC_OK : NONA_EDHOC_NO_SPACE;
    }
    if (status == NONA_EDHOC_OK) {
        edhoc->own_id = copy_id(own_id);
        edhoc->public_key = (nona_public_key){0};
        go_on(edhoc, SENT_2, secret, th_3);
    } else {
        nona_crypto_destroy(secret);
    }
    return status;
}

nona_edhoc_status nona_edhoc_receive_3(const nona_edhoc *edhoc, nona_bytes received,
                                       nona_edhoc_message_3 *message_3)
{
    struct tools tools;
    *message_3 = (nona_edhoc_message_3){0};
    if (!is_after(edhoc, SENT_2, &tools)) {
        return NONA_EDHOC_FAILED;
    }
    nona_bytes encrypted;
    const nona_edhoc_status status = read_string(received, MOST_BESIDES_KEY, &encrypted);
    if (status != NONA_EDHOC_OK) {
        return status;
    }
    if (encrypted.size > 0) {
        memcpy(message_3->plaintext, encrypted.data, encrypted.size);
        message_3->size = (uint8_t)encrypted.size;
    }
    if (!apply_keystream(&tools, edhoc->secret, LABEL_KEYSTREAM_3, edhoc->transcript,
                         (nona_buffer){message_3->plaintext, encrypted.size})) {
        return NONA_EDHOC_FAILED;
    }
    nona_bytes name, sealed;
    return read_plaintext_3(message_3, &name, &sealed) ? NONA_EDHOC_OK : NONA_EDHOC_BAD_CONTENT;
}

nona_edhoc_status nona_edhoc_accept_3(nona_edhoc *edhoc, const nona_edhoc_message_3 *message_3,
                                      const nona_edhoc_key *key,
                                      const nona_edhoc_credentials *credentials,
                                      nona_edhoc *accepted)
{
    struct tools tools;
    *accepted = (nona_edhoc){0};
    if (!is_after(edhoc, SENT_2, &tools)) {
        return NONA_EDHOC_FAILED;
    }
    if (!are_usable(key, credentials)) {
        return NONA_EDHOC_BAD_PARAMETER;
    }
    nona_bytes name, sealed;
    if (!read_plaintext_3(message_3, &name, &sealed)) {
        return NONA_EDHOC_BAD_CONTENT;
    }
    if (!same(name, key->name)) {
        return NONA_EDHOC_UNKNOWN_KEY;
    }
    if (edhoc->failures >= tools.aead->max_failures) {
        return NONA_EDHOC_WORN_OUT;
    }
    const uint8_t *th_3 = edhoc->transcript;
    nona_secret secret;
    if (!add_shared_key(&tools, edhoc->secret, th_3, key->secret, &secret)) {
        return NONA_EDHOC_FAILED;
    }
    uint8_t buffer[MOST_BESIDES_KEY], th_4[NONA_HASH_MAX_SIZE];
    nona_bytes plaintext;
    struct associated associated;
    write_associated_3(&tools, key->name, th_3, credentials, &associated);
    nona_edhoc_status status =
        open_message(&tools, secret, th_3, true, &associated, sealed, &edhoc->failures, buffer,
                     &plaintext);
    if (status == NONA_EDHOC_OK &&
        !make_transcript_4(&tools, th_3, key->name, plaintext, credentials, th_4)) {
        status = NONA_EDHOC_FAILED;
    }
    if (status == NONA_EDHOC_OK) {
        accepted->suite = edhoc->suite;
        accepted->own_id = edhoc->own_id;
        accepted->other_id = edhoc->other_id;
        go_on(accepted, GOT_3, secret, th_4);
    } else {
        nona_crypto_destroy(secret);
    }
    return status;
}

nona_edhoc_status nona_edhoc_answer_3(nona_edhoc *accepted, nona_buffer out, nona_bytes *message)
{
    struct tools tools;
    *message = NONE;
    if (!is_after(accepted, GOT_3, &tools)) {
        return NONA_EDHOC_FAILED;
    }
    const uint8_t *th_4 = accepted->transcript;
    uint8_t tag[MAX_TAG_SIZE];
    struct associated associated;
    write_structure(digest_bytes(&tools, th_4), &associated);
    nona_secret secret = 0;
    if (!make_tag(&tools, accepted->secret, th_4, false, &associated, tag) ||
        !end_schedule(&tools, accepted->secret, th_4, &secret)) {
        return NONA_EDHOC_FAILED;
    }
    *message = write_string((nona_bytes){tag, tools.aead->tag_size}, out);
    if (message->size == 0) {
        nona_crypto_destroy(secret);
        return NONA_EDHOC_NO_SPACE;
    }
    go_on(accepted, FINISHED, secret, NULL);
    return NONA_EDHOC_OK;
}

nona_edhoc_status nona_edhoc_export(const nona_edhoc *edhoc, uint16_t label, nona_bytes context,
                                    nona_buffer output)
{
    struct tools tools;
    if (!is_after(edhoc, FINISHED, &tools)) {
        return NONA_EDHOC_FAILED;
    }
    /* HKDF makes 255 digests out of one secret, and no more. */
    if (context.size > NONA_EDHOC_MAX_CONTEXT_SIZE || output.size > 255 * tools.digest_size) {
        return NONA_EDHOC_BAD_PARAMETER;
    }
    return expand(&tools, edhoc->secret, label, context, output) ? NONA_EDHOC_OK
                                                                 : NONA_EDHOC_FAILED;
}

void nona_edhoc_stop(nona_edhoc *edhoc)
{
    nona_crypto_destroy(edhoc->private_key);
    nona_crypto_destroy(edhoc->secret);
    nona_crypto_wipe(edhoc, sizeof *edhoc);
}
