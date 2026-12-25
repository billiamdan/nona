/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The proof that a handshake keeps its rules (spec/02-session.md, sections 3.3, 3.5 and 3.12):
 * whatever arrives, however long it is, whatever the caller asks for, and in any order.
 *
 * It works by induction, as in replay.c. holds() says what is true of one side of a handshake
 * between two calls. Every function that begins with "step_" is a proof of its own, for CBMC:
 * it starts from anything for which holds() is true, makes one call, and shows that the rules
 * are kept and that holds() is still true. It is true at the beginning. So it is true after any
 * number of calls.
 *
 * What is proved is src/edhoc.c as it is. Its neighbours are models, at the end of this file:
 *
 * - CBOR: any bytes are read as any items that fit into them, and whatever is written takes
 *   any number of bytes that there is room for, or does not fit.
 * - Cryptography: every call may fail, and what comes out is anything. A key or a secret is
 *   used only while it is there.
 */

#include "../src/edhoc.c"
#include "claims.h"

/* The numbers of the specification, once more, so that nobody changes them by accident. */
enum { KEY_SIZE = 32, DIGEST_SIZE = 32, TAG_SIZE = 8, NONCE_SIZE = 13, MOST = 128 };
enum { FAILURE_LIMIT = 1 << 14 };

nona_edhoc nondet_edhoc(void);
nona_public_key nondet_public_key(void);
nona_edhoc_message_3 nondet_message_3(void);

static nona_edhoc edhoc, before;

/* What the models have seen. A key, a secret and a private key are numbers, each used once. */
static struct {
    uint32_t last;    /* the highest number so far */
    unsigned alive;   /* how many there are now */
    uint32_t one;     /* any one of them, so what is true of it is true of all */
    bool is_alive;    /* that one */
    unsigned seals;   /* messages that were protected with it, ... */
    unsigned opens;   /* ... and that were opened */
    bool is_authentic; /* the last message that was opened */
    unsigned digests; /* that were made */
    nona_bytes digested; /* the last part of the last one */
    /* What stands behind a tag: a key comes out of a secret, and that one out of the shared key. */
    nona_bytes shared;      /* the last shared key from which a secret was made, ... */
    uint32_t with_shared;   /* ... and that secret */
    uint32_t key, key_from; /* the last key, and the secret from which it was made */
    uint32_t opened_from;   /* the same for the key that has opened the last message */
    uint32_t heir;          /* the last secret that was made from that of the handshake */
    uint32_t bytes_from;    /* the secret from which the last bytes were made, ... */
    nona_buffer bytes;      /* ... and where they are */
} seen;

/* What is true at any time */

static unsigned count_of(const nona_edhoc *side)
{
    return (side->private_key != 0) + (side->secret != 0);
}

static bool holds(const nona_edhoc *side)
{
    const bool has_private_key = side->step == SENT_1;
    const bool has_secret = side->step != NOTHING && side->step != SENT_1 && side->step != GOT_1;
    return side->step <= FINISHED && (side->step == NOTHING || side->suite == NONA_EDHOC_SUITE_2) &&
           side->own_id.size <= NONA_EDHOC_MAX_ID_SIZE &&
           side->other_id.size <= NONA_EDHOC_MAX_ID_SIZE &&
           (side->private_key != 0) == has_private_key && (side->secret != 0) == has_secret &&
           (side->step != GOT_1 || side->public_key.kem == NONA_KEM_P_256) &&
           side->failures <= FAILURE_LIMIT;
}

/* Any side of a handshake, at any moment. Its keys are there, and there are no others. */
static void begin(void)
{
    edhoc = nondet_edhoc();
    ASSUME(holds(&edhoc));
    ASSUME(edhoc.private_key < UINT32_MAX / 2 && edhoc.secret < UINT32_MAX / 2);
    before = edhoc;
    seen.last = UINT32_MAX / 2;
    seen.alive = count_of(&edhoc);
    seen.one = nondet_uint32();
    ASSUME(seen.one > 0);
    seen.is_alive = seen.one == edhoc.private_key || seen.one == edhoc.secret;
}

static bool are_same_bytes(const uint8_t *a, const uint8_t *b, size_t size, size_t at)
{
    return at >= size || a[at] == b[at];
}

/* At any place in them, so everywhere. */
static bool is_same_but_for_failures(void)
{
    const size_t at = nondet_size();
    return edhoc.step == before.step && edhoc.suite == before.suite &&
           edhoc.private_key == before.private_key && edhoc.secret == before.secret &&
           edhoc.own_id.size == before.own_id.size &&
           edhoc.other_id.size == before.other_id.size &&
           are_same_bytes(edhoc.own_id.bytes, before.own_id.bytes,
                          sizeof before.own_id.bytes, at) &&
           are_same_bytes(edhoc.other_id.bytes, before.other_id.bytes,
                          sizeof before.other_id.bytes, at) &&
           are_same_bytes(edhoc.transcript, before.transcript, sizeof before.transcript, at) &&
           edhoc.public_key.kem == before.public_key.kem &&
           are_same_bytes(edhoc.public_key.point, before.public_key.point,
                          sizeof before.public_key.point, at);
}

/*
 * After a call: if it has succeeded, the handshake is one step further, and otherwise nothing
 * has changed. Whatever came about on the way is gone, and no key was used twice.
 */
static void end(nona_edhoc_status status, uint8_t from, uint8_t to)
{
    CLAIM(holds(&edhoc), "what was true is still true");
    CLAIM(seen.alive == count_of(&edhoc), "no key is left behind, and none is missing");
    CLAIM(seen.is_alive == (seen.one == edhoc.private_key || seen.one == edhoc.secret),
          "those that are there are its own");
    CLAIM(seen.seals + seen.opens <= 1, "a key serves one message");
    if (status == NONA_EDHOC_OK) {
        REACHED("it goes on");
        CLAIM(before.step == from && edhoc.step == to, "only the next step can be made");
        CLAIM(edhoc.failures == 0, "the failures count from the beginning again");
    } else {
        CLAIM(is_same_but_for_failures(), "what is refused changes nothing");
        CLAIM(edhoc.failures == before.failures ||
                  (status == NONA_EDHOC_NOT_AUTHENTIC && edhoc.failures == before.failures + 1),
              "but it is counted if it was not authentic");
    }
    CLAIM(status != NONA_EDHOC_NOT_AUTHENTIC || edhoc.failures == before.failures + 1,
          "every one of these is counted");
}

/* The caller's shared key is in this secret, so nobody else can make a key from it. */
static bool has_shared_key(uint32_t secret, const nona_edhoc_key *key)
{
    return secret != 0 && secret == seen.with_shared && seen.shared.data == key->secret.data &&
           seen.shared.size == key->secret.size;
}

/* Whatever a caller can hand in */

static nona_edhoc_key any_key(void)
{
    return (nona_edhoc_key){any_bytes(), any_bytes()};
}

static nona_edhoc_credentials any_credentials(void)
{
    return (nona_edhoc_credentials){any_bytes(), any_bytes()};
}

/* What goes out has to lie in the buffer of the caller. */
static void check_message(nona_edhoc_status status, nona_buffer out, nona_bytes message)
{
    if (status == NONA_EDHOC_OK) {
        CLAIM(message.data == out.data && message.size > 0 && message.size <= out.size,
              "there is a message in the buffer");
        CLAIM(message.size <= NONA_EDHOC_MAX_MESSAGE_SIZE, "it is not too long");
    } else {
        CLAIM(message.size == 0, "nothing goes out");
    }
}

/* The steps */

void step_begin(void)
{
    begin();
    ASSUME(edhoc.step == NOTHING);
    const nona_buffer out = any_buffer();
    const nona_edhoc_suite suite = nondet_bool() ? NONA_EDHOC_SUITE_2 : (nona_edhoc_suite)3;
    nona_bytes message;
    const nona_bytes own_id = any_bytes();
    const nona_edhoc_status status =
        nona_edhoc_begin(&edhoc, suite, own_id, any_bytes(), out, &message);
    CLAIM(own_id.size > 5 || message.size <= 42, "with an ID of five bytes it has 42");
    CLAIM(holds(&edhoc) && seen.alive == count_of(&edhoc), "no key is left behind");
    CLAIM(edhoc.step == (status == NONA_EDHOC_OK ? SENT_1 : NOTHING), "it has begun, or not");
    CLAIM(status == NONA_EDHOC_OK || edhoc.private_key == 0, "then there is nothing to stop");
    if (status == NONA_EDHOC_OK) {
        REACHED("message 1");
        CLAIM(message.data == out.data && message.size > 0 && message.size <= out.size,
              "it is in the buffer");
        CLAIM(seen.digested.data == message.data && seen.digested.size == message.size,
              "it is part of everything that follows");
    }
}

void step_receive_1(void)
{
    begin();
    ASSUME(edhoc.step == NOTHING);
    const nona_edhoc_suite suite = nondet_bool() ? NONA_EDHOC_SUITE_2 : (nona_edhoc_suite)3;
    const nona_bytes received = any_bytes();
    const nona_edhoc_status status = nona_edhoc_receive_1(&edhoc, suite, received);
    CLAIM(holds(&edhoc) && seen.alive == 0, "there is no key yet");
    CLAIM(edhoc.step == (status == NONA_EDHOC_OK ? GOT_1 : NOTHING), "it has begun, or not");
    if (status == NONA_EDHOC_OK) {
        REACHED("message 1 is taken");
        CLAIM(received.size <= KEY_SIZE + MOST, "it was not too long");
        CLAIM(edhoc.public_key.kem == NONA_KEM_P_256, "the public key has passed the check");
        CLAIM(seen.digested.data == received.data && seen.digested.size == received.size,
              "it is part of everything that follows");
    }
}

void step_answer_1(void)
{
    begin();
    const nona_buffer out = any_buffer();
    nona_bytes message;
    const nona_bytes own_id = any_bytes();
    const nona_edhoc_status status =
        nona_edhoc_answer_1(&edhoc, own_id, any_bytes(), out, &message);
    CLAIM(own_id.size > 2 || message.size <= 37, "with an ID of two bytes it has 37");
    check_message(status, out, message);
    CLAIM(status != NONA_EDHOC_OK || edhoc.public_key.kem == 0, "the other key is of no use now");
    end(status, GOT_1, SENT_2);
}

void step_receive_2(void)
{
    begin();
    const nona_bytes received = any_bytes();
    const nona_edhoc_status status = nona_edhoc_receive_2(&edhoc, received);
    CLAIM(status != NONA_EDHOC_OK || received.size <= KEY_SIZE + MOST, "it was not too long");
    end(status, SENT_1, GOT_2);
}

void step_answer_2(void)
{
    begin();
    const nona_buffer out = any_buffer();
    const nona_edhoc_key key = any_key();
    const nona_edhoc_credentials credentials = any_credentials();
    nona_bytes message;
    const nona_edhoc_status status =
        nona_edhoc_answer_2(&edhoc, &key, &credentials, out, &message);
    CLAIM(key.name.size > 8 || message.size <= 19, "with a name of eight bytes it has 19");
    check_message(status, out, message);
    CLAIM(status != NONA_EDHOC_OK || key.secret.size >= 16, "the shared key is long enough");
    CLAIM(status != NONA_EDHOC_OK || has_shared_key(edhoc.secret, &key),
          "and from now on it is in the secret of the handshake");
    end(status, GOT_2, SENT_3);
}

void step_receive_3(void)
{
    begin();
    const nona_bytes received = any_bytes();
    nona_edhoc_message_3 message_3;
    const nona_edhoc_status status = nona_edhoc_receive_3(&edhoc, received, &message_3);
    CLAIM(is_same_but_for_failures() && edhoc.failures == before.failures, "nothing has changed");
    CLAIM(seen.alive == count_of(&edhoc), "no key is left behind");
    if (status == NONA_EDHOC_OK) {
        REACHED("message 3 can be read");
        CLAIM(edhoc.step == SENT_2 && received.size <= MOST, "it was not too long");
    }
}

void step_accept_3(void)
{
    begin();
    const nona_edhoc_message_3 message_3 = nondet_message_3();
    ASSUME(message_3.size <= sizeof message_3.plaintext);
    const nona_edhoc_key key = any_key();
    const nona_edhoc_credentials credentials = any_credentials();
    nona_edhoc accepted = nondet_edhoc();
    const nona_edhoc_status status =
        nona_edhoc_accept_3(&edhoc, &message_3, &key, &credentials, &accepted);
    CLAIM(is_same_but_for_failures(), "it still waits for message 3");
    CLAIM(edhoc.failures == before.failures + (status == NONA_EDHOC_NOT_AUTHENTIC),
          "what was not authentic is counted");
    CLAIM(holds(&edhoc) && holds(&accepted), "what was true is true of both");
    CLAIM(seen.alive == count_of(&edhoc) + count_of(&accepted), "no key is left behind");
    if (status == NONA_EDHOC_OK) {
        REACHED("message 3 is accepted");
        CLAIM(before.step == SENT_2 && accepted.step == GOT_3, "only the next step can be made");
        CLAIM(seen.is_authentic && before.failures < FAILURE_LIMIT, "it was authentic");
        CLAIM(key.secret.size >= 16, "the shared key is long enough");
        CLAIM(has_shared_key(seen.opened_from, &key), "whoever has made the tag has it, too");
        CLAIM(accepted.secret == seen.opened_from, "and the handshake goes on with that secret");
        CLAIM(accepted.failures == 0 && accepted.own_id.size == before.own_id.size &&
                  accepted.other_id.size == before.other_id.size,
              "it is the same handshake");
    } else {
        CLAIM(accepted.step == NOTHING, "there is nothing to go on with");
    }
    if (status == NONA_EDHOC_WORN_OUT) {
        REACHED("too many were not authentic");
        CLAIM(before.failures == FAILURE_LIMIT && seen.opens == 0, "no other one is tried");
    }
}

void step_answer_3(void)
{
    begin();
    const nona_buffer out = any_buffer();
    nona_bytes message;
    const nona_edhoc_status status = nona_edhoc_answer_3(&edhoc, out, &message);
    CLAIM(message.size <= 9, "it has nine");
    check_message(status, out, message);
    CLAIM(status != NONA_EDHOC_OK || edhoc.secret == seen.heir,
          "the last secret is made from the one with the shared key");
    end(status, GOT_3, FINISHED);
}

void step_receive_4(void)
{
    begin();
    const nona_bytes received = any_bytes();
    const nona_edhoc_status status = nona_edhoc_receive_4(&edhoc, received);
    if (status == NONA_EDHOC_OK) {
        CLAIM(received.size <= MOST, "it was not too long");
        CLAIM(seen.is_authentic && before.failures < FAILURE_LIMIT, "it was authentic");
        CLAIM(seen.opened_from == before.secret,
              "under the secret that has the shared key in it since message 3");
        CLAIM(edhoc.secret == seen.heir, "and the last secret is made from that one");
    }
    if (status == NONA_EDHOC_WORN_OUT) {
        REACHED("too many were not authentic");
        CLAIM(before.failures == FAILURE_LIMIT && seen.opens == 0, "no other one is tried");
    }
    end(status, SENT_3, FINISHED);
}

void step_export(void)
{
    begin();
    const nona_buffer output = any_buffer();
    const nona_edhoc_status status =
        nona_edhoc_export(&edhoc, nondet_uint16(), any_bytes(), output);
    if (status == NONA_EDHOC_OK) {
        REACHED("some secret bytes");
        CLAIM(edhoc.step == FINISHED, "nothing comes out before the end");
        CLAIM(seen.bytes_from == before.secret && seen.bytes.data == output.data &&
                  seen.bytes.size == output.size,
              "and all of it is made from the last secret");
    }
    CLAIM(is_same_but_for_failures() && seen.alive == count_of(&edhoc), "nothing has changed");
}

void step_stop(void)
{
    begin();
    nona_edhoc_stop(&edhoc);
    REACHED("the end");
    const size_t at = nondet_size();
    ASSUME(at < sizeof edhoc);
    CLAIM(((const uint8_t *)&edhoc)[at] == 0 && seen.alive == 0, "everything is wiped");
    CLAIM(holds(&edhoc), "and it can begin again");
}

/* What stands in front of message 3: the ID of the Head, with one byte more at most. */
void step_put_short(void)
{
    const nona_buffer out = any_buffer();
    const nona_bytes id = any_bytes();
    nona_cbor_writer writer;
    nona_cbor_begin(&writer, out.data, out.size);
    ASSUME(id.size <= NONA_EDHOC_MAX_ID_SIZE);
    nona_edhoc_put_short(&writer, id);
    REACHED("an ID");
    CLAIM(writer.size >= id.size && writer.size <= id.size + 1, "it has one byte more at most");
}

/* The parts that the steps take for granted */

/* External authorization data of any size. The loop ends, because every item takes a byte. */
void step_read_data(void)
{
    const nona_bytes data = any_bytes();
    bool is_critical = nondet_bool();
    if (read_data((nona_cbor_items){data.data, data.size}, &is_critical)) {
        REACHED("labels and values");
    }
}

void step_read_suites(void)
{
    const nona_bytes item = any_bytes();
    bool is_chosen = nondet_bool();
    ASSUME(item.size > 0);
    if (read_suites((nona_cbor_item){item.data, item.size}, NONA_EDHOC_SUITE_2, &is_chosen)) {
        REACHED("a list of suites");
    }
}

static struct tools any_tools(void)
{
    struct tools tools;
    ASSUME(tools_of(NONA_EDHOC_SUITE_2, &tools));
    return tools;
}

void step_apply_keystream(void)
{
    begin();
    const struct tools tools = any_tools();
    const nona_buffer text = any_buffer();
    ASSUME(text.size <= MOST_BESIDES_KEY && edhoc.secret != 0);
    const size_t behind = text.size;
    if (apply_keystream(&tools, edhoc.secret, LABEL_KEYSTREAM_2, edhoc.transcript, text)) {
        REACHED("a text is decrypted");
    }
    CLAIM(text.size == behind && seen.alive == count_of(&edhoc), "nothing else has changed");
}

/* Models of those parts */

bool model_read_data(nona_cbor_items items, bool *is_critical)
{
    CLAIM(items.size == 0 || __CPROVER_r_ok(items.data, items.size), "these bytes are there");
    *is_critical = nondet_bool();
    return nondet_bool();
}

bool model_read_suites(nona_cbor_item item, nona_edhoc_suite wanted, bool *is_chosen)
{
    (void)wanted;
    CLAIM(__CPROVER_r_ok(item.data, item.size), "these bytes are there");
    *is_chosen = nondet_bool();
    return nondet_bool();
}

bool model_apply_keystream(const struct tools *tools, nona_secret secret, uint16_t label,
                           const uint8_t *transcript, nona_buffer text)
{
    const bool is_message_2 = before.step == SENT_1 || before.step == GOT_1;
    CLAIM(label == (is_message_2 ? LABEL_KEYSTREAM_2 : LABEL_KEYSTREAM_3),
          "each of the two messages has a label of its own");
    CLAIM(tools->digest_size == DIGEST_SIZE && __CPROVER_r_ok(transcript, DIGEST_SIZE) &&
              text.size <= MOST_BESIDES_KEY,
          "this is what it can be used for");
    CLAIM(text.size == 0 || __CPROVER_w_ok(text.data, text.size), "there is room");
    CLAIM(secret != 0 && (secret != seen.one || seen.is_alive), "the secret is there");
    if (text.size > 0) {
        __CPROVER_havoc_slice(text.data, text.size);
    }
    return nondet_bool();
}

bool model_same(nona_bytes a, nona_bytes b)
{
    CLAIM(a.size == 0 || __CPROVER_r_ok(a.data, a.size), "these bytes are there");
    CLAIM(b.size == 0 || __CPROVER_r_ok(b.data, b.size), "and these, too");
    return a.size == b.size && nondet_bool();
}

/* CBOR (what is promised here is proved in cbor.c) */

nona_cbor_status nona_cbor_read_sequence(const uint8_t *data, size_t size, nona_cbor_items *items)
{
    CLAIM(size == 0 || __CPROVER_r_ok(data, size), "the message is there");
    const bool is_good = nondet_bool();
    *items = is_good ? (nona_cbor_items){data, size} : (nona_cbor_items){NULL, 0};
    return is_good ? NONA_CBOR_OK : NONA_CBOR_TRUNCATED;
}

nona_cbor_status nona_cbor_read_item(const uint8_t *data, size_t size, nona_cbor_item *item)
{
    CLAIM(size == 0 || __CPROVER_r_ok(data, size), "the message is there");
    const bool is_good = nondet_bool() && size > 0;
    *item = is_good ? (nona_cbor_item){data, size} : (nona_cbor_item){NULL, 0};
    return is_good ? NONA_CBOR_OK : NONA_CBOR_TRUNCATED;
}

bool nona_cbor_next(nona_cbor_items *items, nona_cbor_item *item)
{
    if (items->size == 0) {
        return false;
    }
    const size_t size = nondet_size();
    ASSUME(size > 0 && size <= items->size);
    *item = (nona_cbor_item){items->data, size};
    items->data += size;
    items->size -= size;
    return true;
}

bool nona_cbor_get_int(nona_cbor_item item, int64_t *value)
{
    CLAIM(__CPROVER_r_ok(item.data, item.size) && item.size > 0, "the item is there");
    *value = nondet_int64();
    return nondet_bool();
}

/* The content is the end of the item, behind at least one byte. */
bool nona_cbor_get_bytes(nona_cbor_item item, const uint8_t **content, size_t *size)
{
    CLAIM(__CPROVER_r_ok(item.data, item.size) && item.size > 0, "the item is there");
    if (nondet_bool()) {
        return false;
    }
    *size = nondet_size();
    ASSUME(*size < item.size);
    *content = item.data + (item.size - *size);
    return true;
}

bool nona_cbor_get_array(nona_cbor_item item, nona_cbor_items *items)
{
    CLAIM(__CPROVER_r_ok(item.data, item.size) && item.size > 0, "the item is there");
    const size_t head = nondet_size();
    ASSUME(head > 0 && head <= item.size);
    *items = (nona_cbor_items){item.data + head, item.size - head};
    return nondet_bool();
}

void nona_cbor_begin(nona_cbor_writer *writer, uint8_t *buffer, size_t capacity)
{
    CLAIM(capacity == 0 || __CPROVER_w_ok(buffer, capacity), "the buffer is as large as that");
    *writer = (nona_cbor_writer){.data = buffer, .capacity = capacity, .size = 0};
}

/*
 * Every item takes its content, and up to nine bytes in front of it: one if the number there is
 * below 24, and two below 256.
 */
static void put_with(nona_cbor_writer *writer, uint64_t number, const void *content, size_t size)
{
    CLAIM(size == 0 || __CPROVER_r_ok(content, size), "what is written is there");
    const size_t head = nondet_size();
    ASSUME(head > 0 && head <= 9 && size <= LARGEST && writer->size <= LARGEST);
    ASSUME((number >= 24 || head == 1) && (number >= 256 || head <= 2));
    writer->size += head + size;
}

static void put(nona_cbor_writer *writer, const void *content, size_t size)
{
    put_with(writer, size, content, size);
}

void nona_cbor_put_int(nona_cbor_writer *writer, int64_t value)
{
    put_with(writer, value < 0 ? (uint64_t)(-1 - value) : (uint64_t)value, NULL, 0);
}

void nona_cbor_put_bytes(nona_cbor_writer *writer, const uint8_t *content, size_t size)
{
    put(writer, content, size);
}

void nona_cbor_put_text(nona_cbor_writer *writer, const char *content, size_t size)
{
    put(writer, content, size);
}

void nona_cbor_put_array(nona_cbor_writer *writer, size_t items)
{
    put_with(writer, items, NULL, 0);
}

void nona_cbor_put_item(nona_cbor_writer *writer, nona_cbor_item item)
{
    put(writer, item.data, item.size);
}

nona_cbor_status nona_cbor_finish_sequence(const nona_cbor_writer *writer, nona_cbor_items *items)
{
    const bool fits = writer->size <= writer->capacity && nondet_bool();
    *items = fits ? (nona_cbor_items){writer->data, writer->size} : (nona_cbor_items){NULL, 0};
    return fits ? NONA_CBOR_OK : NONA_CBOR_NO_SPACE;
}

/* Cryptography */

const nona_aead_facts *nona_aead_facts_of(nona_aead aead)
{
    static const nona_aead_facts facts = {
        .key_size = 16,
        .nonce_size = NONCE_SIZE,
        .tag_size = TAG_SIZE,
        .max_messages = UINT64_C(1) << 20,
        .max_failures = FAILURE_LIMIT,
    };
    return aead == NONA_AEAD_AES_CCM_16_64_128 ? &facts : NULL;
}

const nona_kem_facts *nona_kem_facts_of(nona_kem kem)
{
    static const nona_kem_facts facts = {KEY_SIZE, KEY_SIZE, KEY_SIZE, KEY_SIZE};
    return kem == NONA_KEM_P_256 ? &facts : NULL;
}

size_t nona_hash_size(nona_hash hash)
{
    return hash == NONA_HASH_SHA_256 ? DIGEST_SIZE : 0;
}

/* Another key, or none. */
static bool make(uint32_t *key)
{
    const bool done = nondet_bool();
    *key = done ? ++seen.last : 0;
    seen.alive += done;
    seen.is_alive = seen.is_alive || (done && *key == seen.one);
    return done;
}

static void check_use(uint32_t key)
{
    CLAIM(key != 0 && (key != seen.one || seen.is_alive), "the key is there");
}

static void check_input(nona_bytes bytes)
{
    CLAIM(bytes.size == 0 || __CPROVER_r_ok(bytes.data, bytes.size), "the input is there");
}

static void fill(nona_buffer output)
{
    CLAIM(output.size == 0 || __CPROVER_w_ok(output.data, output.size), "there is room");
    if (output.size > 0) {
        __CPROVER_havoc_slice(output.data, output.size);
    }
}

bool nona_crypto_digest(nona_hash hash, const nona_bytes *parts, size_t count, nona_buffer digest)
{
    CLAIM(hash == NONA_HASH_SHA_256 && count > 0 && digest.size == DIGEST_SIZE,
          "this is the hash function");
    const size_t any = nondet_size();
    ASSUME(any < count);
    check_input(parts[any]);
    seen.digested = parts[count - 1];
    seen.digests++;
    fill(digest);
    return nondet_bool();
}

bool nona_crypto_extract(nona_hash hash, nona_bytes salt, nona_secret shared, nona_secret *secret)
{
    (void)hash;
    check_input(salt);
    check_use(shared);
    return make(secret);
}

bool nona_crypto_extract_bytes(nona_hash hash, nona_bytes salt, nona_bytes shared,
                               nona_secret *secret)
{
    (void)hash;
    check_input(salt);
    check_input(shared);
    CLAIM(shared.size >= 16, "the shared key is long enough");
    const bool is_made = make(secret);
    seen.shared = shared;
    seen.with_shared = *secret;
    return is_made;
}

bool nona_crypto_expand(nona_hash hash, nona_secret secret, nona_bytes info, nona_secret *next)
{
    (void)hash;
    check_input(info);
    check_use(secret);
    const bool is_heir = secret == before.secret || secret == seen.heir;
    const bool is_made = make(next);
    seen.heir = is_heir ? *next : 0;
    return is_made;
}

bool nona_crypto_expand_key(nona_hash hash, nona_secret secret, nona_bytes info, nona_aead aead,
                            nona_key_use use, nona_key *key)
{
    (void)hash;
    (void)aead;
    (void)use;
    check_input(info);
    check_use(secret);
    const bool is_made = make(key);
    seen.key = *key;
    seen.key_from = secret;
    return is_made;
}

bool nona_crypto_expand_bytes(nona_hash hash, nona_secret secret, nona_bytes info,
                              nona_buffer output)
{
    (void)hash;
    check_input(info);
    check_use(secret);
    seen.bytes_from = secret;
    seen.bytes = output;
    fill(output);
    return nondet_bool();
}

bool nona_crypto_make_key_pair(nona_kem kem, nona_bytes random, nona_private_key *private_key,
                               nona_buffer public_key)
{
    CLAIM(kem == NONA_KEM_P_256 && public_key.size == KEY_SIZE, "this is the curve");
    check_input(random);
    fill(public_key);
    return make(private_key);
}

nona_key_verdict nona_crypto_check_public_key(nona_kem kem, nona_bytes encoded,
                                              nona_public_key *checked)
{
    check_input(encoded);
    const bool is_good = encoded.size == KEY_SIZE && nondet_bool();
    *checked = is_good ? nondet_public_key() : (nona_public_key){0};
    checked->kem = is_good ? kem : 0;
    return is_good ? NONA_KEY_GOOD : nondet_bool() ? NONA_KEY_BAD : NONA_KEY_UNKNOWN;
}

bool nona_crypto_encapsulate(const nona_public_key *public_key, nona_bytes random,
                             nona_buffer ciphertext, nona_secret *shared)
{
    CLAIM(public_key->kem == NONA_KEM_P_256, "the public key has passed the check");
    CLAIM(ciphertext.size == KEY_SIZE, "the answer has the right size");
    check_input(random);
    fill(ciphertext);
    return make(shared);
}

nona_key_verdict nona_crypto_decapsulate(nona_kem kem, nona_private_key private_key,
                                         nona_bytes ciphertext, nona_secret *shared)
{
    CLAIM(kem == NONA_KEM_P_256 && ciphertext.size == KEY_SIZE, "this is the curve");
    check_input(ciphertext);
    check_use(private_key);
    return make(shared) ? NONA_KEY_GOOD : nondet_bool() ? NONA_KEY_BAD : NONA_KEY_UNKNOWN;
}

bool nona_crypto_seal(nona_aead aead, nona_key key, nona_bytes nonce, nona_bytes associated,
                      nona_bytes plaintext, nona_buffer sealed)
{
    (void)aead;
    CLAIM(nonce.size == NONCE_SIZE && sealed.size == plaintext.size + TAG_SIZE,
          "the sizes are right");
    check_input(nonce);
    check_input(associated);
    check_input(plaintext);
    check_use(key);
    seen.seals += key == seen.one;
    fill(sealed);
    return nondet_bool();
}

nona_open_result nona_crypto_open(nona_aead aead, nona_key key, nona_bytes nonce,
                                  nona_bytes associated, nona_bytes sealed, nona_buffer plaintext)
{
    (void)aead;
    CLAIM(nonce.size == NONCE_SIZE &&
              plaintext.size == (sealed.size > TAG_SIZE ? sealed.size - TAG_SIZE : 0),
          "the sizes are right");
    check_input(nonce);
    check_input(associated);
    check_input(sealed);
    check_use(key);
    seen.opens += key == seen.one;
    seen.opened_from = key == seen.key ? seen.key_from : 0;
    fill(plaintext);
    seen.is_authentic = sealed.size >= TAG_SIZE && nondet_bool();
    return seen.is_authentic ? NONA_OPENED : nondet_bool() ? NONA_NOT_AUTHENTIC : NONA_OPEN_FAILED;
}

void nona_crypto_destroy(uint32_t key)
{
    if (key != 0) {
        check_use(key);
        seen.alive--;
        seen.is_alive = seen.is_alive && key != seen.one;
    }
}

void nona_crypto_wipe(void *memory, size_t size)
{
    CLAIM(__CPROVER_w_ok(memory, size), "only what is there is wiped");
    memset(memory, 0, size);
}
