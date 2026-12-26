/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * What the results of the test vectors cannot show: what happens to a credential when the borrowed
 * cryptography fails, and what nona/record.h promises to other callers than nona/credential.h. The
 * credentials are those of the vectors. The argument is their file.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "failing.h"
#include "line.h"
#include "nona/credential.h"

static int failures;

#define CHECK(condition)                                                                           \
    do {                                                                                           \
        if (!(condition)) {                                                                        \
            fprintf(stderr, "%s:%d: %s, when call %d fails\n", __FILE__, __LINE__, #condition,     \
                    failing);                                                                      \
            failures++;                                                                            \
        }                                                                                          \
    } while (0)

/* A question of the file: what a reader knows, and one or two credentials. */
struct question {
    nona_bytes root;
    nona_trust trust;
    nona_bytes head;
    nona_bytes admitted; /* empty if the question is about the Head */
};

static const nona_id NOBODY;

static nona_record_status ask(const struct question *question, nona_credential *found)
{
    nona_trust trust = question->trust;
    memset(found, 0xa5, sizeof *found);
    memset(&trust.root, 0xa5, sizeof trust.root);
    const nona_record_status status = nona_root_read(question->root, &trust.root);
    if (status != NONA_RECORD_OK) {
        CHECK(trust.root.keys.data == NULL && trust.root.keys.size == 0);
        CHECK(nona_id_is(&trust.root.realm, &NOBODY));
        *found = (nona_credential){0};
        return status;
    }
    return question->admitted.size == 0
               ? nona_credential_check_head(&trust, question->head, found)
               : nona_credential_check_admitted(&trust, question->head, question->admitted, found);
}

static bool is_empty(const nona_credential *found)
{
    return found->role == 0 && found->key.x == NULL && found->key.y == NULL &&
           found->tags.data == NULL && found->tags.size == 0 && found->epoch == 0 &&
           found->keys.data == NULL && found->keys.size == 0 && found->until == 0 &&
           nona_id_is(&found->id, &NOBODY);
}

/*
 * Each call to the cryptography fails in turn. Then nothing is accepted and nobody is blamed for
 * it, unless the credential is refused before that. The next try gives the right result.
 */
static void fail_everywhere(const struct question *question)
{
    nona_credential found;
    failing = 0;
    calls = 0;
    const nona_record_status right = ask(question, &found);
    const int all = calls;
    CHECK((right == NONA_RECORD_OK) == !is_empty(&found));
    /* Those with the same number of calls are alike. Eight of them are enough. */
    static int tried[100];
    if (all < 100 && ++tried[all] > 8) {
        return;
    }
    for (failing = 1; failing <= all; failing++) {
        calls = 0;
        CHECK(ask(question, &found) == NONA_RECORD_FAILED);
        CHECK(calls == failing && is_empty(&found));
    }
    failing = 0;
    CHECK(ask(question, &found) == right);
}

/* The same for a key by itself, here the first one in a root: its name, and how it is written. */
static void fail_a_key(nona_bytes root)
{
    nona_root read;
    nona_cbor_item item = {NULL, 0};
    nona_cose_key key;
    nona_id id;
    failing = 0;
    CHECK(nona_root_read(root, &read) == NONA_RECORD_OK && nona_cbor_next(&read.keys, &item));
    CHECK(nona_cose_key_read(item, &key));
    const nona_bytes encoded = {item.data, item.size};
    calls = 0;
    CHECK(nona_id_of_key(encoded, &id) == NONA_RECORD_OK && calls == 2);
    for (failing = 1; failing <= 2; failing++) {
        calls = 0;
        memset(&id, 0xa5, sizeof id);
        CHECK(nona_id_of_key(encoded, &id) == NONA_RECORD_FAILED && calls == failing);
        CHECK(nona_id_is(&id, &NOBODY));
    }

    uint8_t point[65] = {4}, space[NONA_COSE_KEY_MAX_SIZE];
    memcpy(point + 1, key.x, 32);
    memcpy(point + 33, key.y, 32);
    const nona_bytes public_key = {point, sizeof point};
    const nona_buffer out = {space, sizeof space};
    nona_bytes written = encoded;
    calls = 0;
    failing = 1;
    CHECK(nona_cose_key_write(key.algorithm, public_key, out, &written) == NONA_RECORD_FAILED);
    CHECK(calls == 1 && written.data == NULL && written.size == 0);
    failing = 0;
    CHECK(nona_cose_key_write(key.algorithm, public_key, out, &written) == NONA_RECORD_OK);
    CHECK(written.size == encoded.size && memcmp(written.data, encoded.data, encoded.size) == 0);
}

/* The size that the header states is enough for the longest small credential, and no larger. */
static void write_the_longest_small_credential(void)
{
    static const nona_bytes name = {(const uint8_t *)"8 bytes.", 8};
    uint8_t space[NONA_SESSION_CREDENTIAL_SIZE];
    nona_bytes written;
    CHECK(nona_session_credential(&NOBODY, name, (nona_buffer){space, sizeof space}, &written) ==
          NONA_RECORD_OK);
    CHECK(written.size == sizeof space);
}

/* A record of another kind can be longer than any credential. Nobody has signed this one. */
static void read_a_long_record(void)
{
    static const char kind[] = "application/x.nona.test";
    static const uint8_t algorithm[] = {0xa1, 0x01, 0x28}, nothing[2000];
    static uint8_t header[40], space[2200];
    nona_cbor_writer writer;
    nona_cbor_item item;
    nona_cbor_begin(&writer, header, sizeof header);
    nona_cbor_put_map(&writer, 1);
    nona_cbor_put_int(&writer, 16);
    nona_cbor_put_text(&writer, kind, sizeof kind - 1);
    CHECK(nona_cbor_finish(&writer, &item) == NONA_CBOR_OK);
    nona_cbor_begin(&writer, space, sizeof space);
    nona_cbor_put_array(&writer, 4);
    nona_cbor_put_bytes(&writer, item.data, item.size);
    nona_cbor_put_map(&writer, 0);
    nona_cbor_put_bytes(&writer, nothing, sizeof nothing);
    nona_cbor_put_array(&writer, 1);
    nona_cbor_put_array(&writer, 3);
    nona_cbor_put_bytes(&writer, algorithm, sizeof algorithm);
    nona_cbor_put_map(&writer, 0);
    nona_cbor_put_bytes(&writer, nothing, 64);
    CHECK(nona_cbor_finish(&writer, &item) == NONA_CBOR_OK);

    const nona_bytes encoded = {item.data, item.size};
    nona_record record;
    CHECK(nona_record_read(encoded, kind, item.size, &record) == NONA_RECORD_OK);
    CHECK(record.payload.size == sizeof nothing);
    CHECK(nona_record_read(encoded, kind, item.size - 1, &record) == NONA_RECORD_TOO_LONG);
}

/* The parts of a record that others will use, too. */
static void misuse(const struct question *question)
{
    static const char kind[] = "application/x.nona.credential";
    const nona_bytes encoded = question->head;
    nona_root root;
    nona_record record;
    CHECK(nona_root_read(question->root, &root) == NONA_RECORD_OK);
    CHECK(nona_record_read(encoded, kind, encoded.size, &record) == NONA_RECORD_OK);
    CHECK(nona_record_verify(&record, root.keys) == NONA_RECORD_OK);

    /* Nobody has signed it if the signer has no key, and if there is no record. */
    const nona_cbor_items no_keys = {root.keys.data, 0};
    CHECK(nona_record_verify(&record, no_keys) == NONA_RECORD_SIGNATURES);
    const nona_record no_record = {0};
    CHECK(nona_record_verify(&no_record, root.keys) == NONA_RECORD_SIGNATURES);
    CHECK(nona_record_verify(&no_record, no_keys) == NONA_RECORD_SIGNATURES);
    CHECK(!nona_cose_keys_are(no_keys) && nona_cose_keys_are(root.keys));

    /* And if what the caller calls keys are none, it is not accepted either. */
    static const uint8_t numbers[] = {1, 2, 3};
    const nona_cbor_items not_keys = {numbers, 1}, more_of_them = {numbers, sizeof numbers};
    CHECK(!nona_cose_keys_are(not_keys));
    CHECK(nona_record_verify(&record, not_keys) == NONA_RECORD_SIGNATURES);
    CHECK(nona_record_verify(&record, more_of_them) == NONA_RECORD_SIGNATURES);
    CHECK(nona_cose_keys_check(not_keys) == NONA_RECORD_FAILED);

    /* The limit is that of the caller, and nothing is left of a record that is refused. */
    CHECK(nona_record_read(encoded, kind, encoded.size - 1, &record) == NONA_RECORD_TOO_LONG);
    CHECK(record.payload.data == NULL && record.signatures.size == 0);
    static const char *const others[] = {"", "application/x.nona.credentia",
                                         "application/x.nona.credentials",
                                         "application/x.nona.lease"};
    for (size_t i = 0; i < sizeof others / sizeof *others; i++) {
        CHECK(nona_record_read(encoded, others[i], 1024, &record) == NONA_RECORD_KIND);
        CHECK(record.payload.data == NULL && record.signatures.size == 0);
    }

    /* A root that is refused is empty, too. */
    CHECK(nona_root_read((nona_bytes){question->root.data, question->root.size - 1}, &root) ==
          NONA_RECORD_MALFORMED);
    CHECK(root.keys.size == 0);

    /* No algorithm has this number. */
    uint8_t space[NONA_COSE_KEY_MAX_SIZE];
    nona_bytes written = encoded;
    CHECK(nona_cose_key_write((nona_signature)99, encoded, (nona_buffer){space, sizeof space},
                              &written) == NONA_RECORD_FAILED);
    CHECK(written.size == 0);
}

int main(int argc, char **argv)
{
    FILE *file = argc == 2 ? fopen(argv[1], "r") : NULL;
    if (file == NULL || !nona_crypto_start()) {
        fputs("cannot open the file with the vectors, or the library does not start\n", stderr);
        return 1;
    }
    struct text text = {0};
    int questions = 0;
    while (read_line(file, &text)) {
        char *result = strstr(text.data, " = ");
        const bool is_head = strncmp(text.data, "check-head ", 11) == 0;
        if (result == NULL || !(is_head || strncmp(text.data, "check-admitted ", 15) == 0)) {
            continue;
        }
        *result = '\0';
        struct line line;
        split_line(text.data, &line);
        struct question question = {.root = bytes_at(&line, 1),
                                    .trust = {.epoch = number_32_at(&line, 2)},
                                    .head = bytes_at(&line, is_head ? 4 : 5)};
        const nona_bytes withdrawn = bytes_at(&line, 3);
        question.trust.withdrawn = (const nona_id *)withdrawn.data;
        question.trust.withdrawn_count = withdrawn.size / NONA_ID_SIZE;
        if (!is_head) {
            question.admitted = bytes_at(&line, 6);
            question.trust.has_time = strcmp(line.words[4], "none") != 0;
            question.trust.time = question.trust.has_time ? number_at(&line, 4) : 0;
        }
        /* One in eight is enough of those that are refused. Nearly all of them end early. */
        if (strncmp(result + 3, "is ", 3) == 0 || questions % 8 == 0) {
            fail_everywhere(&question);
        }
        if (questions == 0) {
            fail_a_key(question.root);
            write_the_longest_small_credential();
            read_a_long_record();
            misuse(&question);
        }
        questions++;
        free_line(&line);
    }
    CHECK(questions > 100 && keys == 0);
    text_free(&text);
    fclose(file);
    return failures == 0 ? 0 : 1;
}
