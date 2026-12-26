/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/* The notation of spec/vectors/README.md for the files that begin with 01. */

#include <stdlib.h>
#include <string.h>

#include "answer.h"
#include "nona/credential.h"

static const nona_signature ALGORITHM = NONA_SIGNATURE_ESP256;

static const char *name_of(nona_record_status status)
{
    switch (status) {
    case NONA_RECORD_OK: return "ok";
    case NONA_RECORD_TOO_LONG: return "too-long";
    case NONA_RECORD_MALFORMED: return "malformed";
    case NONA_RECORD_KIND: return "kind";
    case NONA_RECORD_BAD_CONTENT: return "bad-content";
    case NONA_RECORD_OTHER_REALM: return "other-realm";
    case NONA_RECORD_ROLE: return "role";
    case NONA_RECORD_OTHER_SIGNER: return "other-signer";
    case NONA_RECORD_SIGNATURES: return "signatures";
    case NONA_RECORD_NOT_AUTHENTIC: return "not-authentic";
    case NONA_RECORD_BAD_KEY: return "bad-key";
    case NONA_RECORD_OLD_EPOCH: return "old-epoch";
    case NONA_RECORD_WITHDRAWN: return "withdrawn";
    case NONA_RECORD_NO_CLOCK: return "no-clock";
    case NONA_RECORD_EXPIRED: return "expired";
    case NONA_RECORD_NO_SPACE: return "no-space";
    case NONA_RECORD_FAILED: return "failed";
    }
    return "unknown";
}

/* Returns whether it is well, and otherwise says what was wrong. */
static bool is_well(nona_record_status status, struct text *answer)
{
    if (status != NONA_RECORD_OK) {
        text_add(answer, "refused ");
        text_add(answer, name_of(status));
    }
    return status == NONA_RECORD_OK;
}

static void add_id(struct text *answer, const nona_id *id)
{
    text_add_hex(answer, id->bytes, sizeof id->bytes);
}

/* The borrowed algorithm */

static void answer_verify(struct line *line, struct text *answer)
{
    const nona_bytes public_key = bytes_at(line, 1), message = bytes_at(line, 2);
    const nona_bytes signature = bytes_at(line, 3);
    /* In two parts, to see that it does not matter how the message is cut. */
    const size_t first = message.size / 3;
    const nona_bytes parts[] = {{message.data, first},
                                {first > 0 ? message.data + first : message.data,
                                 message.size - first}};
    const nona_key_verdict verdict = nona_crypto_check_verifying_key(ALGORITHM, public_key);
    const nona_verify_result result =
        nona_crypto_verify(ALGORITHM, public_key, parts, 2, signature);
    if (verdict == NONA_KEY_BAD) {
        text_add(answer, result == NONA_NOT_VERIFIED ? "refused bad-key" : "verified by no key");
    } else if (verdict == NONA_KEY_GOOD && result == NONA_VERIFIED) {
        text_add(answer, "ok");
    } else {
        text_add(answer, verdict == NONA_KEY_GOOD && result == NONA_NOT_VERIFIED
                             ? "refused not-authentic"
                             : "refused failed");
    }
}

static void answer_signing_key(struct line *line, struct text *answer)
{
    nona_buffer public_key = buffer_of(nona_signature_facts_of(ALGORITHM)->public_size);
    const nona_bytes random = bytes_at(line, 1);
    const nona_key_verdict verdict = nona_crypto_public_key_of(ALGORITHM, random, public_key);
    if (verdict == NONA_KEY_GOOD) {
        text_add_hex(answer, public_key.data, public_key.size);
    } else {
        /* Bytes of another size are a mistake of the caller in C. */
        const size_t size = nona_signature_facts_of(ALGORITHM)->pair_random_size;
        const bool is_none = verdict == NONA_KEY_BAD || random.size != size;
        text_add(answer, is_none ? "refused not-a-key" : "refused failed");
    }
    free(public_key.data);
}

/* Credentials */

/* What a reader knows. The words begin at this place: root, epoch, withdrawn, and time if there. */
static nona_trust trust_at(struct line *line, bool has_time)
{
    nona_trust trust = {.epoch = number_32_at(line, 2)};
    if (nona_root_read(bytes_at(line, 1), &trust.root) != NONA_RECORD_OK) {
        fail(line, "the root is good here");
    }
    const nona_bytes withdrawn = bytes_at(line, 3);
    if (withdrawn.size % NONA_ID_SIZE != 0) {
        fail(line, "an ID has 32 bytes");
    }
    /* An ID consists of bytes, so it can stand anywhere. */
    trust.withdrawn = (const nona_id *)withdrawn.data;
    trust.withdrawn_count = withdrawn.size / NONA_ID_SIZE;
    if (has_time && strcmp(line->words[4], "none") != 0) {
        trust.has_time = true;
        trust.time = number_at(line, 4);
    }
    return trust;
}

static void add_tags(struct text *answer, nona_cbor_items tags)
{
    nona_bytes tag;
    if (tags.size == 0) {
        text_add(answer, "-");
    }
    while (nona_credential_next_tag(&tags, &tag)) {
        text_append(answer, (const char *)tag.data, tag.size);
        text_add(answer, tags.size > 0 ? "," : "");
    }
}

/* A key as it stands in a record. */
static void add_key(struct text *answer, const nona_cose_key *key)
{
    uint8_t point[65] = {4}, written[NONA_COSE_KEY_MAX_SIZE];
    nona_bytes bytes;
    memcpy(point + 1, key->x, 32);
    memcpy(point + 33, key->y, 32);
    is_well(nona_cose_key_write(key->algorithm, (nona_bytes){point, sizeof point},
                                (nona_buffer){written, sizeof written}, &bytes),
            answer);
    text_add_hex(answer, bytes.data, bytes.size);
}

static void add_credential(struct text *answer, const nona_credential *found)
{
    static const char *const roles[] = {"nobody", "head", "extension", "client"};
    text_add(answer, "is ");
    text_add(answer, roles[found->role]);
    text_add(answer, " ");
    add_id(answer, &found->id);
    text_add(answer, " ");
    add_tags(answer, found->tags);
    text_add(answer, " ");
    add_key(answer, &found->key);
    text_add(answer, " ");
    add_number(answer, found->epoch);
    if (found->role == NONA_ROLE_HEAD) {
        text_add(answer, " ");
        text_add_hex(answer, found->keys.data, found->keys.size);
    } else if (found->keys.size != 0) {
        text_add(answer, " with keys of a Head");
    }
    if (found->role == NONA_ROLE_CLIENT) {
        text_add(answer, " ");
        add_number(answer, found->until);
    } else if (found->until != 0) {
        text_add(answer, " with an end");
    }
}

static void answer_check(struct line *line, bool is_head, struct text *answer)
{
    const nona_trust trust = trust_at(line, !is_head);
    nona_credential found;
    memset(&found, 0xa5, sizeof found);
    const nona_record_status status =
        is_head ? nona_credential_check_head(&trust, bytes_at(line, 4), &found)
                : nona_credential_check_admitted(&trust, bytes_at(line, 5), bytes_at(line, 6),
                                                 &found);
    if (is_well(status, answer)) {
        add_credential(answer, &found);
    } else if (found.role != 0 || found.key.x != NULL || found.tags.size != 0 || found.epoch != 0 ||
               found.keys.size != 0 || found.until != 0) {
        text_add(answer, " and something is given out");
    }
}

static const nona_id NOBODY;

static void answer_id(struct line *line, struct text *answer)
{
    nona_id id;
    memset(&id, 0xa5, sizeof id);
    if (is_well(nona_id_of_key(bytes_at(line, 1), &id), answer)) {
        add_id(answer, &id);
    } else if (!nona_id_is(&id, &NOBODY)) {
        text_add(answer, " and something is given out");
    }
}

static void answer_root(struct line *line, struct text *answer)
{
    nona_root root;
    memset(&root, 0xa5, sizeof root);
    if (is_well(nona_root_read(bytes_at(line, 1), &root), answer)) {
        text_add(answer, "is ");
        add_id(answer, &root.realm);
    } else if (root.keys.size != 0 || !nona_id_is(&root.realm, &NOBODY)) {
        text_add(answer, " and something is given out");
    }
}

/* Writes something, with one byte more space each time until that is enough. */
static void add_written(struct text *answer, struct line *line, bool is_key)
{
    const nona_bytes first = bytes_at(line, 1);
    const nona_bytes second = is_key ? (nona_bytes){NULL, 0} : bytes_at(line, 2);
    nona_id id = {{0}};
    if (!is_key) {
        if (first.size != sizeof id.bytes) {
            fail(line, "an ID has 32 bytes");
        }
        memcpy(id.bytes, first.data, sizeof id.bytes);
    }
    nona_record_status status = NONA_RECORD_NO_SPACE;
    for (size_t size = 0; status == NONA_RECORD_NO_SPACE && size < 200; size++) {
        const nona_buffer out = buffer_of(size);
        nona_bytes written = {out.data, 1};
        status = is_key ? nona_cose_key_write(ALGORITHM, first, out, &written)
                        : nona_session_credential(&id, second, out, &written);
        if (status == NONA_RECORD_OK) {
            text_add_hex(answer, written.data, written.size);
            text_add(answer, written.size == size ? "" : " with space left");
        } else if (written.size != 0) {
            text_add(answer, "something is given out, and ");
        }
        free(out.data);
    }
    is_well(status, answer);
}

bool answer_credential(struct line *line, struct text *answer)
{
    const char *command = line->words[0];
    if (strcmp(command, "verify") == 0 && line->count == 4) {
        answer_verify(line, answer);
    } else if (strcmp(command, "signing-key") == 0 && line->count == 2) {
        answer_signing_key(line, answer);
    } else if (strcmp(command, "key") == 0 && line->count == 2) {
        add_written(answer, line, true);
    } else if (strcmp(command, "session-credential") == 0 && line->count == 3) {
        add_written(answer, line, false);
    } else if (strcmp(command, "id") == 0 && line->count == 2) {
        answer_id(line, answer);
    } else if (strcmp(command, "root") == 0 && line->count == 2) {
        answer_root(line, answer);
    } else if (strcmp(command, "check-head") == 0 && line->count == 5) {
        answer_check(line, true, answer);
    } else if (strcmp(command, "check-admitted") == 0 && line->count == 7) {
        answer_check(line, false, answer);
    } else {
        return false;
    }
    return true;
}
