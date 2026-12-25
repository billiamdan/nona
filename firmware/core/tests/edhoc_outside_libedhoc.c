/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * One end of a handshake, by libedhoc, a library by other people. This belongs to
 * edhoc_outside.py, which says how to build and run it, and what the lines mean that this
 * program reads.
 */

#include <edhoc/cipher_suite.h>
#include <edhoc/edhoc.h>
#include <mbedtls/platform_util.h>
#include <psa/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "edhoc_context_internal.h" /* the context has to be allocated by its user */

enum { MOST = 512 };

struct bytes {
    uint8_t data[MOST];
    size_t size;
};

/* What this node shares with the other one. */
static struct bytes name, key, initiator, responder;

static struct edhoc_context node;

static void must(int result, const char *what)
{
    if (result != EDHOC_SUCCESS) {
        fprintf(stderr, "%s: %d\n", what, result);
        exit(1);
    }
}

static struct bytes unhex(const char *text)
{
    struct bytes bytes = {.size = 0};
    for (; text[0] != '-' && text[0] != '\0' && bytes.size < MOST; text += 2) {
        const char pair[] = {text[0], text[1], '\0'};
        bytes.data[bytes.size++] = (uint8_t)strtoul(pair, NULL, 16);
    }
    return bytes;
}

static void show(const uint8_t *data, size_t size)
{
    for (size_t i = 0; i < size; i++) {
        printf("%02x", data[i]);
    }
    puts("");
}

/* libedhoc takes the key as one of PSA from which it can derive. */
static int put_key(uint8_t *id, size_t size)
{
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attributes, PSA_ALG_HKDF_EXTRACT(PSA_ALG_SHA_256));
    psa_set_key_type(&attributes, PSA_KEY_TYPE_DERIVE);
    psa_key_id_t made = PSA_KEY_ID_NULL;
    if (size < sizeof made || psa_import_key(&attributes, key.data, key.size, &made)) {
        return EDHOC_ERROR_CREDENTIALS_FAILURE;
    }
    memcpy(id, &made, sizeof made);
    return EDHOC_SUCCESS;
}

static int select_local(void *user, const struct edhoc_call_context *call,
                        struct edhoc_credential_selected *selected)
{
    (void)user;
    (void)call;
    selected->psk.label = EDHOC_COSE_HEADER_KID;
    selected->psk.kid.identifier = (struct edhoc_buffer){.value = name.data, .length = name.size};
    selected->psk.cred_i = (struct edhoc_buffer){.value = initiator.data, .length = initiator.size};
    selected->psk.cred_r = (struct edhoc_buffer){.value = responder.data, .length = responder.size};
    selected->psk.format = EDHOC_CREDENTIAL_FORMAT_CBOR_ENCODED;
    return put_key(selected->psk.psk_key_id, sizeof selected->psk.psk_key_id);
}

static int authenticate_peer(void *user, const struct edhoc_call_context *call,
                             const struct edhoc_credential_received *received,
                             struct edhoc_credential_trusted *trusted)
{
    (void)user;
    (void)call;
    if (received->label != EDHOC_COSE_HEADER_KID ||
        received->kid.identifier.length != name.size ||
        memcmp(received->kid.identifier.value, name.data, name.size) != 0) {
        return EDHOC_ERROR_CREDENTIALS_FAILURE;
    }
    trusted->psk.cred_i = (struct edhoc_buffer){.value = initiator.data, .length = initiator.size};
    trusted->psk.cred_r = (struct edhoc_buffer){.value = responder.data, .length = responder.size};
    trusted->psk.format = EDHOC_CREDENTIAL_FORMAT_CBOR_ENCODED;
    return put_key(trusted->psk.psk_key_id, sizeof trusted->psk.psk_key_id);
}

static void start(const char *own_id)
{
    static const struct edhoc_platform platform = {.zeroize = mbedtls_platform_zeroize};
    static const struct edhoc_credentials credentials = {
        .select_local = select_local,
        .authenticate_peer = authenticate_peer,
    };
    static const enum edhoc_method methods[] = {EDHOC_METHOD_4};
    const struct bytes id = unhex(own_id);
    const struct edhoc_buffer wanted = {.value = id.data, .length = id.size};
    edhoc_context_deinit(&node);
    must(edhoc_context_init(&node), "init");
    must(edhoc_set_methods(&node, methods, 1), "method");
    must(edhoc_set_cipher_suites(&node, edhoc_cipher_suite_get_params(EDHOC_CIPHER_SUITE_2), 1),
         "suite");
    must(edhoc_set_connection_id(&node, &wanted), "ID");
    must(edhoc_bind_crypto(&node, edhoc_cipher_suite_get_crypto(EDHOC_CIPHER_SUITE_2)), "crypto");
    must(edhoc_bind_platform(&node, &platform), "platform");
    must(edhoc_bind_credentials(&node, &credentials), "credentials");
}

int main(void)
{
    static char line[8 * MOST];
    must(psa_crypto_init(), "start");
    must(edhoc_context_init(&node), "init");
    while (fgets(line, sizeof line, stdin) != NULL) {
        char *words[6] = {NULL};
        size_t count = 0;
        char *word = strtok(line, " \n");
        while (word != NULL && count < 6) {
            words[count++] = word;
            word = strtok(NULL, " \n");
        }
        const struct bytes received = count > 1 ? unhex(words[1]) : (struct bytes){.size = 0};
        uint8_t message[MOST];
        size_t size = 0;
        int result = EDHOC_SUCCESS;
        if (strcmp(words[0], "share") == 0 && count == 5) {
            name = unhex(words[1]);
            key = unhex(words[2]);
            initiator = unhex(words[3]);
            responder = unhex(words[4]);
            puts("ok");
            fflush(stdout);
            continue;
        }
        if (strcmp(words[0], "begin") == 0 && count == 2) {
            start(words[1]);
            result = edhoc_message_1_compose(&node, message, sizeof message, &size);
        } else if (strcmp(words[0], "1") == 0 && count == 3) {
            start(words[2]);
            result = edhoc_message_1_process(&node, received.data, received.size);
            if (result == EDHOC_SUCCESS) {
                result = edhoc_message_2_compose(&node, message, sizeof message, &size);
            }
        } else if (strcmp(words[0], "2") == 0 && count == 2) {
            result = edhoc_message_2_process(&node, received.data, received.size);
            if (result == EDHOC_SUCCESS) {
                result = edhoc_message_3_compose(&node, message, sizeof message, &size);
            }
        } else if (strcmp(words[0], "3") == 0 && count == 2) {
            result = edhoc_message_3_process(&node, received.data, received.size);
            if (result == EDHOC_SUCCESS) {
                result = edhoc_message_4_compose(&node, message, sizeof message, &size);
            }
        } else if (strcmp(words[0], "4") == 0 && count == 2) {
            result = edhoc_message_4_process(&node, received.data, received.size);
        } else if (strcmp(words[0], "export") == 0 && count == 3) {
            size = strtoul(words[2], NULL, 10);
            result = edhoc_export_raw(&node, strtoul(words[1], NULL, 10), NULL, 0, message, size);
        } else {
            fprintf(stderr, "not a line for this program: %s\n", words[0]);
            return 1;
        }
        if (result != EDHOC_SUCCESS) {
            printf("no: %d\n", result);
        } else if (size > 0) {
            show(message, size);
        } else {
            puts("ok");
        }
        fflush(stdout);
    }
    return 0;
}
