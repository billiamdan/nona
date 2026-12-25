/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/* The notation of spec/vectors/README.md for 02-edhoc.txt. */

#include <stdlib.h>
#include <string.h>

#include "answer.h"

/* The nodes of a story, by the first letter of their names. */
static struct node {
    nona_edhoc edhoc;
    nona_edhoc_message_3 message_3;
} nodes[128];

static struct node *node_at(const struct line *line)
{
    const char *name = line->words[1];
    /* Whether a char can be negative depends on the machine. */
    const size_t letter = (unsigned char)name[0];
    if (letter >= sizeof nodes / sizeof *nodes || name[1] != '\0') {
        fail(line, "the name of a node is one letter here");
    }
    return &nodes[letter];
}

void forget_edhoc(void)
{
    for (size_t i = 0; i < sizeof nodes / sizeof *nodes; i++) {
        nona_edhoc_stop(&nodes[i].edhoc);
        nodes[i].message_3 = (nona_edhoc_message_3){0};
    }
}

const char *name_of_edhoc(nona_edhoc_status status)
{
    switch (status) {
    case NONA_EDHOC_OK: return "ok";
    case NONA_EDHOC_TOO_LONG: return "too-long";
    case NONA_EDHOC_MALFORMED: return "malformed";
    case NONA_EDHOC_METHOD: return "method";
    case NONA_EDHOC_SUITE: return "suite";
    case NONA_EDHOC_BAD_KEY: return "bad-key";
    case NONA_EDHOC_BAD_CONTENT: return "bad-content";
    case NONA_EDHOC_BAD_ID: return "bad-id";
    case NONA_EDHOC_UNKNOWN_KEY: return "unknown-key";
    case NONA_EDHOC_WORN_OUT: return "worn-out";
    case NONA_EDHOC_NOT_AUTHENTIC: return "not-authentic";
    case NONA_EDHOC_CRITICAL: return "critical";
    case NONA_EDHOC_BAD_PARAMETER: return "bad-parameter";
    case NONA_EDHOC_NO_SPACE: return "no-space";
    case NONA_EDHOC_FAILED: return "failed";
    }
    return "unknown";
}

static nona_edhoc_key key_at(struct line *line)
{
    return (nona_edhoc_key){.name = bytes_at(line, 2), .secret = bytes_at(line, 3)};
}

static nona_edhoc_credentials credentials_at(struct line *line)
{
    return (nona_edhoc_credentials){.initiator = bytes_at(line, 4), .responder = bytes_at(line, 5)};
}

/* Begins a handshake in the place of the one that this node has had, unless it is refused. */
static nona_edhoc_status start(struct node *node, struct line *line, nona_buffer out,
                               nona_bytes *message)
{
    nona_edhoc next;
    const nona_edhoc_status status =
        line->count == 4 ? nona_edhoc_begin(&next, NONA_EDHOC_SUITE_2, bytes_at(line, 2),
                                            bytes_at(line, 3), out, message)
                         : nona_edhoc_receive_1(&next, NONA_EDHOC_SUITE_2, bytes_at(line, 2));
    if (status == NONA_EDHOC_OK) {
        nona_edhoc_stop(&node->edhoc);
        *node = (struct node){.edhoc = next};
    }
    return status;
}

bool answer_edhoc(struct line *line, struct text *answer)
{
    const char *command = line->words[0];
    struct node *node = strlen(line->words[1]) == 1 ? node_at(line) : NULL;
    if (node == NULL) {
        return false;
    }
    nona_edhoc *edhoc = &node->edhoc;
    /* The words before what comes out, and that. Without both it is only done. */
    const char *before = "";
    nona_bytes message = {NULL, 0};
    bool is_done = false;
    nona_buffer out = buffer_of(NONA_EDHOC_MAX_MESSAGE_SIZE);
    nona_edhoc_status status = NONA_EDHOC_OK;
    if (strcmp(command, "begin") == 0 && line->count == 4) {
        status = start(node, line, out, &message);
    } else if (strcmp(command, "message-1") == 0 && line->count == 3) {
        status = start(node, line, out, &message);
        before = "wants ";
        message = (nona_bytes){edhoc->other_id.bytes, edhoc->other_id.size};
    } else if (strcmp(command, "answer-1") == 0 && line->count == 4) {
        status = nona_edhoc_answer_1(edhoc, bytes_at(line, 2), bytes_at(line, 3), out, &message);
    } else if (strcmp(command, "message-2") == 0 && line->count == 3) {
        status = nona_edhoc_receive_2(edhoc, bytes_at(line, 2));
        before = "wants ";
        message = (nona_bytes){edhoc->other_id.bytes, edhoc->other_id.size};
    } else if (strcmp(command, "answer-2") == 0 && line->count == 6) {
        const nona_edhoc_key key = key_at(line);
        const nona_edhoc_credentials credentials = credentials_at(line);
        status = nona_edhoc_answer_2(edhoc, &key, &credentials, out, &message);
    } else if (strcmp(command, "message-3") == 0 && line->count == 3) {
        nona_edhoc_message_3 read;
        status = nona_edhoc_receive_3(edhoc, bytes_at(line, 2), &read);
        if (status == NONA_EDHOC_OK) {
            node->message_3 = read;
        }
        before = "names ";
        message = nona_edhoc_name_in(&node->message_3);
    } else if (strcmp(command, "accept-3") == 0 && line->count == 6) {
        const nona_edhoc_key key = key_at(line);
        const nona_edhoc_credentials credentials = credentials_at(line);
        nona_edhoc accepted;
        status = nona_edhoc_accept_3(edhoc, &node->message_3, &key, &credentials, &accepted);
        if (status == NONA_EDHOC_OK) {
            nona_edhoc_stop(edhoc);
            *edhoc = accepted;
        }
        is_done = true;
    } else if (strcmp(command, "answer-3") == 0 && line->count == 2) {
        status = nona_edhoc_answer_3(edhoc, out, &message);
    } else if (strcmp(command, "message-4") == 0 && line->count == 3) {
        status = nona_edhoc_receive_4(edhoc, bytes_at(line, 2));
        is_done = true;
    } else if (strcmp(command, "export") == 0 && line->count == 5) {
        free(out.data);
        out = buffer_of(number_up_to(line, 4, MAX_ROOM));
        const uint16_t label = (uint16_t)number_up_to(line, 2, UINT16_MAX);
        status = nona_edhoc_export(edhoc, label, bytes_at(line, 3), out);
        message = (nona_bytes){out.data, out.size};
    } else {
        free(out.data);
        return false;
    }
    if (status != NONA_EDHOC_OK) {
        text_add(answer, "refused ");
        text_add(answer, name_of_edhoc(status));
    } else if (is_done) {
        text_add(answer, "ok");
    } else {
        text_add(answer, before);
        add_bytes(answer, message);
    }
    free(out.data);
    return true;
}
