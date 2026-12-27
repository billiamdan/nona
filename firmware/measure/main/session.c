/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * What a session costs a node: the handshake, step by step, and the messages after it. The other
 * side is a Head. It runs on the same chip and is not measured.
 *
 * Random numbers, the storage and the network are not in here. They belong to the caller of the
 * core.
 */

#include "steps.h"

#include <psa/crypto.h>
#include <stdio.h>

#include "bytes.h"
#include "nona/edhoc.h"
#include "nona/handshake.h"
#include "nona/node.h"
#include "nona/peer.h"
#include "published.h"

static struct published own_id_node, own_id_head, random_node, random_head, key_name, shared_key;
static struct published credential_node, credential_head;
static struct published message_1, message_2, message_3, message_4;
static struct published master_secret, master_salt, next_key, next_key_name;

static nona_edhoc_credentials credentials;

/* The four messages alone: nona/edhoc.h. All of them are published. */

static nona_edhoc node, head;
static nona_edhoc_key key;
static uint8_t from_node[NONA_EDHOC_MAX_MESSAGE_SIZE], from_head[NONA_EDHOC_MAX_MESSAGE_SIZE];
static nona_bytes message;
static uint8_t secret[16], salt[8], next[32], next_name[2];

static bool make_message_1(size_t size)
{
    (void)size;
    return nona_edhoc_begin(&node, NONA_EDHOC_SUITE_2, all_of(&own_id_node), all_of(&random_node),
                            BUFFER(from_node), &message) == NONA_EDHOC_OK;
}

static bool head_makes_message_2(size_t size)
{
    (void)size;
    return is(message, &message_1) &&
           nona_edhoc_receive_1(&head, NONA_EDHOC_SUITE_2, message) == NONA_EDHOC_OK &&
           nona_edhoc_answer_1(&head, all_of(&own_id_head), all_of(&random_head),
                               BUFFER(from_head), &message) == NONA_EDHOC_OK &&
           is(message, &message_2);
}

static bool take_message_2(size_t size)
{
    (void)size;
    return nona_edhoc_receive_2(&node, message) == NONA_EDHOC_OK;
}

static bool make_message_3(size_t size)
{
    (void)size;
    return nona_edhoc_answer_2(&node, &key, &credentials, BUFFER(from_node), &message) ==
           NONA_EDHOC_OK;
}

static bool head_makes_message_4(size_t size)
{
    (void)size;
    nona_edhoc_message_3 opened;
    nona_edhoc accepted;
    if (!is(message, &message_3) ||
        nona_edhoc_receive_3(&head, message, &opened) != NONA_EDHOC_OK ||
        nona_edhoc_accept_3(&head, &opened, &key, &credentials, &accepted) != NONA_EDHOC_OK) {
        return false;
    }
    nona_edhoc_stop(&head);
    head = accepted;
    return nona_edhoc_answer_3(&head, BUFFER(from_head), &message) == NONA_EDHOC_OK &&
           is(message, &message_4);
}

static bool take_message_4(size_t size)
{
    (void)size;
    return nona_edhoc_receive_4(&node, message) == NONA_EDHOC_OK;
}

/* What both store: the secrets of the session, and the next shared key with its name. */
static bool take_out(size_t size)
{
    (void)size;
    static const nona_bytes nothing = {NULL, 0};
    return nona_edhoc_export(&node, 0, nothing, BUFFER(secret)) == NONA_EDHOC_OK &&
           nona_edhoc_export(&node, 1, nothing, BUFFER(salt)) == NONA_EDHOC_OK &&
           nona_edhoc_export(&node, 2, nothing, BUFFER(next)) == NONA_EDHOC_OK &&
           nona_edhoc_export(&node, 3, nothing, BUFFER(next_name)) == NONA_EDHOC_OK;
}

static bool all_is_published(size_t size)
{
    (void)size;
    nona_edhoc_stop(&node);
    nona_edhoc_stop(&head);
    return is(BYTES_OF(secret), &master_secret) && is(BYTES_OF(salt), &master_salt) &&
           is(BYTES_OF(next), &next_key) && is(BYTES_OF(next_name), &next_key_name);
}

static const struct step EDHOC[] = {
    {"make message 1", make_message_1, 0},
    {THE_OTHER_SIDE, head_makes_message_2, 0},
    {"take message 2", take_message_2, 0},
    {"make message 3", make_message_3, 0},
    {THE_OTHER_SIDE, head_makes_message_4, 0},
    {"take message 4", take_message_4, 0},
    {"take out the four results", take_out, 0},
    {"the node, all steps together", SUM, 0},
    {ASIDE, all_is_published, 0},
};

/*
 * The same with everything around it, as a node does it: nona/handshake.h. Here the Head chooses
 * its ID by itself, so the messages are not the published ones. In the end both have to have the
 * same.
 */

static const nona_address AT_NODE = {{1}, 1}, AT_HEAD = {{2}, 1};
static const nona_known_addresses OF_HEAD = {.given = {{2}, 1}};
static const nona_node_handshake_settings NEVER = {0, 0};
enum { THE_NODE = 1, PLACES = 2, FOLLOWS = 3 };

static nona_node_handshake begins;
static nona_head_handshakes answers;
static nona_handshake_place handshake_places[PLACES];
static nona_handshake_known known_node;
static nona_shared_key first_key;
static uint8_t datagram[NONA_COAP_MAX_DATAGRAM_SIZE]; /* on its way */
static size_t datagram_size;
static uint8_t node_random[NONA_NODE_HANDSHAKE_RANDOM_SIZE];
static uint8_t head_random[NONA_HEAD_HANDSHAKES_RANDOM_SIZE];
static nona_session session_of_head, session_of_node;
static uint64_t now = 1000000;

/* What each of the two keeps about the other one. */
struct conversation {
    nona_peer peer;
    uint8_t content[NONA_PEER_CONTENT_SIZE];
    uint8_t messages[3][NONA_COAP_MAX_DATAGRAM_SIZE];
    nona_peer_follow follows[FOLLOWS];
    nona_peer_follower followers[FOLLOWS];
};
static struct conversation with_head, with_node;
static uint8_t received_bytes[NONA_COAP_MAX_DATAGRAM_SIZE];

static bool put_on_its_way(nona_bytes bytes)
{
    memcpy(datagram, bytes.data, bytes.size);
    datagram_size = bytes.size;
    return true;
}

static nona_bytes what_arrives(void)
{
    return (nona_bytes){datagram, datagram_size};
}

static bool begin_a_conversation(struct conversation *with, const nona_session *session,
                                 const nona_address *address)
{
    const nona_peer_memory memory = {
        .content = BUFFER(with->content),
        .request = BUFFER(with->messages[0]),
        .answer = BUFFER(with->messages[1]),
        .news = BUFFER(with->messages[2]),
        .follows = with->follows,
        .followers = with->followers,
        .places = FOLLOWS,
    };
    const nona_oscore_parameters parameters = nona_session_parameters(session);
    return nona_peer_start(&with->peer, &memory, &parameters, 0, address, 0,
                           NONA_PEER_KNOWN_TOKENS) == NONA_PEER_OK;
}

static bool two_that_share_a_key(size_t size)
{
    (void)size;
    /* The library wipes these every time. */
    memcpy(node_random, random_node.data, random_node.size);
    memcpy(head_random, random_head.data, random_head.size);
    return nona_node_handshake_start(&begins, &credentials, &OF_HEAD, &NEVER) &&
           nona_head_handshakes_start(&answers, handshake_places, PLACES, &known_node, 1) &&
           nona_head_handshakes_add(&answers, THE_NODE, &credentials, NULL, &first_key, NULL);
}

static bool send_what_is_due(void)
{
    nona_node_handshake_due due;
    nona_node_handshake_poll(&begins, (nona_moment){now, 0}, NULL, &due);
    return due.kind == NONA_NODE_HANDSHAKE_SEND && put_on_its_way(due.datagram);
}

static bool node_begins(size_t size)
{
    (void)size;
    nona_node_handshake_due due;
    nona_node_handshake_poll(&begins, (nona_moment){now, 0}, NULL, &due);
    return due.kind == NONA_NODE_HANDSHAKE_BEGIN &&
           nona_node_handshake_begin(&begins, &first_key, all_of(&own_id_node), node_random) ==
               NONA_HANDSHAKE_OK &&
           send_what_is_due();
}

static bool head_answers(size_t size)
{
    (void)size;
    nona_handshake_store store;
    nona_head_handshakes_due due;
    if (nona_head_handshakes_receive(&answers, now, &AT_NODE, what_arrives(), head_random,
                                     &store) != NONA_HANDSHAKE_OK) {
        return false;
    }
    if (store.newer != NULL &&
        !nona_head_handshakes_stored(&answers, now, store.node, store.ticket, true,
                                     &session_of_head)) {
        return false;
    }
    nona_head_handshakes_poll(&answers, now, &due);
    return due.kind == NONA_HEAD_HANDSHAKES_SEND && put_on_its_way(due.datagram);
}

static bool node_goes_on(size_t size)
{
    (void)size;
    const nona_handshake_result *result;
    return nona_node_handshake_receive(&begins, now, &AT_HEAD, what_arrives(), &result) ==
               NONA_HANDSHAKE_OK &&
           result == NULL && send_what_is_due();
}

/* A node writes the result into its storage here. That is not part of this. */
static bool node_has_a_session(size_t size)
{
    (void)size;
    const nona_handshake_result *result;
    if (nona_node_handshake_receive(&begins, now, &AT_HEAD, what_arrives(), &result) !=
            NONA_HANDSHAKE_OK ||
        result == NULL) {
        return false;
    }
    session_of_node = result->session;
    const bool has_begun = begin_a_conversation(&with_head, &session_of_node, &AT_HEAD);
    nona_node_handshake_stored(&begins, now, true);
    return has_begun;
}

static bool both_have_the_same(size_t size)
{
    (void)size;
    nona_peer_stop(&with_head.peer);
    nona_node_handshake_stop(&begins);
    nona_head_handshakes_stop(&answers);
    return memcmp(session_of_node.master_secret, session_of_head.master_secret,
                  sizeof session_of_node.master_secret) == 0 &&
           memcmp(session_of_node.master_salt, session_of_head.master_salt,
                  sizeof session_of_node.master_salt) == 0;
}

static const struct step HANDSHAKE[] = {
    {ASIDE, two_that_share_a_key, 0},
    {"begin, and send message 1", node_begins, 0},
    {THE_OTHER_SIDE, head_answers, 0},
    {"message 2 arrives, send message 3", node_goes_on, 0},
    {THE_OTHER_SIDE, head_answers, 0},
    {"message 4 arrives, begin the session", node_has_a_session, 0},
    {"the node, all steps together", SUM, 0},
    {ASIDE, both_have_the_same, 0},
};

/*
 * What a node does first after every start. Then the libraries take the memory that they keep, and
 * no code is in the caches.
 */

static bool start_the_library(size_t size)
{
    (void)size;
    return nona_crypto_start();
}

/* So much more nona-1 has to hash for message 1. Only then the hardware reads the memory itself. */
static bool hash_a_long_message(size_t size)
{
    const nona_bytes part = {with_node.messages[0], size};
    uint8_t digest[32];
    return nona_crypto_digest(NONA_HASH_SHA_256, &part, 1, BUFFER(digest));
}

static const struct step FIRST[] = {
    {"start the cryptographic library", start_the_library, 0},
    {ASIDE, two_that_share_a_key, 0},
    {"begin, and send message 1", node_begins, 0},
    {THE_OTHER_SIDE, head_answers, 0},
    {"message 2 arrives, send message 3", node_goes_on, 0},
    {THE_OTHER_SIDE, head_answers, 0},
    {"message 4 arrives, begin the session", node_has_a_session, 0},
    {"all of these together", SUM, 0},
    {"hash 1,184 bytes, for nona-1", hash_a_long_message, 1184},
    {ASIDE, both_have_the_same, 0},
};

/* A session and its messages: nona/oscore.h alone. */

static nona_oscore_context asks, says;
static nona_oscore_exchange exchange;
static nona_oscore_origin origin;
static uint8_t in_the_clear[1100], protected_bytes[1152], opened_bytes[1152];
static nona_coap_message protected_message, opened_message;
static size_t clear_size;

static nona_oscore_parameters parameters_of(bool is_head)
{
    return (nona_oscore_parameters){
        .aead = NONA_AEAD_AES_CCM_16_64_128,
        .hash = NONA_HASH_SHA_256,
        .master_secret = all_of(&master_secret),
        .master_salt = all_of(&master_salt),
        .sender_id = all_of(is_head ? &own_id_head : &own_id_node),
        .recipient_id = all_of(is_head ? &own_id_node : &own_id_head),
    };
}

/* What every start with a stored session costs, and what its two keys keep on the heap. */
static bool start_a_context(size_t size)
{
    (void)size;
    const nona_oscore_parameters parameters = parameters_of(false);
    return nona_oscore_start(&asks, &parameters, 0) == NONA_OSCORE_OK;
}

static bool stop_a_context(size_t size)
{
    (void)size;
    nona_oscore_stop(&asks);
    return true;
}

static const struct step CONTEXT[] = {
    {"begin with a stored session", start_a_context, 0},
    {"end it", stop_a_context, 0},
};

static bool start_two_contexts(void)
{
    const nona_oscore_parameters parameters = parameters_of(true);
    return start_a_context(0) && nona_oscore_start(&says, &parameters, 0) == NONA_OSCORE_OK;
}

/* A message with a payload of this size, and numbers for all that is protected in one round. */
static bool write_a_message(size_t size)
{
    static const uint8_t path[] = "sl1"; /* as short as those of a node */
    uint64_t number;
    nona_coap_writer writer;
    nona_coap_message written;
    nona_coap_begin(&writer, BUFFER(in_the_clear), NONA_COAP_PUT);
    nona_coap_put_option(&writer, NONA_COAP_URI_PATH, (nona_bytes){path, sizeof path - 1});
    uint8_t *payload = nona_coap_put_payload_space(&writer, size);
    if (payload == NULL) {
        return false;
    }
    memset(payload, 0x5a, size);
    if (nona_coap_finish(&writer, &written) != NONA_COAP_OK ||
        nona_oscore_reserve(&asks, 1, &number) != NONA_OSCORE_OK) {
        return false;
    }
    nona_oscore_stored(&asks, number);
    if (nona_oscore_reserve(&says, 1, &number) != NONA_OSCORE_OK) {
        return false;
    }
    nona_oscore_stored(&says, number);
    clear_size = written.encoded.size;
    return true;
}

static bool protect_a_request(size_t size)
{
    (void)size;
    static const nona_coap_options none = {{NULL, 0}, 0};
    return nona_oscore_protect_request(&asks, (nona_bytes){in_the_clear, clear_size}, none,
                                       BUFFER(protected_bytes), &protected_message,
                                       &exchange) == NONA_OSCORE_OK;
}

static bool check_a_request(size_t size)
{
    (void)size;
    return nona_oscore_verify_request(&says, protected_message, BUFFER(opened_bytes),
                                      &opened_message, &origin) == NONA_OSCORE_OK;
}

static bool is_what_was_sent(size_t size)
{
    in_the_clear[0] = NONA_COAP_CONTENT; /* the same once more as an answer */
    return opened_message.payload.size == size && opened_message.payload.data[size - 1] == 0x5a;
}

static bool protect_an_answer(size_t size)
{
    (void)size;
    return nona_oscore_protect_response(&says, &origin, (nona_bytes){in_the_clear, clear_size},
                                        BUFFER(protected_bytes),
                                        &protected_message) == NONA_OSCORE_OK;
}

static bool check_an_answer(size_t size)
{
    (void)size;
    return nona_oscore_verify_response(&asks, &exchange, protected_message, BUFFER(opened_bytes),
                                       &opened_message) == NONA_OSCORE_OK;
}

static const struct step MESSAGES[] = {
    {ASIDE, write_a_message, 8},
    {"protect a request with 8 bytes", protect_a_request, 8},
    {"check it", check_a_request, 8},
    {ASIDE, is_what_was_sent, 8},
    {"protect an answer with 8 bytes", protect_an_answer, 8},
    {"check it", check_an_answer, 8},
    {ASIDE, is_what_was_sent, 8},
    {ASIDE, write_a_message, 1024},
    {"protect a request with 1,024 bytes", protect_a_request, 1024},
    {"check it", check_a_request, 1024},
    {ASIDE, is_what_was_sent, 1024},
};

/* The simulated node of nona/descriptor.h: a temperature, a switch, and an action. */

static const nona_data DEGREES[] = {{.type = NONA_DATA_INTEGER,
                                     .unit = NONA_UNIT_CELSIUS,
                                     .decimals = 1,
                                     .lowest = -400,
                                     .highest = 1250}};
static const nona_data ON[] = {{.type = NONA_DATA_TRUTH}};
static const nona_capability CAPABILITIES[] = {
    {.number = 1, .kind = NONA_PROPERTY, .what = NONA_TEMPERATURE,
     .access = NONA_CAN_READ | NONA_CAN_FOLLOW, .values = DEGREES, .value_count = 1,
     .pause = 1000, .holds = 60, .step = 2},
    {.number = 2, .kind = NONA_PROPERTY, .what = NONA_SWITCH,
     .access = NONA_CAN_READ | NONA_CAN_WRITE | NONA_CAN_FOLLOW, .tier = 1, .values = ON,
     .value_count = 1, .pause = 100, .holds = 60},
    {.number = 3, .kind = NONA_ACTION, .what = NONA_TOGGLE, .tier = 1, .results = ON,
     .result_count = 1, .about = 2},
};
static nona_descriptor simulated = {
    .board = NONA_BOARD_SIMULATED,
    .links = NONA_LINK_UDP,
    .capabilities = CAPABILITIES,
    .count = COUNT(CAPABILITIES),
};

static nona_node offers;
static nona_reported reported[COUNT(CAPABILITIES)];
static uint8_t descriptor_space[256], answer_space[NONA_NODE_ANSWER_SIZE];
static int64_t tenths = 215;
static struct published question, question_to_follow, expected_answer;

static void read_the_board(void *context, uint8_t number, nona_value values[NONA_MOST_VALUES])
{
    (void)context;
    values[0] = (nona_value){.is_there = true, .number = number == 1 ? tenths : 0};
}

static nona_board_outcome refuse_to_write(void *context, uint8_t number,
                                          const nona_value values[NONA_MOST_VALUES])
{
    (void)context;
    (void)number;
    (void)values;
    return NONA_BOARD_UNAVAILABLE;
}

static nona_board_outcome refuse_to_act(void *context, uint8_t number,
                                        const nona_value arguments[NONA_MOST_VALUES],
                                        nona_value results[NONA_MOST_VALUES])
{
    (void)results;
    return refuse_to_write(context, number, arguments);
}

static const nona_board BOARD = {
    .read = read_the_board, .write = refuse_to_write, .invoke = refuse_to_act};

/* Does what is due, until something has to be sent. The storage works at once here. */
static bool send_from(struct conversation *with)
{
    nona_peer_due due;
    do {
        nona_peer_poll(&with->peer, (nona_moment){now, 0}, &due);
        if (due.kind == NONA_PEER_STORE) {
            nona_peer_stored(&with->peer, due.key, due.number);
        } else if (due.kind == NONA_PEER_SEND) {
            return put_on_its_way(due.datagram);
        }
    } while (due.kind != NONA_PEER_WAIT && due.kind != NONA_PEER_IDLE);
    return false;
}

static bool arrives_at(struct conversation *with, const nona_address *from,
                       nona_peer_received *received)
{
    return nona_peer_receive(&with->peer, (nona_moment){now, 0}, from, what_arrives(),
                             BUFFER(received_bytes), received) == NONA_PEER_OK;
}

static bool head_asks(nona_bytes request)
{
    return nona_peer_ask(&with_node.peer, request) == NONA_PEER_OK && send_from(&with_node);
}

static bool head_asks_for_the_temperature(size_t size)
{
    (void)size;
    now += 5000;
    return head_asks(all_of(&question));
}

/* From the datagram with the question to the one with the answer. */
static bool node_answers(size_t size)
{
    (void)size;
    nona_peer_received received;
    nona_node_answer answer;
    if (!arrives_at(&with_head, &AT_HEAD, &received) || received.kind != NONA_PEER_REQUEST) {
        return false;
    }
    nona_node_serve(&offers, now, received.message, true, BUFFER(answer_space), &answer);
    return nona_peer_answer(&with_head.peer, received.number, answer.follows, answer.message) ==
               NONA_PEER_OK &&
           send_from(&with_head);
}

static bool head_hears_it(size_t size)
{
    (void)size;
    nona_peer_received received;
    return arrives_at(&with_node, &AT_NODE, &received) && received.kind == NONA_PEER_ANSWER &&
           is(received.message.encoded, &expected_answer);
}

static bool it_gets_warmer(size_t size)
{
    (void)size;
    static int64_t last;
    last = last == 235 ? 255 : 235; /* another one every time, or there is nothing to report */
    tenths = last;
    now += 5000;
    return true;
}

/* From a new value to the datagram with the report. */
static bool node_reports(size_t size)
{
    (void)size;
    nona_node_due due;
    nona_node_poll(&offers, now, BUFFER(answer_space), &due);
    return due.kind == NONA_NODE_REPORT &&
           nona_peer_tell(&with_head.peer, due.number, due.message) == NONA_PEER_OK &&
           send_from(&with_head);
}

static bool head_takes_note(size_t size)
{
    (void)size;
    nona_peer_received received;
    tenths = 215;
    return arrives_at(&with_node, &AT_NODE, &received) && received.kind == NONA_PEER_NEWS &&
           send_from(&with_node);
}

/* The acknowledgement for the report. It is not protected. */
static bool node_hears_that(size_t size)
{
    (void)size;
    nona_peer_received received;
    nona_node_due due;
    const bool has_arrived = arrives_at(&with_head, &AT_HEAD, &received);
    nona_node_poll(&offers, now, BUFFER(answer_space), &due);
    return has_arrived && due.kind != NONA_NODE_REPORT;
}

static const struct step EVERYDAY[] = {
    {THE_OTHER_SIDE, head_asks_for_the_temperature, 0},
    {"answer a question", node_answers, 0},
    {THE_OTHER_SIDE, head_hears_it, 0},
    {ASIDE, it_gets_warmer, 0},
    {"report a value", node_reports, 0},
    {THE_OTHER_SIDE, head_takes_note, 0},
    {"hear that it has arrived", node_hears_that, 0},
};

/* Both have a session, and the Head follows the temperature. */
static bool begin_the_everyday(void)
{
    nona_peer_received received;
    return nona_node_start(&offers, &simulated, &BOARD, BUFFER(descriptor_space), reported, 1) ==
               NONA_DESCRIPTOR_OK &&
           two_that_share_a_key(0) && node_begins(0) && head_answers(0) && node_goes_on(0) &&
           head_answers(0) && node_has_a_session(0) &&
           begin_a_conversation(&with_node, &session_of_head, &AT_NODE) &&
           !send_from(&with_head) && !send_from(&with_node) && /* they only store a number */
           head_asks(all_of(&question_to_follow)) && node_answers(0) &&
           arrives_at(&with_node, &AT_NODE, &received) && received.kind == NONA_PEER_FOLLOW;
}

/* What stays in memory between two messages. */
static void print_sizes(void)
{
    printf("\n== What a node keeps for one Head, in bytes ==\n");
    printf("%-40s%8zu\n", "the conversation, nona_peer", sizeof(nona_peer));
    printf("%-40s%8zu\n", "  of which the security context", sizeof(nona_oscore_context));
    printf("%-40s%8zu\n", "its four buffers, at their largest",
           sizeof with_head.content + sizeof with_head.messages);
    printf("%-40s%8zu\n", "each thing followed, in both directions",
           sizeof(nona_peer_follow) + sizeof(nona_peer_follower));
    printf("%-40s%8zu\n", "the handshake, nona_node_handshake", sizeof(nona_node_handshake));
    printf("%-40s%8zu\n", "what it offers, nona_node", sizeof(nona_node));
    printf("%-40s%8zu\n", "  for each capability", sizeof(nona_reported));
    printf("%-40s%8zu\n", "a buffer for what arrives", sizeof received_bytes);
    printf("%-40s%8zu\n", "a buffer for an answer", sizeof answer_space);
}

static void read_what_is_published(void)
{
    own_id_node = published(OWN_ID_NODE);
    own_id_head = published(OWN_ID_HEAD);
    random_node = published(RANDOM_NODE);
    random_head = published(RANDOM_HEAD);
    key_name = published(KEY_NAME);
    shared_key = published(SHARED_KEY);
    credential_node = published(CREDENTIAL_NODE);
    credential_head = published(CREDENTIAL_HEAD);
    message_1 = published(MESSAGE_1);
    message_2 = published(MESSAGE_2);
    message_3 = published(MESSAGE_3);
    message_4 = published(MESSAGE_4);
    master_secret = published(MASTER_SECRET);
    master_salt = published(MASTER_SALT);
    next_key = published(NEXT_KEY);
    next_key_name = published(NEXT_KEY_NAME);
    question = published(QUESTION);
    question_to_follow = published(QUESTION_TO_FOLLOW);
    expected_answer = published(ANSWER);
    memcpy(simulated.firmware, published(FIRMWARE).data, sizeof simulated.firmware);
    credentials = (nona_edhoc_credentials){all_of(&credential_node), all_of(&credential_head)};
    key = (nona_edhoc_key){all_of(&key_name), all_of(&shared_key)};
    memcpy(first_key.name, key_name.data, key_name.size);
    memcpy(first_key.secret, shared_key.data, shared_key.size);
    first_key.name_size = (uint8_t)key_name.size;
    first_key.size = (uint8_t)shared_key.size;
}

void measure_first(void)
{
    read_what_is_published();
    /* ESP-IDF has started it already, before app_main. */
    mbedtls_psa_crypto_free();
    measure_once("The first handshake after a start, nona/handshake.h", FIRST, COUNT(FIRST));
}

void measure_session(void)
{
    read_what_is_published();
    measure("The four messages of nona-0, nona/edhoc.h", EDHOC, COUNT(EDHOC), 25);
    measure("The handshake as a node does it, nona/handshake.h", HANDSHAKE, COUNT(HANDSHAKE), 25);
    measure("A session from the storage, nona/oscore.h", CONTEXT, COUNT(CONTEXT), 200);
    if (start_two_contexts()) {
        measure("Messages, nona/oscore.h", MESSAGES, COUNT(MESSAGES), 200);
    } else {
        printf("FAILED: no security context\n");
    }
    nona_oscore_stop(&asks);
    nona_oscore_stop(&says);
    if (begin_the_everyday()) {
        measure("What a node does every day, nona/peer.h and nona/node.h", EVERYDAY,
                COUNT(EVERYDAY), 200);
    } else {
        printf("FAILED: no session\n");
    }
    nona_peer_stop(&with_node.peer);
    nona_peer_stop(&with_head.peer);
    nona_node_handshake_stop(&begins);
    nona_head_handshakes_stop(&answers);
    print_sizes();
}
