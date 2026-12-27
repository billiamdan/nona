/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The sections named here without a document are those of spec/02-session.md.
 */

#include "nona/peer.h"

#include <string.h>

#include "sending.h"

/* Times are in milliseconds (sections 2.5 to 2.7). */
enum {
    TIME_TO_ANSWER = 1000,      /* before the acknowledgement goes out alone */
    BETWEEN_CHALLENGES = 10000, /* there are ten seconds */
    TIME_FOR_COPIES = 60000,    /* after which a copy of a request gets no reply */
    ONE_SECOND = 1000,
    USUAL_AGE = 60000, /* for which a state holds if it does not say so */
    GRACE = 5000,      /* after that, and up to so much more: */
    GRACE_SPREAD = 10000
};

enum {
    MOST_ADDRESSES = 4,    /* that a message goes to */
    MOST_REPLIES = 4,      /* to copies of one request in one second */
    FEW_NUMBERS = 20,      /* with fewer than these it is time to store a new one ... */
    BLOCK_OF_NUMBERS = 100 /* for so many messages */
};

/* peer->asking.state */
enum {
    NOT_ASKING = 0,
    SENDING, /* until it is acknowledged */
    HEARD,   /* the answer has to come before sending.due */
    LOST     /* the key has been replaced, and the caller does not know it yet */
};

/* peer->asked.state */
enum {
    NOT_ASKED = 0,
    OPEN,         /* the application works on it, and the acknowledgement is due */
    ACKNOWLEDGED, /* the application works on it, and its answer has to go by itself */
    UNPROVEN,     /* it gets its challenge */
    SEPARATE,     /* the answer goes by itself until it is acknowledged */
    DONE          /* there is an answer */
};

static bool same_token(const nona_token *a, nona_bytes b)
{
    return a->size == b.size && (b.size == 0 || memcmp(a->bytes, b.data, b.size) == 0);
}

static nona_bytes token_bytes(const nona_token *token)
{
    return (nona_bytes){token->bytes, token->size};
}

static bool same_outside(const nona_peer_outside *a, const nona_peer_outside *b)
{
    return a->type == b->type && a->id == b->id && same_token(&a->token, token_bytes(&b->token)) &&
           same_address(&a->address, &b->address);
}

static nona_token copy_token(nona_bytes token)
{
    nona_token copy = {.size = (uint8_t)token.size};
    if (token.size > 0) {
        memcpy(copy.bytes, token.data, token.size);
    }
    return copy;
}

/*
 * The token that a node gives to its request: its Recipient ID, and the number of the request
 * as it stands in the OSCORE option (section 2.2). It is empty if there is no room for both.
 */
static nona_token token_of(const nona_oscore_id *id, uint64_t number)
{
    nona_token token = {.size = 0};
    size_t size = 1;
    while (size < sizeof number && number >> (8 * size) != 0) {
        size++;
    }
    if (size > sizeof token.bytes - id->size) {
        return token;
    }
    memcpy(token.bytes, id->bytes, id->size);
    token.size = (uint8_t)(id->size + size);
    for (size_t i = token.size; i > id->size; i--) {
        token.bytes[i - 1] = (uint8_t)(number & 0xff);
        number >>= 8;
    }
    return token;
}

/*
 * The token for an answer to the request with this number, which has arrived with the other
 * one. A node of Nona has no choice, so that one does not matter.
 */
static nona_token token_for(const nona_peer *peer, uint64_t number, const nona_token *arrived)
{
    const nona_token known = token_of(&peer->context.sender_id, number);
    return peer->knows_tokens && known.size > 0 ? known : *arrived;
}

/* Where to send something that is not a reply. Its size is 0 if nobody knows. */
static const nona_address *home_of(const nona_peer *peer)
{
    return peer->seen.size > 0 ? &peer->seen : &peer->given;
}

/*
 * One of the addresses at which the other node may be (section 2.2), or NULL if there is none
 * in this place or if it stands before that already. In place 0 is the one that a message goes
 * to at first.
 */
static const nona_address *address_at(const nona_peer *peer, const nona_address *first,
                                      size_t place)
{
    const nona_address *all[MOST_ADDRESSES] = {first, &peer->seen, &peer->given, &peer->other};
    for (size_t i = 0; i < place; i++) {
        if (same_address(all[i], all[place])) {
            return NULL;
        }
    }
    return all[place]->size > 0 ? all[place] : NULL;
}

void nona_peer_came_from(nona_peer *peer, const nona_address *address)
{
    if (peer->seen.size > 0 && !same_address(&peer->seen, address)) {
        peer->other = peer->seen;
    }
    peer->seen = *address;
}

/* An option that may be missing, and of which only the first counts. */
static bool find(nona_coap_message message, uint16_t number, nona_bytes *value)
{
    *value = (nona_bytes){NULL, 0};
    return nona_coap_find(message.options, number, value) > 0;
}

/* Messages on their way (section 2.4) */

/* Room for a protected message, behind the place for the header. */
static nona_buffer behind_header(nona_buffer memory)
{
    if (memory.size <= NONA_COAP_HEADROOM) {
        return (nona_buffer){NULL, 0};
    }
    return (nona_buffer){memory.data + NONA_COAP_HEADROOM, memory.size - NONA_COAP_HEADROOM};
}

/* Finishes a confirmable message that has just been protected in this memory. */
static nona_bytes new_datagram(nona_buffer memory, const nona_coap_message *protected, uint16_t id,
                               const nona_token *token)
{
    return nona_coap_put_header(memory.data + NONA_COAP_HEADROOM, protected->encoded.size,
                                NONA_COAP_CON, id, token_bytes(token));
}

/*
 * The same for a message that goes to this address. When it is repeated, it goes to all others
 * as well, one after the other. If it goes out, *due says where to. Without an address it can
 * only wait.
 */
static step send_message(const nona_peer *peer, nona_peer_sending *sending, nona_moment moment,
                         const nona_address *first, nona_peer_due *due)
{
    while (sending->place > 0) {
        const nona_address *next = address_at(peer, first, sending->place);
        sending->place = (uint8_t)((sending->place + 1) % MOST_ADDRESSES);
        if (next != NULL) {
            due->kind = NONA_PEER_SEND;
            due->address = *next;
            return GOES_OUT;
        }
    }
    const step now = take_step(sending, moment);
    if (now != GOES_OUT) {
        return now;
    }
    if (first->size == 0) {
        return IS_GIVEN_UP;
    }
    due->kind = NONA_PEER_SEND;
    due->address = *first;
    return GOES_OUT;
}

static void send_empty(nona_peer *peer, nona_coap_type type, uint16_t id, const nona_address *to)
{
    nona_coap_write_empty(peer->empty, type, id);
    peer->empty_to = *to;
    peer->has_empty = true;
}

static uint16_t count_id(nona_peer *peer)
{
    const uint16_t id = peer->next_id;
    peer->next_id = id < UINT16_MAX ? (uint16_t)(id + 1) : 0;
    return id;
}

/* Too little memory means that the message is too long. */
static nona_peer_status status_of(nona_oscore_status status)
{
    if (status == NONA_OSCORE_NO_SPACE) {
        status = NONA_OSCORE_TOO_LONG;
    }
    return status == NONA_OSCORE_OK ? NONA_PEER_OK
                                    : (nona_peer_status)(NONA_PEER_OSCORE + (int)status);
}

/*
 * Whether there is a number for another message. While a request of the other node waits,
 * one more has to be left for its answer or its challenge (section 1.7).
 */
static nona_oscore_status has_number(const nona_peer *peer)
{
    const uint8_t state = peer->asked.state;
    const bool is_waiting = state == OPEN || state == ACKNOWLEDGED || state == UNPROVEN;
    return nona_oscore_has_numbers(&peer->context, is_waiting ? 2 : 1);
}

/* Reads what an application wants to send. */
static nona_peer_status read_content(nona_bytes content, nona_coap_message *message)
{
    const nona_coap_status status = nona_coap_read(content, message);
    if (status != NONA_COAP_OK) {
        return (nona_peer_status)(NONA_PEER_COAP + (int)status);
    }
    return content.size > NONA_PEER_MAX_CONTENT_SIZE ? status_of(NONA_OSCORE_TOO_LONG)
                                                     : NONA_PEER_OK;
}

/* The two sides of a follow (section 2.7) */

static bool is_free(const nona_peer_follower *follower)
{
    return follower->told == 0;
}

/* The other node does not follow this any more. News that is on its way goes no further. */
static void end_follower(nona_peer *peer, nona_peer_follower *follower)
{
    if (peer->news.is_there && peer->news.follow == follower->origin.number) {
        peer->news.is_there = false;
    }
    *follower = (nona_peer_follower){0};
}

static void end_all_followers(nona_peer *peer)
{
    for (size_t i = 0; i < peer->memory.places; i++) {
        peer->memory.followers[i] = (nona_peer_follower){0};
    }
}

/* Finds what the other node follows since the request with this number, or NULL. */
static nona_peer_follower *follower_since(const nona_peer *peer, uint64_t number)
{
    for (size_t i = 0; i < peer->memory.places; i++) {
        nona_peer_follower *follower = &peer->memory.followers[i];
        if (!is_free(follower) && follower->origin.number == number) {
            return follower;
        }
    }
    return NULL;
}

static void end_follower_since(nona_peer *peer, uint64_t number)
{
    nona_peer_follower *follower = follower_since(peer, number);
    if (follower != NULL) {
        end_follower(peer, follower);
    }
}

/*
 * Whether a request with this token can be about this follow. That is how other
 * implementations renew or end one. A node of Nona gives no two requests the same token.
 */
static bool is_named_by(const nona_peer_follower *follower, const nona_token *token)
{
    return !is_free(follower) && same_token(&follower->token, token_bytes(token));
}

/* Whether this follow is over with the answer to the last request. */
static bool is_replaced(const nona_peer *peer, const nona_peer_follower *follower, bool begins,
                        uint32_t topic)
{
    return (begins && !is_free(follower) && follower->topic == topic) ||
           (peer->asked.origin.follows && is_named_by(follower, &peer->asked.first.token));
}

/* Whether there is a place for another follow, or will be when it begins. */
static bool has_room(const nona_peer *peer, uint32_t topic)
{
    for (size_t i = 0; i < peer->memory.places; i++) {
        const nona_peer_follower *follower = &peer->memory.followers[i];
        if (is_free(follower) || is_replaced(peer, follower, true, topic)) {
            return true;
        }
    }
    return false;
}

/* Begins a follow with the last request. There has to be a free place. */
static void add_follower(nona_peer *peer, uint32_t topic)
{
    for (size_t i = 0; i < peer->memory.places; i++) {
        nona_peer_follower *follower = &peer->memory.followers[i];
        if (is_free(follower)) {
            *follower = (nona_peer_follower){
                .told = ++peer->told,
                .origin = peer->asked.origin,
                .token = peer->asked.first.token,
                .topic = topic,
            };
            return;
        }
    }
}

/* Finds the place where this node follows something with this token, or a free one. */
static nona_peer_follow *find_follow(const nona_peer *peer, const nona_bytes *token)
{
    for (size_t i = 0; i < peer->memory.places; i++) {
        nona_peer_follow *follow = &peer->memory.follows[i];
        const bool is_used = follow->follow != 0;
        if (token == NULL ? !is_used
                          : is_used && !follow->is_over && same_token(&follow->token, *token)) {
            return follow;
        }
    }
    return NULL;
}

/*
 * What this node follows is over: all of it, or what has heard nothing newer than this
 * message. The caller hears of it when it asks what is due.
 */
static void end_follows(nona_peer *peer, const nona_coap_message *message)
{
    for (size_t i = 0; i < peer->memory.places; i++) {
        nona_peer_follow *follow = &peer->memory.follows[i];
        if (follow->follow != 0 &&
            (message == NULL || nona_oscore_is_older(&follow->exchange, *message))) {
            follow->is_over = true;
        }
    }
}

/* When a follow is over if no more news comes after this. */
static uint64_t silence_after(nona_moment moment, nona_coap_message news)
{
    uint64_t age = USUAL_AGE;
    nona_bytes seconds;
    if (find(news, NONA_COAP_MAX_AGE, &seconds) && seconds.size <= 4) {
        age = 0;
        for (size_t i = 0; i < seconds.size; i++) {
            age = age << 8 | seconds.data[i];
        }
        age *= 1000;
    }
    return later(moment.now, age + GRACE + moment.random % (GRACE_SPREAD + 1));
}

/* Whether a follow begins or goes on with an answer (section 2.7). */
static bool goes_on(nona_coap_message answer)
{
    nona_bytes ignored;
    return find(answer, NONA_COAP_OBSERVE, &ignored) && answer.code >> 5 == 2;
}

/*
 * Whether a follow can begin with this request, or with this answer to such a request: the Observe
 * option is empty and there once. Any other one begins none, so it needs no room (section 2.7).
 */
static bool can_begin_follow(nona_coap_message message)
{
    nona_bytes observe = {NULL, 0};
    return nona_coap_find(message.options, NONA_COAP_OBSERVE, &observe) == 1 && observe.size == 0;
}

/* The beginning and the end */

/* Makes a conversation in which nothing has happened yet, without a key. */
static void clear(nona_peer *peer, nona_peer_memory memory)
{
    *peer = (nona_peer){.memory = memory};
    for (size_t i = 0; i < memory.places; i++) {
        memory.follows[i] = (nona_peer_follow){0};
        memory.followers[i] = (nona_peer_follower){0};
    }
}

nona_peer_status nona_peer_start(nona_peer *peer, const nona_peer_memory *memory,
                                 const nona_oscore_parameters *parameters, uint64_t stored,
                                 const nona_address *address, uint16_t first_id,
                                 nona_peer_tokens tokens)
{
    clear(peer, *memory);
    peer->keys = 1;
    peer->next_id = first_id;
    peer->knows_tokens = tokens == NONA_PEER_KNOWN_TOKENS;
    nona_peer_set_address(peer, address);
    return status_of(nona_oscore_start(&peer->context, parameters, stored));
}

void nona_peer_set_address(nona_peer *peer, const nona_address *address)
{
    peer->given = address != NULL ? *address : (nona_address){.size = 0};
}

void nona_peer_stop(nona_peer *peer)
{
    nona_oscore_stop(&peer->context);
    clear(peer, peer->memory);
}

nona_peer_status nona_peer_replace_key(nona_peer *peer, const nona_oscore_parameters *parameters,
                                       uint64_t stored)
{
    nona_oscore_stop(&peer->context);
    peer->keys++;
    peer->accepted = 0;
    peer->given_up = 0;
    peer->stored = 0;
    peer->storing = 0;
    peer->is_challenged = false;
    peer->has_challenged = false;
    /* What was open is over. The caller hears of its own request and of its follows. */
    if (peer->asking.state != NOT_ASKING) {
        peer->asking.state = LOST;
    }
    end_follows(peer, NULL);
    peer->asked.state = NOT_ASKED;
    peer->asked.size = 0;
    peer->asked.is_due = false;
    peer->news.is_there = false;
    peer->has_empty = false;
    end_all_followers(peer);
    return status_of(nona_oscore_start(&peer->context, parameters, stored));
}

void nona_peer_stored(nona_peer *peer, uint64_t key, uint64_t number)
{
    if (key != peer->keys) {
        return;
    }
    nona_oscore_stored(&peer->context, number);
    if (number > peer->stored) {
        peer->stored = number;
    }
    if (number >= peer->storing) {
        peer->storing = 0;
    }
}

bool nona_peer_get_health(const nona_peer *peer, nona_peer_health *health)
{
    const uint8_t asked = peer->asked.state;
    const bool is_promised = peer->asking.state == HEARD;
    const bool is_asking = is_promised || peer->asking.state == SENDING;
    *health = (nona_peer_health){
        .recipient_id = peer->context.recipient_id,
        .accepted = peer->accepted,
        .given_up = peer->given_up,
        .is_half_worn = nona_oscore_is_half_worn(&peer->context),
        .is_worn_out = nona_oscore_is_worn_out(&peer->context),
        .is_open = is_asking || peer->news.is_there || (asked != NOT_ASKED && asked != DONE),
        .is_asking = is_asking,
        .is_promised = is_promised,
        .seen = peer->seen,
        .other = peer->other,
    };
    return peer->context.aead != 0;
}

/* Asking (section 2.5) */

/* Whether carrying out such a request twice is the same as once. */
static bool does_no_harm_twice(uint8_t method)
{
    switch (method) {
    case NONA_COAP_GET:
    case NONA_COAP_PUT:
    case NONA_COAP_DELETE:
    case NONA_COAP_FETCH:
    case NONA_COAP_IPATCH: return true;
    default: return false;
    }
}

/* Copies a request with this Echo value and no other. The result is empty if it does not fit. */
static nona_bytes copy_with_echo(nona_coap_message request, nona_bytes echo, nona_buffer out)
{
    nona_coap_writer writer;
    nona_coap_begin(&writer, out, request.code);
    nona_coap_option option;
    bool is_there = false;
    while (nona_coap_next(&request.options, &option)) {
        if (option.number > NONA_COAP_ECHO && !is_there) {
            nona_coap_put_option(&writer, NONA_COAP_ECHO, echo);
            is_there = true;
        }
        if (option.number != NONA_COAP_ECHO) {
            nona_coap_put_option(&writer, option.number, option.value);
        }
    }
    if (!is_there) {
        nona_coap_put_option(&writer, NONA_COAP_ECHO, echo);
    }
    nona_coap_put_payload(&writer, request.payload);
    nona_coap_message copy;
    nona_coap_finish(&writer, &copy);
    return copy.encoded;
}

/*
 * Sends a request. The first version of it lies in memory that stays as long as it is open.
 * The second one is not needed again.
 */
static nona_peer_status send_request(nona_peer *peer, nona_bytes content, bool is_second)
{
    static const nona_coap_options none = {{NULL, 0}, 0};
    nona_coap_message protected;
    nona_oscore_exchange exchange;
    const nona_buffer out = behind_header(peer->memory.request);
    const nona_oscore_status status =
        nona_oscore_protect_request(&peer->context, content, none, out, &protected, &exchange);
    if (status != NONA_OSCORE_OK) {
        return status_of(status);
    }
    const uint16_t id = count_id(peer);
    peer->asking.state = SENDING;
    peer->asking.has_proof = peer->is_challenged;
    peer->asking.token = token_of(&peer->context.recipient_id, exchange.number);
    peer->asking.content = is_second ? (nona_bytes){NULL, 0} : content;
    peer->asking.exchange = exchange;
    peer->asking.datagram =
        new_datagram(peer->memory.request, &protected, id, &peer->asking.token);
    peer->asking.sending = new_sending(id);
    return NONA_PEER_OK;
}

nona_peer_status nona_peer_ask(nona_peer *peer, nona_bytes request)
{
    if (peer->asking.state != NOT_ASKING) {
        return NONA_PEER_BUSY;
    }
    if (home_of(peer)->size == 0) {
        return NONA_PEER_NO_ADDRESS;
    }
    if (peer->context.recipient_id.size > NONA_PEER_MAX_ID_SIZE) {
        return status_of(NONA_OSCORE_BAD_PARAMETER);
    }
    const nona_oscore_status number = has_number(peer);
    if (number != NONA_OSCORE_OK) {
        return status_of(number);
    }
    nona_coap_message message;
    const nona_peer_status status = read_content(request, &message);
    if (status != NONA_PEER_OK) {
        return status;
    }
    if (can_begin_follow(message) && find_follow(peer, NULL) == NULL) {
        return NONA_PEER_NO_ROOM;
    }
    const nona_buffer memory = peer->memory.content;
    if (peer->is_challenged) {
        request = copy_with_echo(message, nona_oscore_echo(&peer->context), memory);
    } else if (request.size <= memory.size) {
        memcpy(memory.data, request.data, request.size);
        request.data = memory.data;
    } else {
        request.size = 0;
    }
    return request.size > 0 ? send_request(peer, request, false) : status_of(NONA_OSCORE_TOO_LONG);
}

void nona_peer_give_up(nona_peer *peer)
{
    peer->asking.state = NOT_ASKING;
}

/* Being asked (section 2.6) */

/*
 * Puts a protected answer on its way to the last request. It stays in its memory as long as
 * a copy of the request can arrive.
 */
static void give(nona_peer *peer, const nona_coap_message *protected, bool is_acknowledged)
{
    const bool is_confirmable = peer->asked.first.type == NONA_COAP_CON;
    peer->asked.code = protected->code;
    peer->asked.size = protected->encoded.size;
    peer->asked.state = is_confirmable && is_acknowledged ? SEPARATE : DONE;
    peer->asked.is_due = peer->asked.state == DONE;
    if (!is_confirmable || is_acknowledged) {
        peer->asked.sending = new_sending(count_id(peer));
    }
}

/* Puts a header in front of the answer. It can be another one every time. */
static nona_bytes wrap_answer(nona_peer *peer, nona_coap_type type, uint16_t id,
                              const nona_token *token)
{
    uint8_t *protected = peer->memory.answer.data + NONA_COAP_HEADROOM;
    protected[0] = peer->asked.code; /* where the last header lies */
    return nona_coap_put_header(protected, peer->asked.size, type, id, token_bytes(token));
}

nona_peer_status nona_peer_answer(nona_peer *peer, uint64_t ticket, uint32_t topic,
                                  nona_bytes answer)
{
    const uint8_t state = peer->asked.state;
    if ((state != OPEN && state != ACKNOWLEDGED) || peer->asked.ticket != ticket) {
        return NONA_PEER_GONE;
    }
    nona_coap_message message;
    const nona_peer_status status = read_content(answer, &message);
    if (status != NONA_PEER_OK) {
        return status;
    }
    nona_bytes ignored;
    if (find(message, NONA_COAP_OBSERVE, &ignored) && !goes_on(message)) {
        return status_of(NONA_OSCORE_BAD_CONTENT);
    }
    const bool begins = peer->asked.origin.follows && can_begin_follow(message);
    if (begins && !has_room(peer, topic)) {
        return NONA_PEER_NO_ROOM;
    }
    nona_coap_message protected;
    const nona_oscore_status protection =
        nona_oscore_protect_response(&peer->context, &peer->asked.origin, answer,
                                     behind_header(peer->memory.answer), &protected);
    if (protection != NONA_OSCORE_OK) {
        return status_of(protection);
    }
    give(peer, &protected, state == ACKNOWLEDGED);
    for (size_t i = 0; i < peer->memory.places; i++) {
        nona_peer_follower *follower = &peer->memory.followers[i];
        if (is_replaced(peer, follower, begins, topic)) {
            end_follower(peer, follower);
        }
    }
    if (begins) {
        add_follower(peer, topic);
    }
    return NONA_PEER_OK;
}

/*
 * Challenges the request that waits for it (section 1.5). There is a number for that. If the
 * library fails, there is another try in ten seconds.
 */
static void challenge(nona_peer *peer, uint64_t now, bool is_acknowledged)
{
    peer->has_challenged = true;
    peer->challenged_at = now;
    nona_coap_message protected;
    if (nona_oscore_challenge(&peer->context, &peer->asked.origin,
                              behind_header(peer->memory.answer), &protected) == NONA_OSCORE_OK) {
        give(peer, &protected, is_acknowledged);
    } else {
        peer->asked.at = later(now, BETWEEN_CHALLENGES);
    }
}

nona_peer_status nona_peer_tell(nona_peer *peer, uint32_t topic, nona_bytes state)
{
    nona_peer_follower *follower = NULL;
    for (size_t i = 0; i < peer->memory.places; i++) {
        nona_peer_follower *place = &peer->memory.followers[i];
        if (!is_free(place) && place->topic == topic) {
            follower = place;
        }
    }
    if (follower == NULL) {
        return NONA_PEER_NOBODY;
    }
    const nona_oscore_status number = has_number(peer);
    if (peer->news.is_there || number == NONA_OSCORE_STORE_FIRST) {
        follower->is_behind = true;
        return NONA_PEER_LATER;
    }
    if (number != NONA_OSCORE_OK) {
        return status_of(number);
    }
    nona_coap_message message;
    const nona_peer_status status = read_content(state, &message);
    if (status != NONA_PEER_OK) {
        return status;
    }
    nona_bytes ignored;
    const bool says_so = find(message, NONA_COAP_OBSERVE, &ignored);
    if (says_so && !goes_on(message)) {
        return status_of(NONA_OSCORE_BAD_CONTENT);
    }
    nona_coap_message protected;
    const nona_oscore_status protection =
        nona_oscore_protect_response(&peer->context, &follower->origin, state,
                                     behind_header(peer->memory.news), &protected);
    if (protection != NONA_OSCORE_OK) {
        return status_of(protection);
    }
    const uint16_t id = count_id(peer);
    peer->news.is_there = true;
    peer->news.follow = follower->origin.number;
    peer->news.datagram = new_datagram(peer->memory.news, &protected, id, &follower->token);
    peer->news.sending = new_sending(id);
    if (says_so) {
        follower->told = ++peer->told;
        follower->is_behind = false;
    } else {
        *follower = (nona_peer_follower){0};
    }
    return NONA_PEER_OK;
}

void nona_peer_forget(nona_peer *peer, uint64_t follow)
{
    for (size_t i = 0; i < peer->memory.places; i++) {
        nona_peer_follow *place = &peer->memory.follows[i];
        if (place->follow == follow) {
            *place = (nona_peer_follow){0};
        }
    }
}

/* What arrives */

/* Whether something from there can be about a message that goes to this address at first. */
static bool is_from(const nona_peer *peer, const nona_address *from, const nona_address *first)
{
    return same_address(from, first) || same_address(from, &peer->seen) ||
           same_address(from, &peer->given) || same_address(from, &peer->other);
}

/* What an acknowledgement or a reset can be about. */
typedef enum { NOTHING, THE_REQUEST, THE_ANSWER, THE_NEWS } subject;

/* Finds the message on its way to there with this ID. */
static subject subject_of(const nona_peer *peer, const nona_address *from,
                          const nona_coap_datagram *datagram)
{
    const uint16_t id = datagram->id;
    const nona_peer_sending *asking = &peer->asking.sending, *answer = &peer->asked.sending,
                            *news = &peer->news.sending;
    if (datagram->type == NONA_COAP_ACK && peer->asking.state == SENDING && asking->id == id &&
        has_gone_out(asking) && is_from(peer, from, home_of(peer))) {
        return THE_REQUEST;
    }
    if (peer->asked.state == SEPARATE && answer->id == id && has_gone_out(answer) &&
        is_from(peer, from, &peer->asked.first.address)) {
        return THE_ANSWER;
    }
    if (peer->news.is_there && news->id == id && has_gone_out(news) &&
        is_from(peer, from, home_of(peer))) {
        return THE_NEWS;
    }
    return NOTHING;
}

/* Whether this can be the answer to the request of this node, as far as its header says. */
static bool is_asked_for(const nona_peer *peer, const nona_coap_datagram *datagram)
{
    return (peer->asking.state == SENDING || peer->asking.state == HEARD) &&
           same_token(&peer->asking.token, datagram->token) &&
           (datagram->type != NONA_COAP_ACK || datagram->id == peer->asking.sending.id);
}

/*
 * Whether this answer or notification is for this conversation, whether it waits for that or not:
 * the ID of this node here stands in front of the token (section 2.2). One that is not protected
 * belongs to no conversation, and without a key there is none.
 */
static bool is_named_in(const nona_peer *peer, const nona_coap_datagram *answer)
{
    nona_bytes protection;
    const nona_oscore_id *id = &peer->context.recipient_id;
    return peer->context.aead != 0 &&
           nona_coap_find(answer->message.options, NONA_COAP_OSCORE, &protection) > 0 &&
           answer->token.size >= id->size && memcmp(answer->token.data, id->bytes, id->size) == 0;
}

bool nona_peer_is_for(const nona_peer *peer, const nona_address *from, nona_bytes datagram)
{
    nona_coap_datagram read;
    if (nona_coap_read_datagram(datagram, &read) != NONA_COAP_OK) {
        return false;
    }
    if (read.message.code == NONA_COAP_EMPTY) {
        return read.type == NONA_COAP_CON ? is_from(peer, from, home_of(peer))
                                          : subject_of(peer, from, &read) != NOTHING;
    }
    if (nona_coap_is_request(read.message.code)) {
        return nona_oscore_is_stated_in(&peer->context, read.message);
    }
    return is_named_in(peer, &read);
}

static nona_peer_status receive_empty(nona_peer *peer, uint64_t now, const nona_address *from,
                                      const nona_coap_datagram *datagram)
{
    if (datagram->type == NONA_COAP_CON) {
        send_empty(peer, NONA_COAP_RST, datagram->id, from);
        return NONA_PEER_OK;
    }
    uint64_t request = 0;
    switch (subject_of(peer, from, datagram)) {
    case THE_REQUEST:
        peer->asking.state = HEARD;
        peer->asking.sending.due = later(now, PATIENCE);
        return NONA_PEER_OK;
    case THE_ANSWER:
        peer->asked.state = DONE;
        request = peer->asked.origin.number;
        break;
    case THE_NEWS:
        peer->news.is_there = false;
        request = peer->news.follow;
        break;
    default: return NONA_PEER_UNEXPECTED;
    }
    if (datagram->type == NONA_COAP_RST) {
        end_follower_since(peer, request);
    }
    return NONA_PEER_OK;
}

/* A protected message ends with its tag. */
static const uint8_t *tag_of(nona_bytes sealed)
{
    return sealed.data + (sealed.size - NONA_PEER_TAG_SIZE);
}

/* A copy of a message has the same tag, and no other message does. */
static bool has_tag(nona_bytes sealed, const uint8_t *tag)
{
    return sealed.size >= NONA_PEER_TAG_SIZE &&
           memcmp(tag_of(sealed), tag, NONA_PEER_TAG_SIZE) == 0;
}

/* Whether another copy of the last request may get a reply now. If so, it counts. */
static bool count_reply(nona_peer *peer, uint64_t now)
{
    if (now >= later(peer->asked.arrived_at, TIME_FOR_COPIES)) {
        return false;
    }
    if (peer->asked.replies == 0 || now >= later(peer->asked.second, ONE_SECOND)) {
        peer->asked.second = now;
        peer->asked.replies = 0;
    }
    if (peer->asked.replies == MOST_REPLIES) {
        return false;
    }
    peer->asked.replies++;
    return true;
}

/* If this is a copy of the last request, it may get a reply, now or later (section 2.6). */
static bool reply_to_copy(nona_peer *peer, uint64_t now, const nona_peer_outside *arrived,
                          nona_bytes sealed)
{
    const uint8_t state = peer->asked.state;
    const bool has_answer = peer->asked.size > 0;
    if (state == NOT_ASKED || arrived->type != NONA_COAP_CON ||
        !has_tag(sealed, peer->asked.tag)) {
        return false;
    }
    if (!count_reply(peer, now)) {
        return false;
    }
    nona_peer_outside copy = *arrived;
    copy.token = token_for(peer, peer->asked.origin.number, &arrived->token);
    const bool was_accepted = peer->asked.ticket != 0;
    if (was_accepted && !same_address(&copy.address, &peer->seen)) {
        peer->other = copy.address;
    }
    if (has_answer || !same_outside(&peer->asked.first, &copy)) {
        peer->asked.has_copy = true;
        peer->asked.copy = copy;
    } else {
        /* This keeps its sender from asking again, and the answer will go to there. */
        if (state == OPEN) {
            peer->asked.state = ACKNOWLEDGED;
        }
        send_empty(peer, NONA_COAP_ACK, copy.id, &copy.address);
    }
    return true;
}

/* Whether a request asks to end a follow (section 1.6 says how the option is read). */
static bool asks_to_stop(nona_coap_message request)
{
    nona_bytes observe;
    if (!find(request, NONA_COAP_OBSERVE, &observe) || observe.size > 3) {
        return false;
    }
    uint32_t value = 0;
    for (size_t i = 0; i < observe.size; i++) {
        value = value << 8 | observe.data[i];
    }
    return value == 1;
}

static nona_peer_status receive_request(nona_peer *peer, uint64_t now, const nona_address *from,
                                        const nona_coap_datagram *datagram, nona_buffer out,
                                        nona_peer_received *received)
{
    nona_oscore_origin origin = {0};
    nona_coap_message content;
    const nona_peer_outside outside = {(uint8_t)datagram->type, datagram->id,
                                       copy_token(datagram->token), *from};
    const nona_bytes sealed = datagram->message.payload;
    const nona_oscore_status status =
        nona_oscore_verify_request(&peer->context, datagram->message, out, &content, &origin);
    if (status == NONA_OSCORE_NOT_NEW && reply_to_copy(peer, now, &outside, sealed)) {
        return NONA_PEER_OK;
    }
    if (status != NONA_OSCORE_OK && status != NONA_OSCORE_UNPROVEN) {
        return (nona_peer_status)(NONA_PEER_OSCORE + (int)status);
    }

    const bool is_confirmable = datagram->type == NONA_COAP_CON;
    peer->asked.first = outside;
    peer->asked.first.token = token_for(peer, origin.number, &outside.token);
    memcpy(peer->asked.tag, tag_of(sealed), NONA_PEER_TAG_SIZE);
    peer->asked.arrived_at = now;
    peer->asked.replies = 0;
    peer->asked.origin = origin;
    peer->asked.size = 0;
    peer->asked.is_due = false;
    peer->asked.has_copy = false;
    if (status == NONA_OSCORE_OK) {
        peer->accepted++;
        nona_peer_came_from(peer, from);
        peer->asked.state = is_confirmable ? OPEN : ACKNOWLEDGED;
        peer->asked.ticket = ++peer->tickets;
        peer->asked.at = later(now, TIME_TO_ANSWER);
        for (size_t i = 0; asks_to_stop(content) && i < peer->memory.places; i++) {
            nona_peer_follower *follower = &peer->memory.followers[i];
            if (is_named_by(follower, &peer->asked.first.token)) {
                end_follower(peer, follower);
            }
        }
        *received = (nona_peer_received){NONA_PEER_REQUEST, peer->asked.ticket, content};
        return NONA_PEER_OK;
    }
    peer->asked.state = UNPROVEN;
    peer->asked.ticket = 0;
    peer->asked.at = peer->has_challenged ? later(peer->challenged_at, BETWEEN_CHALLENGES) : 0;
    if (now >= peer->asked.at) {
        challenge(peer, now, false);
    }
    if (peer->asked.state == UNPROVEN && is_confirmable) {
        send_empty(peer, NONA_COAP_ACK, datagram->id, from);
    }
    return NONA_PEER_OK;
}

static bool is_challenge(nona_coap_message answer)
{
    nona_bytes echo;
    return answer.code == NONA_COAP_UNAUTHORIZED && find(answer, NONA_COAP_ECHO, &echo) &&
           echo.size > 0 && echo.size < NONA_OSCORE_MIN_ECHO_SIZE;
}

/* The request of this node ends with a challenge, or goes on in a second version. */
static nona_peer_received_kind go_on_after_challenge(nona_peer *peer, nona_buffer out)
{
    nona_coap_message request;
    peer->asking.state = NOT_ASKING;
    if (nona_coap_read(peer->asking.content, &request) != NONA_COAP_OK ||
        !does_no_harm_twice(request.code)) {
        return NONA_PEER_RESTARTED;
    }
    /* The challenge has been read, so the memory in which it lies is free. */
    const nona_bytes second = copy_with_echo(request, nona_oscore_echo(&peer->context), out);
    return second.size > 0 && has_number(peer) == NONA_OSCORE_OK &&
                   send_request(peer, second, true) == NONA_PEER_OK
               ? NONA_PEER_NOTHING
               : NONA_PEER_RESTARTED;
}

static nona_peer_status receive_answer(nona_peer *peer, nona_moment moment,
                                       const nona_address *from,
                                       const nona_coap_datagram *datagram, nona_buffer out,
                                       nona_peer_received *received)
{
    const bool is_confirmable = datagram->type == NONA_COAP_CON;
    const bool is_answer = is_asked_for(peer, datagram);
    nona_peer_follow *follow = is_answer || datagram->type == NONA_COAP_ACK
                                   ? NULL
                                   : find_follow(peer, &datagram->token);
    if (!is_answer && follow == NULL) {
        if (is_confirmable && is_named_in(peer, datagram)) {
            send_empty(peer, NONA_COAP_RST, datagram->id, from);
        }
        return NONA_PEER_UNEXPECTED;
    }

    nona_oscore_exchange *exchange = is_answer ? &peer->asking.exchange : &follow->exchange;
    nona_coap_message content;
    const nona_oscore_status status =
        nona_oscore_verify_response(&peer->context, exchange, datagram->message, out, &content);
    /* A notification may have been here before, and the acknowledgement was lost. */
    const bool is_repeated = status == NONA_OSCORE_NOT_NEW && !is_answer;
    if (is_confirmable && (status == NONA_OSCORE_OK || is_repeated)) {
        send_empty(peer, NONA_COAP_ACK, datagram->id, from);
    }
    if (status != NONA_OSCORE_OK) {
        return (nona_peer_status)(NONA_PEER_OSCORE + (int)status);
    }
    peer->accepted++;
    nona_peer_came_from(peer, from);
    if (is_challenge(content)) {
        /* The other node has been restarted, and has forgotten who followed it before. */
        peer->is_challenged = true;
        end_follows(peer, &datagram->message);
        if (is_answer) {
            received->kind = go_on_after_challenge(peer, out);
            return NONA_PEER_OK;
        }
    }

    received->message = content;
    const bool has_news = goes_on(content);
    if (is_answer) {
        peer->asking.state = NOT_ASKING;
        if (peer->asking.has_proof) {
            peer->is_challenged = false;
        }
        received->kind = NONA_PEER_ANSWER;
        nona_peer_follow *place = has_news ? find_follow(peer, NULL) : NULL;
        if (place != NULL) {
            *place = (nona_peer_follow){
                .follow = ++peer->follows,
                .exchange = peer->asking.exchange,
                .token = peer->asking.token,
            };
            follow = place;
            received->kind = NONA_PEER_FOLLOW;
        }
    } else {
        received->kind = has_news ? NONA_PEER_NEWS : NONA_PEER_END;
    }
    if (follow != NULL) {
        received->number = follow->follow;
        follow->ends_at = silence_after(moment, content);
        if (!has_news) {
            *follow = (nona_peer_follow){0};
        }
    }
    return NONA_PEER_OK;
}

nona_peer_status nona_peer_receive(nona_peer *peer, nona_moment moment, const nona_address *from,
                                   nona_bytes datagram, nona_buffer out,
                                   nona_peer_received *received)
{
    *received = (nona_peer_received){.kind = NONA_PEER_NOTHING};
    nona_coap_datagram read;
    const nona_coap_status status = nona_coap_read_datagram(datagram, &read);
    if (status != NONA_COAP_OK) {
        return (nona_peer_status)(NONA_PEER_COAP + (int)status);
    }
    if (read.message.code == NONA_COAP_EMPTY) {
        return receive_empty(peer, moment.now, from, &read);
    }
    if (nona_coap_is_request(read.message.code)) {
        return receive_request(peer, moment.now, from, &read, out, received);
    }
    return receive_answer(peer, moment, from, &read, out, received);
}

/* What is due */

/* The earliest of the times for which nona_peer_poll has to wait. */
static void wait_until(nona_peer_due *due, uint64_t time)
{
    if (due->kind == NONA_PEER_IDLE || time < due->number) {
        due->kind = NONA_PEER_WAIT;
        due->number = time;
    }
}

/*
 * Each of the following looks at one part of the conversation. If there is something to do
 * now, *due says what, and the result is true. Otherwise *due says how long that lasts.
 */

static bool look_at_numbers(nona_peer *peer, nona_peer_due *due)
{
    uint64_t number = 0;
    if (peer->storing > 0 || nona_oscore_left(&peer->context) >= FEW_NUMBERS ||
        nona_oscore_reserve(&peer->context, BLOCK_OF_NUMBERS, &number) != NONA_OSCORE_OK ||
        number <= peer->stored) {
        return false;
    }
    peer->storing = number;
    due->kind = NONA_PEER_STORE;
    due->number = number;
    due->key = peer->keys;
    return true;
}

/* The request of the other node. */
static bool look_at_asked(nona_peer *peer, nona_moment moment, nona_peer_due *due)
{
    const nona_peer_outside *first = &peer->asked.first, *copy = &peer->asked.copy;
    if (peer->asked.state == UNPROVEN && moment.now >= peer->asked.at) {
        challenge(peer, moment.now, true);
    }
    if (peer->asked.is_due) {
        const bool is_confirmable = first->type == NONA_COAP_CON;
        peer->asked.is_due = false;
        due->kind = NONA_PEER_SEND;
        due->address = first->address;
        due->datagram = is_confirmable
                            ? wrap_answer(peer, NONA_COAP_ACK, first->id, &first->token)
                            : wrap_answer(peer, NONA_COAP_NON, peer->asked.sending.id,
                                          &first->token);
        return true;
    }
    if (peer->asked.has_copy && peer->asked.size > 0) {
        peer->asked.has_copy = false;
        due->kind = NONA_PEER_SEND;
        due->address = copy->address;
        due->datagram = wrap_answer(peer, NONA_COAP_ACK, copy->id, &copy->token);
        return true;
    }
    switch (peer->asked.state) {
    case OPEN:
        if (moment.now < peer->asked.at) {
            wait_until(due, peer->asked.at);
            return false;
        }
        peer->asked.state = ACKNOWLEDGED;
        nona_coap_write_empty(peer->empty, NONA_COAP_ACK, first->id);
        due->kind = NONA_PEER_SEND;
        due->address = first->address;
        due->datagram = (nona_bytes){peer->empty, sizeof peer->empty};
        return true;
    case UNPROVEN: wait_until(due, peer->asked.at); return false;
    case SEPARATE:
        switch (send_message(peer, &peer->asked.sending, moment, &first->address, due)) {
        case GOES_OUT:
            due->datagram =
                wrap_answer(peer, NONA_COAP_CON, peer->asked.sending.id, &first->token);
            return true;
        case IS_GIVEN_UP:
            peer->given_up += peer->asked.ticket != 0; /* a challenge does not count */
            peer->asked.state = DONE;
            end_follower_since(peer, peer->asked.origin.number);
            return false;
        default: wait_until(due, peer->asked.sending.due); return false;
        }
    default: return false;
    }
}

/* The request of this node. */
static bool look_at_asking(nona_peer *peer, nona_moment moment, nona_peer_due *due)
{
    bool is_over = false;
    switch (peer->asking.state) {
    case SENDING:
        switch (send_message(peer, &peer->asking.sending, moment, home_of(peer), due)) {
        case GOES_OUT: due->datagram = peer->asking.datagram; return true;
        case IS_GIVEN_UP: is_over = true; break;
        default: break;
        }
        break;
    case HEARD: is_over = moment.now >= peer->asking.sending.due; break;
    case LOST: is_over = true; break;
    default: return false;
    }
    if (!is_over) {
        wait_until(due, peer->asking.sending.due);
        return false;
    }
    peer->given_up += peer->asking.state != LOST;
    peer->asking.state = NOT_ASKING;
    due->kind = NONA_PEER_NO_ANSWER;
    return true;
}

/* What the other node follows. */
static bool look_at_followers(nona_peer *peer, nona_moment moment, nona_peer_due *due)
{
    if (peer->news.is_there) {
        switch (send_message(peer, &peer->news.sending, moment, home_of(peer), due)) {
        case GOES_OUT: due->datagram = peer->news.datagram; return true;
        case IS_GIVEN_UP:
            peer->given_up++;
            peer->news.is_there = false;
            end_follower_since(peer, peer->news.follow);
            break;
        default: wait_until(due, peer->news.sending.due); return false;
        }
    }
    if (has_number(peer) != NONA_OSCORE_OK) {
        return false;
    }
    nona_peer_follower *oldest = NULL;
    for (size_t i = 0; i < peer->memory.places; i++) {
        nona_peer_follower *follower = &peer->memory.followers[i];
        if (follower->is_behind && (oldest == NULL || follower->told < oldest->told)) {
            oldest = follower;
        }
    }
    if (oldest == NULL) {
        return false;
    }
    oldest->is_behind = false;
    due->kind = NONA_PEER_BEHIND;
    due->number = oldest->topic;
    return true;
}

/* What this node follows. */
static bool look_at_follows(nona_peer *peer, uint64_t now, nona_peer_due *due)
{
    nona_peer_follow *over = NULL;
    for (size_t i = 0; i < peer->memory.places; i++) {
        nona_peer_follow *follow = &peer->memory.follows[i];
        if (follow->follow == 0) {
            continue;
        }
        if (!follow->is_over && now < follow->ends_at) {
            wait_until(due, follow->ends_at);
        } else if (over == NULL || follow->follow < over->follow) {
            over = follow;
        }
    }
    if (over == NULL) {
        return false;
    }
    due->kind = NONA_PEER_SILENT;
    due->number = over->follow;
    *over = (nona_peer_follow){0};
    return true;
}

void nona_peer_poll(nona_peer *peer, nona_moment moment, nona_peer_due *due)
{
    *due = (nona_peer_due){.kind = NONA_PEER_IDLE};
    if (peer->has_empty) {
        peer->has_empty = false;
        due->kind = NONA_PEER_SEND;
        due->address = peer->empty_to;
        due->datagram = (nona_bytes){peer->empty, sizeof peer->empty};
        return;
    }
    /* The first one that finds something ends the search. */
    (void)(look_at_numbers(peer, due) || look_at_asked(peer, moment, due) ||
           look_at_asking(peer, moment, due) || look_at_followers(peer, moment, due) ||
           look_at_follows(peer, moment.now, due));
}
