/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The proof that a conversation keeps the rules of spec/02-session.md, section 2: whatever
 * arrives, whatever the application does, whatever time it is, and in any order.
 *
 * It works by induction, as in replay.c. holds() says what is true of a peer between two
 * calls. Every function that begins with "step_" is a proof of its own, for CBMC: it starts
 * from anything for which holds() is true, makes one call, and shows that the rules are
 * kept and that holds() is still true. It is true at the start. So it is true after any
 * number of calls.
 *
 * What is proved is src/peer.c as it is. Its neighbours are models, at the end of this
 * file. They do whatever the real ones can do according to coap.c and replay.c in this
 * folder, and more.
 *
 * There are at most PLACES follows in each direction here. That is enough for one that
 * something happens to, and for another one to which nothing may happen.
 */

#include "../src/peer.c"
#include "addresses.h"
#include "claims.h"

enum { PLACES = 2 };

/* The numbers of the specification, once more, so that nobody changes them by accident. */
enum { SECOND = 1000, MOST_TIMES = 5, MOST_PLACES = 4, REPLIES_IN_A_SECOND = 4 };
enum { CHALLENGE = 0x81 };

nona_peer nondet_peer(void);
nona_peer_follow nondet_follow(void);
nona_peer_follower nondet_follower(void);
nona_address nondet_address(void);
nona_moment nondet_moment(void);

static nona_peer peer;
static size_t places;
static nona_peer_follow *follows;
static nona_peer_follower *followers;
static uint64_t unused; /* all numbers that requests of this node have had are lower */
static uint64_t arrived; /* and so are those of the other node that have arrived */
static uint64_t numbers; /* so many messages can be protected now */
static bool has_failed;  /* the library has, and may have used up a number for nothing */

/* Everything as it was when the step began. */
static nona_peer before;
static nona_peer_follow follows_before[PLACES];
static nona_peer_follower followers_before[PLACES];
static nona_moment moment;

/* One byte in each memory. It can be any, so what is true of it is true of all. */
static struct {
    size_t at;
    uint8_t content, request, answer, news;
} byte;

/* What the models have seen since then. */
static struct {
    unsigned requests, answers, news, challenges; /* that were protected */
    unsigned wiped, begun;                        /* contexts ... */
    bool is_wiped_first;                          /* ... in this order ... */
    const nona_oscore_parameters *parameters;     /* ... and with what the last one began */
    unsigned stored;                              /* numbers that the context has heard of */
    uint64_t last_stored;                         /* also when it began */
    bool is_read;                                 /* a datagram, and it is this one: */
    nona_coap_datagram datagram;
    bool is_protected; /* it has the option for that */
    bool is_checked;   /* and here is what came of it */
    nona_oscore_status verdict;
    bool is_copy;          /* it ends with the tag of the last request */
    bool is_older[PLACES]; /* whether a follow has heard nothing newer */
    uint8_t code;          /* of what was inside */
    nona_oscore_status number; /* whether there is one for another message */
    const nona_peer_sending *sent; /* the message that goes out by itself */
} seen;

/* The options that matter, of the only message in which they are looked for. */
struct option {
    bool is_there;
    bool is_single; /* or there are more of them, and these are the place and size of the first */
    size_t at;
    size_t size;
};
static struct option observe, max_age, echo;

/* Whether a follow can begin or go on with a message that has this Observe option. */
static bool can_begin(const struct option *option)
{
    return option->is_there && option->is_single && option->size == 0;
}

/* What is true at any time */

static bool is_somewhere(const nona_address *address)
{
    return address->size > 0 && address->size <= NONA_MAX_ADDRESS_SIZE;
}

static bool is_address(const nona_address *address)
{
    return address->size == 0 || is_somewhere(address);
}

static bool is_token(const nona_token *token)
{
    return token->size <= NONA_COAP_MAX_TOKEN_SIZE;
}

static bool is_equal(const nona_token *a, const nona_token *b)
{
    return same_token(a, token_bytes(b));
}

/*
 * Whether a token is this ID, and then this number in as few bytes as it needs. Written once
 * more, so that a mistake in peer.c shows.
 */
static bool is_id_and_number(const nona_token *token, const nona_oscore_id *id, uint64_t number)
{
    uint64_t read = 0;
    for (size_t i = 0; i < NONA_COAP_MAX_TOKEN_SIZE; i++) {
        if (i < id->size && token->bytes[i] != id->bytes[i]) {
            return false;
        }
        read = i >= id->size && i < token->size ? read << 8 | token->bytes[i] : read;
    }
    return read == number && token->size > id->size &&
           (token->size == id->size + 1 || token->bytes[id->size] != 0);
}

/*
 * Whether this node knows the token of a request with this number: the other one is a node of
 * Nona, and there is room for its ID and the number.
 */
static bool is_known(uint64_t number)
{
    const size_t room = NONA_COAP_MAX_TOKEN_SIZE - peer.context.sender_id.size;
    return peer.knows_tokens && (room == 8 || number >> (8 * room) == 0);
}

/* Then nothing else goes back to it, whatever has arrived. */
static bool is_well_named(const nona_token *token, uint64_t number)
{
    return !is_known(number) || is_id_and_number(token, &peer.context.sender_id, number);
}

/* A whole confirmable message in this memory, with the header that it should have. */
static bool is_message(nona_bytes datagram, nona_buffer memory, uint16_t id)
{
    if (memory.size <= NONA_COAP_HEADROOM || datagram.size < NONA_COAP_EMPTY_SIZE) {
        return false;
    }
    const uint8_t *data = datagram.data;
    const size_t token = data[0] & 15;
    return data[0] >> 4 == 4 && token <= NONA_COAP_MAX_TOKEN_SIZE &&
           data == memory.data + (NONA_COAP_MAX_TOKEN_SIZE - token) &&
           datagram.size >= NONA_COAP_EMPTY_SIZE + token &&
           datagram.size <= memory.size - (NONA_COAP_MAX_TOKEN_SIZE - token) &&
           (data[2] << 8 | data[3]) == id;
}

/* Only what is repeated goes to other places than the first one. */
static bool is_sending(const nona_peer_sending *sending)
{
    if (sending->left > MOST_TIMES || sending->place >= MOST_PLACES ||
        (sending->place > 0 && sending->left > MOST_TIMES - 2)) {
        return false;
    }
    const uint8_t gone_out = MOST_TIMES - sending->left;
    return gone_out == 0 || (sending->wait >= (uint32_t)(2 * SECOND) << (gone_out - 1) &&
                             sending->wait <= (uint32_t)(3 * SECOND) << (gone_out - 1));
}

static bool is_open(uint8_t asking)
{
    return asking == SENDING || asking == HEARD;
}

static bool holds_for_asking(void)
{
    const nona_token *token = &peer.asking.token;
    const nona_peer_sending *sending = &peer.asking.sending;
    const nona_oscore_id *id = &peer.context.recipient_id;
    if (!is_open(peer.asking.state)) {
        return peer.asking.state <= LOST;
    }
    return peer.context.aead != 0 && is_token(token) && id->size <= NONA_PEER_MAX_ID_SIZE &&
           is_id_and_number(token, id, peer.asking.exchange.number) &&
           peer.asking.exchange.number < unused && is_sending(sending) &&
           is_message(peer.asking.datagram, peer.memory.request, sending->id) &&
           (peer.asking.datagram.data[0] & 15) == token->size &&
           (peer.asking.state == SENDING || has_gone_out(sending)) &&
           (peer.asking.content.size == 0 ||
            (peer.asking.content.data == peer.memory.content.data &&
             peer.asking.content.size <= peer.memory.content.size));
}

static bool is_outside(const nona_peer_outside *outside)
{
    return outside->type <= NONA_COAP_NON && is_token(&outside->token) &&
           is_somewhere(&outside->address);
}

static bool holds_for_asked(void)
{
    const uint8_t state = peer.asked.state;
    const size_t room = peer.memory.answer.size, size = peer.asked.size;
    const bool is_confirmable = peer.asked.first.type == NONA_COAP_CON;
    if (state == NOT_ASKED) {
        return !peer.asked.is_due && size == 0;
    }
    if (state > DONE || !is_outside(&peer.asked.first) || peer.asked.ticket > peer.tickets ||
        peer.asked.origin.number >= arrived ||
        peer.asked.replies > REPLIES_IN_A_SECOND ||
        (size > 0 && (room <= NONA_COAP_HEADROOM || size > room - NONA_COAP_HEADROOM)) ||
        (peer.asked.is_due && (size == 0 || state != DONE)) ||
        (peer.asked.has_copy && !is_outside(&peer.asked.copy)) ||
        (peer.asked.ticket != 0 && peer.seen.size == 0) ||
        !is_well_named(&peer.asked.first.token, peer.asked.origin.number) ||
        (peer.asked.has_copy &&
         !is_well_named(&peer.asked.copy.token, peer.asked.origin.number))) {
        return false;
    }
    switch (state) {
    case OPEN:
    case ACKNOWLEDGED:
        return (state == ACKNOWLEDGED || is_confirmable) && size == 0 &&
               (numbers > 0 || has_failed) && peer.asked.ticket == peer.tickets &&
               is_somewhere(&peer.seen);
    case UNPROVEN:
        return size == 0 && (numbers > 0 || has_failed) &&
               peer.asked.at ==
                   (peer.has_challenged ? later(peer.challenged_at, 10 * SECOND) : 0);
    case SEPARATE: return is_confirmable && size > 0 && is_sending(&peer.asked.sending);
    default: return size > 0;
    }
}

static bool holds_for_news(void)
{
    return !peer.news.is_there ||
           (peer.news.follow < arrived && is_somewhere(&peer.seen) &&
            is_sending(&peer.news.sending) &&
            is_message(peer.news.datagram, peer.memory.news, peer.news.sending.id));
}

/* What this node follows. No answer can belong to two of them, or to one and the request. */
static bool holds_for_follows(void)
{
    for (size_t i = 0; i < places; i++) {
        const nona_peer_follow *follow = &follows[i];
        const nona_oscore_id *id = &peer.context.recipient_id;
        if (follow->follow > peer.follows || !is_token(&follow->token) ||
            (follow->is_over && follow->follow == 0)) {
            return false;
        }
        if (follow->follow == 0 || follow->is_over) {
            continue;
        }
        if (peer.context.aead == 0 || id->size > NONA_PEER_MAX_ID_SIZE ||
            follow->exchange.number >= unused ||
            !is_id_and_number(&follow->token, id, follow->exchange.number) ||
            (is_open(peer.asking.state) &&
             follow->exchange.number == peer.asking.exchange.number)) {
            return false;
        }
        for (size_t j = 0; j < i; j++) {
            const nona_peer_follow *other = &follows[j];
            if (other->follow != 0 && !other->is_over &&
                other->exchange.number == follow->exchange.number) {
                return false;
            }
        }
    }
    return true;
}

/*
 * What the other node follows: every topic once at most, and each since another request. A
 * follow begins with the answer to its request, and has the token of that.
 */
static bool holds_for_followers(void)
{
    const uint8_t state = peer.asked.state;
    const bool has_answer = state == SEPARATE || state == DONE;
    for (size_t i = 0; i < places; i++) {
        const nona_peer_follower *follower = &followers[i];
        if (follower->told > peer.told || !is_token(&follower->token)) {
            return false;
        }
        if (is_free(follower)) {
            if (follower->is_behind) {
                return false;
            }
            continue;
        }
        if (!is_somewhere(&peer.seen) || follower->origin.number >= arrived ||
            !is_well_named(&follower->token, follower->origin.number) ||
            (state != NOT_ASKED && follower->origin.number == peer.asked.origin.number &&
             !(has_answer && is_equal(&follower->token, &peer.asked.first.token)))) {
            return false;
        }
        for (size_t j = 0; j < i; j++) {
            const nona_peer_follower *other = &followers[j];
            if (!is_free(other) && (other->topic == follower->topic ||
                                    other->origin.number == follower->origin.number)) {
                return false;
            }
        }
    }
    return true;
}

/* What this node knows about where the other one is. */
static bool holds_for_addresses(void)
{
    const bool has_other = peer.other.size > 0;
    return is_address(&peer.given) && is_address(&peer.seen) && is_address(&peer.other) &&
           (!has_other || (peer.seen.size > 0 && !same_address(&peer.other, &peer.seen)));
}

static bool is_id(const nona_oscore_id *id)
{
    return id->size <= NONA_OSCORE_MAX_ID_SIZE;
}

static bool holds(void)
{
    return holds_for_addresses() && is_id(&peer.context.sender_id) &&
           is_id(&peer.context.recipient_id) &&
           (!peer.has_empty || is_somewhere(&peer.empty_to)) &&
           (peer.storing == 0 || peer.storing > peer.stored) && holds_for_asking() &&
           holds_for_asked() && holds_for_news() && holds_for_follows() && holds_for_followers();
}

/* Anything to begin with */

/* The places are the last ones in their memory. One more would be out of bounds. */
static nona_peer_memory any_peer_memory(void)
{
    static _Alignas(uint64_t) uint8_t for_follows[PLACES * sizeof(nona_peer_follow)];
    static _Alignas(uint64_t) uint8_t for_followers[PLACES * sizeof(nona_peer_follower)];
    places = nondet_size();
    ASSUME(places <= PLACES);
    follows = (nona_peer_follow *)for_follows + (PLACES - places);
    followers = (nona_peer_follower *)for_followers + (PLACES - places);
    return (nona_peer_memory){
        .content = any_buffer(),
        .request = any_buffer(),
        .answer = any_buffer(),
        .news = any_buffer(),
        .follows = follows,
        .followers = followers,
        .places = places,
    };
}

static nona_oscore_exchange any_exchange(void)
{
    return (nona_oscore_exchange){nondet_uint64(), nondet_uint64(), nondet_bool()};
}

static nona_oscore_origin any_origin(void)
{
    return (nona_oscore_origin){nondet_uint64(), nondet_bool(), nondet_bool(), nondet_bool()};
}

static nona_bytes any_part(nona_buffer memory)
{
    const size_t begin = nondet_size(), size = nondet_size();
    ASSUME(begin <= memory.size && size <= memory.size - begin);
    return (nona_bytes){memory.data + begin, size};
}

static struct option any_option(void)
{
    return (struct option){nondet_bool(), nondet_bool(), nondet_size(), nondet_size()};
}

static uint8_t byte_of(nona_buffer memory)
{
    return byte.at < memory.size ? memory.data[byte.at] : 0;
}

static void remember(void)
{
    before = peer;
    for (size_t i = 0; i < places; i++) {
        follows_before[i] = follows[i];
        followers_before[i] = followers[i];
    }
    byte.at = nondet_size();
    byte.content = byte_of(peer.memory.content);
    byte.request = byte_of(peer.memory.request);
    byte.answer = byte_of(peer.memory.answer);
    byte.news = byte_of(peer.memory.news);
}

/* Any peer, with any past. */
static void begin(void)
{
    peer = nondet_peer();
    peer.memory = any_peer_memory();
    peer.is_challenged = nondet_bool();
    peer.has_challenged = nondet_bool();
    peer.has_empty = nondet_bool();
    peer.knows_tokens = nondet_bool();
    peer.asking.has_proof = nondet_bool();
    peer.asking.exchange = any_exchange();
    peer.asking.content = any_part(peer.memory.content);
    peer.asking.datagram = any_part(peer.memory.request);
    peer.asked.is_due = nondet_bool();
    peer.asked.has_copy = nondet_bool();
    peer.asked.origin = any_origin();
    peer.news.is_there = nondet_bool();
    peer.news.datagram = any_part(peer.memory.news);
    for (size_t i = 0; i < places; i++) {
        follows[i] = nondet_follow();
        follows[i].exchange = any_exchange();
        follows[i].is_over = nondet_bool();
        followers[i] = nondet_follower();
        followers[i].origin = any_origin();
        followers[i].is_behind = nondet_bool();
    }
    unused = nondet_uint64();
    arrived = nondet_uint64();
    numbers = nondet_uint64();
    has_failed = nondet_bool();
    /* Nobody gets so far, not even with one of them every nanosecond. */
    ASSUME(peer.tickets < UINT64_MAX && peer.follows < UINT64_MAX && peer.told < UINT64_MAX &&
           peer.keys < UINT64_MAX && peer.accepted < UINT64_MAX &&
           peer.given_up < UINT64_MAX - 3);
    /* The numbers of this node end with its key, and those of the other one with RFC 8613. */
    ASSUME(unused <= UINT64_C(1) << 20 && arrived <= UINT64_C(1) << 40);
    ASSUME(holds());

    moment = (nona_moment){nondet_uint64(), nondet_uint32()};
    observe = any_option();
    max_age = any_option();
    echo = any_option();
    seen.is_copy = nondet_bool();
    seen.is_protected = nondet_bool();
    for (size_t i = 0; i < PLACES; i++) {
        seen.is_older[i] = nondet_bool();
    }
    remember();
}

/* What has not changed */

static bool is_same_sending(const nona_peer_sending *a, const nona_peer_sending *b)
{
    return a->due == b->due && a->latest == b->latest && a->wait == b->wait && a->id == b->id &&
           a->left == b->left && a->place == b->place;
}

static bool is_same_place(nona_bytes a, nona_bytes b)
{
    return a.data == b.data && a.size == b.size;
}

static bool is_same_origin(const nona_oscore_origin *a, const nona_oscore_origin *b)
{
    return a->number == b->number && a->accepted == b->accepted && a->unproven == b->unproven &&
           a->follows == b->follows;
}

static bool is_same_exchange(const nona_oscore_exchange *a, const nona_oscore_exchange *b)
{
    return a->number == b->number && a->latest == b->latest && a->follows == b->follows;
}

static bool is_same_asking(void)
{
    return peer.asking.state == before.asking.state &&
           (!is_open(peer.asking.state) ||
            (peer.asking.has_proof == before.asking.has_proof &&
             is_equal(&peer.asking.token, &before.asking.token) &&
             is_same_exchange(&peer.asking.exchange, &before.asking.exchange) &&
             is_same_place(peer.asking.content, before.asking.content) &&
             is_same_place(peer.asking.datagram, before.asking.datagram) &&
             is_same_sending(&peer.asking.sending, &before.asking.sending)));
}

static bool is_same_request(void)
{
    return same_outside(&peer.asked.first, &before.asked.first) &&
           memcmp(peer.asked.tag, before.asked.tag, sizeof peer.asked.tag) == 0 &&
           peer.asked.arrived_at == before.asked.arrived_at &&
           peer.asked.ticket == before.asked.ticket && peer.asked.at == before.asked.at &&
           is_same_origin(&peer.asked.origin, &before.asked.origin);
}

static bool is_same_answer(void)
{
    return peer.asked.size == before.asked.size && peer.asked.code == before.asked.code &&
           is_same_sending(&peer.asked.sending, &before.asked.sending);
}

static bool is_same_copy(void)
{
    return peer.asked.has_copy == before.asked.has_copy &&
           (!peer.asked.has_copy || same_outside(&peer.asked.copy, &before.asked.copy));
}

static bool is_same_asked(void)
{
    return peer.asked.state == before.asked.state &&
           (peer.asked.state == NOT_ASKED ||
            (is_same_request() && is_same_answer() && is_same_copy() &&
             peer.asked.is_due == before.asked.is_due &&
             peer.asked.replies == before.asked.replies &&
             peer.asked.second == before.asked.second));
}

static bool is_same_news(void)
{
    return peer.news.is_there == before.news.is_there &&
           (!peer.news.is_there || (peer.news.follow == before.news.follow &&
                                    is_same_place(peer.news.datagram, before.news.datagram) &&
                                    is_same_sending(&peer.news.sending, &before.news.sending)));
}

static bool is_same_follow(size_t i)
{
    return follows[i].follow == follows_before[i].follow &&
           (follows[i].follow == 0 ||
            (follows[i].ends_at == follows_before[i].ends_at &&
             is_same_exchange(&follows[i].exchange, &follows_before[i].exchange) &&
             is_equal(&follows[i].token, &follows_before[i].token) &&
             follows[i].is_over == follows_before[i].is_over));
}

static bool is_same_follower(size_t i)
{
    return followers[i].told == followers_before[i].told &&
           (followers[i].told == 0 ||
            (is_same_origin(&followers[i].origin, &followers_before[i].origin) &&
             is_equal(&followers[i].token, &followers_before[i].token) &&
             followers[i].topic == followers_before[i].topic &&
             followers[i].is_behind == followers_before[i].is_behind));
}

static bool are_same_follows(void)
{
    bool all = peer.follows == before.follows;
    for (size_t i = 0; i < places; i++) {
        all = all && is_same_follow(i);
    }
    return all;
}

static bool are_same_followers(void)
{
    bool all = peer.told == before.told;
    for (size_t i = 0; i < places; i++) {
        all = all && is_same_follower(i);
    }
    return all;
}

static bool is_same_empty(void)
{
    return peer.has_empty == before.has_empty &&
           (!peer.has_empty ||
            (same_address(&peer.empty_to, &before.empty_to) && peer.empty[0] == before.empty[0] &&
             peer.empty[2] == before.empty[2] && peer.empty[3] == before.empty[3]));
}

/* What this node has found out about where the other one is. */
static bool are_same_addresses(void)
{
    return same_address(&peer.seen, &before.seen) && same_address(&peer.other, &before.other);
}

/* The numbers and addresses that belong to nothing in particular. */
static bool is_same_rest(void)
{
    return same_address(&peer.given, &before.given) && are_same_addresses() &&
           peer.knows_tokens == before.knows_tokens && peer.keys == before.keys &&
           peer.stored == before.stored && peer.storing == before.storing &&
           peer.next_id == before.next_id && peer.is_challenged == before.is_challenged &&
           peer.tickets == before.tickets && peer.has_challenged == before.has_challenged &&
           peer.challenged_at == before.challenged_at && peer.accepted == before.accepted &&
           peer.given_up == before.given_up;
}

static bool is_same_but_for_empty(void)
{
    return is_same_asking() && is_same_asked() && is_same_news() && are_same_follows() &&
           are_same_followers() && is_same_rest();
}

static bool is_nothing_else_under_way(void)
{
    return peer.asking.state == NOT_ASKING && peer.asked.state == NOT_ASKED &&
           !peer.asked.is_due && !peer.news.is_there && !peer.has_empty;
}

/* A notification goes no further exactly if its follower is gone, or has another follow. */
static void news_goes_with_its_follower(void)
{
    bool is_over = false;
    for (size_t i = 0; i < places; i++) {
        is_over = is_over || (!is_free(&followers_before[i]) && !is_same_follower(i) &&
                              followers_before[i].origin.number == before.news.follow);
    }
    CLAIM(is_over ? !peer.news.is_there : is_same_news(), "news goes with its follower");
}

/* What every step ends with. */
static void end(void)
{
    CLAIM(holds(), "what was true is still true");
    CLAIM(seen.requests > 0 || byte_of(peer.memory.request) == byte.request,
          "a request stays as it is until there is another one");
    /* The header goes over the first byte of an answer, and nona_peer keeps that. */
    CLAIM(seen.answers > 0 || byte.at <= NONA_COAP_HEADROOM ||
              byte_of(peer.memory.answer) == byte.answer,
          "so does what is protected in an answer");
    CLAIM(seen.news > 0 || byte_of(peer.memory.news) == byte.news, "and a notification");
    CLAIM(peer.tickets >= before.tickets && peer.follows >= before.follows,
          "no ticket and no follow is used twice");
}

/* The steps: the beginning and the end */

void step_start(void)
{
    const nona_peer_memory memory = any_peer_memory();
    const nona_oscore_parameters parameters = {0};
    const nona_address address = nondet_address();
    ASSUME(is_address(&address));
    const bool has_address = nondet_bool();
    const bool is_nona = nondet_bool();
    const uint64_t stored = nondet_uint64();
    peer = nondet_peer();
    const nona_peer_status status =
        nona_peer_start(&peer, &memory, &parameters, stored, has_address ? &address : NULL,
                        nondet_uint16(), is_nona ? NONA_PEER_KNOWN_TOKENS : NONA_PEER_ANY_TOKENS);
    CLAIM(seen.begun == 1 && seen.parameters == &parameters && seen.last_stored == stored,
          "it has the key and the number that the caller gives");
    unused = arrived = 0;
    if (status == NONA_PEER_OK) {
        REACHED("a conversation");
        CLAIM(has_address ? same_address(&peer.given, &address) : peer.given.size == 0,
              "it knows as much as the caller");
        CLAIM(peer.knows_tokens == is_nona, "also about the other node");
    }
    CLAIM(holds(), "everything is true at the start");
    CLAIM(is_nothing_else_under_way() && !peer.is_challenged && peer.seen.size == 0 &&
              peer.other.size == 0 && peer.keys == 1,
          "nothing has happened yet");
}

void step_stop(void)
{
    begin();
    nona_peer_stop(&peer);
    REACHED("the end");
    unused = arrived = 0;
    CLAIM(holds(), "it can go on from here");
    CLAIM(seen.wiped == 1 && seen.begun == 0, "the key is wiped");
    CLAIM(is_nothing_else_under_way() && peer.given.size == 0 && peer.seen.size == 0 &&
              peer.other.size == 0,
          "nothing goes out any more");
    for (size_t i = 0; i < places; i++) {
        CLAIM(followers[i].told == 0 && follows[i].follow == 0, "and nobody follows");
    }
}

void step_replace_key(void)
{
    begin();
    const nona_oscore_parameters parameters = {0};
    const uint64_t stored = nondet_uint64();
    nona_peer_replace_key(&peer, &parameters, stored);
    unused = arrived = 0;
    REACHED("another key");
    CLAIM(seen.wiped == 1 && seen.begun == 1 && seen.is_wiped_first,
          "the old one is wiped before");
    CLAIM(seen.parameters == &parameters && seen.last_stored == stored,
          "the new one comes with its own number");
    CLAIM(!is_open(peer.asking.state) &&
              (peer.asking.state == LOST) == (before.asking.state != NOT_ASKING),
          "the request is over, and the caller will hear of it");
    CLAIM(peer.asked.state == NOT_ASKED && !peer.news.is_there && !peer.has_empty,
          "nothing from under the old key goes out");
    for (size_t i = 0; i < places; i++) {
        CLAIM(followers[i].told == 0, "nobody follows");
        CLAIM(follows[i].is_over == (follows[i].follow != 0),
              "neither does this node, and the caller will hear of it");
    }
    CLAIM(!peer.is_challenged && !peer.has_challenged, "there was no challenge");
    CLAIM(peer.next_id == before.next_id, "the message IDs go on");
    CLAIM(peer.keys == before.keys + 1 && peer.stored == 0 && peer.storing == 0,
          "and nothing is stored for the new key yet");
    CLAIM(peer.accepted == 0 && peer.given_up == 0, "nothing has been counted, either");
    CLAIM(same_address(&peer.given, &before.given) && are_same_addresses() &&
              peer.knows_tokens == before.knows_tokens,
          "the other node is where it was");
    end();
}

void step_stored(void)
{
    begin();
    const uint64_t key = nondet_uint64(), number = nondet_uint64();
    nona_peer_stored(&peer, key, number);
    CLAIM(is_same_asking() && is_same_asked() && is_same_news() && are_same_follows() &&
              are_same_followers() && is_same_empty(),
          "nothing else has changed");
    if (key == before.keys) {
        REACHED("a number is stored");
        CLAIM(seen.stored == 1 && seen.last_stored == number, "OSCORE hears of it");
        CLAIM(peer.stored >= before.stored && peer.stored >= number, "the numbers only rise");
        CLAIM(number < before.storing || peer.storing == 0, "nobody waits for it any more");
    } else {
        REACHED("a number of an old key is stored");
        CLAIM(seen.stored == 0 && is_same_rest(), "that says nothing about the present one");
    }
    end();
}

void step_set_address(void)
{
    begin();
    const nona_address address = nondet_address();
    ASSUME(is_address(&address));
    const bool has_address = nondet_bool();
    nona_peer_set_address(&peer, has_address ? &address : NULL);
    REACHED("another address");
    CLAIM(has_address ? same_address(&peer.given, &address) : peer.given.size == 0,
          "it knows as much as the caller");
    peer.given = before.given;
    CLAIM(is_same_but_for_empty() && is_same_empty(), "nothing else has changed");
    end();
}

void step_came_from(void)
{
    begin();
    const nona_address address = nondet_address();
    ASSUME(is_somewhere(&address));
    nona_peer_came_from(&peer, &address);
    REACHED("the handshake shows where the other node is");
    end();
    const bool is_elsewhere = before.seen.size > 0 && !same_address(&before.seen, &address);
    CLAIM(same_address(&peer.seen, &address) &&
              same_address(&peer.other, is_elsewhere ? &before.seen : &before.other),
          "a request goes there, and what is repeated goes to where it was before as well");
    peer.seen = before.seen;
    peer.other = before.other;
    CLAIM(is_same_but_for_empty() && is_same_empty(), "nothing else has changed");
}

/* Asking */

static bool does_no_harm(uint8_t method)
{
    return method == NONA_COAP_GET || method == NONA_COAP_PUT || method == NONA_COAP_DELETE ||
           method == NONA_COAP_FETCH || method == NONA_COAP_IPATCH;
}

void step_ask(void)
{
    begin();
    const nona_bytes request = any_bytes();
    const nona_peer_status status = nona_peer_ask(&peer, request);
    const bool begins = can_begin(&observe);
    bool has_room = false;
    for (size_t i = 0; i < places; i++) {
        has_room = has_room || follows_before[i].follow == 0;
    }
    if (status == NONA_PEER_OK) {
        REACHED("a request");
        CLAIM(!begins || has_room, "there is room for the follow that it can begin");
        CLAIM(before.asking.state == NOT_ASKING, "there is only one at a time");
        CLAIM(peer.given.size > 0 || peer.seen.size > 0, "it can go somewhere");
        CLAIM(peer.asking.state == SENDING && !has_gone_out(&peer.asking.sending) &&
                  peer.asking.sending.id == before.next_id,
              "it is a new message");
        CLAIM(is_id_and_number(&peer.asking.token, &peer.context.recipient_id,
                               peer.asking.exchange.number),
              "its token is its number, behind the ID of the other node");
        CLAIM(request.size <= 1088, "it is not too long");
        CLAIM(peer.asking.has_proof == before.is_challenged && peer.asking.content.size > 0,
              "it has the proof if there was a challenge");
        CLAIM(before.is_challenged || (peer.asking.content.size == request.size &&
                                       (byte.at >= request.size ||
                                        byte_of(peer.memory.content) == request.data[byte.at])),
              "and otherwise it is what the application has written");
        CLAIM(is_same_asked() && is_same_news() && are_same_follows() && are_same_followers() &&
                  is_same_empty(),
              "nothing else has changed");
        if (before.is_challenged) {
            REACHED("a request with a proof");
        }
    } else {
        REACHED("no request");
        CLAIM(is_same_but_for_empty() && is_same_empty(), "what is refused changes nothing");
        CLAIM(!is_open(peer.asking.state) || byte_of(peer.memory.content) == byte.content,
              "neither in the memory");
        CLAIM((status == NONA_PEER_BUSY) == (before.asking.state != NOT_ASKING), "it was busy");
        CLAIM(status != NONA_PEER_NO_ADDRESS || (peer.given.size == 0 && peer.seen.size == 0),
              "or did not know where to");
        CLAIM(status != NONA_PEER_NO_ROOM || (begins && !has_room), "or had no room for a follow");
    }
    end();
}

void step_give_up(void)
{
    begin();
    nona_peer_give_up(&peer);
    REACHED("a request is given up");
    CLAIM(peer.asking.state == NOT_ASKING, "it is over");
    CLAIM(is_same_asked() && is_same_news() && are_same_follows() && are_same_followers() &&
              is_same_empty() && is_same_rest(),
          "nothing else has changed");
    end();
}

/* Being asked */

void step_answer(void)
{
    begin();
    const uint64_t ticket = nondet_uint64();
    const uint32_t topic = nondet_uint32();
    const nona_bytes answer = any_bytes();
    const bool had_failed = has_failed;
    const nona_peer_status status = nona_peer_answer(&peer, ticket, topic, answer);
    const bool is_waiting = (before.asked.state == OPEN || before.asked.state == ACKNOWLEDGED) &&
                            before.asked.ticket == ticket;
    CLAIM((status == NONA_PEER_GONE) == !is_waiting, "an answer needs a request that waits for it");
    if (status != NONA_PEER_OK) {
        REACHED("no answer");
        CLAIM(is_same_but_for_empty() && is_same_empty(), "what is refused changes nothing");
        for (size_t i = 0; i < places; i++) {
            CLAIM(status != NONA_PEER_NO_ROOM ||
                      (!is_free(&followers[i]) && followers[i].topic != topic &&
                       !is_equal(&followers[i].token, &before.asked.first.token)),
                  "a follow is not refused without a reason");
        }
        CLAIM(status != NONA_PEER_NO_ROOM ||
                  (before.asked.origin.follows && can_begin(&observe) && answer.data[0] >> 5 == 2),
              "nor anything else");
        CLAIM(had_failed || (status != (int)NONA_PEER_OSCORE + (int)NONA_OSCORE_STORE_FIRST &&
                             status != (int)NONA_PEER_OSCORE + (int)NONA_OSCORE_WORN_OUT),
              "there is always a number for it");
        end();
        return;
    }
    REACHED("an answer");
    const nona_peer_outside *first = &before.asked.first;
    const bool is_confirmable = first->type == NONA_COAP_CON;
    const bool is_separate = is_confirmable && before.asked.state == ACKNOWLEDGED;
    CLAIM(peer.asked.state == (is_separate ? SEPARATE : DONE) &&
              peer.asked.is_due == !is_separate && peer.asked.size > 0,
          "it goes out by itself, or once");
    CLAIM((is_confirmable && !is_separate) || (!has_gone_out(&peer.asked.sending) &&
                                               peer.asked.sending.id == before.next_id),
          "it is a new message, unless it is an acknowledgement");
    CLAIM(answer.size <= 1088, "it is not too long");
    CLAIM(is_same_request() && is_same_copy(), "whoever has asked may ask once more for the same");
    CLAIM(!observe.is_there || answer.data[0] >> 5 == 2, "a follow begins with a success");
    size_t with_topic = 0;
    for (size_t i = 0; i < places; i++) {
        const nona_peer_follower *follower = &followers[i], *then = &followers_before[i];
        const bool is_renewed = !is_free(then) && before.asked.origin.follows &&
                                is_equal(&then->token, &first->token);
        CLAIM(!is_renewed || !is_known(then->origin.number) ||
                  !is_known(before.asked.origin.number),
              "only another implementation gives two requests the same token");
        const bool is_ended =
            !is_free(then) && (is_renewed || (observe.is_there && then->topic == topic));
        if (observe.is_there && !is_free(follower) && follower->topic == topic) {
            REACHED("a follow begins");
            with_topic++;
            CLAIM(is_equal(&follower->token, &first->token) && !follower->is_behind &&
                      follower->origin.number == before.asked.origin.number,
                  "it has the token of the request");
        } else {
            CLAIM(is_ended ? is_free(follower) : is_same_follower(i),
                  "it takes the place of one with this topic or renewed by it, and of no other");
        }
    }
    CLAIM(with_topic == observe.is_there, "there is one for this topic");
    news_goes_with_its_follower();
    CLAIM(is_same_asking() && are_same_follows() && is_same_empty(), "nothing else has changed");
    end();
}

/* Following */

void step_tell(void)
{
    begin();
    const uint32_t topic = nondet_uint32();
    const nona_bytes state = any_bytes();
    bool is_followed = false;
    for (size_t i = 0; i < places; i++) {
        is_followed = is_followed || (!is_free(&followers[i]) && followers[i].topic == topic);
    }
    const nona_peer_status status = nona_peer_tell(&peer, topic, state);
    CLAIM((status == NONA_PEER_NOBODY) == !is_followed, "it is for whoever follows");
    CLAIM(is_same_asking() && is_same_asked() && are_same_follows() && is_same_empty(),
          "whatever comes of it, some things do not change");
    if (status == NONA_PEER_OK) {
        REACHED("a notification");
        CLAIM(!before.news.is_there, "no other is on its way");
        CLAIM(peer.news.is_there && !has_gone_out(&peer.news.sending) &&
                  peer.news.sending.id == before.next_id,
              "it is a new message");
        CLAIM(state.size <= 1088, "it is not too long");
        CLAIM(!observe.is_there || state.data[0] >> 5 == 2, "the follow goes on with a success");
    } else if (status == NONA_PEER_LATER) {
        REACHED("later");
        CLAIM(before.news.is_there || seen.number == NONA_OSCORE_STORE_FIRST,
              "another one is on its way, or a number");
        CLAIM(is_same_news() && is_same_rest(), "and stays as it is");
    } else {
        CLAIM(is_same_but_for_empty(), "what is refused changes nothing");
    }
    for (size_t i = 0; i < places; i++) {
        const nona_peer_follower *then = &followers_before[i];
        if (is_free(then) || then->topic != topic) {
            CLAIM(is_same_follower(i), "the others know what they knew");
        } else if (status == NONA_PEER_OK) {
            CLAIM(peer.news.follow == then->origin.number &&
                      (peer.news.datagram.data[0] & 15) == then->token.size,
                  "it goes to this follower");
            const size_t at = nondet_size();
            ASSUME(at < NONA_COAP_MAX_TOKEN_SIZE);
            CLAIM(at >= then->token.size ||
                      peer.news.datagram.data[NONA_COAP_EMPTY_SIZE + at] == then->token.bytes[at],
                  "with its token");
            CLAIM(observe.is_there ? !followers[i].is_behind && followers[i].told == peer.told
                                   : is_free(&followers[i]),
                  "who knows the latest now, or does not follow any more");
        } else if (status == NONA_PEER_LATER) {
            CLAIM(followers[i].is_behind && followers[i].told == then->told, "it is not forgotten");
        }
    }
    end();
}

void step_forget(void)
{
    begin();
    const uint64_t number = nondet_uint64();
    nona_peer_forget(&peer, number);
    for (size_t i = 0; i < places; i++) {
        if (follows_before[i].follow == number) {
            REACHED("a follow is forgotten");
            CLAIM(follows[i].follow == 0, "it is over");
        } else {
            CLAIM(is_same_follow(i), "the others go on");
        }
    }
    CLAIM(is_same_asking() && is_same_asked() && is_same_news() && are_same_followers() &&
              is_same_empty() && is_same_rest(),
          "nothing else has changed");
    end();
}

/* A follow is over between 5 and 15 seconds after its last news does not hold any more. */
void step_silence_after(void)
{
    moment = (nona_moment){nondet_uint64(), nondet_uint32()};
    const uint8_t value[5] = {nondet_byte(), nondet_byte(), nondet_byte(), nondet_byte()};
    max_age = (struct option){nondet_bool(), 0, nondet_size()};
    ASSUME(max_age.size <= sizeof value);
    nona_coap_message news = {0};
    news.options.left = (nona_bytes){value, sizeof value};
    const uint64_t ends_at = silence_after(moment, news);
    uint64_t age = 60;
    if (max_age.is_there && max_age.size <= 4) {
        age = 0;
        for (size_t i = 0; i < max_age.size; i++) {
            age = age << 8 | value[i];
        }
    }
    age *= SECOND;
    const uint64_t least = later(moment.now, age + 5 * SECOND),
                   most = later(moment.now, age + 15 * SECOND);
    CLAIM(ends_at >= least && ends_at <= most, "it has as much time as it says, and a little more");
    if (ends_at == least && least < most) {
        REACHED("the shortest time");
    }
    if (ends_at == most && least < most) {
        REACHED("the longest time");
    }
}

/* What arrives */

static nona_address from;
static nona_peer_received received;

static nona_peer_status receive(void)
{
    begin();
    from = nondet_address();
    ASSUME(is_somewhere(&from));
    return nona_peer_receive(&peer, moment, &from, any_bytes(), any_buffer(), &received);
}

static bool is_empty_message(nona_coap_type type)
{
    return peer.has_empty && peer.empty[0] == (0x40 | type << 4) && peer.empty[1] == 0 &&
           (peer.empty[2] << 8 | peer.empty[3]) == seen.datagram.id &&
           same_address(&peer.empty_to, &from);
}

/* Whether a message from there can be about one that goes to this address. */
static bool comes_from(const nona_address *place)
{
    return same_address(&from, place) || same_address(&from, &before.seen) ||
           same_address(&from, &before.given) || same_address(&from, &before.other);
}

/*
 * Whether this answer or notification is protected, and the ID of this node stands in front of its
 * token. Then it is for this conversation and for no other one.
 */
static bool is_named_here(void)
{
    const nona_oscore_id *id = &before.context.recipient_id;
    const nona_bytes token = seen.datagram.token;
    bool is_so = before.context.aead != 0 && seen.is_protected && token.size >= id->size;
    for (size_t i = 0; i < NONA_COAP_MAX_TOKEN_SIZE; i++) {
        is_so = is_so && (i >= id->size || token.data[i] == id->bytes[i]);
    }
    return is_so;
}

/* Where something goes that is not a reply. */
static const nona_address *home_before(void)
{
    return before.seen.size > 0 ? &before.seen : &before.given;
}

/* Whatever it is. */
void step_receive(void)
{
    const nona_peer_status status = receive();
    const bool is_accepted = seen.is_checked && seen.verdict == NONA_OSCORE_OK;
    if (!is_accepted) {
        CLAIM(received.kind == NONA_PEER_NOTHING && same_address(&peer.seen, &before.seen) &&
                  peer.is_challenged == before.is_challenged && are_same_follows() &&
                  peer.tickets == before.tickets,
              "what is not protected proves nothing");
        CLAIM(are_same_addresses() || (seen.verdict == NONA_OSCORE_NOT_NEW && seen.is_copy),
              "only a copy of the last request can show another address");
        CLAIM(peer.asking.state != NOT_ASKING || before.asking.state == NOT_ASKING,
              "and ends no request");
    } else {
        REACHED("a protected message");
        CLAIM(status == NONA_PEER_OK, "what is accepted is not refused");
        CLAIM(same_address(&peer.seen, &from), "it shows where the other node is");
        const bool is_elsewhere = before.seen.size > 0 && !same_address(&before.seen, &from);
        CLAIM(same_address(&peer.other, is_elsewhere ? &before.seen : &before.other),
              "and the place before that is not forgotten");
    }
    if (status != NONA_PEER_OK) {
        REACHED("a refusal");
        CLAIM(is_same_but_for_empty(), "what is refused changes nothing");
        const bool is_confirmable = seen.is_read && seen.datagram.type == NONA_COAP_CON;
        if (status == NONA_PEER_UNEXPECTED && is_confirmable && is_named_here()) {
            REACHED("an answer that nobody waits for any more");
            CLAIM(is_empty_message(NONA_COAP_RST), "the other node hears of that");
        } else {
            CLAIM(is_same_empty() || (is_confirmable && is_empty_message(NONA_COAP_ACK) &&
                                      status == (int)NONA_PEER_OSCORE + (int)NONA_OSCORE_NOT_NEW),
                  "nothing else that is refused gets a reply, but a copy");
        }
    }
    CLAIM(peer.accepted == before.accepted + is_accepted && peer.given_up == before.given_up,
          "every accepted message is counted, and nothing else");
    CLAIM(is_same_empty() || peer.has_empty, "no reply is lost, unless a newer one is there");
    CLAIM(same_address(&peer.given, &before.given), "only the caller gives an address");
    CLAIM(byte_of(peer.memory.content) == byte.content, "the request can still be repeated");
    end();
}

/* Whether a datagram is for this conversation, and then what happens with it. */
void step_is_for(void)
{
    begin();
    from = nondet_address();
    ASSUME(is_somewhere(&from));
    const nona_bytes datagram = any_bytes();
    const bool is_mine = nona_peer_is_for(&peer, &from, datagram);
    CLAIM(is_same_but_for_empty() && is_same_empty(), "a question changes nothing");
    const nona_peer_status status =
        nona_peer_receive(&peer, moment, &from, datagram, any_buffer(), &received);
    if (!seen.is_read) {
        CLAIM(!is_mine, "what cannot be read is for nobody");
    } else if (seen.datagram.message.code == NONA_COAP_EMPTY) {
        CLAIM(is_mine == (seen.datagram.type == NONA_COAP_CON ? comes_from(home_before())
                                                              : status != NONA_PEER_UNEXPECTED),
              "a ping is for whoever knows its sender, and a reply for whoever waits for it");
    } else if (!nona_coap_is_request(seen.datagram.message.code)) {
        if (is_mine) {
            REACHED("an answer for this conversation");
        }
        CLAIM(is_mine == is_named_here(), "an answer is for the conversation that it names");
        CLAIM(is_mine || status == NONA_PEER_UNEXPECTED || !seen.is_protected,
              "no other one takes it");
    }
}

/* How the conversation goes, as the handshake needs to know it. */
void step_get_health(void)
{
    begin();
    nona_peer_health health;
    const bool has_key = nona_peer_get_health(&peer, &health);
    CLAIM(is_same_but_for_empty() && is_same_empty(), "a question changes nothing");
    CLAIM(has_key == (peer.context.aead != 0), "without a key there is no session");
    CLAIM(health.accepted == peer.accepted && health.given_up == peer.given_up, "both counts");
    CLAIM(health.is_asking == is_open(peer.asking.state) &&
              health.is_promised == (peer.asking.state == HEARD),
          "whether this node waits for an answer, and whether that is promised");
    const uint8_t asked = peer.asked.state;
    CLAIM(health.is_open == (health.is_asking || peer.news.is_there || asked == OPEN ||
                             asked == ACKNOWLEDGED || asked == UNPROVEN || asked == SEPARATE),
          "whether anything is under way");
    CLAIM(same_address(&health.seen, &peer.seen) && same_address(&health.other, &peer.other),
          "the addresses that this node has learned");
    CLAIM(health.recipient_id.size == peer.context.recipient_id.size, "and which session it is");
    if (has_key && health.is_promised) {
        REACHED("an answer that is still to come");
    }
}

/* A message without anything in it. */
void step_receive_empty(void)
{
    const nona_peer_status status = receive();
    ASSUME(seen.is_read && seen.datagram.message.code == NONA_COAP_EMPTY);
    const nona_coap_type type = seen.datagram.type;
    const uint16_t id = seen.datagram.id;
    CLAIM(is_same_rest(), "nothing is known because of it");
    if (type == NONA_COAP_CON) {
        REACHED("a ping");
        CLAIM(status == NONA_PEER_OK && is_empty_message(NONA_COAP_RST) && is_same_but_for_empty(),
              "it gets a reset, and that is all");
        return;
    }
    CLAIM(is_same_empty(), "there is no reply to anything else");
    const bool has_asking_changed = !is_same_asking(), has_asked_changed = !is_same_asked(),
               has_news_changed = !is_same_news();
    /* The news of a follow goes with the answer with which it began. */
    const bool is_both = has_asked_changed && has_news_changed;
    CLAIM(!is_both || (type == NONA_COAP_RST && !peer.news.is_there &&
                       before.news.follow == before.asked.origin.number),
          "a follow is over with all that belongs to it");
    CLAIM(has_asking_changed + (has_asked_changed || has_news_changed) <= 1,
          "otherwise it is about one message");
    CLAIM((status == NONA_PEER_OK) == (has_asking_changed || has_asked_changed || has_news_changed),
          "or about none");
    const bool is_for_request = type == NONA_COAP_ACK && before.asking.state == SENDING &&
                                before.asking.sending.id == id &&
                                has_gone_out(&before.asking.sending) && comes_from(home_before());
    const bool is_for_answer = before.asked.state == SEPARATE && before.asked.sending.id == id &&
                               has_gone_out(&before.asked.sending) &&
                               comes_from(&before.asked.first.address);
    const bool is_for_news = before.news.is_there && before.news.sending.id == id &&
                             has_gone_out(&before.news.sending) && comes_from(&before.seen);
    CLAIM(status == NONA_PEER_OK || !(is_for_request || is_for_answer || is_for_news),
          "and nothing that belongs to a message is refused");
    if (has_asking_changed) {
        REACHED("a request is acknowledged");
        CLAIM(type == NONA_COAP_ACK && before.asking.state == SENDING &&
                  peer.asking.state == HEARD && before.asking.sending.id == id &&
                  has_gone_out(&before.asking.sending),
              "a request can only be acknowledged");
        CLAIM(comes_from(home_before()), "from its address");
        CLAIM(peer.asking.sending.due == later(moment.now, 30 * SECOND), "and now it waits");
    }
    if (has_asked_changed) {
        REACHED("an answer is acknowledged");
        CLAIM(before.asked.state == SEPARATE && peer.asked.state == DONE &&
                  before.asked.sending.id == id && has_gone_out(&before.asked.sending),
              "an answer has arrived");
        CLAIM(comes_from(&before.asked.first.address), "where the request came from");
        CLAIM(is_same_request() && is_same_answer() && peer.asked.is_due == before.asked.is_due,
              "a copy still gets it");
    }
    if (has_news_changed && !is_both) {
        REACHED("a notification is acknowledged");
        CLAIM(before.news.sending.id == id && !peer.news.is_there &&
                  has_gone_out(&before.news.sending),
              "a notification has arrived");
        CLAIM(comes_from(&before.seen), "where the other node is");
    }
    CLAIM(type == NONA_COAP_RST || are_same_followers(), "an acknowledgement ends no follow");
    const uint64_t number =
        has_asked_changed ? before.asked.origin.number : before.news.follow;
    for (size_t i = 0; i < places; i++) {
        const bool is_about_this = (has_asked_changed || has_news_changed) &&
                                   !is_free(&followers_before[i]) &&
                                   followers_before[i].origin.number == number;
        if (type == NONA_COAP_RST && is_about_this) {
            REACHED("a follow ends with a reset");
            CLAIM(is_free(&followers[i]), "a reset ends the follow that it is about");
        } else {
            CLAIM(is_same_follower(i), "and no other");
        }
    }
}

/* The token counts only if this node does not know it. */
static bool is_outside_of_datagram(const nona_peer_outside *outside)
{
    return outside->type == seen.datagram.type && outside->id == seen.datagram.id &&
           (is_known(peer.asked.origin.number) ||
            same_token(&outside->token, seen.datagram.token)) &&
           same_address(&outside->address, &from);
}

void step_receive_request(void)
{
    receive();
    ASSUME(seen.is_read && nona_coap_is_request(seen.datagram.message.code) && seen.is_checked);
    const bool is_confirmable = seen.datagram.type == NONA_COAP_CON;
    CLAIM(is_same_asking() && are_same_follows() && peer.is_challenged == before.is_challenged,
          "a request says nothing about what this node has asked");
    if (seen.verdict != NONA_OSCORE_OK && seen.verdict != NONA_OSCORE_UNPROVEN) {
        CLAIM(are_same_followers() && is_same_news(), "what is refused ends nothing");
        return;
    }
    const nona_bytes sealed = seen.datagram.message.payload;
    const size_t at = nondet_size();
    ASSUME(at < 8);
    CLAIM(peer.asked.tag[at] == sealed.data[sealed.size - 8 + at], "it is known by its tag");
    CLAIM(is_outside_of_datagram(&peer.asked.first) &&
              peer.asked.arrived_at == moment.now && peer.asked.replies == 0 &&
              !peer.asked.has_copy,
          "it takes the place of the one before");
    if (seen.verdict == NONA_OSCORE_OK) {
        REACHED("a request");
        CLAIM(received.kind == NONA_PEER_REQUEST && received.number == before.tickets + 1 &&
                  peer.asked.ticket == received.number && !peer.asked.is_due &&
                  peer.asked.state == (is_confirmable ? OPEN : ACKNOWLEDGED),
              "the application gets it once");
        CLAIM(peer.asked.at == later(moment.now, SECOND), "it has a second for its answer");
        CLAIM(is_same_empty(), "until then there is no reply");
        for (size_t i = 0; i < places; i++) {
            const nona_peer_follower *then = &followers_before[i];
            CLAIM(is_same_follower(i) ||
                      (observe.is_there && is_free(&followers[i]) &&
                       is_equal(&then->token, &peer.asked.first.token) &&
                       !(is_known(then->origin.number) && is_known(peer.asked.origin.number))),
                  "it can only end one that another implementation has begun with its token");
        }
        news_goes_with_its_follower();
    } else {
        REACHED("a request without a proof");
        CLAIM(received.kind == NONA_PEER_NOTHING, "the application does not hear of it");
        CLAIM(are_same_followers() && is_same_news(), "and it ends nothing");
        const bool is_challenged = seen.challenges == 1, has_tried = seen.answers == 1;
        CLAIM(is_challenged ? peer.asked.state == DONE && peer.asked.is_due && is_same_empty()
                            : peer.asked.state == UNPROVEN,
              "it gets a challenge, now or later");
        CLAIM(peer.asked.state != UNPROVEN || !is_confirmable || is_empty_message(NONA_COAP_ACK),
              "it does not have to be repeated until then");
        CLAIM(is_challenged || (has_tried && peer.asked.at == later(moment.now, 10 * SECOND)) ||
                  (before.has_challenged &&
                   moment.now < later(before.challenged_at, 10 * SECOND)),
              "it does not wait without a reason");
    }
}

/* The same request once more, whatever its header says. */
void step_receive_copy(void)
{
    const nona_peer_status status = receive();
    ASSUME(seen.is_read && nona_coap_is_request(seen.datagram.message.code) && seen.is_checked);
    ASSUME(seen.verdict == NONA_OSCORE_NOT_NEW);
    const bool has_answer = before.asked.size > 0;
    const bool is_copy = before.asked.state != NOT_ASKED &&
                         seen.datagram.type == NONA_COAP_CON && seen.is_copy;
    const bool is_in_time = moment.now < later(before.asked.arrived_at, 60 * SECOND);
    const bool is_new_second =
        before.asked.replies == 0 || moment.now >= later(before.asked.second, SECOND);
    const bool is_allowed =
        is_in_time && (is_new_second || before.asked.replies < REPLIES_IN_A_SECOND);
    CLAIM((status == NONA_PEER_OK) == (is_copy && is_allowed),
          "a copy gets a reply, and nothing else does");
    CLAIM(is_same_asking() && are_same_follows() && is_same_news() && are_same_followers(),
          "it is no news to anybody");
    const bool shows_address = status == NONA_PEER_OK && before.asked.ticket != 0 &&
                               !same_address(&from, &before.seen);
    const nona_address other = peer.other;
    CLAIM(same_address(&other, shows_address ? &from : &before.other),
          "it can show another address");
    peer.other = before.other;
    CLAIM(is_same_rest(), "and nothing else");
    peer.other = other;
    if (status != NONA_PEER_OK) {
        CLAIM(is_same_asked() && is_same_empty(), "what is refused changes nothing");
        return;
    }
    CLAIM(is_new_second
              ? peer.asked.second == moment.now && peer.asked.replies == 1
              : peer.asked.second == before.asked.second &&
                    peer.asked.replies == before.asked.replies + 1,
          "every reply counts");
    CLAIM(is_same_request() && is_same_answer() && peer.asked.is_due == before.asked.is_due,
          "otherwise it changes nothing about that");
    if (has_answer || !is_outside_of_datagram(&before.asked.first)) {
        REACHED("the answer goes to a copy, now or later");
        CLAIM(peer.asked.has_copy && is_outside_of_datagram(&peer.asked.copy),
              "it goes to where the copy came from, behind its header");
        CLAIM(is_same_empty() && peer.asked.state == before.asked.state, "and that is all");
    } else {
        REACHED("an acknowledgement once more");
        CLAIM(is_empty_message(NONA_COAP_ACK) && is_same_copy(), "the answer will go there");
        CLAIM(peer.asked.state ==
                  (before.asked.state == OPEN ? ACKNOWLEDGED : before.asked.state),
              "by itself");
    }
    end();
}

void step_receive_answer(void)
{
    receive();
    ASSUME(seen.is_read && nona_coap_is_response(seen.datagram.message.code) && seen.is_checked);
    const bool is_asked_for = is_open(before.asking.state) &&
                              same_token(&before.asking.token, seen.datagram.token);
    CLAIM(is_same_asked() && is_same_news() && are_same_followers(),
          "an answer says nothing about what the other node has asked");
    CLAIM(seen.datagram.type != NONA_COAP_ACK ||
              (is_asked_for && seen.datagram.id == before.asking.sending.id),
          "only the request can be acknowledged with an answer");
    if (seen.verdict != NONA_OSCORE_OK) {
        return;
    }
    CLAIM(seen.datagram.type == NONA_COAP_CON ? is_empty_message(NONA_COAP_ACK) : is_same_empty(),
          "it is acknowledged if it wants to be");
    const bool is_challenge =
        seen.code == CHALLENGE && echo.is_there && echo.size >= 1 && echo.size <= 7;
    CLAIM(peer.is_challenged ==
              (is_challenge ||
               (before.is_challenged && !(is_asked_for && before.asking.has_proof))),
          "the next request needs a proof until one has got through");
    if (!is_asked_for) {
        CLAIM(is_same_asking(), "the request goes on");
        CLAIM(received.kind ==
                  (observe.is_there && seen.code >> 5 == 2 ? NONA_PEER_NEWS : NONA_PEER_END),
              "a follow goes on, or ends");
        CLAIM(received.message.encoded.size > 0, "with news");
        if (received.kind == NONA_PEER_NEWS) {
            REACHED("a notification");
        }
    } else if (peer.asking.state != NOT_ASKING) {
        REACHED("a second version");
        CLAIM(is_challenge && seen.requests == 1 && received.kind == NONA_PEER_NOTHING &&
                  peer.asking.state == SENDING && peer.asking.content.size == 0 &&
                  peer.asking.has_proof &&
                  !has_gone_out(&peer.asking.sending) &&
                  peer.asking.sending.id == before.next_id,
              "it is a new message with the proof");
    } else {
        CLAIM(received.kind == (is_challenge ? NONA_PEER_RESTARTED
                                : observe.is_there && seen.code >> 5 == 2 && !are_same_follows()
                                    ? NONA_PEER_FOLLOW
                                    : NONA_PEER_ANSWER),
              "the application hears what came of it");
        CLAIM((received.message.encoded.size > 0) == !is_challenge, "and gets it");
        if (received.kind == NONA_PEER_FOLLOW) {
            REACHED("a follow");
            CLAIM(received.number == before.follows + 1 && peer.follows == received.number,
                  "it has a new number");
        }
        if (is_challenge) {
            REACHED("a request that is not repeated");
        }
    }
    bool has_room = false, is_there = false;
    for (size_t i = 0; i < places; i++) {
        const nona_peer_follow *follow = &follows[i], *then = &follows_before[i];
        const bool is_this = then->follow != 0 && !then->is_over && !is_asked_for &&
                             same_token(&then->token, seen.datagram.token);
        has_room = has_room || then->follow == 0;
        if (is_this && received.kind == NONA_PEER_NEWS) {
            CLAIM(received.number == then->follow && follow->follow == then->follow &&
                      !follow->is_over && follow->ends_at >= later(moment.now, 5 * SECOND),
                  "there is time for more news");
        } else if (is_this) {
            REACHED("the end of a follow");
            CLAIM(received.number == then->follow && follow->follow == 0, "this one is over");
        } else if (then->follow != 0) {
            CLAIM(is_challenge && seen.is_older[i]
                      ? follow->follow == then->follow && follow->is_over
                      : is_same_follow(i),
                  "the others go on, unless they are from before a restart");
        } else if (follow->follow != 0) {
            is_there = true;
            CLAIM(received.kind == NONA_PEER_FOLLOW && follow->follow == received.number &&
                      is_equal(&follow->token, &before.asking.token) && !follow->is_over &&
                      follow->ends_at >= later(moment.now, 5 * SECOND),
                  "a new one has a place of its own");
        }
    }
    CLAIM(is_there == (received.kind == NONA_PEER_FOLLOW), "and only then there is one");
    CLAIM(!is_asked_for || is_challenge || !observe.is_there || seen.code >> 5 != 2 || !has_room ||
              is_there,
          "a follow begins if there is room for it");
}

/* What is due */

static bool is_due(const nona_peer_sending *sending)
{
    return !has_gone_out(sending) || moment.now >= sending->due;
}

/*
 * How much a message can still make nona_peer_poll say at this time: once for each place. It
 * counts one more before that begins, so that the count gets smaller with every datagram.
 */
static unsigned count_places(const nona_peer_sending *sending)
{
    return (is_due(sending) ? MOST_PLACES : 0) +
           (sending->place > 0 ? MOST_PLACES - sending->place : 0);
}

/* What nona_peer_poll can still say at this time, or more. */
static unsigned count_what_is_due(void)
{
    unsigned count = peer.has_empty + (peer.storing == 0) +
                     (peer.asked.state != NOT_ASKED && peer.asked.is_due) +
                     (peer.asked.size > 0 && peer.asked.has_copy);
    switch (peer.asked.state) {
    case OPEN: count += moment.now >= peer.asked.at; break;
    /* Its challenge can go to where a copy came from, too. */
    case UNPROVEN: count += moment.now >= peer.asked.at ? MOST_PLACES + 2 : 0; break;
    case SEPARATE: count += count_places(&peer.asked.sending); break;
    default: break;
    }
    count += peer.asking.state == LOST;
    count += is_open(peer.asking.state) ? count_places(&peer.asking.sending) : 0;
    count += peer.news.is_there ? count_places(&peer.news.sending) : 0;
    for (size_t i = 0; i < places; i++) {
        const nona_peer_follow *follow = &follows[i];
        count += followers[i].is_behind;
        count += follow->follow != 0 && (follow->is_over || moment.now >= follow->ends_at);
    }
    return count;
}

/*
 * The next place to which a message has to go, after it has gone to this one and to all before
 * that. 0 means that there is none. The places are where it goes at first, and then every
 * other address that this node knows.
 */
static uint8_t next_place(const nona_peer_sending *sending, const nona_address *first)
{
    const nona_address *seen_at = &peer.seen, *given = &peer.given, *other = &peer.other;
    const bool is_there[MOST_PLACES] = {
        false,
        seen_at->size > 0 && !same_address(seen_at, first),
        given->size > 0 && !same_address(given, first) && !same_address(given, seen_at),
        other->size > 0 && !same_address(other, first) && !same_address(other, given),
    };
    for (uint8_t place = 1; place < MOST_PLACES; place++) {
        if (sending->place > 0 && sending->place <= place && is_there[place]) {
            return place;
        }
    }
    return 0;
}

static const nona_address *where(uint8_t place)
{
    return place == 1 ? &peer.seen : place == 2 ? &peer.given : &peer.other;
}

static bool is_given_up(const nona_peer_sending *then)
{
    return has_gone_out(then) && moment.now >= then->due &&
           (then->left == 0 || moment.now > then->latest);
}

/* A message has gone to its first place: *then is how it was before. */
static void went_out(const nona_peer_sending *then, const nona_peer_sending *now)
{
    CLAIM(now->place == (then->left < MOST_TIMES), "only what is repeated goes to the others");
    CLAIM(then->left > 0 && now->left == then->left - 1, "it goes out five times at most");
    if (then->left == MOST_TIMES) {
        CLAIM(now->wait >= 2 * SECOND && now->wait <= 3 * SECOND, "the first wait");
        CLAIM(now->latest == later(moment.now, 45 * SECOND), "it has 45 seconds");
    } else {
        CLAIM(moment.now >= then->due && moment.now <= then->latest, "it is time for it");
        CLAIM(now->wait == 2 * then->wait, "the wait gets longer every time");
        CLAIM(now->latest == then->latest, "the end stays where it is");
    }
    CLAIM(now->due == later(moment.now, now->wait) && now->id == then->id, "the next time");
}

/* Where a message goes, and when. The other steps rely on this through a model. */
void step_send_message(void)
{
    peer = nondet_peer();
    moment = nondet_moment();
    nona_peer_sending sending = peer.news.sending;
    const nona_address first = nondet_address();
    ASSUME(holds_for_addresses() && is_sending(&sending) && is_address(&first));
    const nona_peer_sending then = sending;
    nona_peer_due due = {.kind = NONA_PEER_IDLE};
    const step result = send_message(&peer, &sending, moment, &first, &due);

    CLAIM(is_sending(&sending), "what was true is still true");
    CLAIM((due.kind == NONA_PEER_SEND) == (result == GOES_OUT), "the caller hears of it");
    const uint8_t place = next_place(&then, &first);
    if (place > 0) {
        REACHED("another place");
        CLAIM(result == GOES_OUT && same_address(&due.address, where(place)),
              "what is repeated goes to every address that this node knows");
        CLAIM(sending.place == (place + 1) % MOST_PLACES, "and once each time");
        sending.place = then.place;
        CLAIM(is_same_sending(&then, &sending), "that is not another time");
        return;
    }
    if (result == GOES_OUT) {
        REACHED("the first place");
        CLAIM(is_somewhere(&first) && same_address(&due.address, &first), "it goes there");
        went_out(&then, &sending);
    } else if (result == WAITS) {
        REACHED("a wait");
        CLAIM(has_gone_out(&then) && moment.now < then.due, "it is not time yet");
        CLAIM(sending.place == 0, "and no place has been left out");
        sending.place = then.place;
        CLAIM(is_same_sending(&then, &sending), "and nothing else has changed");
    } else {
        REACHED("the end");
        CLAIM(is_given_up(&then) || (first.size == 0 && is_due(&then)), "nobody gives up early");
    }
}

/* Whether this is the answer to the last request behind this header. */
static bool is_answer_behind(nona_bytes datagram, uint8_t type, uint16_t id,
                             const nona_token *token)
{
    const uint8_t *data = datagram.data, *memory = peer.memory.answer.data;
    if (data != memory + (NONA_COAP_MAX_TOKEN_SIZE - token->size) ||
        datagram.size != NONA_COAP_EMPTY_SIZE - 1 + token->size + peer.asked.size) {
        return false;
    }
    const nona_bytes token_in_datagram = {data + NONA_COAP_EMPTY_SIZE, token->size};
    return data[0] == (0x40 | type << 4 | token->size) && data[1] == peer.asked.code &&
           (data[2] << 8 | data[3]) == id && same_token(token, token_in_datagram);
}

/* What nona_peer_poll has said. */
static nona_peer_due due;

/* If there is no other address, no place is left. That is no change. */
static void before_without_place(const nona_peer_sending *sending)
{
    nona_peer_sending *then = sending == &peer.asked.sending    ? &before.asked.sending
                              : sending == &peer.asking.sending ? &before.asking.sending
                                                                : &before.news.sending;
    then->place = 0;
}

static struct {
    bool is_empty, is_request, is_news; /* which datagram goes out ... */
    bool is_to_first, is_to_copy, is_separate;
    bool is_news_over, is_answer_over; /* ... and what is given up */
    size_t behind, silent;
} went;

static void an_empty_message_went_out(void)
{
    CLAIM(due.datagram.size == NONA_COAP_EMPTY_SIZE && !peer.has_empty, "it goes once");
    if (before.has_empty) {
        CLAIM(same_address(&due.address, &before.empty_to) && is_same_asked() &&
                  peer.empty[0] == before.empty[0] && peer.empty[2] == before.empty[2] &&
                  peer.empty[3] == before.empty[3],
              "it is the one that was wanted");
        return;
    }
    CLAIM(before.asked.state == OPEN && peer.asked.state == ACKNOWLEDGED &&
              moment.now >= before.asked.at && is_same_request() &&
              same_address(&due.address, &before.asked.first.address),
          "it was due");
    CLAIM(peer.empty[0] == 0x60 && peer.empty[1] == 0 &&
              (peer.empty[2] << 8 | peer.empty[3]) == before.asked.first.id,
          "it acknowledges the request");
}

static void an_answer_went_out(void)
{
    const nona_peer_outside *first = &peer.asked.first, *copy = &before.asked.copy;
    const nona_peer_sending *sending = &peer.asked.sending;
    const bool is_confirmable = first->type == NONA_COAP_CON, is_new = seen.challenges == 1;
    CLAIM(peer.asked.size > 0 && is_same_request(), "there is an answer");
    if (before.asked.is_due || (is_new && !is_confirmable)) {
        went.is_to_first = true;
        CLAIM(!peer.asked.is_due && peer.asked.state == DONE && is_same_copy(), "it goes once");
        CLAIM(is_answer_behind(due.datagram, is_confirmable ? NONA_COAP_ACK : NONA_COAP_NON,
                               is_confirmable ? first->id : sending->id, &first->token),
              "behind the header that it needs");
        CLAIM(same_address(&due.address, &first->address), "to where the request came from");
    } else if (before.asked.has_copy) {
        went.is_to_copy = true;
        CLAIM(!peer.asked.has_copy && (is_new || is_same_sending(sending, &before.asked.sending)),
              "it goes once");
        CLAIM(is_answer_behind(due.datagram, NONA_COAP_ACK, copy->id, &copy->token) &&
                  same_address(&due.address, &copy->address),
              "to where the copy came from, behind its header");
    } else {
        went.is_separate = true;
        CLAIM(peer.asked.state == SEPARATE, "until it is acknowledged");
        CLAIM(seen.sent == sending, "it was due");
        CLAIM(is_answer_behind(due.datagram, NONA_COAP_CON, sending->id, &first->token),
              "with the token of the request");
    }
}

/* Nothing goes out, and nothing is given up. */
static void there_is_nothing_to_do(void)
{
    const bool is_wait = due.kind == NONA_PEER_WAIT;
    CLAIM(!is_wait || due.number > moment.now || moment.now == UINT64_MAX,
          "there is really nothing to do, as long as there is time");
    CLAIM(peer.asking.state == NOT_ASKING || (is_wait && due.number <= peer.asking.sending.due),
          "a request always comes to an end");
    CLAIM(!peer.news.is_there || (is_wait && due.number <= peer.news.sending.due),
          "so does a notification");
    CLAIM(peer.asked.state != SEPARATE || (is_wait && due.number <= peer.asked.sending.due),
          "and an answer");
    CLAIM(peer.asked.state != OPEN || (is_wait && due.number <= peer.asked.at),
          "and an acknowledgement does not wait for ever");
    CLAIM(peer.asked.state != UNPROVEN || (is_wait && due.number <= peer.asked.at),
          "neither does a challenge");
    CLAIM((peer.asking.state != SENDING || peer.asking.sending.place == 0) &&
              (peer.asked.state != SEPARATE || peer.asked.sending.place == 0) &&
              (!peer.news.is_there || peer.news.sending.place == 0),
          "no place has been left out");
    CLAIM(!peer.has_empty && (peer.asked.state == NOT_ASKED || !peer.asked.is_due) &&
              (peer.asked.size == 0 || !peer.asked.has_copy),
          "no reply waits");
    for (size_t i = 0; i < places; i++) {
        CLAIM(!followers[i].is_behind || peer.news.is_there || seen.number != NONA_OSCORE_OK,
              "no follower waits without a reason");
        CLAIM(follows[i].follow == 0 || (is_wait && due.number <= follows[i].ends_at),
              "and no follow lasts for ever");
    }
}

/*
 * Whether nothing has gone out for the other node's request, and what is due for it is still
 * due. All that can have happened is that its answer was given up, or that the library was not
 * able to protect a challenge.
 */
static bool is_nothing_forgotten(void)
{
    const bool is_failed = seen.answers > seen.challenges;
    if (before.asked.state == NOT_ASKED) {
        return peer.asked.state == NOT_ASKED;
    }
    return peer.asked.is_due == before.asked.is_due && is_same_copy() &&
           (went.is_answer_over ||
            (peer.asked.state == before.asked.state && (is_failed || is_same_request()) &&
             peer.asked.size == before.asked.size));
}

/* Whether the other node has a request here that something may be due for. */
static bool is_asked_something(void)
{
    return peer.asked.state != NOT_ASKED &&
           (peer.asked.state != DONE || peer.asked.is_due || peer.asked.has_copy);
}

/* Both halves of all cases go through this. */
static void poll(bool is_asked)
{
    begin();
    ASSUME(is_asked_something() == is_asked);
    const unsigned due_before = count_what_is_due();
    nona_peer_poll(&peer, moment, &due);

    const bool is_send = due.kind == NONA_PEER_SEND;
    went.is_empty = is_send && due.datagram.data == peer.empty;
    went.is_request = is_send && !went.is_empty && peer.asking.state == SENDING &&
                      is_same_place(due.datagram, before.asking.datagram);
    went.is_news = is_send && !went.is_empty && !went.is_request && peer.news.is_there &&
                   is_same_place(due.datagram, before.news.datagram);
    const nona_address *home = home_before();
    CLAIM(!is_send || is_somewhere(&due.address), "a datagram goes somewhere");
    if (went.is_empty) {
        an_empty_message_went_out();
    } else if (went.is_request) {
        CLAIM(seen.sent == &peer.asking.sending, "it was due");
    } else if (went.is_news) {
        CLAIM(seen.sent == &peer.news.sending, "it was due");
    } else if (is_send) {
        an_answer_went_out();
    }
    if (due.kind == NONA_PEER_IDLE || due.kind == NONA_PEER_WAIT) {
        there_is_nothing_to_do();
    } else {
        CLAIM(count_what_is_due() < due_before || moment.now == UINT64_MAX,
              "there is an end to what has to be done, as long as there is time");
    }

    /* Who is given up, and what changes only if it goes out. */
    CLAIM((due.kind == NONA_PEER_NO_ANSWER) ==
              (before.asking.state != NOT_ASKING && peer.asking.state == NOT_ASKING),
          "the caller hears that there is no answer");
    if (due.kind == NONA_PEER_NO_ANSWER) {
        CLAIM(before.asking.state == LOST ||
                  (before.asking.state == HEARD && moment.now >= before.asking.sending.due) ||
                  (before.asking.state == SENDING &&
                   (is_given_up(&before.asking.sending) ||
                    (home->size == 0 && is_due(&before.asking.sending)))),
              "nobody gives up early");
    } else if (!went.is_request) {
        CLAIM(is_same_asking(), "otherwise the request stays as it is");
    }
    went.is_news_over = before.news.is_there && !peer.news.is_there;
    went.is_answer_over = before.asked.state == SEPARATE && peer.asked.state == DONE;
    CLAIM(!went.is_news_over || is_given_up(&before.news.sending) ||
              (went.is_answer_over && before.news.follow == before.asked.origin.number),
          "a notification has its time, or goes with the answer with which its follow began");
    CLAIM(!went.is_answer_over || is_given_up(&before.asked.sending), "so has an answer");
    const bool is_unanswered =
        due.kind == NONA_PEER_NO_ANSWER && before.asking.state != LOST;
    /* The application has not seen a request without a ticket, so this was a challenge. */
    const bool is_counted = went.is_answer_over && before.asked.ticket != 0;
    const uint64_t given_up = peer.given_up - before.given_up;
    CLAIM(given_up >= (uint64_t)is_unanswered + is_counted &&
              given_up <= (uint64_t)is_unanswered + is_counted + went.is_news_over,
          "what is given up is counted, but no challenge, and nothing else");
    CLAIM(peer.accepted == before.accepted, "nothing is accepted here");
    CLAIM(went.is_empty || peer.has_empty == before.has_empty, "an empty message is not forgotten");
    CLAIM(went.is_to_first || went.is_to_copy || went.is_separate ||
              (went.is_empty && !before.has_empty) || is_nothing_forgotten(),
          "nor is anything that a request needs");
    CLAIM(went.is_news || went.is_news_over || is_same_news(), "otherwise it stays as it is");
    CLAIM(seen.answers == 0 ||
              (before.asked.state == UNPROVEN && moment.now >= before.asked.at),
          "a challenge is not made before it is due");
    if (due.kind == NONA_PEER_STORE) {
        CLAIM(due.number > before.stored && before.storing == 0, "it is a new number");
        CLAIM(peer.storing == due.number && due.key == before.keys, "and it is wanted once");
    } else {
        CLAIM(peer.storing == before.storing, "and the caller hears of every one");
    }

    for (size_t i = 0; i < places; i++) {
        const nona_peer_follower *follower = &followers[i], *then = &followers_before[i];
        const uint64_t number = then->origin.number;
        const bool is_over = (went.is_news_over && number == before.news.follow) ||
                             (went.is_answer_over && number == before.asked.origin.number);
        if (!is_free(then) && is_over) {
            CLAIM(is_free(follower), "a follow is over if nobody acknowledges its news");
        } else if (!is_same_follower(i)) {
            went.behind++;
            CLAIM(due.kind == NONA_PEER_BEHIND && then->is_behind && !follower->is_behind &&
                      follower->told == then->told && follower->topic == due.number &&
                      !peer.news.is_there && seen.number == NONA_OSCORE_OK,
                  "now there is time for what is behind");
            for (size_t j = 0; j < places; j++) {
                CLAIM(!followers[j].is_behind || follower->told <= followers[j].told,
                      "whoever has waited longest is first");
            }
        }
        if (!is_same_follow(i)) {
            went.silent++;
            CLAIM(due.kind == NONA_PEER_SILENT && due.number == follows_before[i].follow &&
                      follows[i].follow == 0 &&
                      (follows_before[i].is_over || moment.now >= follows_before[i].ends_at),
                  "a follow is over, and the caller hears of it");
        }
    }
    CLAIM(went.silent == (due.kind == NONA_PEER_SILENT), "one at a time");
    CLAIM(went.behind == (due.kind == NONA_PEER_BEHIND), "and one topic");
    CLAIM(are_same_addresses() && same_address(&peer.given, &before.given) &&
              peer.is_challenged == before.is_challenged,
          "time alone teaches nothing");
    end();
}

void step_poll_asked(void)
{
    poll(true);
    if (went.is_empty && !before.has_empty) {
        REACHED("a request is acknowledged");
    }
    if (went.is_to_first) {
        REACHED("an answer goes out in an acknowledgement, or once");
    }
    if (went.is_to_copy) {
        REACHED("an answer goes to a copy");
    }
    if (went.is_separate) {
        REACHED("an answer goes out by itself");
    }
    if (went.is_answer_over) {
        REACHED("nobody has acknowledged an answer");
    }
    if (seen.challenges > 0) {
        REACHED("a late challenge");
    }
}

void step_poll_not_asked(void)
{
    poll(false);
    if (went.is_empty) {
        REACHED("an empty message");
    }
    if (went.is_request) {
        REACHED("a request goes out");
    }
    if (went.is_news) {
        REACHED("a notification goes out");
    }
    if (went.is_news_over) {
        REACHED("nobody has acknowledged a notification");
    }
    switch (due.kind) {
    case NONA_PEER_NO_ANSWER: REACHED("no answer"); break;
    case NONA_PEER_STORE: REACHED("a number to store"); break;
    case NONA_PEER_BEHIND: REACHED("a follower does not know the latest"); break;
    case NONA_PEER_SILENT: REACHED("there was no news"); break;
    case NONA_PEER_WAIT: REACHED("something to wait for"); break;
    case NONA_PEER_IDLE: REACHED("nothing to do"); break;
    default: break;
    }
}

/* The second version of a request. The models of the writer look at what it gets. */

static struct {
    bool is_begun, has_payload, is_finished;
    uint16_t number; /* of the last option */
    uint32_t echoes, others;
} written;
static uint32_t options_read; /* others than Echo */
static nona_bytes echo_wanted;

void step_copy_with_echo(void)
{
    written.is_begun = written.has_payload = written.is_finished = false;
    written.number = 0;
    written.echoes = written.others = options_read = 0;
    nona_coap_message request = {.code = nondet_byte(), .payload = any_bytes()};
    request.options.left.size = nondet_size();
    echo_wanted = any_bytes();
    const nona_buffer out = any_buffer();
    const nona_bytes copy = copy_with_echo(request, echo_wanted, out);
    REACHED("a second version");
    CLAIM(written.is_begun && written.has_payload && written.is_finished, "it is a whole message");
    CLAIM(written.echoes == 1, "it has one Echo option");
    CLAIM(written.others == options_read, "and all options that the request had besides");
    CLAIM(copy.size <= out.size, "it fits");
}

/*
 * What send_message does, as step_send_message proves it. Only the place is left open: it can
 * be any other one that comes later, or there is none.
 */
step model_send_message(const nona_peer *of, nona_peer_sending *sending, nona_moment at,
                        const nona_address *first, nona_peer_due *out)
{
    const nona_address *right =
        sending == &peer.asked.sending ? &peer.asked.first.address : home_before();
    CLAIM(of == &peer && at.now == moment.now && same_address(first, right),
          "an answer goes to where its request came from, and the rest to the other node");
    CLAIM(is_sending(sending), "everything is as it should be");
    const uint8_t place = nondet_byte();
    ASSUME(place < MOST_PLACES);
    if (sending->place > 0 && place >= sending->place) {
        sending->place = (place + 1) % MOST_PLACES;
        out->address = nondet_address();
        ASSUME(is_somewhere(&out->address));
    } else {
        sending->place = 0;
        before_without_place(sending);
        const step now = take_step(sending, at);
        if (now != GOES_OUT || first->size == 0) {
            return now == GOES_OUT ? IS_GIVEN_UP : now;
        }
        out->address = *first;
    }
    seen.sent = sending;
    out->kind = NONA_PEER_SEND;
    return GOES_OUT;
}

/* The models: comparing, without a loop that depends on a size. The two steps show that
 * the result is the same. */

bool model_same_token(const nona_token *a, nona_bytes b)
{
    bool is_same = a->size == b.size;
    for (size_t i = 0; i < NONA_COAP_MAX_TOKEN_SIZE; i++) {
        is_same = is_same && (i >= b.size || a->bytes[i] == b.data[i]);
    }
    return is_same;
}

void step_same_address(void)
{
    const nona_address a = nondet_address(), b = nondet_address();
    ASSUME(is_address(&a) && is_address(&b));
    const bool is_same = same_address(&a, &b);
    if (is_same) {
        REACHED("the same address");
    }
    CLAIM(is_same == model_same_address(&a, &b), "the model compares addresses in the same way");
}

void step_same_token(void)
{
    nona_token a = {.size = nondet_byte()};
    for (size_t i = 0; i < sizeof a.bytes; i++) {
        a.bytes[i] = nondet_byte();
    }
    const nona_bytes b = any_bytes();
    ASSUME(is_token(&a) && b.size <= NONA_COAP_MAX_TOKEN_SIZE);
    const bool is_same = same_token(&a, b);
    if (is_same) {
        REACHED("the same token");
    }
    CLAIM(is_same == model_same_token(&a, b), "the model compares tokens in the same way");
}

/* It stands for the comparison with what has arrived. */
bool model_has_tag(nona_bytes sealed, const uint8_t *tag)
{
    CLAIM(is_same_place(sealed, seen.datagram.message.payload) && tag == peer.asked.tag,
          "what has arrived is compared with the last request");
    return seen.is_copy;
}

void step_has_tag(void)
{
    const nona_bytes sealed = any_bytes();
    uint8_t tag[8];
    const bool is_same = has_tag(sealed, tag);
    const size_t at = nondet_size();
    ASSUME(at < sizeof tag);
    if (is_same) {
        REACHED("the same tag");
        CLAIM(sealed.size >= 8 && tag[at] == sealed.data[sealed.size - 8 + at],
              "every byte counts");
    } else if (sealed.size == sizeof tag) {
        REACHED("another tag");
        bool is_any_different = false;
        for (size_t i = 0; i < sizeof tag; i++) {
            is_any_different = is_any_different || tag[i] != sealed.data[i];
        }
        CLAIM(is_any_different, "and nothing else");
    }
}

/* The models: CoAP */

static bool is_readable(nona_bytes bytes)
{
    return bytes.size == 0 || __CPROVER_r_ok(bytes.data, bytes.size);
}

static bool is_writable(nona_buffer buffer)
{
    return buffer.size == 0 || __CPROVER_w_ok(buffer.data, buffer.size);
}

/* Writes a byte anywhere. It can be any byte, so this stands for all that could happen. */
static void scribble(nona_buffer buffer)
{
    const size_t at = nondet_size();
    if (at < buffer.size) {
        buffer.data[at] = nondet_byte();
    }
}

/* Divides what comes after the first bytes into options and a payload. */
static void divide(nona_bytes encoded, size_t start, nona_coap_message *message)
{
    const size_t options = nondet_size();
    ASSUME(start <= encoded.size && options <= encoded.size - start);
    message->options.left = (nona_bytes){encoded.data + start, options};
    message->options.number = 0;
    message->payload = (nona_bytes){encoded.data + start + options, encoded.size - start - options};
}

nona_coap_status model_nona_coap_read(nona_bytes encoded, nona_coap_message *message)
{
    CLAIM(is_readable(encoded), "nona_coap_read gets a message");
    *message = (nona_coap_message){0};
    if (encoded.size == 0 || nondet_bool()) {
        return NONA_COAP_TRUNCATED;
    }
    message->encoded = encoded;
    message->code = encoded.data[0];
    divide(encoded, 1, message);
    return NONA_COAP_OK;
}

nona_coap_status model_nona_coap_read_datagram(nona_bytes encoded, nona_coap_datagram *datagram)
{
    static bool is_unreadable;
    CLAIM(is_readable(encoded), "nona_coap_read_datagram gets a datagram");
    *datagram = seen.datagram;
    if (seen.is_read) {
        return NONA_COAP_OK; /* whoever looks again finds the same */
    }
    is_unreadable = is_unreadable || encoded.size < 4 || nondet_bool();
    if (is_unreadable) {
        return NONA_COAP_TRUNCATED;
    }
    const uint8_t type = nondet_byte(), code = nondet_byte();
    const size_t token = nondet_size();
    ASSUME(token <= NONA_COAP_MAX_TOKEN_SIZE && token <= encoded.size - 4 && type <= 3);
    if (code == NONA_COAP_EMPTY) {
        ASSUME(type != NONA_COAP_NON && encoded.size == 4);
    } else {
        ASSUME(type != NONA_COAP_RST && (nona_coap_is_response(code) ||
                                         (nona_coap_is_request(code) && type != NONA_COAP_ACK)));
    }
    datagram->type = type;
    datagram->id = nondet_uint16();
    datagram->token = (nona_bytes){encoded.data + 4, token};
    datagram->message.code = code;
    divide(encoded, 4 + token, &datagram->message);
    seen.is_read = true;
    seen.datagram = *datagram;
    return NONA_COAP_OK;
}

size_t model_nona_coap_find(nona_coap_options options, uint16_t number, nona_bytes *value)
{
    if (number == NONA_COAP_OSCORE) {
        return seen.is_protected;
    }
    CLAIM(number == NONA_COAP_OBSERVE || number == NONA_COAP_MAX_AGE || number == NONA_COAP_ECHO,
          "no other option matters");
    const struct option *option = number == NONA_COAP_OBSERVE   ? &observe
                                  : number == NONA_COAP_MAX_AGE ? &max_age
                                                                : &echo;
    if (!option->is_there) {
        return 0;
    }
    ASSUME(option->at <= options.left.size && option->size <= options.left.size - option->at);
    *value = (nona_bytes){options.left.data + option->at, option->size};
    return option->is_single ? 1 : 2;
}

nona_bytes model_copy_with_echo(nona_coap_message request, nona_bytes value, nona_buffer out)
{
    CLAIM(is_readable(request.encoded) && is_readable(value) && is_writable(out) &&
              !__CPROVER_same_object(request.encoded.data, out.data),
          "copy_with_echo gets a request and room for another one");
    scribble(out);
    const size_t size = nondet_size();
    if (size == 0 || size > out.size) {
        return (nona_bytes){NULL, 0};
    }
    out.data[0] = request.code;
    return (nona_bytes){out.data, size};
}

/* The models: writing, for step_copy_with_echo */

bool model_nona_coap_next(nona_coap_options *options, nona_coap_option *option)
{
    if (options->left.size == 0) {
        return false;
    }
    options->left.size--;
    const uint16_t number = nondet_uint16();
    ASSUME(number >= options->number);
    options->number = number;
    *option = (nona_coap_option){number, {NULL, 0}};
    if (number != NONA_COAP_ECHO) {
        ASSUME(options_read < UINT32_MAX);
        options_read++;
    }
    return true;
}

void model_nona_coap_begin(nona_coap_writer *writer, nona_buffer buffer, uint8_t code)
{
    (void)code;
    CLAIM(is_writable(buffer), "nona_coap_begin gets a buffer");
    *writer = (nona_coap_writer){.buffer = buffer};
    written.is_begun = true;
}

void model_nona_coap_put_option(nona_coap_writer *writer, uint16_t number, nona_bytes value)
{
    (void)writer;
    CLAIM(written.is_begun && !written.has_payload && number >= written.number,
          "the options are in order");
    written.number = number;
    if (number == NONA_COAP_ECHO) {
        CLAIM(value.data == echo_wanted.data && value.size == echo_wanted.size,
              "it is the new one");
        written.echoes++;
    } else {
        written.others++;
    }
}

void model_nona_coap_put_payload(nona_coap_writer *writer, nona_bytes payload)
{
    (void)writer, (void)payload;
    written.has_payload = true;
}

nona_coap_status model_nona_coap_finish(const nona_coap_writer *writer, nona_coap_message *message)
{
    written.is_finished = true;
    *message = (nona_coap_message){0};
    const size_t size = nondet_size();
    if (size > writer->buffer.size) {
        return NONA_COAP_NO_SPACE;
    }
    message->encoded = (nona_bytes){writer->buffer.data, size};
    return NONA_COAP_OK;
}

/* The models: OSCORE */

static nona_oscore_status any_refusal(void)
{
    const uint8_t status = nondet_byte();
    ASSUME(status > NONA_OSCORE_UNPROVEN && status <= NONA_OSCORE_FAILED);
    return status;
}

static bool is_about_numbers(nona_oscore_status status)
{
    return status == NONA_OSCORE_WORN_OUT || status == NONA_OSCORE_STORE_FIRST;
}

/* A protected message, which goes to the beginning of this buffer. */
static nona_oscore_status any_protection(nona_bytes content, nona_buffer out,
                                         nona_coap_message *result)
{
    CLAIM(is_readable(content) && is_writable(out) &&
              (content.size == 0 || out.size == 0 ||
               !__CPROVER_same_object(content.data, out.data)),
          "OSCORE gets a message and room for another one");
    *result = (nona_coap_message){0};
    scribble(out);
    const size_t size = nondet_size();
    if (numbers == 0 || size == 0 || size > out.size || peer.context.aead == 0) {
        const nona_oscore_status refusal = any_refusal();
        ASSUME(is_about_numbers(refusal) == (numbers == 0));
        if (refusal == NONA_OSCORE_FAILED) {
            numbers--; /* it may be used up all the same */
            has_failed = true;
        }
        return refusal;
    }
    numbers--;
    result->encoded = (nona_bytes){out.data, size};
    result->code = out.data[0];
    return NONA_OSCORE_OK;
}

/* While a request waits for its answer, everything else needs two numbers (section 1.7). */
nona_oscore_status nona_oscore_has_numbers(const nona_oscore_context *context, uint32_t count)
{
    const uint8_t state = peer.asked.state;
    const bool is_waiting = state == OPEN || state == ACKNOWLEDGED || state == UNPROVEN;
    CLAIM(context == &peer.context && count == (is_waiting ? 2 : 1),
          "one number stays free for the answer that is owed");
    seen.number = NONA_OSCORE_OK;
    if (nondet_bool() || numbers < count) {
        seen.number = any_refusal();
        ASSUME(seen.number == NONA_OSCORE_FAILED || is_about_numbers(seen.number));
        ASSUME(is_about_numbers(seen.number) == (numbers < count));
    }
    return seen.number;
}

static bool is_behind_header(nona_buffer out, nona_buffer memory)
{
    return out.size == 0 || (out.data == memory.data + NONA_COAP_HEADROOM &&
                             out.size == memory.size - NONA_COAP_HEADROOM);
}

nona_oscore_status nona_oscore_protect_request(nona_oscore_context *context, nona_bytes request,
                                               nona_coap_options outer, nona_buffer out,
                                               nona_coap_message *result,
                                               nona_oscore_exchange *exchange)
{
    CLAIM(context == &peer.context && outer.left.size == 0, "it is for this node");
    CLAIM(peer.asking.state == NOT_ASKING && is_behind_header(out, peer.memory.request),
          "the last request does not need its memory any more");
    if (is_open(before.asking.state)) {
        CLAIM(before.asking.content.size > 0, "there is no third version");
        CLAIM(does_no_harm(before.asking.content.data[0]),
              "whatever could do harm is not repeated");
        CLAIM(request.data[0] == before.asking.content.data[0], "it asks for the same");
        CLAIM(echo.is_there && echo.size >= 1 && echo.size <= 7, "there was a challenge");
    }
    CLAIM(seen.number == NONA_OSCORE_OK, "there is a number for it");
    seen.requests++; /* the memory may have changed */
    const nona_oscore_status status = any_protection(request, out, result);
    if (status != NONA_OSCORE_OK) {
        return status;
    }
    *exchange = any_exchange();
    ASSUME(exchange->number >= unused && exchange->number < UINT64_C(1) << 20);
    unused = exchange->number + 1;
    return NONA_OSCORE_OK;
}

nona_oscore_status nona_oscore_protect_response(nona_oscore_context *context,
                                                const nona_oscore_origin *origin,
                                                nona_bytes response, nona_buffer out,
                                                nona_coap_message *result)
{
    CLAIM(context == &peer.context, "it is for this node");
    if (origin == &peer.asked.origin) {
        CLAIM(peer.asked.state == OPEN || peer.asked.state == ACKNOWLEDGED, "one answer each");
        CLAIM(is_behind_header(out, peer.memory.answer), "answers have their place");
        seen.answers++;
    } else {
        CLAIM(!peer.news.is_there && is_behind_header(out, peer.memory.news),
              "the last notification does not need its memory any more");
        CLAIM(seen.number == NONA_OSCORE_OK, "there is a number for it");
        seen.news++;
    }
    const nona_oscore_status status = any_protection(response, out, result);
    /* That is what step_protect_response in replay.c claims. */
    ASSUME(status != NONA_OSCORE_OK || !observe.is_there ||
           (origin->follows && can_begin(&observe)));
    return status;
}

nona_oscore_status nona_oscore_challenge(nona_oscore_context *context,
                                         const nona_oscore_origin *origin, nona_buffer out,
                                         nona_coap_message *result)
{
    CLAIM(context == &peer.context && origin == &peer.asked.origin && peer.asked.state == UNPROVEN,
          "it is for the last request");
    CLAIM(is_behind_header(out, peer.memory.answer), "answers have their place");
    CLAIM(seen.challenges == 0 && (!before.has_challenged ||
                                   moment.now >= later(before.challenged_at, 10 * SECOND)),
          "there are ten seconds between two challenges");
    seen.answers++;
    const nona_oscore_status status =
        any_protection((nona_bytes){NULL, 0}, out, result);
    if (status == NONA_OSCORE_OK) {
        seen.challenges++;
    }
    return status;
}

/* What was protected: any message, at the beginning of this buffer. */
static nona_oscore_status any_content(nona_coap_message protected, nona_buffer out,
                                      nona_coap_message *result)
{
    CLAIM(seen.is_read && !seen.is_checked && is_readable(protected.payload) && is_writable(out),
          "OSCORE gets what has arrived, and room for the content");
    *result = (nona_coap_message){0};
    seen.is_checked = true;
    scribble(out);
    const size_t size = nondet_size();
    if (size == 0 || size > out.size || !seen.is_protected || peer.context.aead == 0) {
        return any_refusal();
    }
    result->encoded = (nona_bytes){out.data, size};
    result->code = out.data[0];
    seen.code = result->code;
    divide(result->encoded, 1, result);
    return NONA_OSCORE_OK;
}

nona_oscore_status nona_oscore_verify_request(nona_oscore_context *context,
                                              nona_coap_message protected, nona_buffer out,
                                              nona_coap_message *result, nona_oscore_origin *origin)
{
    CLAIM(context == &peer.context, "it is for this node");
    seen.verdict = any_content(protected, out, result);
    if (seen.verdict == NONA_OSCORE_OK && nondet_bool()) {
        *result = (nona_coap_message){0};
        seen.verdict = NONA_OSCORE_UNPROVEN;
    }
    if (seen.verdict == NONA_OSCORE_OK || seen.verdict == NONA_OSCORE_UNPROVEN) {
        ASSUME(protected.payload.size > 8); /* its tag, and at least a code */
        ASSUME(numbers > 0);                /* for its answer */
        *origin = any_origin();
        ASSUME(origin->number >= arrived && origin->number < UINT64_C(1) << 40);
        arrived = origin->number + 1;
    }
    return seen.verdict;
}

bool nona_oscore_is_older(const nona_oscore_exchange *exchange, nona_coap_message message)
{
    CLAIM(seen.is_checked && message.payload.data == seen.datagram.message.payload.data,
          "it is about the message that was accepted");
    for (size_t i = 0; i < places; i++) {
        if (exchange == &follows[i].exchange) {
            return seen.is_older[i];
        }
    }
    CLAIM(false, "nothing else is followed");
    return false;
}

bool nona_oscore_is_stated_in(const nona_oscore_context *context, nona_coap_message request)
{
    CLAIM(context == &peer.context && is_readable(request.payload), "it is for this node");
    return nondet_bool();
}

nona_oscore_status nona_oscore_verify_response(nona_oscore_context *context,
                                               nona_oscore_exchange *exchange,
                                               nona_coap_message protected, nona_buffer out,
                                               nona_coap_message *result)
{
    CLAIM(context == &peer.context, "it is for this node");
    seen.verdict = any_content(protected, out, result);
    if (seen.verdict == NONA_OSCORE_OK) {
        ASSUME(nona_coap_is_response(result->code) && (exchange->follows || !observe.is_there));
        exchange->latest = nondet_uint64();
    }
    return seen.verdict;
}

nona_bytes nona_oscore_echo(const nona_oscore_context *context)
{
    const size_t size = nondet_size();
    ASSUME(size <= sizeof context->echo);
    return (nona_bytes){context->echo, size};
}

uint64_t nona_oscore_left(const nona_oscore_context *context)
{
    (void)context;
    return nondet_uint64();
}

nona_oscore_status nona_oscore_reserve(nona_oscore_context *context, uint32_t count,
                                       uint64_t *number)
{
    (void)context;
    CLAIM(count == 100, "a hundred at a time");
    if (nondet_bool()) {
        return any_refusal();
    }
    *number = nondet_uint64();
    return NONA_OSCORE_OK;
}

void nona_oscore_stored(nona_oscore_context *context, uint64_t number)
{
    CLAIM(context == &peer.context, "there is only one");
    seen.stored++;
    seen.last_stored = number;
}

nona_oscore_status nona_oscore_start(nona_oscore_context *context,
                                     const nona_oscore_parameters *parameters, uint64_t stored)
{
    CLAIM(context == &peer.context, "there is only one");
    seen.is_wiped_first = seen.wiped > 0;
    seen.begun++;
    seen.parameters = parameters;
    seen.last_stored = stored;
    *context = nondet_peer().context;
    ASSUME(is_id(&context->sender_id) && is_id(&context->recipient_id));
    if (nondet_bool()) {
        context->aead = 0; /* without a start there is no key */
        return any_refusal();
    }
    ASSUME(context->aead != 0);
    return NONA_OSCORE_OK;
}

bool nona_oscore_is_half_worn(const nona_oscore_context *context)
{
    CLAIM(context == &peer.context, "there is only one");
    return nondet_bool();
}

bool nona_oscore_is_worn_out(const nona_oscore_context *context)
{
    CLAIM(context == &peer.context, "there is only one");
    return nondet_bool();
}

void nona_oscore_stop(nona_oscore_context *context)
{
    CLAIM(context == &peer.context, "there is only one");
    context->aead = 0;
    seen.wiped++;
}
