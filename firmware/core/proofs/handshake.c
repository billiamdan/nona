/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The proof that both sides of a handshake keep the rules of spec/02-session.md, sections 3.4
 * to 3.12: whatever arrives, whatever the caller does, whatever time it is, and in any order.
 *
 * It works by induction, as in replay.c and peer.c. node_holds() and head_holds() say what is
 * true of a node and of a Head between two calls. Every function that begins with "step_" is a
 * proof of its own, for CBMC: it starts from anything for which that is true, makes one call,
 * and shows that the rules are kept and that it is still true. It is true at the start. So it is
 * true after any number of calls.
 *
 * What is proved is src/handshake.c as it is. Its neighbours are models, at the end of this
 * file. They do whatever the real ones can do according to coap.c, cbor.c and edhoc.c in this
 * folder, and more. Which bytes the messages have is a matter of the test vectors.
 *
 * A Head has at most two places and two nodes here. That is enough for one that something
 * happens to, and for another one to which nothing may happen.
 */

#include "../src/handshake.c"
#include "addresses.h"
#include "claims.h"

enum { PLACES = 2, NODES = 2 };

/* The numbers of the specification, once more, so that nobody changes them by accident. */
enum { A_MINUTE = 60000, A_SECOND = 1000, MOST_CALLS = 10, MOST_TIMES = 5, MOST_REPLIES = 3 };
enum { MOST_IN_VAIN = 16 }; /* handshakes with an address before it seems to be another Head's */

/* Where a request goes: to its first address, and to the six places at which the Head may be. */
enum { MOST_ADDRESSES = 1 + MOST_PLACES };

/* How far an edhoc is, as in edhoc.c. */
enum { NONE_YET, HAS_SENT_1, HAS_GOT_2, HAS_SENT_3, HAS_GOT_1, HAS_SENT_2, HAS_GOT_3, HAS_ENDED };

nona_node_handshake nondet_node(void);
nona_head_handshakes nondet_head(void);
nona_handshake_place nondet_place(void);
nona_handshake_known nondet_known(void);
nona_shared_key nondet_key(void);
nona_address nondet_address(void);
nona_edhoc_id nondet_id(void);
nona_edhoc_message_3 nondet_message_3(void);
nona_peer_health nondet_health(void);

/* What the models have seen. */
static struct {
    int running;             /* handshakes in EDHOC: how many more than before */
    bool is_accepted;        /* message 3 or message 4 */
    const uint8_t *with_key; /* and this was the shared key */
    nona_coap_datagram datagram;
    bool is_read, is_path, is_protected, has_critical;
    nona_bytes name;  /* that of the shared key in message 3 */
    unsigned tried;   /* keys */
    bool begins; /* a payload with message 1, if it has any */
    enum { ANYTHING, REQUESTS, ANSWERS } sort; /* what arrives */
    unsigned written; /* datagrams */
    uint8_t code;     /* of the last one */
    uint32_t pause;   /* the last one that got its random part ... */
    uint32_t drawn;   /* ... and how long it is with that */
    unsigned draws;   /* how often that was, and the same for the first time */
    uint32_t first_pause, first_drawn;
} seen;

/* What is true at any time */

static bool is_somewhere(const nona_address *address)
{
    return address->size > 0 && address->size <= NONA_MAX_ADDRESS_SIZE;
}

static bool is_address(const nona_address *address)
{
    return address->size == 0 || is_somewhere(address);
}

static bool is_id(const nona_edhoc_id *id)
{
    return id->size <= NONA_EDHOC_MAX_ID_SIZE;
}

static bool is_edhoc(const nona_edhoc *edhoc, uint8_t step)
{
    return edhoc->step == step && is_id(&edhoc->own_id) && is_id(&edhoc->other_id);
}

static bool is_sending(const nona_peer_sending *sending)
{
    if (sending->left > MOST_TIMES || sending->place >= MOST_ADDRESSES) {
        return false;
    }
    const uint8_t gone_out = MOST_TIMES - sending->left;
    return gone_out == 0 || (sending->wait >= (uint32_t)(2 * A_SECOND) << (gone_out - 1) &&
                             sending->wait <= (uint32_t)(3 * A_SECOND) << (gone_out - 1));
}

/* This part of something with this size is there, and not empty. */
static bool is_part(size_t start, size_t size, size_t whole)
{
    return size > 0 && start <= whole && size <= whole - start;
}

static bool is_within(nona_bytes bytes, const uint8_t *memory, size_t size)
{
    return bytes.size > 0 && __CPROVER_same_object(bytes.data, memory) && bytes.data >= memory &&
           bytes.size <= size && (size_t)(bytes.data - memory) <= size - bytes.size;
}

/* This long, or twice as long up to six times. */
static bool is_doubled(uint32_t time, uint32_t first)
{
    return time == first || time == 2 * first || time == 4 * first || time == 8 * first ||
           time == 16 * first || time == 32 * first || time == 64 * first;
}

static bool is_pause(uint32_t pause)
{
    return is_doubled(pause, A_MINUTE);
}

static nona_node_handshake node;

/* What the node keeps in a place for a caller. Nobody waits for a chance in an empty one. */
static bool is_caller(size_t place)
{
    return is_address(&node.callers[place]) &&
           ((node.owed >> place & 1) == 0 || is_somewhere(&node.callers[place]));
}

static bool session_holds(void)
{
    const nona_node_session *session = &node.session;
    return (session->is_there || (!session->is_lost && !session->has_question &&
                                  !session->is_in_doubt && !session->has_doubted)) &&
           /* Whoever doubts asks. */
           (!session->is_in_doubt || (session->has_question && session->has_doubted)) &&
           (!session->has_question || is_doubled(session->question_gap, A_SECOND)) &&
           node.time_to_show >= 15 * A_SECOND && node.time_to_show <= 2 * A_MINUTE;
}

static bool node_holds(void)
{
    for (size_t i = 0; i < MOST_PLACES; i++) {
        if (node.in_vain[i] > MOST_IN_VAIN) {
            return false;
        }
    }
    const uint8_t stage = node.stage;
    const bool is_waiting = stage == FIRST || stage == SECOND;
    const uint8_t step = stage == FIRST    ? (node.is_answered ? HAS_GOT_2 : HAS_SENT_1)
                         : stage == SECOND ? (node.is_answered ? HAS_ENDED : HAS_SENT_3)
                                           : NONE_YET;
    return stage <= STORING && is_edhoc(&node.edhoc, step) && session_holds() &&
           /* There is a minute at least between the beginnings of two handshakes. */
           node.next_at >= node.soonest && node.soonest <= later(node.began_at, 90 * A_SECOND) &&
           (node.soonest == 0 || node.soonest >= later(node.began_at, A_MINUTE)) &&
           is_pause(node.pause) && node.turn <= MOST_PLACES &&
           (node.turn == 0 || (node.last_turn > 0 && node.last_turn <= MOST_PLACES)) &&
           node.noted <= CALL &&
           is_address(&node.given) && is_address(&node.seen) && is_address(&node.other) &&
           is_address(&node.only) && is_caller(0) && is_caller(1) && is_caller(2) &&
           node.owed < 8 && node.asked < 8 &&
           /* Nobody can end the repetition of message 1 but whoever sends message 2. */
           (!is_waiting || (is_somewhere(&node.first) && is_sending(&node.sending) &&
                            (!node.is_heard || (stage == SECOND && has_gone_out(&node.sending))) &&
                            is_part(node.request_start, node.request_size, sizeof node.request))) &&
           (stage != FIRST || is_usable(&node.key)) &&
           (stage != STORING || (is_somewhere(&node.result.session.address) &&
                                 is_doubled(node.store_gap, A_MINUTE))) &&
           (!node.has_empty || is_somewhere(&node.empty_to));
}

static nona_head_handshakes head;
static nona_handshake_place *places;
static nona_handshake_known *nodes;

/* The caller is storing for one of the nodes what this handshake has brought. */
static bool is_awaited(const nona_handshake_place *place)
{
    bool is_so = false;
    for (size_t i = 0; i < head.node_count; i++) {
        is_so = is_so ||
                (nodes[i].accepted.ticket > 0 && nodes[i].accepted.order == place->order);
    }
    return is_so;
}

/* The IDs of a Head have two bytes, or there is none. */
static bool same_id(const nona_edhoc_id *a, const nona_edhoc_id *b)
{
    return a->size == b->size && a->bytes[0] == b->bytes[0] && a->bytes[1] == b->bytes[1];
}

static bool place_holds(const nona_handshake_place *place)
{
    if (place->order == 0) {
        return place->edhoc.step == NONE_YET && !place->has_second && place->ends_at == 0;
    }
    /*
     * It has an end, or the caller is storing what message 3 has brought. So nothing keeps its
     * place forever.
     */
    const bool is_being_stored = place->has_second && place->message_4_size == 0;
    return (is_being_stored ? place->ends_at == 0 && is_awaited(place) : place->ends_at > 0) &&
           place->order <= head.handshakes &&
           (place->has_second || place->ends_at == later(place->began_at, 100 * A_SECOND)) &&
           is_edhoc(&place->edhoc, place->message_4_size > 0 ? NONE_YET : HAS_SENT_2) &&
           place->own_id.size == HEAD_ID_SIZE && is_somewhere(&place->address) &&
           (place->message_4_size > 0 || same_id(&place->edhoc.own_id, &place->own_id)) &&
           place->message_2_size > 0 && place->message_2_size <= sizeof place->message_2 &&
           place->message_4_size <= sizeof place->message_4 &&
           (place->message_4_size == 0 || place->has_second);
}

static bool known_holds(const nona_handshake_known *known)
{
    return is_usable(&known->newer) && (known->older.size == 0 || is_usable(&known->older)) &&
           /* The one that began last, or for a new node the one that is still to come. */
           (known->last_order == 0 || known->last_order - 1 <= head.handshakes) &&
           is_address(&known->given) &&
           is_address(&known->seen) && is_address(&known->other) &&
           (known->gap == 0 || (known->gap >= 10 * A_SECOND && known->gap <= 16 * A_MINUTE)) &&
           (known->session.size == 0 || (known->session.size == HEAD_ID_SIZE && known->gap > 0)) &&
           /* A node that has shown its session does not need the older key any more. */
           (!known->is_shown || known->session.size > 0) &&
           ((!known->is_shown && known->messages == 0) || known->older.size == 0) &&
           (!known->needs_another || known->session.size > 0) &&
           known->accepted.ticket <= head.tickets && known->last_erasure <= head.tickets &&
           /* No ticket stands for two things. */
           known->first_erasure <= known->last_erasure &&
           (known->first_erasure == 0 || known->has_to_erase) &&
           (known->accepted.ticket == 0 || known->accepted.ticket > known->last_erasure) &&
           (known->accepted.ticket == 0 ||
            (is_usable(&known->accepted.result.next_key) &&
             known->accepted.result.session.own_id.size == HEAD_ID_SIZE &&
             is_somewhere(&known->accepted.result.session.address) &&
             known->accepted.message_4_size > 0 &&
             known->accepted.message_4_size <= sizeof known->accepted.message_4 &&
             known->accepted.token.size <= NONA_COAP_MAX_TOKEN_SIZE &&
             known->accepted.order > 0 && known->accepted.order <= head.handshakes &&
             (!known->accepted.has_used_older || known->older.size > 0))) &&
           (known->accepted.ticket > 0 || !known->accepted.has_used_older) &&
           /* What has to be erased is not used any more. */
           (!known->has_to_erase || known->older.size == 0);
}

/*
 * No two handshakes or sessions of a Head have the same ID, unless one of them has come out of the
 * other. That is how a message finds its conversation.
 */
static bool ids_hold(void)
{
    bool all = head.place_count < 2 || places[0].order == 0 || places[1].order == 0 ||
               !same_id(&places[0].own_id, &places[1].own_id);
    for (size_t i = 0; i < head.node_count; i++) {
        const nona_handshake_known *known = &nodes[i];
        for (size_t j = 0; j < head.place_count; j++) {
            const nona_handshake_place *place = &places[j];
            all = all &&
                  (place->order == 0 || place->message_4_size > 0 ||
                   !same_id(&known->session, &place->own_id)) &&
                  (known->accepted.ticket == 0 || known->accepted.order != place->order ||
                   same_id(&known->accepted.result.session.own_id, &place->own_id));
        }
    }
    return all && (head.node_count < 2 || nodes[0].session.size == 0 ||
                   !same_id(&nodes[0].session, &nodes[1].session));
}

/* Something has to go out, to one address or to several. */
static bool has_reply(void)
{
    return head.replied < head.reply_count;
}

static bool head_holds(void)
{
    bool all = head.place_count <= PLACES && head.node_count <= head.node_capacity &&
               head.node_capacity <= NODES && head.to_nodes.count <= MOST_CALLS &&
               head.to_others.count <= MOST_CALLS && head.replied <= head.reply_count &&
               head.reply_count <= MOST_REPLIES &&
               (!has_reply() || is_part(head.reply_start, head.reply_size, sizeof head.reply));
    for (size_t i = 0; i < MOST_REPLIES; i++) {
        all = all && (i < head.replied || i >= head.reply_count || is_somewhere(&head.reply_to[i]));
    }
    for (size_t i = 0; i < head.place_count; i++) {
        all = all && place_holds(&places[i]);
    }
    for (size_t i = 0; i < head.node_count; i++) {
        /* What a node waits for has its place, and nobody has got it yet. */
        bool has_place = nodes[i].accepted.ticket == 0;
        for (size_t j = 0; j < head.place_count; j++) {
            has_place = has_place || (places[j].order == nodes[i].accepted.order &&
                                      places[j].has_second && places[j].message_4_size == 0);
        }
        all = all && known_holds(&nodes[i]) && has_place;
    }
    /* No two handshakes and no two nodes have the same number. */
    all = all && ids_hold() &&
          (head.place_count < 2 || places[0].order == 0 || places[0].order != places[1].order);
    return all && (head.node_count < 2 ||
                   (nodes[0].number != nodes[1].number &&
                    (nodes[0].accepted.ticket == 0 || nodes[1].accepted.ticket == 0 ||
                     nodes[0].accepted.order != nodes[1].accepted.order)));
}

/* Anything to begin with */

static nona_node_handshake node_before;
static nona_head_handshakes head_before;
static nona_handshake_known nodes_before[NODES];
static nona_handshake_place places_before[PLACES];
static nona_moment moment;
static nona_address from;

static void begin(void)
{
    /* Nobody lives so long, and nobody does that many. */
    moment = (nona_moment){nondet_uint64(), nondet_uint32()};
    from = nondet_address();
    ASSUME(is_somewhere(&from));
    seen.is_path = nondet_bool();
    seen.is_protected = nondet_bool();
    seen.has_critical = nondet_bool();
}

/* A node with anything in it. */
static void any_node(void)
{
    node = nondet_node();
    node.is_searching = nondet_bool();
    node.is_held = nondet_bool();
    node.session.is_there = nondet_bool();
    node.session.is_lost = nondet_bool();
    node.session.is_old = nondet_bool();
    node.session.is_half_worn = nondet_bool();
    node.session.is_worn_out = nondet_bool();
    node.session.is_open = nondet_bool();
    node.session.is_asking = nondet_bool();
    node.session.is_in_doubt = nondet_bool();
    node.session.has_doubted = nondet_bool();
    node.session.has_question = nondet_bool();
    node.is_wished = nondet_bool();
    node.is_answered = nondet_bool();
    node.is_heard = nondet_bool();
    node.has_to_store = nondet_bool();
    node.has_empty = nondet_bool();
}

static void begin_node(void)
{
    begin();
    any_node();
    node.credentials = (nona_edhoc_credentials){any_bytes(), any_bytes()};
    ASSUME(node_holds());
    node_before = node;
}

/* Both lists are exactly as long as that. One more would be out of bounds. */
static void begin_head_with(void *for_places, void *for_nodes, size_t count, size_t used)
{
    begin();
    head = nondet_head();
    places = for_places;
    nodes = for_nodes;
    head.places = places;
    head.place_count = count;
    head.nodes = nodes;
    head.node_capacity = count;
    head.node_count = used;
    for (size_t i = 0; i < head.place_count; i++) {
        places[i] = nondet_place();
        places[i].has_second = nondet_bool();
    }
    for (size_t i = 0; i < head.node_count; i++) {
        nodes[i] = nondet_known();
        nodes[i].credentials = (nona_edhoc_credentials){any_bytes(), any_bytes()};
        nodes[i].accepted.has_used_older = nondet_bool();
        nodes[i].has_to_erase = nondet_bool();
        nodes[i].needs_another = nondet_bool();
        nodes[i].is_worn_out = nondet_bool();
        nodes[i].is_shown = nondet_bool();
        nodes[i].is_owed_a_call = nondet_bool();
    }
    ASSUME(head_holds() && head.handshakes < UINT64_MAX && head.tickets < UINT64_MAX);
    head_before = head;
    for (size_t i = 0; i < head.node_count; i++) {
        nodes_before[i] = nodes[i];
    }
    for (size_t i = 0; i < head.place_count; i++) {
        places_before[i] = places[i];
    }
}

static _Alignas(uint64_t) uint8_t for_places[PLACES * sizeof(nona_handshake_place)];
static _Alignas(uint64_t) uint8_t for_nodes[NODES * sizeof(nona_handshake_known)];

static void begin_head(void)
{
    begin_head_with(for_places, for_nodes, 2, NODES);
}

/* How a session goes, whatever the caller says about it. */
static nona_peer_health any_health(void)
{
    nona_peer_health health = nondet_health();
    health.is_half_worn = nondet_bool();
    health.is_worn_out = nondet_bool();
    health.is_open = nondet_bool();
    health.is_asking = nondet_bool();
    health.is_promised = nondet_bool();
    ASSUME(is_address(&health.seen) && is_address(&health.other) &&
           health.recipient_id.size <= NONA_OSCORE_MAX_ID_SIZE);
    return health;
}

/* What has not changed */

/* Only for claims. As a condition this would say yes too often. */
static bool same_bytes(const void *a, const void *b, size_t size)
{
    const size_t at = nondet_size(); /* at any place, so everywhere */
    return at >= size || ((const uint8_t *)a)[at] == ((const uint8_t *)b)[at];
}

static bool same_key(const nona_shared_key *a, const nona_shared_key *b)
{
    return a->size == b->size && a->name_size == b->name_size &&
           same_bytes(a->secret, b->secret, sizeof a->secret) &&
           same_bytes(a->name, b->name, sizeof a->name);
}

static bool same_keys(size_t i)
{
    return same_key(&nodes[i].newer, &nodes_before[i].newer) &&
           same_key(&nodes[i].older, &nodes_before[i].older);
}

/* What the storage holds about where another node may be. */
static nona_known_addresses any_addresses(void)
{
    const nona_known_addresses known = {nondet_address(), nondet_address(), nondet_address()};
    ASSUME(is_address(&known.given) && is_address(&known.seen) && is_address(&known.other));
    return known;
}

static bool same_addresses(const nona_address *given, const nona_address *seen,
                           const nona_address *other, const nona_known_addresses *known)
{
    return same_address(given, &known->given) && same_address(seen, &known->seen) &&
           same_address(other, &known->other);
}

/* The node that begins */

static nona_node_handshake_due node_due;

void step_node_start(void)
{
    begin();
    const nona_edhoc_credentials credentials = {any_bytes(), any_bytes()};
    const nona_node_handshake_settings settings = {nondet_uint64(), nondet_uint64()};
    const bool has_settings = nondet_bool();
    const nona_known_addresses known = any_addresses();
    node = nondet_node(); /* whatever was in the memory before */
    nona_node_handshake_start(&node, &credentials, nondet_bool() ? &known : NULL,
                              has_settings ? &settings : NULL);
    REACHED("a node");
    CLAIM(same_addresses(&node.given, &node.seen, &node.other, &known) ||
              (node.given.size == 0 && node.seen.size == 0 && node.other.size == 0),
          "it knows what its storage knows, or nothing");
    CLAIM(node_holds() && node.stage == IDLE, "everything is true at the start");
    CLAIM(node.soonest == 0 && node.next_at == 0, "it can begin at once");
    CLAIM(node.settings.longest_session == (has_settings ? settings.longest_session : 86400000) &&
              node.settings.longest_silence == (has_settings ? settings.longest_silence : 600000),
          "it is as its owner wants it, or as the specification recommends");
}

void step_node_stop(void)
{
    begin_node();
    const bool is_running = node.edhoc.step != NONE_YET;
    nona_node_handshake_stop(&node);
    REACHED("the end");
    CLAIM(seen.running == -(int)is_running, "no handshake is left behind");
    static const nona_node_handshake zero;
    CLAIM(same_bytes(&node, &zero, sizeof zero), "everything is wiped");
}

/* The Head may be there, as far as a node knows. */
static bool knows_place(const nona_node_handshake *of, const nona_address *address)
{
    return is_somewhere(address) &&
           (same_address(address, &of->seen) || same_address(address, &of->other) ||
            same_address(address, &of->given) || same_address(address, &of->callers[0]) ||
            same_address(address, &of->callers[1]) || same_address(address, &of->callers[2]));
}

/* The address in one of the six places. */
static const nona_address *address_of(const nona_node_handshake *of, size_t place)
{
    const nona_address *const all[MOST_PLACES] = {
        &of->seen,       &of->other,      &of->given,
        &of->callers[0], &of->callers[1], &of->callers[2],
    };
    return all[place];
}

/*
 * How often each address has led nowhere. That goes on as long as the same one stands in a place.
 * It becomes so much more where message 2 came from, and for the only address to which message 1
 * had gone.
 */
static void check_in_vain(uint8_t more)
{
    for (size_t i = 0; i < MOST_PLACES; i++) {
        const nona_address *address = address_of(&node, i);
        const bool is_same = same_address(address, address_of(&node_before, i));
        const bool is_there = address->size > 0 && (same_address(address, &node_before.first) ||
                                                    same_address(address, &node_before.only));
        const int all = (is_same ? node_before.in_vain[i] : 0) + (is_there ? more : 0);
        CLAIM(node.in_vain[i] == (all < MOST_IN_VAIN ? all : MOST_IN_VAIN),
              "the node knows which addresses lead nowhere, and it forgets that with the address");
    }
}

/* When the next handshake may begin, if it waits no longer than the shortest wait and this. */
static uint64_t shortened(uint64_t next_at, uint32_t more)
{
    const uint64_t latest = later(node_before.soonest, more);
    return next_at < latest ? next_at : latest;
}

void step_node_set_address(void)
{
    begin_node();
    const bool is_given = nondet_bool();
    nona_node_handshake_set_address(&node, is_given ? &from : NULL);
    REACHED("another address");
    CLAIM(node_holds(), "what was true is still true");
    CLAIM(is_given ? same_address(&node.given, &from) : node.given.size == 0,
          "that is what the caller has said");
    const bool is_new = is_given && !same_address(&from, &node_before.given);
    CLAIM(node.is_searching == (node_before.is_searching && !is_new),
          "with another one the node looks for its Head from the beginning, if it needs it");
    check_in_vain(0);
    node.given = node_before.given;
    node.is_searching = node_before.is_searching;
    memcpy(node.in_vain, node_before.in_vain, sizeof node.in_vain);
    CLAIM(same_bytes(&node, &node_before, sizeof node), "everything else stays");
}

/* The Head has asked for another handshake under the session. */
void step_node_asked(void)
{
    begin_node();
    nona_node_handshake_asked(&node);
    REACHED("a wish");
    CLAIM(node_holds(), "what was true is still true");
    CLAIM(node.is_wished, "that is a reason for one");
    CLAIM(nona_node_handshake_may_ask(&node) == (node.stage == IDLE),
          "during a handshake the node asks nothing");
    node.is_wished = node_before.is_wished;
    CLAIM(same_bytes(&node, &node_before, sizeof node), "but it makes no wait shorter");
}

/* A private key is among the random bytes, so none of them stays with the caller. */
static void check_random(const uint8_t *random, size_t size)
{
    const size_t any = nondet_size();
    ASSUME(any < size);
    CLAIM(random[any] == 0, "the random bytes are wiped, whatever comes of it");
}

void step_node_begin(void)
{
    begin_node();
    const nona_shared_key key = nondet_key();
    const nona_bytes own_id = any_bytes();
    uint8_t *random = any_memory(NONA_NODE_HANDSHAKE_RANDOM_SIZE);
    uint8_t names[sizeof node.names];
    memcpy(names, random + 32, sizeof names);
    const nona_handshake_status status = nona_node_handshake_begin(&node, &key, own_id, random);
    CLAIM(node_holds(), "what was true is still true");
    check_random(random, NONA_NODE_HANDSHAKE_RANDOM_SIZE);
    if (status == NONA_HANDSHAKE_OK) {
        REACHED("message 1");
        CLAIM(node_before.stage == IDLE && node.stage == FIRST, "there was no other one");
        CLAIM(own_id.size >= 1 && own_id.size <= 5 && is_usable(&key), "all of it can be used");
        CLAIM(!has_gone_out(&node.sending) && seen.running == 1, "it is about to go out");
        CLAIM(same_bytes(node.names, names, sizeof node.names) &&
                  node.sending.id == (node.names[8] << 8 | node.names[9]),
              "nobody can guess its tokens and message IDs");
        const nona_address *places_of_head[MOST_PLACES];
        list_places(&node, places_of_head);
        const bool was_there =
            node_before.turn > 0 && places_of_head[node_before.turn - 1] != NULL;
        CLAIM(is_among(&node.first, places_of_head, MOST_PLACES),
              "it goes to where the Head may be");
        CLAIM(node.turn == 0 || (places_of_head[node.turn - 1] != NULL &&
                                 same_address(&node.first, places_of_head[node.turn - 1])),
              "and to the place that has its turn");
        CLAIM(node_before.turn == 0 ? node.turn == 0 : !was_there || node.turn == node_before.turn,
              "which is the same as before, unless its address is gone");
        CLAIM(node.asked == 0 && node.owed == node_before.owed &&
                  same_address(&node.only, &node.first),
              "so far nobody has got it");
    } else {
        CLAIM(node.stage == node_before.stage && seen.running == 0, "nothing has begun");
        const bool is_busy = node_before.stage != IDLE && is_usable(&key);
        CLAIM(is_busy ? status == NONA_HANDSHAKE_BUSY : status > NONA_HANDSHAKE_EDHOC,
              "there is a handshake already, or something cannot be used");
    }
    CLAIM(node.next_at == node_before.next_at && node.soonest == node_before.soonest &&
              node.began_at == node_before.began_at && node.pause == node_before.pause,
          "the pace is a matter of nona_node_handshake_poll");
    /* What belongs to a handshake is new if one has begun. */
    if (status == NONA_HANDSHAKE_OK) {
        node.stage = node_before.stage;
        node.is_answered = node_before.is_answered;
        node.key = node_before.key;
        memcpy(node.names, node_before.names, sizeof node.names);
        node.first = node_before.first;
        node.only = node_before.only;
        node.asked = node_before.asked;
        node.sending = node_before.sending;
        node.is_heard = node_before.is_heard;
        memcpy(node.request, node_before.request, sizeof node.request);
        node.request_start = node_before.request_start;
        node.request_size = node_before.request_size;
    }
    if (node_before.stage == IDLE) {
        node.edhoc = node_before.edhoc;
        node.turn = node_before.turn; /* its address can be gone */
        node.last_turn = node_before.last_turn;
    }
    CLAIM(same_bytes(&node, &node_before, sizeof node),
          "everything else stays: a handshake that is under way, the session and its doubt, the "
          "addresses, and a call that has to wait");
}

/* A call, or a request under a session that is not there, which is as good. */
static void check_whether_called(nona_handshake_status status)
{
    const nona_coap_message *message = &seen.datagram.message;
    const bool is_plain_call = seen.datagram.type == NONA_COAP_NON &&
                               seen.datagram.token.size == 0 && message->payload.size == 0 &&
                               message->code == NONA_COAP_POST && seen.is_path &&
                               !seen.has_critical;
    const bool is_call = seen.is_read && nona_coap_is_request(message->code) &&
                         (is_plain_call || seen.is_protected);
    if (is_call) {
        REACHED("a call");
        bool is_less = false;
        for (size_t i = 0; i < MOST_PLACES; i++) {
            is_less = is_less || (node_before.in_vain[i] == MOST_IN_VAIN &&
                                  same_address(&from, address_of(&node_before, i)));
        }
        CLAIM(status == NONA_HANDSHAKE_OK &&
                  node.noted == (is_less && node_before.noted != CALL ? CALL_IN_VAIN : CALL),
              "it is remembered, and it is worth less from where another Head seems to be");
    } else {
        CLAIM(node.noted == node_before.noted, "nothing else counts as one");
    }
    check_in_vain(0);
    /* Where it came from is noted, if that is new and there is a place for it. */
    const bool is_new = is_call && !knows_place(&node_before, &from) && node_before.owed < 7;
    bool has_empty_place = false;
    for (size_t i = 0; i < CALLERS; i++) {
        has_empty_place = has_empty_place || node_before.callers[i].size == 0;
    }
    unsigned noted = 0;
    for (size_t i = 0; i < CALLERS; i++) {
        const bool was_owed = (node_before.owed >> i & 1) != 0, is_owed = (node.owed >> i & 1) != 0;
        if (is_owed && !was_owed) {
            REACHED("a new address");
            noted++;
            CLAIM(is_new && same_address(&node.callers[i], &from) && (node.asked >> i & 1) == 0,
                  "that address will have its chance");
            CLAIM(!has_empty_place || node_before.callers[i].size == 0,
                  "and nobody has to go for it as long as there is an empty place");
            for (size_t j = 0; j < i; j++) {
                CLAIM(has_empty_place ? node_before.callers[j].size > 0
                                      : (node_before.owed >> j & 1) != 0,
                      "it takes the first place that it can have");
            }
        } else {
            CLAIM(is_owed == was_owed &&
                      same_address(&node.callers[i], &node_before.callers[i]) &&
                      (node.asked >> i & 1) == (node_before.asked >> i & 1),
                  "nobody else can take that away from it");
        }
    }
    CLAIM(noted == (is_new ? 1 : 0), "it gets one place");
}

static const nona_handshake_result *receive_at_node(nona_handshake_status *status)
{
    begin_node();
    const nona_bytes datagram = any_bytes();
    const nona_handshake_result *result;
    *status = nona_node_handshake_receive(&node, moment.now, &from, datagram, &result);
    CLAIM(node_holds(), "what was true is still true");
    CLAIM(node.soonest == node_before.soonest && node.began_at == node_before.began_at &&
              node.next_at == node_before.next_at && node.pause == node_before.pause,
          "no other handshake begins, and none may begin sooner");
    CLAIM(node.turn == node_before.turn && node.quiet_until == node_before.quiet_until &&
              node.is_searching == node_before.is_searching &&
              node.is_wished == node_before.is_wished &&
              node.time_to_show == node_before.time_to_show &&
              same_address(&node.only, &node_before.only) &&
              same_bytes(&node.session, &node_before.session, sizeof node.session),
          "what arrives brings nothing about by itself");
    CLAIM(same_address(&node.seen, &node_before.seen) &&
              same_address(&node.other, &node_before.other) &&
              same_address(&node.given, &node_before.given) &&
              node.last_turn == node_before.last_turn,
          "and does not say where the Head is");
    return result;
}

/* A request, or something that cannot be read. */
void step_node_receive_request(void)
{
    seen.sort = REQUESTS;
    nona_handshake_status status;
    const nona_handshake_result *result = receive_at_node(&status);
    check_whether_called(status);
    node.noted = node_before.noted;
    node.owed = node_before.owed;
    node.asked = node_before.asked;
    memcpy(node.callers, node_before.callers, sizeof node.callers);
    memcpy(node.in_vain, node_before.in_vain, sizeof node.in_vain);
    CLAIM(result == NULL && same_bytes(&node, &node_before, sizeof node) && seen.written == 0 &&
              seen.running == 0,
          "it has no other effect, and gets no answer");
}

void step_node_receive_answer(void)
{
    seen.sort = ANSWERS;
    nona_handshake_status status;
    const nona_handshake_result *result = receive_at_node(&status);
    CLAIM((result != NULL) == (node.stage == STORING && node_before.stage != STORING),
          "the caller hears of the end");
    CLAIM(node_before.stage != STORING || same_bytes(&node, &node_before, sizeof node),
          "until the result is stored nothing that arrives changes it");
    CLAIM(node.noted == node_before.noted && node.owed == node_before.owed &&
              node.asked == node_before.asked &&
              same_bytes(node.callers, node_before.callers, sizeof node.callers),
          "it does not count as a call");
    const bool is_refused = status == NONA_HANDSHAKE_ERROR && node_before.stage == SECOND &&
                            same_address(&from, &node_before.first);
    check_in_vain(is_refused ? MOST_IN_VAIN : 0); /* whoever refuses message 3 is another Head */

    const uint8_t stage = node_before.stage, code = seen.datagram.message.code;
    const uint8_t *token = node_before.names + (stage == SECOND ? TOKEN_SIZE : 0);
    if (seen.is_read && code != NONA_COAP_EMPTY) {
        const bool is_answer =
            (stage == FIRST || stage == SECOND) && has_gone_out(&node_before.sending) &&
            seen.datagram.token.size == TOKEN_SIZE && !seen.has_critical &&
            memcmp(seen.datagram.token.data, token, TOKEN_SIZE) == 0 &&
            (seen.datagram.type != NONA_COAP_ACK || seen.datagram.id == node_before.sending.id);
        CLAIM((status != NONA_HANDSHAKE_UNEXPECTED) == is_answer,
              "the token says what answers a request, wherever it comes from");
    } else if (seen.is_read) {
        CLAIM((status != NONA_HANDSHAKE_UNEXPECTED) ==
                  (stage == SECOND && has_gone_out(&node_before.sending) && !node_before.is_heard &&
                   seen.datagram.type == NONA_COAP_ACK &&
                   seen.datagram.id == node_before.sending.id &&
                   same_address(&from, &node_before.first)),
              "what is empty counts only as an acknowledgement of message 3, from where it went");
    }
    if (result != NULL) {
        REACHED("a session");
        CLAIM(node_before.stage == SECOND && (seen.is_accepted || node_before.is_answered),
              "message 4 was authentic, this one or one before");
        CLAIM(result == &node.result && same_address(&result->session.address, &from) &&
                  result->next_key.size == 32 && result->next_key.name_size == 2,
              "this is what has come out");
        CLAIM(seen.running == -1, "and nothing else is left");
        CLAIM(!node.has_to_store && node.store_gap == A_MINUTE,
              "the caller stores it now, and after a minute if that fails");
        return;
    }
    if (node.stage != node_before.stage) {
        REACHED("message 3");
        CLAIM(node_before.stage == FIRST && node.stage == SECOND, "only the next step can be made");
        CLAIM(same_address(&node.first, &from) && !has_gone_out(&node.sending),
              "it goes to where message 2 came from");
        CLAIM(status == NONA_HANDSHAKE_OK && node.key.size == 0,
              "the shared key has done its work");
        CLAIM(node.sending.id == (node.names[10] << 8 | node.names[11]),
              "it has a message ID of its own");
    } else {
        CLAIM(node.sending.id == node_before.sending.id && seen.written == 0,
              "otherwise the same message goes on");
        CLAIM(node.is_heard || !node_before.is_heard, "and it does not go out more often");
    }
    const bool is_acknowledged = seen.is_read && status != NONA_HANDSHAKE_UNEXPECTED &&
                                 seen.datagram.type == NONA_COAP_CON;
    CLAIM(node.has_empty == (node_before.has_empty || is_acknowledged),
          "an answer is acknowledged if it asks for that, and nothing else");
    CLAIM(!is_acknowledged || same_address(&node.empty_to, &from), "to where it came from");
    if (node.stage == node_before.stage) {
        /* Message 3 is only for whoever has sent message 2. */
        const bool counts = seen.is_read && node.stage == SECOND &&
                            same_address(&from, &node_before.first) &&
                            (status == NONA_HANDSHAKE_OK || status == NONA_HANDSHAKE_ERROR);
        if (counts && !node_before.is_heard) {
            REACHED("message 3 has been heard");
            CLAIM(node.is_heard && node.sending.due == later(moment.now, 30 * A_SECOND),
                  "it is not repeated any more, and the answer has 30 seconds");
        } else {
            CLAIM(node.is_heard == node_before.is_heard &&
                      node.sending.due == node_before.sending.due &&
                      node.sending.left == node_before.sending.left,
                  "nothing else ends the repetition, or makes the time longer");
        }
    }
}

void step_node_stored(void)
{
    begin_node();
    const bool has_succeeded = nondet_bool();
    nona_node_handshake_stored(&node, moment.now, has_succeeded);
    CLAIM(node_holds(), "what was true is still true");
    if (node_before.stage != STORING) {
        CLAIM(same_bytes(&node, &node_before, sizeof node), "that was not the time for it");
        return;
    }
    CLAIM(node.next_at == node_before.next_at && node.began_at == node_before.began_at &&
              node.soonest == node_before.soonest,
          "that makes no wait shorter");
    CLAIM(node.time_to_show == node_before.time_to_show &&
              node.quiet_until == node_before.quiet_until &&
              same_address(&node.given, &node_before.given),
          "how long the Head needs, the quiet minute and the stated address stay as they are");
    if (has_succeeded) {
        REACHED("the session begins");
        CLAIM(node.stage == IDLE && node.result.next_key.size == 0, "the handshake is over");
        CLAIM(node.session.is_there && node.session.has_question &&
                  node.session.question_at == moment.now,
              "the node asks something right away");
        CLAIM(node.session.accepted == 0 && node.session.given_up == 0 &&
                  !node.session.is_lost && !node.session.is_in_doubt && !node.session.has_doubted,
              "nothing has happened in it yet");
        CLAIM(node.pause == A_MINUTE && node.turn == 0, "and the pace is new");
        CLAIM(!node.is_wished && node.noted == NO_CALL, "there is no reason for another one");
        CLAIM(node.owed == 0 && node.callers[0].size == 0 && node.callers[1].size == 0 &&
                  node.callers[2].size == 0,
              "it does not matter any more where calls came from");
        for (size_t i = 0; i < MOST_PLACES; i++) {
            CLAIM(node.in_vain[i] == 0, "nor which addresses have led nowhere");
        }
        const nona_address *there = &node_before.result.session.address;
        const bool has_moved =
            node_before.seen.size > 0 && !same_address(there, &node_before.seen);
        CLAIM(same_address(&node.seen, there), "the node knows where the Head is");
        CLAIM(same_address(&node.other, has_moved ? &node_before.seen : &node_before.other),
              "and it does not forget where it was before");
    } else {
        REACHED("the storage has failed");
        CLAIM(node.stage == STORING &&
                  same_bytes(&node.result, &node_before.result, sizeof node.result),
              "the Head has ended the old session, so the node keeps what has come out");
        CLAIM(node.has_to_store && node.store_at == later(moment.now, node_before.store_gap),
              "and tries again after a while");
        CLAIM(node.store_gap == (node_before.store_gap < 64 * A_MINUTE ? 2 * node_before.store_gap
                                                                       : 64 * A_MINUTE),
              "which is twice as long the next time");
        node.has_to_store = node_before.has_to_store;
        node.store_at = node_before.store_at;
        node.store_gap = node_before.store_gap;
        CLAIM(same_bytes(&node, &node_before, sizeof node), "everything else waits until then");
    }
}

/* What has happened since the last look at the session. */
static struct {
    bool is_accepted; /* something from the Head */
    bool is_given_up; /* a request of the node */
    bool is_over;     /* the time that the Head had to show that it has the session */
    bool has_failed;  /* a handshake */
} events;

static void find_events(const nona_peer_health *health)
{
    const nona_node_session *then = &node_before.session;
    const bool was_there = health != NULL && then->is_there;
    events.is_accepted = was_there && health->accepted != then->accepted;
    events.is_given_up = was_there && health->given_up != then->given_up;
    events.is_over = was_there && !events.is_accepted && then->is_in_doubt &&
                     moment.now >= then->doubts_until && !health->is_promised;
    events.has_failed =
        (node_before.stage == FIRST || node_before.stage == SECOND) && node.stage == IDLE;
}

/* The node has begun to doubt that the Head still has the session, or it goes on with that. */
static void check_doubt_of_node(const nona_peer_health *health)
{
    const nona_node_session *now = &node.session, *then = &node_before.session;
    const bool goes_on = then->is_in_doubt && !events.is_accepted && !events.is_over;
    const bool is_free = node.stage == IDLE;
    /* What was given up during a handshake counts when that is over. */
    CLAIM(now->given_up == (is_free ? health->given_up : then->given_up),
          "it is not forgotten during a handshake");
    const bool has_failed = events.has_failed && node_before.stage == SECOND;
    const bool is_given_up = is_free && events.is_given_up && !now->is_lost;
    CLAIM(now->is_in_doubt || health->is_worn_out || !(goes_on || has_failed || is_given_up),
          "each of these is a reason, unless the key is used up anyway");
    if (goes_on) {
        CLAIM(now->is_in_doubt && now->doubts_until == then->doubts_until &&
                  now->doubted_at == then->doubted_at,
              "another reason does not make the time longer");
    } else if (now->is_in_doubt) {
        REACHED("a doubt");
        const bool is_called = node_before.noted != NO_CALL && !events.is_accepted &&
                               node.noted == NO_CALL && moment.now >= node.quiet_until &&
                               !now->is_lost;
        CLAIM(is_free && (has_failed || is_given_up || is_called), "there is a reason for that");
        CLAIM(!health->is_worn_out, "and the session could still be used");
        CLAIM(now->doubts_until == later(moment.now, node.time_to_show) &&
                  now->doubted_at == moment.now,
              "the Head has some time");
        CLAIM(node_due.kind == NONA_NODE_HANDSHAKE_ASK || now->question_at == moment.now,
              "and the node asks at once");
    }
    CLAIM(now->has_doubted == (now->is_in_doubt || (then->has_doubted && !events.is_accepted)),
          "whether the doubt was right shows with the next message");
    if (events.is_accepted && then->has_doubted) {
        REACHED("it was wrong");
        const uint64_t needed = moment.now > then->doubted_at ? moment.now - then->doubted_at : 0;
        CLAIM(node.time_to_show == (needed >= A_MINUTE        ? 2 * A_MINUTE
                                    : needed <= 7 * A_SECOND  ? 15 * A_SECOND
                                    : 2 * needed < 15 * A_SECOND ? 15 * A_SECOND
                                                              : 2 * needed),
              "the next time the Head has twice as long as it has needed");
        CLAIM(node.quiet_until == later(moment.now, A_MINUTE), "and there is a quiet minute");
    } else {
        CLAIM(node.time_to_show == node_before.time_to_show &&
                  node.quiet_until == node_before.quiet_until,
              "otherwise a call may count at once");
    }
}

/* What the node has learned about its session, whatever is due after that. */
static void check_session(const nona_peer_health *health)
{
    const nona_node_session *now = &node.session, *then = &node_before.session;
    if (health == NULL) {
        CLAIM(!now->is_there && node.time_to_show == node_before.time_to_show &&
                  node.quiet_until == node_before.quiet_until,
              "there is none");
        return;
    }
    CLAIM(now->is_there && now->is_open == health->is_open &&
              now->is_asking == health->is_asking && now->is_half_worn == health->is_half_worn &&
              now->is_worn_out == health->is_worn_out && now->accepted == health->accepted,
          "the node knows how it goes");
    if (!then->is_there) {
        REACHED("the first look at a session");
        CLAIM(now->has_question && !now->is_lost, "the node wants to see it work");
        return;
    }
    CLAIM(now->is_lost == ((then->is_lost || events.is_over) && !events.is_accepted),
          "whoever is silent for so long has lost it, until it says something");
    check_doubt_of_node(health);
    const uint64_t longest_silence = node.settings.longest_silence;
    const bool was_silent = longest_silence > 0 && !events.is_accepted && !now->is_lost &&
                            moment.now >= later(then->heard_at, longest_silence);
    CLAIM(!was_silent || now->has_question, "after a long silence the node asks something");
    CLAIM(now->heard_at == (was_silent || events.is_accepted ? moment.now : then->heard_at) &&
              now->since == then->since,
          "it knows how long the Head has been silent");
    const bool has_result = events.is_accepted || events.is_over;
    CLAIM(!then->has_question || now->has_question || has_result,
          "a question remains until something has come of it");
    CLAIM(!has_result || !now->has_question || now->is_in_doubt || moment.now == UINT64_MAX,
          "and no longer, unless there is another reason to ask");
    const bool is_new_doubt = now->is_in_doubt && (!then->is_in_doubt || has_result);
    if (then->has_question && now->has_question && !has_result && !is_new_doubt) {
        const bool is_asked = node_due.kind == NONA_NODE_HANDSHAKE_ASK;
        const uint32_t twice =
            then->question_gap < 64 * A_SECOND ? 2 * then->question_gap : 64 * A_SECOND;
        CLAIM(now->question_at == (is_asked ? later(moment.now, then->question_gap)
                                            : then->question_at) &&
                  now->question_gap == (is_asked ? twice : then->question_gap),
              "it comes again after a second, then after two, and so on, up to 64");
        CLAIM(!is_asked || moment.now >= then->question_at, "and not before");
    } else if (now->has_question) {
        const bool is_asked = node_due.kind == NONA_NODE_HANDSHAKE_ASK;
        CLAIM(is_asked ? now->question_at == later(moment.now, A_SECOND)
                       : now->question_at == moment.now,
              "a new one is asked at once, and after a second again");
    }
}

/* Where the Head may be, and what a handshake that has come to nothing leaves behind. */
static void check_places(const nona_peer_health *health)
{
    CLAIM(same_address(&node.given, &node_before.given), "the caller has said this one");
    const bool has_moved = health != NULL && health->seen.size > 0 &&
                           node_before.seen.size > 0 &&
                           !same_address(&health->seen, &node_before.seen);
    CLAIM(same_address(&node.seen, health != NULL && health->seen.size > 0 ? &health->seen
                                                                           : &node_before.seen),
          "the conversation has learned this one, and it is not forgotten");
    CLAIM(same_address(&node.other, health != NULL && health->other.size > 0 ? &health->other
                                    : has_moved                              ? &node_before.seen
                                                                             : &node_before.other),
          "the other one is the one before, unless the conversation knows better");
    for (size_t i = 0; i < CALLERS; i++) {
        CLAIM(same_address(&node.callers[i], &node_before.callers[i]), "calls came from these");
    }
    const bool had_answer = events.has_failed && node_before.stage == SECOND;
    check_in_vain(had_answer ? 1 : 0);
    const bool had_chance = events.has_failed && (!had_answer || node_before.turn > 0);
    CLAIM(node.owed == (had_chance ? node_before.owed & ~node_before.asked : node_before.owed),
          "whoever was asked had its chance, unless somebody else was quicker");
    CLAIM(node.is_wished == node_before.is_wished, "a wish remains until there is a session");
}

/* When the next handshake may begin, and to whom message 1 goes then. */
static void check_pace(bool is_urgent)
{
    const uint8_t stage = node_before.stage;
    const bool is_free = node.stage == IDLE;
    const bool is_new_search = is_free && is_urgent && !node_before.is_searching;
    CLAIM(node.is_searching == (is_free ? is_urgent : node_before.is_searching),
          "during a handshake the next search has to wait");
    const uint32_t doubled =
        node_before.pause < 64 * A_MINUTE ? 2 * node_before.pause : 64 * A_MINUTE;
    if (is_new_search) {
        REACHED("the Head has to be found");
        CLAIM(node.turn == 0 && node.pause == A_MINUTE, "that begins with all addresses");
    } else if (!events.has_failed) {
        CLAIM(node.turn == node_before.turn && node.pause == node_before.pause,
              "otherwise the pace stays as it is, and so does the turn");
    } else {
        CLAIM(node.edhoc.step == NONE_YET && seen.running == -1, "a handshake that fails is over");
        CLAIM(node.turn == 0 || stage == SECOND || node_before.turn > 0 ||
                  node_before.sending.left == MOST_TIMES - 1,
              "if nobody has answered, the next one is for all, too");
        CLAIM(node.turn == 0 || node_before.turn == 0 || node_before.turn != node_before.last_turn,
              "and so it is after the last one has had its turn");
        const nona_address *all[MOST_PLACES];
        list_places(&node, all);
        size_t count = 0;
        for (size_t i = 0; i < MOST_PLACES; i++) {
            count += all[i] != NULL;
        }
        const bool has_slept = stage == FIRST && node_before.sending.left == MOST_TIMES - 1;
        CLAIM(node.turn > 0 || node_before.turn > 0 || count < 2 || !(stage == SECOND || has_slept),
              "after an answer in vain every address gets a turn, if there are several");
        if (node.turn > 0 && node_before.turn == 0 &&
            is_among(&node_before.first, all, MOST_PLACES)) {
            const size_t last = node.last_turn - 1u;
            CLAIM(last < MOST_PLACES && all[last] != NULL &&
                      same_address(all[last], &node_before.first),
                  "and whoever has answered has the last one");
        }
        if (node.turn > 0 && is_urgent) {
            REACHED("somebody has not had a turn yet");
            CLAIM(node.pause == node_before.pause, "until then the pause does not grow");
        } else {
            REACHED("a longer pause");
            CLAIM(node.pause == doubled, "it is twice as long, also if the session still works");
        }
    }
    /* When the next one may begin, after everything that this call has found out. */
    uint64_t next_at = node_before.next_at;
    if (is_new_search) {
        next_at = node_before.soonest; /* it begins as soon as the shortest wait is over */
    } else if (events.has_failed && (node.turn == 0 || !is_urgent)) {
        CLAIM(seen.first_pause == doubled, "the longer pause gets its random part");
        next_at = later(node_before.began_at, seen.first_drawn);
    }
    /* It has to wait in a quiet minute, and if the node doubts its session for another reason. */
    const nona_node_session *then = &node_before.session;
    const uint8_t noted = events.is_accepted ? NO_CALL : node_before.noted;
    const bool goes_on =
        then->is_there && then->is_in_doubt && !events.is_accepted && !events.is_over;
    const bool is_in_doubt = is_urgent ? node.session.is_in_doubt
                                       : goes_on || events.is_given_up ||
                                             (events.has_failed && stage == SECOND);
    const bool is_taken_up = is_free && noted != NO_CALL && !is_in_doubt &&
                             moment.now >= node.quiet_until;
    if (is_taken_up && is_urgent) {
        REACHED("a call can bring the next one forward");
        next_at = shortened(next_at, noted == CALL ? 0 : 15 * A_MINUTE);
    }
    CLAIM(node.noted == (is_taken_up && !(is_urgent && node.turn > 0) ? NO_CALL : noted),
          "it is taken up once, as soon as it can be and after all addresses had their turns, and "
          "until then it is not forgotten");
    CLAIM(!is_taken_up || is_urgent || node.session.is_in_doubt,
          "if the session works, it is a reason to doubt that");
    if (node_due.kind == NONA_NODE_HANDSHAKE_BEGIN) {
        if (node.noted != NO_CALL) {
            REACHED("a call that has to wait until after this handshake");
        }
        CLAIM(moment.now >= node_before.soonest,
              "the shortest wait is over, and with it what was drawn on top");
        CLAIM(moment.now >= next_at, "and so is the pause, as long as nothing has shortened it");
        return;
    }
    CLAIM(node.began_at == node_before.began_at && node.soonest == node_before.soonest,
          "the shortest wait is drawn once");
    CLAIM(node.next_at == next_at, "nothing else changes when the next one may begin");
}

void step_node_poll(void)
{
    begin_node();
    const nona_peer_health some_health = any_health();
    const nona_peer_health *health = nondet_bool() ? &some_health : NULL;
    nona_node_handshake_poll(&node, moment, health, &node_due);
    CLAIM(node_holds(), "what was true is still true");
    CLAIM(node.stage == node_before.stage || node.stage == IDLE, "nothing begins by itself");
    if (node_before.has_empty) {
        REACHED("an acknowledgement");
        CLAIM(node_due.kind == NONA_NODE_HANDSHAKE_SEND && !node.has_empty &&
                  node_due.datagram.data == node.empty &&
                  same_address(&node_due.address, &node_before.empty_to),
              "it goes out before everything else");
        node.has_empty = true;
        CLAIM(same_bytes(&node, &node_before, sizeof node), "and nothing else happens");
        return;
    }
    if (node_before.stage == STORING) {
        REACHED("the result is not stored yet");
        CLAIM(node.stage == STORING &&
                  same_bytes(&node.result, &node_before.result, sizeof node.result) &&
                  node.has_to_store == (node_before.has_to_store &&
                                        node_due.kind != NONA_NODE_HANDSHAKE_STORE) &&
                  node.store_at == node_before.store_at && node.store_gap == node_before.store_gap,
              "the node keeps it until that has worked");
    }
    const nona_node_session *now = &node.session;
    const bool is_urgent = health == NULL || now->is_lost || health->is_worn_out;
    find_events(health);
    check_session(health);
    check_places(health);
    check_pace(is_urgent);

    const uint64_t longest_session = node.settings.longest_session;
    const uint64_t longest_silence = node.settings.longest_silence;
    const uint64_t until =
        node_due.kind == NONA_NODE_HANDSHAKE_WAIT ? node_due.until : UINT64_MAX;
    const bool is_free = node.stage == IDLE;
    /* As long as the session works, the Head is not where only calls have come from. */
    const bool has_place = node.seen.size > 0 || node.other.size > 0 || node.given.size > 0 ||
                           (is_urgent && (node.callers[0].size > 0 || node.callers[1].size > 0 ||
                                          node.callers[2].size > 0));
    /* The reasons of section 3.9, and whether they have to wait. */
    const bool is_old = longest_session > 0 && moment.now >= later(now->since, longest_session);
    const bool can_wait =
        !is_urgent && (node.is_wished || health->is_half_worn || is_old);
    const bool is_in_doubt = now->is_in_doubt && !now->is_worn_out;
    const bool was_held = node_before.is_held;
    const uint64_t patience_ends =
        later(was_held ? node_before.held_since : moment.now, 2 * A_MINUTE);

    switch (node_due.kind) {
    case NONA_NODE_HANDSHAKE_SEND:
        REACHED("a datagram");
        CLAIM(is_somewhere(&node_due.address), "it goes somewhere");
        CLAIM(node_due.datagram.data == node.request + node.request_start &&
                  node_due.datagram.size == node.request_size &&
                  node.stage == node_before.stage &&
                  (node.stage == FIRST || node.stage == SECOND) && !node.is_heard,
              "it is the request that nobody has heard");
        for (size_t i = 0; i < CALLERS; i++) {
            CLAIM((node.asked >> i & 1) ==
                      ((node_before.asked >> i & 1) != 0 ||
                       (node.stage == FIRST &&
                        same_address(&node_due.address, &node.callers[i]))),
                  "it is noted if message 1 goes to where a call came from");
        }
        if (node.stage == FIRST && !same_address(&node_due.address, &node.first)) {
            CLAIM(node.only.size == 0, "and if it has gone to more than one address");
        } else {
            CLAIM(same_address(&node.only, &node_before.only), "but not before");
        }
        break;
    case NONA_NODE_HANDSHAKE_BEGIN:
        REACHED("it is time for a handshake");
        CLAIM(is_free && has_place, "there is no other one, and it can go somewhere");
        CLAIM(node_before.soonest == 0 || moment.now >= later(node_before.began_at, A_MINUTE),
              "a minute has passed since the last one");
        CLAIM(node.began_at == moment.now && node.next_at == node.soonest &&
                  seen.pause == A_MINUTE && node.soonest == later(moment.now, seen.drawn),
              "and another one has to pass now, with its random part");
        CLAIM(is_urgent || can_wait, "there is a reason for it");
        CLAIM(!is_in_doubt, "and the Head has not got to show just now that it has the session");
        CLAIM(is_urgent || !health->is_open || moment.now >= patience_ends,
              "what is open comes to its end, but not for long");
        CLAIM(!node.is_held, "and before the next one that begins anew");
        break;
    case NONA_NODE_HANDSHAKE_STORE:
        REACHED("another attempt to store");
        CLAIM(node.stage == STORING && node_before.has_to_store && !node.has_to_store &&
                  moment.now >= node_before.store_at && node_due.result == &node.result,
              "it is time for that, and it comes once");
        break;
    case NONA_NODE_HANDSHAKE_ASK:
        REACHED("a question");
        CLAIM(is_free && health != NULL && now->has_question && !health->is_asking,
              "there is a session, and it can take a request");
        CLAIM(now->question_at >= later(moment.now, A_SECOND) &&
                  now->question_at <= later(moment.now, 64 * A_SECOND),
              "if that is in vain, it comes again after a while");
        break;
    case NONA_NODE_HANDSHAKE_WAIT:
        REACHED("a wait");
        CLAIM(node_due.until > moment.now || moment.now == UINT64_MAX, "there is time until then");
        break;
    default: REACHED("nothing to do"); break;
    }

    if (is_free && node_due.kind != NONA_NODE_HANDSHAKE_BEGIN && has_place && !is_in_doubt &&
        (is_urgent || can_wait)) {
        const bool is_asked = node_due.kind == NONA_NODE_HANDSHAKE_ASK;
        const bool is_early =
            moment.now < node.next_at && (is_asked || until <= node.next_at);
        CLAIM(is_early || moment.now == UINT64_MAX ||
                  (can_wait && health->is_open && moment.now < patience_ends &&
                   (is_asked || until <= patience_ends)),
              "whoever has a reason begins as soon as the pace allows, or what is open");
    }
    if (is_free && node.is_held) {
        CLAIM(is_urgent || (was_held ? node.held_since == node_before.held_since
                                     : node.held_since == moment.now),
              "the node knows since when it could have begun");
    }
    if (node_due.kind != NONA_NODE_HANDSHAKE_WAIT && node_due.kind != NONA_NODE_HANDSHAKE_IDLE) {
        return;
    }
    CLAIM((node.stage != FIRST && node.stage != SECOND) || until <= node.sending.due,
          "the request goes on in time");
    CLAIM(node.stage != STORING || !node.has_to_store || until <= node.store_at,
          "and so do the attempts to store");
    CLAIM(!is_free || node.noted == NO_CALL || now->is_in_doubt || until <= node.quiet_until ||
              (is_urgent && node.turn > 0),
          "a call that was remembered has its turn");
    CLAIM(!now->is_in_doubt || until <= now->doubts_until ||
              (moment.now >= now->doubts_until && health->is_promised),
          "the Head has some time, and more only if it has promised an answer");
    if (is_free && health != NULL) {
        CLAIM(!now->has_question || health->is_asking || until <= now->question_at,
              "what the node has to ask it asks");
        CLAIM(longest_silence == 0 || now->is_lost ||
                  until <= later(now->heard_at, longest_silence),
              "and it does not forget the next question");
        CLAIM(longest_session == 0 || is_old || until <= later(now->since, longest_session),
              "nor how old the session is");
    }
}

/* The Head that answers */

static nona_handshake_store store;
static nona_head_handshakes_due head_due;

/* Between two calls each place has one handshake in EDHOC, or none. */
static int count_running(void)
{
    int running = 0;
    for (size_t i = 0; i < head.place_count; i++) {
        running += places[i].edhoc.step != NONE_YET;
    }
    return running;
}

/* What is wanted in the storage always contains the key that a node has used. */
static void check_store(void)
{
    if (store.newer == NULL) {
        return;
    }
    CLAIM(store.ticket == head.tickets && head.tickets == head_before.tickets + 1,
          "it can be told from everything else");
    CLAIM(is_usable(store.newer) && (store.older == NULL || is_usable(store.older)),
          "the keys can be used");
}

void step_head_start(void)
{
    begin();
    places = (nona_handshake_place *)for_places;
    nodes = (nona_handshake_known *)for_nodes;
    for (size_t i = 0; i < PLACES; i++) { /* whatever was in the memory before */
        places[i] = nondet_place();
        places[i].has_second = nondet_bool();
        nodes[i] = nondet_known();
    }
    const size_t count = nondet_size();
    ASSUME(count <= PLACES);
    const bool is_started = nona_head_handshakes_start(&head, places, count, nodes, NODES);
    CLAIM(is_started == (count >= 2), "with one place, somebody with one address could take it");
    CLAIM(head_holds() && head.node_count == 0, "everything is true at the start");
    if (is_started) {
        REACHED("a Head");
        CLAIM(places[0].order == 0 && places[1].order == 0, "all places are free");
    } else {
        CLAIM(head.place_count == 0 && head.node_capacity == 0, "otherwise it has nothing");
    }
}

void step_head_stop(void)
{
    begin_head();
    const int running = count_running();
    nona_head_handshakes_stop(&head);
    REACHED("the end");
    CLAIM(seen.running == -running, "no handshake is left behind");
    for (size_t i = 0; i < head_before.node_count; i++) {
        CLAIM(nodes[i].newer.size == 0 && nodes[i].older.size == 0, "and no key");
    }
}

void step_head_add(void)
{
    begin_head_with(for_places, for_nodes, 2, 1);
    const uint32_t number = nondet_uint32();
    const nona_edhoc_credentials credentials = {any_bytes(), any_bytes()};
    const nona_shared_key older = nondet_key(), newer = nondet_key();
    const bool has_older = nondet_bool();
    const nona_known_addresses where = any_addresses();
    if (nona_head_handshakes_add(&head, number, &credentials, has_older ? &older : NULL, &newer,
                                 nondet_bool() ? &where : NULL)) {
        REACHED("another node");
        CLAIM(head.node_count == head_before.node_count + 1, "there was room for it");
        const nona_handshake_known *known = &nodes[head_before.node_count];
        CLAIM(known->number == number && same_key(&known->newer, &newer) &&
                  known->session.size == 0,
              "it has its key and no session");
        CLAIM(has_older ? same_key(&known->older, &older) : known->older.size == 0,
              "and the older one, if there is one");
        CLAIM(same_addresses(&known->given, &known->seen, &known->other, &where) ||
                  (known->given.size == 0 && known->seen.size == 0 && known->other.size == 0),
              "the Head knows what its storage knows, or nothing");
        CLAIM(known->last_order == head.handshakes + 1,
              "a handshake that has begun before cannot push that key aside");
        CLAIM(known->gap == 0, "it is called at once");
    } else {
        CLAIM(head.node_count == head_before.node_count, "nothing has changed");
    }
    CLAIM(head_holds(), "what was true is still true");
    for (size_t i = 0; i < head_before.node_count; i++) {
        CLAIM(same_keys(i), "the others have what they had");
    }
}

void step_head_remove(void)
{
    begin_head();
    const uint32_t number = nondet_uint32();
    const int running = count_running();
    nona_head_handshakes_remove(&head, number);
    CLAIM(head_holds(), "what was true is still true");
    CLAIM(seen.running == count_running() - running, "no handshake is left behind");
    CLAIM(find_node(&head, number) == NULL, "it is not there any more");
    if (head.node_count < head_before.node_count) {
        REACHED("a node is gone");
        const size_t at = head_before.nodes == nodes && nodes_before[0].number == number ? 1 : 0;
        CLAIM(head.node_count == head_before.node_count - 1, "one, and not more");
        CLAIM(head.node_count == 0 || (nodes[0].number == nodes_before[at].number &&
                                       same_key(&nodes[0].newer, &nodes_before[at].newer)),
              "the other one has what it had");
    }
}

/* Whether the Head knows this as an address of the node. */
static bool is_address_of(const nona_handshake_known *known, const nona_address *address)
{
    return is_somewhere(address) &&
           (same_address(address, &known->seen) || same_address(address, &known->other) ||
            same_address(address, &known->given));
}

void step_head_set_address(void)
{
    begin_head();
    const uint32_t number = nondet_uint32();
    const bool is_given = nondet_bool();
    nona_head_handshakes_set_address(&head, number, is_given ? &from : NULL);
    CLAIM(head_holds(), "what was true is still true");
    for (size_t i = 0; i < head.node_count; i++) {
        const nona_handshake_known *known = &nodes[i], *then = &nodes_before[i];
        const bool is_it = known->number == number;
        CLAIM(!is_it     ? same_address(&known->given, &then->given)
              : is_given ? same_address(&known->given, &from)
                         : known->given.size == 0,
              "this node has it, and no other one");
        const bool is_new = is_it && is_given && !is_address_of(then, &from);
        CLAIM(known->is_owed_a_call == (then->is_owed_a_call || (is_new && !then->is_shown)),
              "it is called there soon, if there is a reason to call it at all");
        CLAIM(same_address(&known->seen, &then->seen) && same_keys(i) &&
                  known->called_at == then->called_at && known->gap == then->gap,
              "everything else stays");
        if (is_it) {
            REACHED("another address");
        }
    }
}

/* What the Head has learned about its calls to a node. */
static void check_doubt(const nona_handshake_known *known, const nona_handshake_known *then,
                        const nona_peer_health *health)
{
    /* With a key that is used up the Head cannot answer, whatever it hears. */
    const bool is_heard = health->accepted != then->messages && !health->is_worn_out;
    const bool is_doubted = health->given_up != then->given_up ||
                            (health->is_worn_out && !then->is_worn_out);
    CLAIM(known->is_shown == ((then->is_shown || is_heard) && !is_doubted),
          "it has the session, too, unless there is a new reason to doubt that");
    CLAIM(known->is_owed_a_call == (is_doubted || (then->is_owed_a_call && !is_heard)),
          "and then it gets one more call at once");
    CLAIM(known->heard_at == (is_heard ? moment.now : then->heard_at) &&
              known->called_at == then->called_at,
          "the Head knows how long it has been quiet");
    const bool is_new_doubt = is_doubted && (then->is_shown || is_heard);
    CLAIM(known->gap == (is_new_doubt ? 10 * A_SECOND : then->gap),
          "with a new doubt the calls begin again");
    CLAIM(known->needs_another == (health->is_half_worn && !health->is_worn_out),
          "whoever has used up half of a key gets another one, whatever else is open");
    const bool has_moved = health->seen.size > 0 && then->seen.size > 0 &&
                           !same_address(&health->seen, &then->seen);
    CLAIM(same_address(&known->seen, health->seen.size > 0 ? &health->seen : &then->seen) &&
              same_address(&known->other, health->other.size > 0 ? &health->other
                                          : has_moved            ? &then->seen
                                                                 : &then->other),
          "the Head knows where the node is now, and does not forget where it was");
}

void step_head_look_at(void)
{
    begin_head();
    const nona_peer_health health = any_health();
    const uint32_t number = nondet_uint32();
    const int running = count_running();
    nona_head_handshakes_look_at(&head, moment.now, number, &health);
    CLAIM(head_holds(), "what was true is still true");
    CLAIM(seen.running == count_running() - running, "no handshake is left behind");
    CLAIM(!has_reply() || head.replied == head_before.replied, "nothing goes out because of it");
    for (size_t i = 0; i < head.node_count; i++) {
        const nona_handshake_known *known = &nodes[i], *then = &nodes_before[i];
        CLAIM(same_key(&known->newer, &then->newer), "the newer key always stays");
        if (known->older.size != then->older.size) {
            REACHED("the old key goes");
            CLAIM(known->number == number && health.accepted != then->messages &&
                      health.recipient_id.size == known->session.size,
                  "the node has shown that it has the newer one");
            CLAIM(known->has_to_erase && known->erase_at == 0 && !known->accepted.has_used_older,
                  "it goes from the storage, too, and nothing is under way with it");
        }
        CLAIM(then->accepted.ticket == 0 || then->accepted.has_used_older ||
                  known->accepted.ticket == then->accepted.ticket,
              "a handshake with the newer key goes on");
        const bool is_it = known->number == number && known->session.size > 0 &&
                           known->session.size == health.recipient_id.size &&
                           known->session.bytes[0] == health.recipient_id.bytes[0] &&
                           known->session.bytes[1] == health.recipient_id.bytes[1];
        if (is_it) {
            REACHED("this is the session");
            check_doubt(known, then, &health);
            CLAIM(health.accepted == then->messages || known->older.size == 0,
                  "with the first message the old key goes");
            CLAIM(known->messages == health.accepted && known->given_up == health.given_up &&
                      known->is_worn_out == health.is_worn_out,
                  "the next time only what is new counts");
        } else {
            CLAIM(known->is_shown == then->is_shown && known->gap == then->gap &&
                      known->is_owed_a_call == then->is_owed_a_call &&
                      known->needs_another == then->needs_another &&
                      same_address(&known->seen, &then->seen),
                  "what another session has shown says nothing about this one");
        }
    }
}

/*
 * One more call has been counted. A second begins with the first call after the last one was over,
 * and there are ten in each at the most.
 */
static void check_budget(const nona_call_budget *now, const nona_call_budget *then)
{
    const bool is_new = then->count == 0 || moment.now >= later(then->since, A_SECOND);
    CLAIM(is_new ? now->since == moment.now && now->count == 1
                 : now->since == then->since && now->count == then->count + 1 &&
                       now->count <= MOST_CALLS,
          "every call counts, and after ten of them the next one waits for another second");
}

/* Something protected has come that belongs to no session (section 3.10). */
static void check_lost_session(void)
{
    bool is_known = false;
    for (size_t i = 0; i < head.node_count; i++) {
        const nona_handshake_known *known = &nodes[i], *then = &nodes_before[i];
        if (is_address_of(then, &from)) {
            REACHED("a node believes in a session that is not there");
            is_known = true;
            CLAIM(known->is_owed_a_call && !known->is_shown, "it will be called");
            CLAIM(known->gap == (then->is_shown ? 10 * A_SECOND : then->gap) &&
                      known->called_at == then->called_at,
                  "with a new doubt the calls begin again");
        } else {
            CLAIM(known->is_owed_a_call == then->is_owed_a_call &&
                      known->is_shown == then->is_shown,
                  "that says nothing about this node");
        }
    }
    if (is_known) {
        CLAIM(!has_reply() && head.to_others.count == head_before.to_others.count,
              "a node that the Head knows needs nothing from the budget of the others");
    } else {
        REACHED("somebody else does");
        CLAIM(has_reply() ? seen.code == NONA_COAP_POST : head.to_others.count == MOST_CALLS,
              "it gets a call, if not too many have gone out in this second");
        if (has_reply()) {
            check_budget(&head.to_others, &head_before.to_others);
        } else {
            CLAIM(moment.now < later(head_before.to_others.since, A_SECOND),
                  "and in the next second there are ten more");
        }
    }
}

/* The same with two nodes, which may have been at the same address. */
void step_hear_of_lost_session(void)
{
    begin_head();
    ASSUME(!has_reply());
    hear_of_lost_session(&head, moment.now, &from);
    CLAIM(head_holds(), "what was true is still true");
    check_lost_session();
}

/*
 * Here the Head has one node. Which one a message belongs to is what step_find_key is about, and
 * step_choose_place shows which place a handshake gets.
 *
 * All payloads come in three parts: what begins like message 1, and the rest with its two results.
 */
static nona_handshake_status receive_at_head(bool begins, bool is_accepted)
{
    static nona_handshake_known one_node;
    begin_head_with(for_places, &one_node, 2, 1);
    seen.begins = begins;
    const int running = count_running();
    ASSUME(!has_reply()); /* the caller asks what is due after every call */
    const nona_bytes datagram = any_bytes();
    uint8_t *random = any_memory(NONA_HEAD_HANDSHAKES_RANDOM_SIZE);
    const nona_handshake_status status =
        nona_head_handshakes_receive(&head, moment.now, &from, datagram, random, &store);
    ASSUME(begins || (store.newer != NULL) == is_accepted);
    CLAIM(head_holds(), "what was true is still true");
    check_random(random, NONA_HEAD_HANDSHAKES_RANDOM_SIZE);
    CLAIM(seen.running == count_running() - running, "no handshake is left behind");
    CLAIM(!has_reply() || (head.reply_count == 1 && same_address(&head.reply_to[0], &from)),
          "only the sender gets an answer");
    check_store();

    const nona_handshake_known *known = &nodes[0], *then = &nodes_before[0];
    CLAIM(same_keys(0), "no key changes before it is stored");
    const bool is_wanted = known->accepted.ticket != then->accepted.ticket;
    CLAIM(is_wanted == (store.newer != NULL), "the caller hears of everything to be stored");
    if (is_wanted) {
        CLAIM(status == NONA_HANDSHAKE_OK && seen.is_accepted && store.node == known->number,
              "message 3 was authentic");
        CLAIM(store.older != NULL && store.older->secret == seen.with_key &&
                  (store.older == &known->older || store.older == &known->newer),
              "the key that the node has used stays");
        CLAIM(store.newer == &known->accepted.result.next_key && store.newer->size == 32 &&
                  store.newer->name_size == 2,
              "next to the one after it");
        CLAIM(known->accepted.order >= then->last_order, "it was not too old");
        CLAIM(known->last_order == known->accepted.order,
              "and from now on whatever has begun before it is");
        CLAIM(!has_reply(), "and the node hears nothing before both are stored");
        CLAIM(known->accepted.id == seen.datagram.id &&
                  known->accepted.token.size == seen.datagram.token.size,
              "the Head knows which request it has to answer then");
        const size_t any = nondet_size();
        CLAIM(any >= known->accepted.token.size ||
                  known->accepted.token.bytes[any] == seen.datagram.token.data[any],
              "with its token");
    }
    for (size_t i = 0; i < head.place_count; i++) {
        const nona_handshake_place *before = &places_before[i];
        const bool is_over = before->ends_at > 0 && moment.now >= before->ends_at;
        CLAIM(!is_wanted || places[i].order != known->accepted.order || !is_over,
              "message 3 has come in time");
        CLAIM(before->order == 0 || is_over || places[i].order == before->order ||
                  head.handshakes != head_before.handshakes ||
                  (is_wanted && before->order == then->accepted.order),
              "no handshake ends because of a message that is refused");
    }
    CLAIM((seen.is_read && seen.is_protected) ||
              (known->is_owed_a_call == then->is_owed_a_call && known->is_shown == then->is_shown &&
               known->called_at == then->called_at && known->gap == then->gap),
          "a handshake changes nothing about the calls before it is stored");
    CLAIM(head.handshakes == head_before.handshakes ||
              (status == NONA_HANDSHAKE_OK && has_reply() && begins),
          "another handshake has its answer");
    return status;
}

/* What becomes of a message that is no message 3, or that the Head does not accept. */
static void check_answer(nona_handshake_status status, bool begins)
{
    CLAIM(store.newer == NULL, "it proves nothing");
    if (status == NONA_HANDSHAKE_TOO_OLD) {
        bool is_so = false;
        for (size_t i = 0; i < head.place_count; i++) {
            is_so = is_so || (places[i].order > 0 && !places[i].has_second &&
                              places[i].order < nodes_before[0].last_order);
        }
        CLAIM(is_so, "it began before the last one, and it is still there");
    }
    const bool is_of_no_session = seen.is_read && seen.is_protected;
    if (is_of_no_session) {
        CLAIM(status == NONA_HANDSHAKE_UNEXPECTED, "it is no message of a handshake");
        check_lost_session();
    }
    if (status == status_of(NONA_EDHOC_FAILED)) {
        CLAIM(!has_reply(), "if the Head has failed, the node repeats its message");
    } else if (status == NONA_HANDSHAKE_UNEXPECTED) {
        CLAIM(!has_reply() || is_of_no_session, "what does not belong here gets no answer");
    } else if (status == NONA_HANDSHAKE_ERROR) {
        CLAIM(!has_reply() && !begins, "nor does an error, and no message 1 is taken for one");
    } else if (status > NONA_HANDSHAKE_OK && status < NONA_HANDSHAKE_COAP) {
        CLAIM(has_reply() && seen.code == NONA_COAP_BAD_REQUEST, "a refusal gets an error");
    }
    if (status == NONA_HANDSHAKE_OK && has_reply()) {
        REACHED("an answer");
        CLAIM(seen.code == NONA_COAP_CHANGED, "it brings a message");
    }
}

void step_head_receive_1(void)
{
    check_answer(receive_at_head(true, false), true);
    if (head.handshakes != head_before.handshakes) {
        REACHED("another handshake");
        const nona_handshake_place *place =
            places[0].order == head.handshakes ? &places[0] : &places[1];
        CLAIM(place->order == head.handshakes && !place->has_second &&
                  place->began_at == moment.now && same_address(&place->address, &from) &&
                  place->ends_at == later(moment.now, 100 * A_SECOND),
              "it has 100 seconds for message 3");
    }
}

void step_head_receive_3(void)
{
    const nona_handshake_status status = receive_at_head(false, true);
    REACHED("a node has proved who it is");
    CLAIM(status == NONA_HANDSHAKE_OK && !has_reply(), "the Head stores the keys first");
}

void step_head_refuse_3(void)
{
    check_answer(receive_at_head(false, false), false);
}

/* The place of the handshake that was being stored for this node. */
static const nona_handshake_place *place_before(size_t i)
{
    for (size_t j = 0; j < head.place_count; j++) {
        if (places[j].order > 0 && places[j].order == nodes_before[i].accepted.order) {
            return &places[j];
        }
    }
    return NULL;
}

void step_head_stored(void)
{
    begin_head();
    const int running = count_running();
    ASSUME(!has_reply());
    const uint32_t number = nondet_uint32();
    const uint64_t ticket = nondet_uint64();
    const bool has_succeeded = nondet_bool();
    nona_session session;
    const bool is_new = nona_head_handshakes_stored(&head, moment.now, number, ticket,
                                                    has_succeeded, &session);
    CLAIM(head_holds(), "what was true is still true");
    CLAIM(seen.running == count_running() - running, "no handshake is left behind");
    CLAIM(has_reply() == is_new, "message 4 goes out when the keys are stored, not before");
    for (size_t i = 0; i < head.node_count; i++) {
        const nona_handshake_known *known = &nodes[i], *then = &nodes_before[i];
        const bool is_it = known->number == number && ticket > 0;
        const bool is_result = is_it && then->accepted.ticket == ticket;
        const nona_handshake_place *place = place_before(i);
        if (!is_new || !is_result) {
            CLAIM(same_keys(i) && !(is_result && has_succeeded),
                  "otherwise the keys stay as they are");
            CLAIM(known->gap == then->gap && known->called_at == then->called_at &&
                      known->is_shown == then->is_shown,
                  "and so do the calls");
            const bool is_erased = is_it && has_succeeded && then->first_erasure > 0 &&
                                   ticket >= then->first_erasure && ticket <= then->last_erasure;
            CLAIM(known->has_to_erase == (then->has_to_erase && !is_erased),
                  "an old key is gone when one of the attempts to erase it has worked");
        }
        if (is_result && !has_succeeded) {
            REACHED("the storage has failed");
            CLAIM(known->accepted.ticket == 0 && known->accepted.result.next_key.size == 0,
                  "nobody has the next key any more");
            CLAIM(place != NULL && !place->has_second &&
                      place->ends_at == later(place->began_at, 100 * A_SECOND),
                  "the Head waits for message 3 as before");
        }
        if (!is_new || !is_result) {
            continue;
        }
        REACHED("the node has a session");
        CLAIM(has_succeeded, "its keys are stored");
        CLAIM(same_key(&known->newer, &then->accepted.result.next_key), "one is the next key");
        CLAIM(same_key(&known->older, then->accepted.has_used_older ? &then->older : &then->newer),
              "and the other one is the key that the node has used");
        CLAIM(known->accepted.ticket == 0 && known->accepted.result.next_key.size == 0 &&
                  same_bytes(&session, &then->accepted.result.session, sizeof session),
              "the caller has the session, and nobody else");
        CLAIM(!known->has_to_erase && !known->is_shown && known->messages == 0 &&
                  known->given_up == 0 && !known->is_worn_out,
              "the node has shown nothing yet, and nothing has to go");
        CLAIM(known->called_at == moment.now && known->gap == 2 * A_MINUTE &&
                  !known->is_owed_a_call,
              "it has two minutes to do so");
        CLAIM(same_address(&head.reply_to[0], &session.address) && head.reply_count == 1 &&
                  same_address(&known->seen, &session.address),
              "message 4 goes to where message 3 came from");
        CLAIM(same_id(&known->session, &session.own_id) && !known->needs_another &&
                  known->wish_at == 0,
              "the Head knows the session by its ID, and may ask for another one at once");
        const bool has_moved =
            then->seen.size > 0 && !same_address(&session.address, &then->seen);
        CLAIM(same_address(&known->other, has_moved ? &then->seen : &then->other),
              "but the Head does not forget where the node was before");
        CLAIM(place != NULL && place->message_4_size > 0 &&
                  place->ends_at == later(moment.now, A_MINUTE),
              "and for a minute whoever repeats message 3 gets it once more");
    }
}

/* When a node has to be called, in the words of section 3.10. */
static uint64_t next_call(const nona_handshake_known *known)
{
    return known->gap == 0         ? 0
           : known->is_owed_a_call ? later(known->called_at, A_SECOND)
           : known->is_shown       ? later(known->heard_at, 64 * A_MINUTE) /* a silent one */
                                   : later(known->called_at, known->gap);
}

static bool has_address(const nona_handshake_known *known)
{
    return known->seen.size > 0 || known->other.size > 0 || known->given.size > 0;
}

/* A call has just gone out. */
static void check_call(void)
{
    CLAIM(head.to_nodes.count > 0 && moment.now >= head.to_nodes.since &&
              (moment.now - head.to_nodes.since < A_SECOND || moment.now == UINT64_MAX),
          "ten of them in each second, and not more");
    check_budget(&head.to_nodes, &head_before.to_nodes);
    unsigned called = 0;
    for (size_t i = 0; i < head.node_count; i++) {
        const nona_handshake_known *known = &nodes[i], *then = &nodes_before[i];
        if (known->called_at == then->called_at && known->gap == then->gap &&
            known->is_shown == then->is_shown) {
            continue;
        }
        called++;
        CLAIM(has_address(known) && moment.now >= next_call(then), "it was time for that");
        const uint32_t longer = then->gap < 8 * A_MINUTE ? 2 * then->gap : 16 * A_MINUTE;
        const bool is_first = then->gap == 0 || then->is_shown;
        CLAIM(known->called_at == moment.now && !known->is_owed_a_call && !known->is_shown,
              "it is called until it shows that it has the session");
        CLAIM(known->gap == (is_first                ? 10 * A_SECOND
                             : then->is_owed_a_call ? then->gap
                                                     : longer),
              "the next one has to wait twice as long, and no less if this one was extra");
        const nona_address *all[] = {&known->seen, &known->other, &known->given};
        for (size_t j = 0; j < 3; j++) {
            bool is_reached = all[j]->size == 0;
            for (size_t k = 0; k < head.reply_count; k++) {
                is_reached = is_reached || same_address(&head.reply_to[k], all[j]);
            }
            CLAIM(is_reached, "it goes to every address of the node");
        }
        for (size_t k = 0; k < head.reply_count; k++) {
            CLAIM(is_address_of(known, &head.reply_to[k]) &&
                      (k == 0 || !same_address(&head.reply_to[k], &head.reply_to[k - 1])),
                  "and nowhere else, and not twice to the same");
        }
    }
    CLAIM(called == 1 || moment.now == UINT64_MAX, "one node is called at a time");
}

void step_head_poll(void)
{
    begin_head();
    ASSUME(moment.now >= head.to_nodes.since); /* time never goes back */
    const int running = count_running();
    const bool had_reply = has_reply();
    nona_head_handshakes_poll(&head, moment.now, &head_due);
    store = head_due.store;
    CLAIM(head_holds(), "what was true is still true");
    CLAIM(seen.running == count_running() - running, "no handshake is left behind");
    for (size_t i = 0; i < head.node_count; i++) {
        CLAIM(same_keys(i), "no key changes");
    }
    if (had_reply) {
        REACHED("the rest of what has to go out");
        const nona_address next = head_before.reply_to[head_before.replied];
        CLAIM(head_due.kind == NONA_HEAD_HANDSHAKES_SEND &&
                  same_address(&head_due.address, &next) &&
                  head_due.datagram.data == head.reply + head_before.reply_start &&
                  head_due.datagram.size == head_before.reply_size &&
                  head.replied == head_before.replied + 1,
              "it goes to one address after the other");
        return;
    }
    for (size_t i = 0; i < head.place_count; i++) {
        CLAIM(places[i].order == 0 || is_awaited(&places[i]) || places[i].ends_at > moment.now ||
                  moment.now == UINT64_MAX,
              "every handshake ends at some time, unless its result is being stored");
    }
    switch (head_due.kind) {
    case NONA_HEAD_HANDSHAKES_SEND:
        REACHED("a call");
        CLAIM(same_address(&head_due.address, &head.reply_to[0]) && head.replied == 1 &&
                  is_somewhere(&head_due.address) &&
                  is_within(head_due.datagram, head.reply, sizeof head.reply),
              "it goes somewhere");
        check_call();
        break;
    case NONA_HEAD_HANDSHAKES_STORE: {
        REACHED("an old key has to go");
        check_store();
        const nona_handshake_known *known = find_node(&head, store.node);
        CLAIM(known != NULL && store.older == NULL && store.newer == &known->newer,
              "the newer key remains alone");
        CLAIM(known->accepted.ticket == 0 && known->older.size == 0 && known->has_to_erase,
              "no handshake is under way that needs another one");
        CLAIM(known->last_erasure == store.ticket && known->first_erasure > 0 &&
                  known->erase_at == later(moment.now, A_MINUTE),
              "if that fails, there is another attempt after a minute");
        break;
    }
    case NONA_HEAD_HANDSHAKES_RENEW: {
        REACHED("a wish");
        const nona_handshake_known *known = find_node(&head, head_due.node);
        CLAIM(known != NULL && known->needs_another, "half of its key is used up");
        CLAIM(known->wish_at == later(moment.now, 2 * A_MINUTE), "the next one has some time");
        break;
    }
    case NONA_HEAD_HANDSHAKES_WAIT:
        REACHED("a wait");
        CLAIM(head_due.until > moment.now || moment.now == UINT64_MAX, "there is time until then");
        break;
    default: REACHED("nothing to do"); break;
    }
    if (head_due.kind != NONA_HEAD_HANDSHAKES_WAIT && head_due.kind != NONA_HEAD_HANDSHAKES_IDLE) {
        return;
    }
    const uint64_t until = head_due.until, next_second = later(head.to_nodes.since, A_SECOND);
    for (size_t i = 0; i < head.node_count; i++) {
        const nona_handshake_known *known = &nodes[i];
        CLAIM(!has_address(known) || until <= next_call(known) || until <= next_second,
              "no node is forgotten that has to be called");
        CLAIM(!known->has_to_erase || known->accepted.ticket > 0 || until <= known->erase_at,
              "nor a key that has to go");
        CLAIM(!known->needs_another || until <= known->wish_at, "nor a wish");
    }
    for (size_t i = 0; i < head.place_count; i++) {
        CLAIM(places[i].ends_at == 0 || until <= places[i].ends_at, "nor the end of a place");
    }
}

/*
 * Which place another handshake gets. Here there are up to four, so that half of them is more
 * than one. The addresses have two bytes at most, as in step_address_at.
 */
void step_choose_place(void)
{
    enum { MANY = 4 };
    static _Alignas(uint64_t) uint8_t for_many[MANY * sizeof(nona_handshake_place)];
    begin();
    ASSUME(from.size <= 2);
    places = (nona_handshake_place *)for_many;
    head.places = places;
    head.place_count = nondet_size();
    ASSUME(head.place_count <= MANY);
    size_t there = 0;
    bool has_free = false, is_one = false;
    for (size_t i = 0; i < head.place_count; i++) {
        places[i] = nondet_place();
        places[i].has_second = nondet_bool();
        ASSUME(is_somewhere(&places[i].address) && places[i].address.size <= 2);
        for (size_t j = 0; j < i; j++) {
            ASSUME(places[i].order == 0 || places[i].order != places[j].order);
        }
        there += places[i].order > 0 && same_address(&places[i].address, &from);
        has_free = has_free || places[i].order == 0;
    }
    const bool has_half = 2 * there >= head.place_count;
    const nona_handshake_place *chosen = choose_place(&head, &from);
    CLAIM(!has_free || (chosen != NULL && chosen->order == 0), "a free one comes first");
    bool has_other = false;
    for (size_t i = 0; i < head.place_count && !has_free; i++) {
        const nona_handshake_place *place = &places[i];
        /* What is being stored keeps its place, and whoever has half loses one of their own. */
        const bool may_go =
            !is_storing(place) && (!has_half || same_address(&place->address, &from));
        is_one = is_one || chosen == place;
        has_other = has_other || may_go;
        CLAIM(chosen != place || may_go, "it is one that may go");
        CLAIM(!may_go || chosen == place || (chosen != NULL && chosen->order < place->order),
              "and the oldest of those");
    }
    if (!has_free) {
        CLAIM(is_one == (chosen != NULL) && has_other == is_one, "there is one if any may go");
        if (is_one) {
            REACHED("another one has to go");
        } else if (head.place_count > 0) {
            REACHED("none may go");
        }
    }
}

void step_find_key(void)
{
    begin_head();
    nona_edhoc edhoc = {.step = HAS_SENT_2}, accepted;
    const nona_edhoc_message_3 message_3 = nondet_message_3();
    nona_handshake_known *known = NULL;
    bool is_older;
    const nona_edhoc_status status =
        find_key(&head, &edhoc, &message_3, &accepted, &known, &is_older);
    if (status == NONA_EDHOC_OK) {
        REACHED("a key fits");
        CLAIM(known == &nodes[0] || known == &nodes[1], "it is one of the nodes");
        const nona_shared_key *key = is_older ? &known->older : &known->newer;
        CLAIM(key->size > 0 && seen.is_accepted && seen.with_key == key->secret,
              "and this is the key that has fitted");
    } else {
        CLAIM(!seen.is_accepted, "otherwise none has fitted");
        unsigned with_this_name = 0;
        for (size_t i = 0; i < 2 * head.node_count; i++) {
            const nona_shared_key *key = i % 2 == 0 ? &nodes[i / 2].older : &nodes[i / 2].newer;
            with_this_name +=
                key->size > 0 && same(seen.name, (nona_bytes){key->name, key->name_size});
        }
        CLAIM((status == NONA_EDHOC_UNKNOWN_KEY && seen.tried == 0) == (with_this_name == 0) ||
                  (status == NONA_EDHOC_UNKNOWN_KEY && seen.tried > 0),
              "only if there is none with this name, it is unknown");
        CLAIM(status != NONA_EDHOC_NOT_AUTHENTIC || seen.tried == with_this_name,
              "every key with this name was tried");
    }
    CLAIM(seen.running == seen.is_accepted, "there is one handshake that goes on, or none");
}

/* An ID that is given to a handshake is used nowhere else, and the node has another one. */
void step_is_taken(void)
{
    begin_head();
    const nona_bytes id = {any_memory(HEAD_ID_SIZE), HEAD_ID_SIZE};
    const nona_edhoc_id other = nondet_id();
    ASSUME(is_id(&other));
    if (is_taken(&head, id, &other)) {
        return;
    }
    REACHED("an ID that nobody has");
    CLAIM(!same(id, id_bytes(&other)), "it is not that of the node");
    for (size_t i = 0; i < head.place_count; i++) {
        CLAIM(places[i].order == 0 || !same(id, id_bytes(&places[i].own_id)),
              "no other handshake has it");
    }
    for (size_t i = 0; i < head.node_count; i++) {
        CLAIM(!same(id, id_bytes(&nodes[i].session)), "and no session");
    }
}

/* The parts that the steps take for granted */

/* Every datagram that this file writes fits into its memory. */
void step_write_datagram(void)
{
    const bool is_of_node = nondet_bool();
    const size_t room = is_of_node ? sizeof node.request : sizeof head.reply;
    const nona_buffer memory = {any_memory(room), room};
    const nona_bytes token = any_bytes(), front = any_bytes(), message = any_bytes();
    ASSUME(token.size <= (is_of_node ? TOKEN_SIZE : NONA_COAP_MAX_TOKEN_SIZE));
    /* The longest are message 1 with an ID of five bytes, and message 2 with one of two. */
    ASSUME(front.size <= (is_of_node ? 1 + NONA_EDHOC_MAX_ID_SIZE : 0));
    ASSUME(message.size <= (front.size > 1 ? 19 : is_of_node ? 42 : 37));
    const uint8_t code = is_of_node || message.size == 0 ? NONA_COAP_POST
                         : nondet_bool()                 ? NONA_COAP_CHANGED
                                                         : NONA_COAP_BAD_REQUEST;
    const nona_coap_type type = nondet_bool() ? NONA_COAP_CON : NONA_COAP_ACK;
    const nona_bytes written =
        write_datagram(memory, type, nondet_uint16(), token, code, front, message);
    REACHED("a datagram");
    CLAIM(is_within(written, memory.data, memory.size), "it is there, and in its memory");
}

/*
 * All addresses at which the Head may be are short. They have two bytes at most here and in the
 * next steps. With longer ones nothing is different but the work of same_address, which peer.c is
 * about.
 */
static bool has_short_addresses(void)
{
    return node.seen.size <= 2 && node.other.size <= 2 && node.given.size <= 2 &&
           node.callers[0].size <= 2 && node.callers[1].size <= 2 && node.callers[2].size <= 2;
}

/* The address in this place, or NULL if there is none, or none that counts. */
static const nona_address *address_in(size_t place)
{
    const bool is_urgent =
        !node.session.is_there || node.session.is_lost || node.session.is_worn_out;
    const nona_address *all[MOST_PLACES] = {
        &node.seen,       &node.other,      &node.given,
        &node.callers[0], &node.callers[1], &node.callers[2],
    };
    return all[place]->size > 0 && (place < 3 || is_urgent) ? all[place] : NULL;
}

/* A request goes to every address that the node knows, and to none of them twice. */
void step_address_at(void)
{
    any_node();
    ASSUME(has_short_addresses() && is_somewhere(&node.first) && node.first.size <= 2);
    const size_t place = nondet_size(), other = nondet_size();
    ASSUME(place < MOST_PLACES && other < place);
    const nona_address *one = address_at(&node, place + 1);
    const nona_address *before_it = address_at(&node, other + 1);
    if (one != NULL) {
        REACHED("a place");
        CLAIM(one == address_in(place), "it is an address that the node knows");
        CLAIM(!same_address(one, &node.first), "not the one to which the request goes at first");
        CLAIM(before_it == NULL || !same_address(one, before_it), "nor one that came before");
    }
    const nona_address *wanted = address_in(place);
    bool is_reached = wanted == NULL || same_address(wanted, &node.first);
    for (size_t i = 0; i < MOST_PLACES; i++) {
        const nona_address *found = address_at(&node, i + 1);
        is_reached = is_reached || (found != NULL && same_address(found, wanted));
    }
    CLAIM(is_reached, "every one of them is among these");
}

/*
 * The next place to which a request goes, after it has gone to this one and to all before that. 0
 * means that there is none.
 */
static uint8_t next_place(const nona_peer_sending *sending)
{
    for (uint8_t place = 1; place <= MOST_PLACES; place++) {
        if (sending->place > 0 && sending->place <= place && address_at(&node, place) != NULL) {
            return place;
        }
    }
    return 0;
}

/*
 * What is repeated goes to every place that address_at names. When it is time for that is a matter
 * of take_step, and of step_send_message in peer.c.
 */
void step_send_request(void)
{
    begin();
    any_node();
    ASSUME(is_somewhere(&node.first) && is_sending(&node.sending));
    ASSUME(node.stage == FIRST || node.stage == SECOND);
    ASSUME(has_short_addresses() && node.first.size <= 2);
    const nona_peer_sending then = node.sending, *now = &node.sending;
    /* While the places have their turns, message 1 goes to one of them only. */
    const bool is_for_all = node.stage == SECOND || node.turn == 0;
    const uint8_t place = node.is_heard || !is_for_all ? 0 : next_place(&then);
    nona_node_handshake_due due = {.kind = NONA_NODE_HANDSHAKE_IDLE};
    const step result = send_request(&node, moment, &due);
    CLAIM((due.kind == NONA_NODE_HANDSHAKE_SEND) == (result == GOES_OUT), "the caller hears of it");
    if (place > 0) {
        REACHED("another place");
        CLAIM(result == GOES_OUT && same_address(&due.address, address_in(place - 1u)),
              "what is repeated goes to every address that the node knows");
        CLAIM(now->place == (place + 1) % MOST_ADDRESSES, "and once each time");
        CLAIM(now->left == then.left && now->due == then.due && now->wait == then.wait,
              "that is not another time");
    } else if (result == GOES_OUT) {
        REACHED("the first place");
        CLAIM(same_address(&due.address, &node.first), "it goes there first");
        CLAIM(now->left == then.left - 1 && now->place == (then.left < MOST_TIMES),
              "and then, if this is not the first time, to the others");
    } else {
        REACHED("a wait, or the end");
        CLAIM(now->place == 0 || node.is_heard, "no place has been left out");
        CLAIM(result == WAITS ? moment.now < now->due : moment.now >= then.due,
              "it is not time yet, or it was the last time");
    }
}

/* Of some addresses, each one that is there, in its place and only once. */
void step_leave_out_copies(void)
{
    static uint8_t for_some[MOST_PLACES * sizeof(nona_address)];
    nona_address *some = (nona_address *)for_some;
    const nona_address *all[MOST_PLACES], *places[MOST_PLACES];
    for (size_t i = 0; i < MOST_PLACES; i++) {
        some[i] = nondet_address();
        ASSUME(some[i].size <= 2);
        all[i] = &some[i];
    }
    const size_t count = nondet_size(), one = nondet_size(), other = nondet_size();
    ASSUME(count <= MOST_PLACES && one < count && other < one);
    const bool is_any = leave_out_copies(all, count, places);
    CLAIM(places[one] == NULL || (places[one] == all[one] && is_somewhere(all[one]) && is_any),
          "it is the one that was there");
    CLAIM(places[one] == NULL || !same_address(all[one], all[other]), "nothing comes twice");
    bool is_there = some[one].size == 0;
    for (size_t i = 0; i < count; i++) {
        is_there = is_there || (places[i] != NULL && same_address(places[i], &some[one]));
    }
    CLAIM(is_there, "none is left out");
    CLAIM(is_among(&some[one], places, count) == (some[one].size > 0), "and it is found again");
    if (is_any) {
        REACHED("one of them");
    }
}

/* The next place with an address behind this one, all the way round. */
static size_t place_behind(size_t place, const nona_address *const all[MOST_PLACES])
{
    for (size_t i = 1; i <= MOST_PLACES; i++) {
        const size_t at = (place + i) % MOST_PLACES;
        if (all[at] != NULL) {
            return at;
        }
    }
    return MOST_PLACES;
}

/*
 * After somebody has answered in vain, every address has its turn, and none twice. The one from
 * which the answer came has the last one.
 */
void step_turns(void)
{
    any_node();
    from = nondet_address();
    ASSUME(has_short_addresses() && is_somewhere(&from) && from.size <= 2);
    const nona_address *all[MOST_PLACES];
    list_places(&node, all);
    size_t count = 0;
    for (size_t i = 0; i < MOST_PLACES; i++) {
        count += all[i] != NULL;
    }
    node.turn = 0;
    begin_turns(&node, &from);
    uint8_t had = 0;
    size_t last = MOST_PLACES;
    /* They begin behind who has answered, or behind the first one if nobody knows that address. */
    size_t before = MOST_PLACES;
    for (size_t i = MOST_PLACES; i > 0; i--) {
        if (all[i - 1] != NULL && (!is_among(&from, all, MOST_PLACES) ||
                                   same_address(all[i - 1], &from))) {
            before = i - 1;
        }
    }
    for (size_t i = 0; i < MOST_PLACES && node.turn > 0; i++) {
        last = node.turn - 1u;
        CLAIM(last == place_behind(before, all), "it is the next one in the order");
        before = last;
        CLAIM(last < MOST_PLACES && all[last] != NULL, "there is an address in this place");
        CLAIM(first_place(&node) == all[last], "and message 1 goes there");
        CLAIM((had >> last & 1) == 0, "it had no turn yet");
        had |= (uint8_t)(1u << last);
        end_turn(&node);
    }
    CLAIM(node.turn == 0, "that comes to an end");
    CLAIM(count > 1 || had == 0, "one address alone has no turn, which would change nothing");
    for (size_t i = 0; i < MOST_PLACES; i++) {
        CLAIM(count <= 1 || (had >> i & 1) == (all[i] != NULL), "of several each one had its turn");
    }
    if (count > 1) {
        REACHED("the last one");
        CLAIM(!is_among(&from, all, MOST_PLACES) || same_address(all[last], &from),
              "it is the one that has answered");
    }
}

/* If addresses come and go meanwhile, there is still one to begin with. */
void step_first_place(void)
{
    any_node();
    ASSUME(has_short_addresses() && node.turn <= MOST_PLACES && node.last_turn > 0 &&
           node.last_turn <= MOST_PLACES);
    const uint8_t turn = node.turn;
    const nona_address *all[MOST_PLACES];
    const bool is_any = list_places(&node, all);
    const nona_address *first = first_place(&node);
    CLAIM((first != NULL) == is_any, "if there is any");
    if (first != NULL) {
        REACHED("a place");
        size_t place = 0;
        while (place < MOST_PLACES - 1 && all[place] == NULL) {
            place++;
        }
        CLAIM(node.turn <= MOST_PLACES &&
                  first == (node.turn > 0 ? all[node.turn - 1] : all[place]),
              "it is the one that has its turn, or the first one if message 1 is for all");
        CLAIM(turn == 0 ? node.turn == 0 : all[turn - 1] == NULL || node.turn == turn,
              "whoever has its turn keeps it as long as it is there");
        if (turn > 0 && all[turn - 1] == NULL) {
            REACHED("an address is gone");
            /* The next one that is there, but nobody behind the last one. */
            uint8_t wanted = 0;
            size_t at = turn - 1u;
            for (size_t i = 0; i < MOST_PLACES && wanted == 0 && at != node.last_turn - 1u; i++) {
                at = (at + 1) % MOST_PLACES;
                wanted = all[at] != NULL ? (uint8_t)(at + 1) : 0;
            }
            CLAIM(node.turn == wanted, "then the next one has its turn");
        }
    }
}

void step_spread(void)
{
    const uint32_t pause = nondet_uint32();
    ASSUME(is_pause(pause));
    const uint32_t result = spread(pause, nondet_uint32());
    CLAIM(result >= pause && result <= pause + pause / 2, "up to half as much again");
    if (result == pause + pause / 2) {
        REACHED("the longest one");
    }
}

void step_is_path(void)
{
    const nona_bytes options = any_bytes();
    if (is_path((nona_coap_options){options, 0})) {
        REACHED("the path of the handshake");
    }
}

/* Models */

/* There are two texts in handshake.c, with this size. */
size_t model_strlen(const char *text)
{
    const size_t size = text[0] == '.' ? 11 : 5;
    CLAIM(text[size] == '\0' && text[size - 1] != '\0', "it ends there");
    return size;
}

int model_memcmp(const void *a, const void *b, size_t size)
{
    CLAIM(__CPROVER_r_ok(a, size) && __CPROVER_r_ok(b, size), "both are as long as that");
    return nondet_bool();
}

/* This function is in sending.h, and step_send_message in peer.c is about it. */
step model_take_step(nona_peer_sending *sending, nona_moment now)
{
    CLAIM(is_sending(sending) && sending->place == 0, "nothing else has to go out before");
    const bool is_first = !has_gone_out(sending);
    if (!is_first && now.now < sending->due) {
        return WAITS;
    }
    if (!is_first && (sending->left == 0 || nondet_bool())) {
        return IS_GIVEN_UP;
    }
    sending->left--;
    sending->wait = nondet_uint32();
    sending->place = is_first ? 0 : 1;
    ASSUME(is_sending(sending));
    sending->due = later(now.now, sending->wait);
    return GOES_OUT;
}

const nona_address *model_address_at(const nona_node_handshake *handshake, size_t place)
{
    static nona_address somewhere;
    CLAIM(handshake == &node && place >= 1 && place <= MOST_PLACES, "there is such a place");
    somewhere = nondet_address();
    ASSUME(is_somewhere(&somewhere));
    return nondet_bool() ? &somewhere : NULL;
}

uint32_t model_spread(uint32_t pause, uint32_t random)
{
    (void)random;
    CLAIM(is_pause(pause), "it is one of the pauses");
    const uint32_t result = nondet_uint32();
    ASSUME(result >= pause && result <= pause + pause / 2);
    seen.pause = pause;
    seen.drawn = result;
    /* If a handshake has failed and the next one begins at once, there are two in one call. */
    if (seen.draws++ == 0) {
        seen.first_pause = pause;
        seen.first_drawn = result;
    }
    return result;
}

/* The same question gets the same answer. */
bool model_is_path(nona_coap_options options)
{
    (void)options;
    return seen.is_path;
}

/* What step_write_datagram shows, and no more. */
nona_bytes model_write_datagram(nona_buffer memory, nona_coap_type type, uint16_t id,
                                nona_bytes token, uint8_t code, nona_bytes front,
                                nona_bytes message)
{
    (void)type;
    (void)id;
    CLAIM(__CPROVER_w_ok(memory.data, memory.size), "the memory is there");
    CLAIM(token.size == 0 || __CPROVER_r_ok(token.data, token.size), "so is the token");
    CLAIM(front.size == 0 || __CPROVER_r_ok(front.data, front.size), "and the front");
    CLAIM(message.size == 0 || __CPROVER_r_ok(message.data, message.size), "and the message");
    const bool is_of_node = memory.size == sizeof node.request;
    CLAIM(is_of_node || memory.size == sizeof head.reply, "it is one of the two");
    CLAIM(token.size <= (is_of_node ? TOKEN_SIZE : NONA_COAP_MAX_TOKEN_SIZE) &&
              front.size <= (is_of_node ? 1 + NONA_EDHOC_MAX_ID_SIZE : 0) &&
              message.size <= (front.size > 1 ? 19 : is_of_node ? 42 : 37),
          "nothing longer is written than what is known to fit");
    __CPROVER_havoc_slice(memory.data, memory.size);
    seen.written++;
    seen.code = code;
    const size_t at = nondet_size(), size = nondet_size();
    ASSUME(size > 0 && at <= memory.size && size <= memory.size - at);
    return (nona_bytes){memory.data + at, size};
}

/* CoAP */

static nona_bytes any_part(nona_bytes of)
{
    const size_t at = nondet_size(), size = nondet_size();
    ASSUME(at <= of.size && size <= of.size - at);
    return (nona_bytes){of.data + at, size};
}

nona_coap_status model_nona_coap_read_datagram(nona_bytes encoded, nona_coap_datagram *datagram)
{
    CLAIM(encoded.size == 0 || __CPROVER_r_ok(encoded.data, encoded.size), "it is there");
    *datagram = (nona_coap_datagram){0};
    if (encoded.size < 4 || nondet_bool()) {
        return NONA_COAP_TRUNCATED;
    }
    const uint8_t type = nondet_byte(), code = nondet_byte();
    ASSUME(type <= 3);
    ASSUME(seen.sort == ANYTHING || nona_coap_is_request(code) == (seen.sort == REQUESTS));
    datagram->type = type;
    datagram->id = nondet_uint16();
    datagram->token = any_part(encoded);
    datagram->message.code = code;
    datagram->message.payload = any_part(encoded);
    datagram->message.options.left = any_part(encoded);
    ASSUME(datagram->token.size <= NONA_COAP_MAX_TOKEN_SIZE);
    seen.is_read = true;
    seen.datagram = *datagram;
    return NONA_COAP_OK;
}

size_t model_nona_coap_find(nona_coap_options options, uint16_t number, nona_bytes *value)
{
    CLAIM(number == NONA_COAP_OSCORE, "no other option matters");
    *value = (nona_bytes){options.left.data, 0};
    return seen.is_protected;
}

uint16_t model_nona_coap_unknown_critical(nona_coap_options options, const uint16_t *known,
                                          size_t count)
{
    (void)options;
    CLAIM(count == 0 || __CPROVER_r_ok(known, count * sizeof *known), "the list is there");
    return seen.has_critical ? 1 : 0;
}

/* Every option takes one byte at least, and its value is in what is left. */
bool model_nona_coap_next(nona_coap_options *options, nona_coap_option *option)
{
    if (options->left.size == 0) {
        return false;
    }
    const size_t size = nondet_size(), value = nondet_size();
    ASSUME(size > 0 && size <= options->left.size && value < size);
    *option = (nona_coap_option){nondet_uint16(),
                                 {options->left.data + (size - value), value}};
    options->left.data += size;
    options->left.size -= size;
    options->number = option->number;
    return true;
}

/* It checks nothing here but whether everything has fitted. */
nona_coap_status model_nona_coap_finish(const nona_coap_writer *writer, nona_coap_message *message)
{
    const bool fits = writer->size <= writer->buffer.size && !writer->impossible;
    *message = (nona_coap_message){0};
    if (fits) {
        message->encoded = (nona_bytes){writer->buffer.data, writer->size};
    }
    return fits ? NONA_COAP_OK : NONA_COAP_NO_SPACE;
}

/* CBOR */

nona_cbor_status nona_cbor_read_sequence(const uint8_t *data, size_t size, nona_cbor_items *items)
{
    CLAIM(size == 0 || __CPROVER_r_ok(data, size), "the payload is there");
    const bool is_good = nondet_bool();
    *items = is_good ? (nona_cbor_items){data, size} : (nona_cbor_items){NULL, 0};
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

bool nona_cbor_get_bool(nona_cbor_item item, bool *value)
{
    CLAIM(__CPROVER_r_ok(item.data, item.size), "the item is there");
    const bool is_bool = seen.begins || nondet_bool();
    if (is_bool) {
        *value = seen.begins;
    }
    return is_bool;
}

bool nona_cbor_get_int(nona_cbor_item item, int64_t *value)
{
    CLAIM(__CPROVER_r_ok(item.data, item.size), "the item is there");
    const bool is_int = nondet_bool();
    if (is_int) {
        *value = nondet_int64();
    }
    return is_int;
}

void nona_cbor_begin(nona_cbor_writer *writer, uint8_t *buffer, size_t capacity)
{
    CLAIM(__CPROVER_w_ok(buffer, capacity), "the buffer is as large as that");
    *writer = (nona_cbor_writer){.data = buffer, .capacity = capacity, .size = 0};
}

nona_cbor_status nona_cbor_finish(const nona_cbor_writer *writer, nona_cbor_item *item)
{
    CLAIM(writer->size > 0 && writer->size <= writer->capacity, "it has fitted");
    *item = (nona_cbor_item){writer->data, writer->size};
    return NONA_CBOR_OK;
}

/* EDHOC */

static nona_edhoc_status any_refusal(void)
{
    const nona_edhoc_status status = nondet_byte();
    ASSUME(status > NONA_EDHOC_OK && status <= NONA_EDHOC_FAILED);
    return status;
}

static nona_edhoc_id any_id(void)
{
    const nona_edhoc_id id = nondet_id();
    ASSUME(is_id(&id));
    return id;
}

static void check_key(const nona_edhoc_key *key)
{
    CLAIM(key->secret.size >= 16 && __CPROVER_r_ok(key->secret.data, key->secret.size) &&
              (key->name.size == 0 || __CPROVER_r_ok(key->name.data, key->name.size)),
          "the shared key is there");
}

/* A message of this size at most, or a refusal. */
static nona_edhoc_status write_message(nona_buffer out, size_t most, nona_bytes *message)
{
    CLAIM(out.size == NONA_EDHOC_MAX_MESSAGE_SIZE && __CPROVER_w_ok(out.data, out.size),
          "there is room for any message");
    *message = (nona_bytes){NULL, 0};
    if (nondet_bool()) {
        return any_refusal();
    }
    const size_t size = nondet_size();
    ASSUME(size > 0 && size <= most);
    *message = (nona_bytes){out.data, size};
    return NONA_EDHOC_OK;
}

void nona_edhoc_put_short(nona_cbor_writer *writer, nona_bytes bytes)
{
    CLAIM(bytes.size == 0 || __CPROVER_r_ok(bytes.data, bytes.size), "the ID is there");
    writer->size += bytes.size + (bytes.size != 1 || nondet_bool());
}

bool nona_edhoc_get_short(nona_cbor_item item, nona_bytes *bytes)
{
    *bytes = any_part((nona_bytes){item.data, item.size});
    return nondet_bool();
}

bool nona_edhoc_are_credentials(const nona_edhoc_credentials *credentials)
{
    (void)credentials;
    return nondet_bool();
}

const nona_edhoc_algorithms *nona_edhoc_algorithms_of(nona_edhoc_suite suite)
{
    static const nona_edhoc_algorithms suite_2 = {NONA_AEAD_AES_CCM_16_64_128, NONA_HASH_SHA_256,
                                                  NONA_KEM_P_256};
    return suite == NONA_EDHOC_SUITE_2 ? &suite_2 : NULL;
}

nona_edhoc_status nona_edhoc_begin(nona_edhoc *edhoc, nona_edhoc_suite suite, nona_bytes own_id,
                                   nona_bytes random, nona_buffer out, nona_bytes *message)
{
    CLAIM(suite == NONA_EDHOC_SUITE_2 && edhoc->step == NONE_YET, "no other one is lost");
    CLAIM(random.size == 32 && __CPROVER_r_ok(random.data, 32), "the random bytes are there");
    CLAIM(__CPROVER_r_ok(own_id.data, own_id.size), "so is the ID");
    *edhoc = (nona_edhoc){0};
    const nona_edhoc_status status = write_message(out, 42, message);
    if (status == NONA_EDHOC_OK) {
        edhoc->step = HAS_SENT_1;
        edhoc->own_id.size = (uint8_t)own_id.size;
        seen.running++;
    }
    return status;
}

nona_edhoc_status nona_edhoc_receive_2(nona_edhoc *edhoc, nona_bytes received)
{
    CLAIM(edhoc->step == HAS_SENT_1, "this is the time for message 2");
    CLAIM(received.size == 0 || __CPROVER_r_ok(received.data, received.size), "it is there");
    if (nondet_bool()) {
        return any_refusal();
    }
    edhoc->step = HAS_GOT_2;
    edhoc->other_id = any_id();
    return NONA_EDHOC_OK;
}

nona_edhoc_status nona_edhoc_answer_2(nona_edhoc *edhoc, const nona_edhoc_key *key,
                                      const nona_edhoc_credentials *credentials, nona_buffer out,
                                      nona_bytes *message)
{
    (void)credentials;
    CLAIM(edhoc->step == HAS_GOT_2, "this is the time for message 3");
    check_key(key);
    CLAIM(key->name.size <= 8, "with such a name the message is short");
    const nona_edhoc_status status = write_message(out, 19, message);
    edhoc->step = status == NONA_EDHOC_OK ? HAS_SENT_3 : HAS_GOT_2;
    return status;
}

nona_edhoc_status nona_edhoc_receive_4(nona_edhoc *edhoc, nona_bytes received)
{
    CLAIM(edhoc->step == HAS_SENT_3, "this is the time for message 4");
    CLAIM(received.size == 0 || __CPROVER_r_ok(received.data, received.size), "it is there");
    if (nondet_bool()) {
        return any_refusal();
    }
    edhoc->step = HAS_ENDED;
    seen.is_accepted = true;
    return NONA_EDHOC_OK;
}

nona_edhoc_status nona_edhoc_receive_1(nona_edhoc *edhoc, nona_edhoc_suite suite,
                                       nona_bytes received)
{
    CLAIM(suite == NONA_EDHOC_SUITE_2 && __CPROVER_r_ok(received.data, received.size),
          "message 1 is there");
    *edhoc = (nona_edhoc){0};
    if (nondet_bool()) {
        return any_refusal();
    }
    edhoc->step = HAS_GOT_1;
    edhoc->other_id = any_id();
    seen.running++;
    return NONA_EDHOC_OK;
}

nona_edhoc_status nona_edhoc_answer_1(nona_edhoc *edhoc, nona_bytes own_id, nona_bytes random,
                                      nona_buffer out, nona_bytes *message)
{
    CLAIM(edhoc->step == HAS_GOT_1, "this is the time for message 2");
    CLAIM(random.size == 32 && __CPROVER_r_ok(random.data, 32), "the random bytes are there");
    CLAIM(own_id.size == 2 && __CPROVER_r_ok(own_id.data, 2), "so is the ID");
    CLAIM(!is_taken(&head, own_id, &edhoc->other_id), "and nobody has it");
    const nona_edhoc_status status = write_message(out, 37, message);
    if (status == NONA_EDHOC_OK) {
        edhoc->step = HAS_SENT_2;
        edhoc->own_id.size = 2;
        memcpy(edhoc->own_id.bytes, own_id.data, 2);
    }
    return status;
}

nona_edhoc_status nona_edhoc_receive_3(const nona_edhoc *edhoc, nona_bytes received,
                                       nona_edhoc_message_3 *message_3)
{
    CLAIM(edhoc->step == HAS_SENT_2, "this is the time for message 3");
    CLAIM(__CPROVER_r_ok(received.data, received.size), "it is there");
    *message_3 = nondet_message_3();
    return nondet_bool() ? NONA_EDHOC_OK : any_refusal();
}

nona_bytes nona_edhoc_name_in(const nona_edhoc_message_3 *message_3)
{
    const size_t size = nondet_size();
    ASSUME(size <= sizeof message_3->plaintext);
    seen.name = (nona_bytes){message_3->plaintext, size};
    return seen.name;
}

nona_edhoc_status nona_edhoc_accept_3(nona_edhoc *edhoc, const nona_edhoc_message_3 *message_3,
                                      const nona_edhoc_key *key,
                                      const nona_edhoc_credentials *credentials,
                                      nona_edhoc *accepted)
{
    (void)message_3;
    (void)credentials;
    CLAIM(edhoc->step == HAS_SENT_2, "this is the time for message 3");
    check_key(key);
    CLAIM(same(key->name, seen.name), "it is a key with this name");
    seen.tried++;
    *accepted = (nona_edhoc){0};
    if (nondet_bool()) {
        return any_refusal();
    }
    accepted->step = HAS_GOT_3;
    accepted->own_id = edhoc->own_id;
    accepted->other_id = edhoc->other_id;
    seen.running++;
    seen.is_accepted = true;
    seen.with_key = key->secret.data;
    return NONA_EDHOC_OK;
}

nona_edhoc_status nona_edhoc_answer_3(nona_edhoc *accepted, nona_buffer out, nona_bytes *message)
{
    CLAIM(accepted->step == HAS_GOT_3, "this is the time for message 4");
    const nona_edhoc_status status = write_message(out, 9, message);
    accepted->step = status == NONA_EDHOC_OK ? HAS_ENDED : HAS_GOT_3;
    return status;
}

nona_edhoc_status nona_edhoc_export(const nona_edhoc *edhoc, uint16_t label, nona_bytes context,
                                    nona_buffer output)
{
    CLAIM(edhoc->step == HAS_ENDED && label <= 3 && context.size == 0, "a secret at the end");
    CLAIM(__CPROVER_w_ok(output.data, output.size), "there is room for it");
    __CPROVER_havoc_slice(output.data, output.size);
    return nondet_bool() ? NONA_EDHOC_OK : any_refusal();
}

void nona_edhoc_stop(nona_edhoc *edhoc)
{
    seen.running -= edhoc->step != NONE_YET;
    *edhoc = (nona_edhoc){0};
}

/* Cryptography */

bool nona_crypto_digest(nona_hash hash, const nona_bytes *parts, size_t count, nona_buffer digest)
{
    CLAIM(hash == NONA_HASH_SHA_256 && count == 1 && digest.size == 32 &&
              __CPROVER_r_ok(parts[0].data, parts[0].size) && __CPROVER_w_ok(digest.data, 32),
          "there is something to hash, and room for it");
    __CPROVER_havoc_slice(digest.data, digest.size);
    return nondet_bool();
}

void nona_crypto_wipe(void *memory, size_t size)
{
    CLAIM(__CPROVER_w_ok(memory, size), "only what is there is wiped");
    memset(memory, 0, size);
}
