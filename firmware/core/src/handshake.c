/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The sections named here without a document are those of spec/02-session.md.
 */

#include "nona/handshake.h"

#include <string.h>

#include "nona/cbor.h"
#include "sending.h"

/* The profile nona-0 (section 3.1). */
#define SUITE NONA_EDHOC_SUITE_2

/* Times are in milliseconds (sections 3.6 to 3.10). */
enum {
    MINUTE = 60000,
    LONGEST_PAUSE = 64 * MINUTE,
    MORE_IN_VAIN = 15 * MINUTE,     /* to wait after a call from another Head */
    TIME_TO_SHOW = 15000,           /* that a session is still there, at least ... */
    MOST_TIME_TO_SHOW = 2 * MINUTE, /* ... and at most */
    QUIET = MINUTE,                 /* after a doubt that was wrong */
    MOST_PATIENCE = 2 * MINUTE,     /* of a node, until nothing is open any more */
    /* How long it is until a question that could not be asked comes again. */
    FIRST_QUESTION_GAP = 1000,
    LONGEST_QUESTION_GAP = 64000,
    TIME_FOR_MESSAGE_3 = 100000,
    TIME_FOR_COPIES = MINUTE,
    BETWEEN_ERASURES = MINUTE,
    BETWEEN_WISHES = 2 * MINUTE,
    /* How long it is from one call to a node to the next one. That doubles every time. */
    FIRST_GAP = 10000,
    GAP_AFTER_HANDSHAKE = 2 * MINUTE,
    LONGEST_GAP = 16 * MINUTE,
    LONGEST_SILENCE = 64 * MINUTE, /* of a node, before the Head doubts */
    ONE_SECOND = 1000
};

/* The places at which a node looks for its Head (section 3.7). */
enum {
    SEEN,
    OTHER,
    GIVEN,
    FIRST_CALLER,
    CALLERS = NONA_NODE_HANDSHAKE_CALLERS,
    MOST_PLACES = FIRST_CALLER + CALLERS
};

enum {
    ADDRESSES_OF_A_NODE = 3,   /* that a Head calls */
    CALLS_IN_A_SECOND = 10,
    FEWEST_PLACES = 2, /* for handshakes; with one, somebody could always have it */
    HEAD_ID_SIZE = 2,  /* of the IDs that a Head gives itself (section 3.4) */
    CANDIDATES = 4,    /* for such an ID, at the end of the random bytes */
    KEY_RANDOM_SIZE = 32,
    TOKEN_SIZE = 4
};

/* handshake->stage */
enum {
    IDLE = 0,
    FIRST,  /* message 1 is on its way */
    SECOND, /* message 3 is */
    STORING /* message 4 has arrived, and the caller stores what has come out */
};

/* handshake->noted */
enum {
    NO_CALL = 0,
    CALL_IN_VAIN, /* from where too many handshakes have led nowhere */
    CALL
};

/* handshake->in_vain[…]: with so many, another Head seems to have the address */
enum { TOO_OFTEN = 16 };

static const nona_bytes NONE = {NULL, 0};
static const nona_known_addresses NOWHERE = {.given = {.size = 0}};
static const char *const PATH[] = {".well-known", "edhoc"};

const nona_bytes nona_handshake_wish = {(const uint8_t *)"\x02\xbb.well-known\x05" "edhoc", 19};

static nona_handshake_status status_of(nona_edhoc_status status)
{
    return status == NONA_EDHOC_OK ? NONA_HANDSHAKE_OK
                                   : (nona_handshake_status)(NONA_HANDSHAKE_EDHOC + (int)status);
}

static bool same(nona_bytes a, nona_bytes b)
{
    return a.size == b.size && (a.size == 0 || memcmp(a.data, b.data, a.size) == 0);
}

static nona_bytes id_bytes(const nona_edhoc_id *id)
{
    return (nona_bytes){id->bytes, id->size};
}

/*
 * Puts every address into the same place of the other list, and NULL if it is empty, or if it
 * stands before that already. Returns whether there is any.
 */
static bool leave_out_copies(const nona_address *const *all, size_t count,
                             const nona_address **places)
{
    bool is_any = false;
    for (size_t i = 0; i < count; i++) {
        bool is_new = all[i]->size > 0;
        for (size_t j = 0; j < i; j++) {
            is_new = is_new && !same_address(all[i], all[j]);
        }
        places[i] = is_new ? all[i] : NULL;
        is_any = is_any || is_new;
    }
    return is_any;
}

/* Whether this address stands in one of these places. */
static bool is_among(const nona_address *address, const nona_address *const *places, size_t count)
{
    bool is_there = false;
    for (size_t i = 0; i < count; i++) {
        is_there = is_there || (places[i] != NULL && same_address(places[i], address));
    }
    return is_there;
}

/* Keys (sections 3.2 and 3.5) */

static bool is_usable(const nona_shared_key *key)
{
    return key->name_size <= sizeof key->name && key->size >= NONA_SHARED_KEY_MIN_SIZE &&
           key->size <= sizeof key->secret;
}

static nona_edhoc_key edhoc_key(const nona_shared_key *key)
{
    return (nona_edhoc_key){{key->name, key->name_size}, {key->secret, key->size}};
}

/* Takes everything out of a finished handshake whose last message came from there. */
static nona_edhoc_status take_result(const nona_edhoc *edhoc, const nona_address *from,
                                     nona_handshake_result *result)
{
    nona_session *session = &result->session;
    nona_shared_key *next = &result->next_key;
    *result = (nona_handshake_result){0};
    const nona_buffer outputs[] = {
        {session->master_secret, sizeof session->master_secret},
        {session->master_salt, sizeof session->master_salt},
        {next->secret, 32},
        {next->name, 2},
    };
    for (uint16_t label = 0; label < sizeof outputs / sizeof outputs[0]; label++) {
        const nona_edhoc_status status = nona_edhoc_export(edhoc, label, NONE, outputs[label]);
        if (status != NONA_EDHOC_OK) {
            nona_crypto_wipe(result, sizeof *result);
            return status;
        }
    }
    next->size = 32;
    next->name_size = 2;
    session->own_id = edhoc->own_id;
    session->other_id = edhoc->other_id;
    session->address = *from;
    return NONA_EDHOC_OK;
}

nona_oscore_parameters nona_session_parameters(const nona_session *session)
{
    const nona_edhoc_algorithms *algorithms = nona_edhoc_algorithms_of(SUITE);
    return (nona_oscore_parameters){
        .aead = algorithms->aead,
        .hash = algorithms->hash,
        .master_secret = {session->master_secret, sizeof session->master_secret},
        .master_salt = {session->master_salt, sizeof session->master_salt},
        .sender_id = id_bytes(&session->other_id),
        .recipient_id = id_bytes(&session->own_id),
    };
}

/* How the messages travel (sections 3.7, 3.10 and 3.11) */

/* Whether these options name the path of the handshake, and nothing longer. */
static bool is_path(nona_coap_options options)
{
    nona_coap_option option;
    size_t segments = 0;
    while (nona_coap_next(&options, &option)) {
        if (option.number != NONA_COAP_URI_PATH) {
            continue;
        }
        if (segments == 2 || option.value.size != strlen(PATH[segments]) ||
            memcmp(option.value.data, PATH[segments], option.value.size) != 0) {
            return false;
        }
        segments++;
    }
    return segments == 2;
}

/*
 * Whether a request is for this path, and has nothing else that a node must understand. The name
 * of the server may stand there.
 */
static bool is_for_handshake(const nona_coap_message *request)
{
    static const uint16_t known[] = {NONA_COAP_URI_HOST, NONA_COAP_URI_PORT, NONA_COAP_URI_PATH};
    return request->code == NONA_COAP_POST && is_path(request->options) &&
           nona_coap_unknown_critical(request->options, known, sizeof known / sizeof known[0]) == 0;
}

bool nona_handshake_is_wish(nona_coap_message request)
{
    return request.payload.size == 0 && is_for_handshake(&request);
}

/*
 * Writes a datagram: a request for the path of the handshake, or an answer. Its payload is what
 * stands in front, and the message behind it. There is room in both buffers of this file for
 * everything that is written into them.
 */
static nona_bytes write_datagram(nona_buffer memory, nona_coap_type type, uint16_t id,
                                 nona_bytes token, uint8_t code, nona_bytes front,
                                 nona_bytes message)
{
    /* application/edhoc+cbor-seq, or the same with something in front */
    const uint8_t format = nona_coap_is_request(code) ? 65 : 64;
    uint8_t *start = memory.data + NONA_COAP_HEADROOM;
    nona_coap_writer writer;
    nona_coap_begin(&writer, (nona_buffer){start, memory.size - NONA_COAP_HEADROOM}, code);
    for (size_t i = 0; nona_coap_is_request(code) && i < 2; i++) {
        nona_coap_put_option(&writer, NONA_COAP_URI_PATH,
                             (nona_bytes){(const uint8_t *)PATH[i], strlen(PATH[i])});
    }
    if (message.size > 0) {
        nona_coap_put_option(&writer, NONA_COAP_CONTENT_FORMAT, (nona_bytes){&format, 1});
        uint8_t *payload = nona_coap_put_payload_space(&writer, front.size + message.size);
        if (payload != NULL && front.size > 0) {
            memcpy(payload, front.data, front.size);
        }
        if (payload != NULL) {
            memcpy(payload + front.size, message.data, message.size);
        }
    }
    nona_coap_message written;
    return nona_coap_finish(&writer, &written) == NONA_COAP_OK
               ? nona_coap_put_header(start, written.encoded.size, type, id, token)
               : NONE;
}

/* The node that begins */

/* The node has to ask something, now or as soon as it can (section 3.10). */
static void raise_question(nona_node_session *session, uint64_t now)
{
    session->has_question = true;
    session->question_at = now;
    session->question_gap = FIRST_QUESTION_GAP;
}

static void begin_session(nona_node_handshake *handshake, uint64_t now, uint64_t accepted,
                          uint64_t given_up)
{
    handshake->session = (nona_node_session){
        .is_there = true,
        .accepted = accepted,
        .given_up = given_up,
        .since = now,
        .heard_at = now,
    };
    raise_question(&handshake->session, now); /* to see whether the Head has the session, too */
}

bool nona_node_handshake_start(nona_node_handshake *handshake,
                               const nona_edhoc_credentials *credentials,
                               const nona_known_addresses *known,
                               const nona_node_handshake_settings *settings)
{
    static const nona_node_handshake_settings recommended = {
        .longest_session = 24 * 60 * MINUTE,
        .longest_silence = 10 * MINUTE,
    };
    known = known != NULL ? known : &NOWHERE;
    *handshake = (nona_node_handshake){
        .credentials = *credentials,
        .settings = settings != NULL ? *settings : recommended,
        .given = known->given,
        .seen = known->seen,
        .other = known->other,
        .pause = MINUTE,
        .time_to_show = TIME_TO_SHOW,
    };
    return nona_edhoc_are_credentials(credentials);
}

/* Wipes what belongs to one handshake. */
static void end_handshake(nona_node_handshake *handshake)
{
    nona_edhoc_stop(&handshake->edhoc);
    nona_crypto_wipe(&handshake->key, sizeof handshake->key);
    nona_crypto_wipe(&handshake->result, sizeof handshake->result);
    handshake->stage = IDLE;
}

void nona_node_handshake_stop(nona_node_handshake *handshake)
{
    end_handshake(handshake);
    memset(handshake, 0, sizeof *handshake);
}

bool nona_node_handshake_may_ask(const nona_node_handshake *handshake)
{
    return handshake->stage == IDLE;
}

/* Why the node needs another session (section 3.9), if it does. */
typedef enum {
    NO_REASON,
    CAN_WAIT, /* the present one still works, so what is open should come to its end first */
    IS_URGENT
} reason;

static reason reason_of(const nona_node_handshake *handshake)
{
    const nona_node_session *session = &handshake->session;
    if (!session->is_there || session->is_lost || session->is_worn_out) {
        return IS_URGENT;
    }
    return handshake->is_wished || session->is_half_worn || session->is_old ? CAN_WAIT : NO_REASON;
}

/* The address in one of the six places, whether it counts at the moment or not. */
static const nona_address *place_at(const nona_node_handshake *handshake, size_t place)
{
    const nona_address *const first[] = {&handshake->seen, &handshake->other, &handshake->given};
    return place < FIRST_CALLER ? first[place] : &handshake->callers[place - FIRST_CALLER];
}

/* Whether another Head seems to have this address (section 3.10). */
static bool is_in_vain(const nona_node_handshake *handshake, const nona_address *address)
{
    bool is_so = false;
    for (size_t i = 0; i < MOST_PLACES; i++) {
        is_so = is_so || (handshake->in_vain[i] >= TOO_OFTEN &&
                          same_address(place_at(handshake, i), address));
    }
    return is_so;
}

/*
 * Puts an address into this place. What the node has learned about the one before does not hold
 * for it.
 */
static void put_address(nona_node_handshake *handshake, size_t place, const nona_address *address)
{
    nona_address *const first[] = {&handshake->seen, &handshake->other, &handshake->given};
    nona_address *there =
        place < FIRST_CALLER ? first[place] : &handshake->callers[place - FIRST_CALLER];
    if (!same_address(there, address)) {
        *there = *address;
        handshake->in_vain[place] = 0;
    }
}

/*
 * The last message came from *seen. If that is somewhere else than before, the address before is
 * the other one now (section 2.2), because somebody can have passed on the message. But if the
 * conversation names the other one, it knows better. Returns the other one, or an empty address if
 * nothing about it changes.
 */
static nona_address other_after(const nona_address *before, const nona_address *seen,
                                const nona_address *other)
{
    const bool has_moved = seen->size > 0 && !same_address(seen, before);
    return other->size == 0 && has_moved ? *before : *other;
}

/* The conversation or a handshake has said where the Head is. An empty address says nothing. */
static void head_came_from(nona_node_handshake *handshake, const nona_address *seen,
                           const nona_address *other)
{
    const nona_address now = other_after(&handshake->seen, seen, other);
    if (now.size > 0) {
        put_address(handshake, OTHER, &now);
    }
    if (seen->size > 0) {
        put_address(handshake, SEEN, seen);
    }
}

/*
 * The addresses at which the Head may be (section 3.7), each in its place. As long as the session
 * works, it is not where only a call has come from. Returns whether there is any.
 */
static bool list_places(const nona_node_handshake *handshake,
                        const nona_address *places[MOST_PLACES])
{
    static const nona_address nowhere = {.size = 0};
    const bool is_urgent = reason_of(handshake) == IS_URGENT;
    const nona_address *all[MOST_PLACES] = {&handshake->seen, &handshake->other,
                                            &handshake->given};
    for (size_t i = 0; i < CALLERS; i++) {
        all[MOST_PLACES - CALLERS + i] = is_urgent ? &handshake->callers[i] : &nowhere;
    }
    return leave_out_copies(all, MOST_PLACES, places);
}

/* Whose turn it is (section 3.7) */

/*
 * The next place with an address after this one has its turn, all the way round to the last one. If
 * there is none, message 1 goes to all again.
 */
static void pass_turn(nona_node_handshake *handshake, size_t place, size_t last)
{
    const nona_address *places[MOST_PLACES];
    list_places(handshake, places);
    handshake->turn = 0;
    handshake->last_turn = (uint8_t)(last + 1);
    bool is_over = false;
    for (size_t i = 1; i <= MOST_PLACES && !is_over; i++) {
        const size_t at = (place + i) % MOST_PLACES;
        handshake->turn = places[at] != NULL ? (uint8_t)(at + 1) : 0;
        is_over = places[at] != NULL || at == last;
    }
}

/* The place that has its turn has had it. */
static void end_turn(nona_node_handshake *handshake)
{
    if (handshake->turn == handshake->last_turn) {
        handshake->turn = 0;
    } else {
        pass_turn(handshake, handshake->turn - 1u, handshake->last_turn - 1u);
    }
}

/*
 * Message 2 came from here, and nothing has come of it. Or only this place has got message 1. So
 * every place gets a turn now, and this one the last. If it is none of them, the first one stands
 * for it. One place alone has no turn, because nothing would be different.
 */
static void begin_turns(nona_node_handshake *handshake, const nona_address *from)
{
    const nona_address *places[MOST_PLACES];
    if (!list_places(handshake, places)) {
        return;
    }
    const bool is_there = is_among(from, places, MOST_PLACES);
    size_t place = 0;
    while (places[place] == NULL || (is_there && !same_address(places[place], from))) {
        place++;
    }
    pass_turn(handshake, place, place);
    if (handshake->turn == handshake->last_turn) {
        handshake->turn = 0;
    }
}

/* Where message 1 of the next handshake goes at first, or NULL if no address is known. */
static const nona_address *first_place(nona_node_handshake *handshake)
{
    const nona_address *places[MOST_PLACES];
    if (!list_places(handshake, places)) {
        return NULL;
    }
    if (handshake->turn > 0 && places[handshake->turn - 1] == NULL) {
        end_turn(handshake); /* this address is gone meanwhile */
    }
    size_t place = handshake->turn > 0 ? handshake->turn - 1u : 0;
    while (places[place] == NULL) {
        place++;
    }
    return places[place];
}

/* The pace (section 3.9) */

/* This much, and up to half as much again. */
static uint32_t spread(uint32_t pause, uint32_t random)
{
    return pause + random % (pause / 2 + 1);
}

/*
 * The next handshake need not wait any longer than the shortest wait and this. If it fails, the
 * waits go on growing from where they were.
 */
static void shorten_wait(nona_node_handshake *handshake, uint32_t more)
{
    const uint64_t next_at = later(handshake->soonest, more);
    if (next_at < handshake->next_at) {
        handshake->next_at = next_at;
    }
}

/* If the reason is urgent now and was not before, the node looks for its Head: soon, everywhere. */
static void begin_search(nona_node_handshake *handshake)
{
    const bool is_urgent = reason_of(handshake) == IS_URGENT;
    if (is_urgent && !handshake->is_searching) {
        handshake->turn = 0;
        handshake->pause = MINUTE;
        shorten_wait(handshake, 0);
    }
    handshake->is_searching = is_urgent;
}

void nona_node_handshake_set_address(nona_node_handshake *handshake, const nona_address *given)
{
    const nona_address stated = given != NULL ? *given : (nona_address){.size = 0};
    if (stated.size > 0 && !same_address(&stated, &handshake->given)) {
        handshake->is_searching = false; /* it begins once more */
    }
    put_address(handshake, GIVEN, &stated);
}

void nona_node_handshake_asked(nona_node_handshake *handshake)
{
    handshake->is_wished = true;
}

/*
 * The Head may not have the session any more (section 3.10). So the node asks, and the Head has
 * some time to show that it has.
 */
static void doubt_session(nona_node_handshake *handshake, uint64_t now)
{
    nona_node_session *session = &handshake->session;
    if (!session->is_there || session->is_worn_out || session->is_in_doubt) {
        return;
    }
    session->is_in_doubt = true;
    session->doubts_until = later(now, handshake->time_to_show);
    session->has_doubted = true;
    session->doubted_at = now;
    raise_question(session, now);
}

/*
 * Message 2 came from handshake->first, and then nothing has come of message 3. That counts once.
 * If it was refused there, it counts as TOO_OFTEN: this is another Head, as far as the node can
 * tell. The same goes for the only address to which message 1 had gone, because a Head may answer
 * from another one.
 */
static void led_nowhere(nona_node_handshake *handshake, uint8_t times)
{
    for (size_t i = 0; i < MOST_PLACES; i++) {
        const nona_address *address = place_at(handshake, i);
        if (address->size > 0 && (same_address(address, &handshake->first) ||
                                  same_address(address, &handshake->only))) {
            const int all = handshake->in_vain[i] + times;
            handshake->in_vain[i] = (uint8_t)(all < TOO_OFTEN ? all : TOO_OFTEN);
        }
    }
}

/*
 * The handshake has come to nothing. Whether the Head knows that is another matter. If somebody has
 * answered message 1, that may have been another Head, and it may be quicker than the right one
 * every time. So then every address gets a turn. And so it does if the node has slept for so long
 * that message 1 has gone to the first one only.
 */
static void fail(nona_node_handshake *handshake, nona_moment moment)
{
    const bool has_answer = handshake->stage == SECOND;
    const bool is_for_all = has_answer || has_repeated(&handshake->sending);
    if (has_answer) {
        led_nowhere(handshake, 1);
    }
    if (!has_answer || handshake->turn > 0) {
        /* Whoever was asked had a chance, and nobody else was quicker. */
        handshake->owed = (uint8_t)(handshake->owed & ~handshake->asked);
    }
    if (handshake->turn > 0) {
        end_turn(handshake);
    } else if (has_answer || !is_for_all) {
        begin_turns(handshake, &handshake->first); /* where message 2 came from, or 1 has gone */
    }
    end_handshake(handshake);
    /* While the addresses have their turns, the next one begins after the shortest wait. */
    if (handshake->turn == 0 || reason_of(handshake) != IS_URGENT) {
        handshake->pause = handshake->pause < LONGEST_PAUSE ? 2 * handshake->pause : LONGEST_PAUSE;
        handshake->next_at = later(handshake->began_at, spread(handshake->pause, moment.random));
    }
    if (has_answer) {
        /* Message 3 may have arrived. Or the session was taken for lost, and that was wrong. */
        doubt_session(handshake, moment.now);
    }
}

/* Requests on their way (section 3.7) */

/*
 * One of the places at which the Head may be, counted from 1. NULL if there is no address in it, or
 * the one that the request goes to at first.
 */
static const nona_address *address_at(const nona_node_handshake *handshake, size_t place)
{
    const nona_address *places[MOST_PLACES];
    list_places(handshake, places);
    const nona_address *address = places[place - 1];
    return address != NULL && !same_address(address, &handshake->first) ? address : NULL;
}

/* The token of the present request. */
static nona_bytes token_of(const nona_node_handshake *handshake)
{
    return (nona_bytes){handshake->names + (handshake->stage == SECOND ? TOKEN_SIZE : 0),
                        TOKEN_SIZE};
}

/* Puts the first or the second request on its way. It goes to handshake->first. */
static void set_request(nona_node_handshake *handshake, uint8_t stage, nona_bytes front,
                        nona_bytes message)
{
    const uint8_t *id = handshake->names + 2 * TOKEN_SIZE + (stage == SECOND ? 2 : 0);
    handshake->stage = stage;
    handshake->is_answered = false;
    handshake->is_heard = false;
    handshake->sending = new_sending((uint16_t)(id[0] << 8 | id[1]));
    const nona_bytes datagram = write_datagram(
        (nona_buffer){handshake->request, sizeof handshake->request}, NONA_COAP_CON,
        handshake->sending.id, token_of(handshake), NONA_COAP_POST, front, message);
    handshake->request_start = (uint8_t)(datagram.data - handshake->request);
    handshake->request_size = (uint8_t)datagram.size;
}

/* What the present request needs now. If it goes out, *due says where to. */
static step send_request(nona_node_handshake *handshake, nona_moment moment,
                         nona_node_handshake_due *due)
{
    nona_peer_sending *sending = &handshake->sending;
    if (handshake->is_heard) {
        return moment.now < sending->due ? WAITS : IS_GIVEN_UP;
    }
    if (handshake->stage == FIRST && handshake->turn > 0) {
        sending->place = 0; /* this one goes nowhere else */
    }
    const nona_address *to = NULL;
    while (to == NULL && sending->place > 0) {
        to = address_at(handshake, sending->place);
        sending->place = (uint8_t)((sending->place + 1) % (1 + MOST_PLACES));
    }
    if (to == NULL) {
        const step now = take_step(sending, moment);
        if (now != GOES_OUT) {
            return now;
        }
        to = &handshake->first;
    }
    for (size_t i = 0; handshake->stage == FIRST && i < CALLERS; i++) {
        handshake->asked |= (uint8_t)(same_address(to, &handshake->callers[i]) << i);
    }
    if (handshake->stage == FIRST && !same_address(to, &handshake->first)) {
        handshake->only.size = 0;
    }
    due->kind = NONA_NODE_HANDSHAKE_SEND;
    due->address = *to;
    due->datagram =
        (nona_bytes){handshake->request + handshake->request_start, handshake->request_size};
    return GOES_OUT;
}

static nona_handshake_status
begin_handshake(nona_node_handshake *handshake, const nona_shared_key *key, nona_bytes own_id,
                const uint8_t random[NONA_NODE_HANDSHAKE_RANDOM_SIZE])
{
    static const uint8_t beginning[] = {0xf5};
    if (!is_usable(key)) {
        return status_of(NONA_EDHOC_BAD_PARAMETER);
    }
    if (handshake->stage != IDLE) {
        return NONA_HANDSHAKE_BUSY;
    }
    const nona_address *first = first_place(handshake);
    if (own_id.size == 0 || own_id.size > NONA_PEER_MAX_ID_SIZE || first == NULL) {
        return status_of(NONA_EDHOC_BAD_PARAMETER);
    }
    uint8_t buffer[NONA_EDHOC_MAX_MESSAGE_SIZE];
    nona_bytes message;
    const nona_edhoc_status status =
        nona_edhoc_begin(&handshake->edhoc, SUITE, own_id, (nona_bytes){random, KEY_RANDOM_SIZE},
                         (nona_buffer){buffer, sizeof buffer}, &message);
    if (status == NONA_EDHOC_OK) {
        handshake->key = *key;
        handshake->first = *first;
        handshake->only = *first;
        handshake->asked = 0;
        memcpy(handshake->names, random + KEY_RANDOM_SIZE, sizeof handshake->names);
        set_request(handshake, FIRST, (nona_bytes){beginning, sizeof beginning}, message);
    }
    return status_of(status);
}

nona_handshake_status
nona_node_handshake_begin(nona_node_handshake *handshake, const nona_shared_key *key,
                          nona_bytes own_id, uint8_t random[NONA_NODE_HANDSHAKE_RANDOM_SIZE])
{
    const nona_handshake_status status = begin_handshake(handshake, key, own_id, random);
    nona_crypto_wipe(random, NONA_NODE_HANDSHAKE_RANDOM_SIZE); /* the private key is in there */
    return status;
}

/* What arrives at a node (sections 3.7 and 3.10) */

/* Notes where a call has come from, if that is new and there is a place for it. */
static void note_caller(nona_node_handshake *handshake, const nona_address *from)
{
    if (same_address(from, &handshake->seen) || same_address(from, &handshake->other) ||
        same_address(from, &handshake->given)) {
        return;
    }
    size_t empty = CALLERS, done = CALLERS;
    for (size_t i = 0; i < CALLERS; i++) {
        if (same_address(from, &handshake->callers[i])) {
            return;
        }
        if (handshake->callers[i].size == 0) {
            empty = empty < CALLERS ? empty : i;
        } else if ((handshake->owed >> i & 1) == 0) {
            done = done < CALLERS ? done : i; /* this one has had its chance */
        }
    }
    const size_t place = empty < CALLERS ? empty : done;
    if (place < CALLERS) {
        const uint8_t bit = (uint8_t)(1u << place);
        put_address(handshake, FIRST_CALLER + place, from);
        handshake->owed |= bit;
        handshake->asked = (uint8_t)(handshake->asked & ~bit);
    }
}

/*
 * A call, or a request under a session that is not there, which is as good. The node takes it up
 * when it has time for that.
 */
static nona_handshake_status note_call(nona_node_handshake *handshake, const nona_address *from,
                                       const nona_coap_datagram *datagram)
{
    nona_bytes protection;
    const bool is_call = datagram->type == NONA_COAP_NON && datagram->token.size == 0 &&
                         datagram->message.payload.size == 0 &&
                         is_for_handshake(&datagram->message);
    if (!is_call &&
        nona_coap_find(datagram->message.options, NONA_COAP_OSCORE, &protection) == 0) {
        return NONA_HANDSHAKE_UNEXPECTED;
    }
    if (!is_in_vain(handshake, from)) {
        handshake->noted = CALL;
    } else if (handshake->noted == NO_CALL) {
        handshake->noted = CALL_IN_VAIN;
    }
    note_caller(handshake, from);
    return NONA_HANDSHAKE_OK;
}

/*
 * Message 2, and message 3 as its answer. If the cryptography fails in between, the next answer is
 * another chance to go on with this one, whatever is in it.
 */
static nona_edhoc_status receive_2(nona_node_handshake *handshake, const nona_address *from,
                                   nona_bytes message)
{
    if (!handshake->is_answered) {
        const nona_edhoc_status status = nona_edhoc_receive_2(&handshake->edhoc, message);
        if (status != NONA_EDHOC_OK) {
            return status;
        }
        handshake->is_answered = true;
    }
    uint8_t buffer[NONA_EDHOC_MAX_MESSAGE_SIZE], front[1 + NONA_EDHOC_MAX_ID_SIZE];
    const nona_edhoc_key key = edhoc_key(&handshake->key);
    const nona_edhoc_status status =
        nona_edhoc_answer_2(&handshake->edhoc, &key, &handshake->credentials,
                            (nona_buffer){buffer, sizeof buffer}, &message);
    if (status != NONA_EDHOC_OK) {
        return status;
    }
    nona_cbor_writer writer;
    nona_cbor_item id = {NULL, 0};
    nona_cbor_begin(&writer, front, sizeof front);
    nona_edhoc_put_short(&writer, id_bytes(&handshake->edhoc.other_id));
    nona_cbor_finish(&writer, &id);
    handshake->first = *from;
    set_request(handshake, SECOND, (nona_bytes){id.data, id.size}, message);
    nona_crypto_wipe(&handshake->key, sizeof handshake->key);
    return NONA_EDHOC_OK;
}

/* Message 4. What is said about a failure above holds here, too. */
static nona_edhoc_status receive_4(nona_node_handshake *handshake, const nona_address *from,
                                   nona_bytes message)
{
    nona_edhoc_status status = NONA_EDHOC_OK;
    if (!handshake->is_answered) {
        status = nona_edhoc_receive_4(&handshake->edhoc, message);
        handshake->is_answered = status == NONA_EDHOC_OK;
    }
    if (status == NONA_EDHOC_OK) {
        status = take_result(&handshake->edhoc, from, &handshake->result);
    }
    if (status == NONA_EDHOC_OK) {
        nona_edhoc_stop(&handshake->edhoc);
        handshake->stage = STORING;
        handshake->has_to_store = false; /* the caller knows */
        handshake->store_gap = MINUTE;
    }
    return status;
}

/* Message 3 has arrived, or somebody says so. */
static void hear(nona_node_handshake *handshake, uint64_t now)
{
    handshake->is_heard = true;
    handshake->sending.due = later(now, PATIENCE);
}

nona_handshake_status nona_node_handshake_receive(nona_node_handshake *handshake, uint64_t now,
                                                  const nona_address *from, nona_bytes datagram,
                                                  const nona_handshake_result **result)
{
    *result = NULL;
    nona_coap_datagram read;
    const nona_coap_status readable = nona_coap_read_datagram(datagram, &read);
    if (readable != NONA_COAP_OK) {
        return (nona_handshake_status)(NONA_HANDSHAKE_COAP + (int)readable);
    }
    const nona_coap_message *answer = &read.message;
    if (nona_coap_is_request(answer->code)) {
        return note_call(handshake, from, &read);
    }
    const bool is_waiting = (handshake->stage == FIRST || handshake->stage == SECOND) &&
                            has_gone_out(&handshake->sending);
    if (!is_waiting || (read.type == NONA_COAP_ACK && read.id != handshake->sending.id)) {
        return NONA_HANDSHAKE_UNEXPECTED;
    }
    /*
     * The token shows what answers this request, wherever it comes from: a Head can have several
     * addresses. Message 3 is only for the one that has sent message 2. If it comes from there, an
     * acknowledgement or an error is worth something, too. But message 1 has to get to all
     * addresses, whoever answers it.
     */
    const bool can_be_heard = handshake->stage == SECOND && !handshake->is_heard &&
                              same_address(from, &handshake->first);
    if (answer->code == NONA_COAP_EMPTY) {
        if (read.type != NONA_COAP_ACK || !can_be_heard) {
            return NONA_HANDSHAKE_UNEXPECTED;
        }
        hear(handshake, now);
        return NONA_HANDSHAKE_OK;
    }
    if (!same(read.token, token_of(handshake)) ||
        nona_coap_unknown_critical(answer->options, NULL, 0) != 0) {
        return NONA_HANDSHAKE_UNEXPECTED;
    }
    if (read.type == NONA_COAP_CON) {
        nona_coap_write_empty(handshake->empty, NONA_COAP_ACK, read.id);
        handshake->empty_to = *from;
        handshake->has_empty = true;
    }
    if (answer->code != NONA_COAP_CHANGED) {
        if (handshake->stage == SECOND && same_address(from, &handshake->first)) {
            led_nowhere(handshake, TOO_OFTEN);
        }
        if (can_be_heard) {
            hear(handshake, now);
        }
        return NONA_HANDSHAKE_ERROR;
    }
    const nona_edhoc_status status = handshake->stage == FIRST
                                         ? receive_2(handshake, from, answer->payload)
                                         : receive_4(handshake, from, answer->payload);
    if (handshake->stage == STORING) {
        *result = &handshake->result;
    }
    return status_of(status);
}

void nona_node_handshake_stored(nona_node_handshake *handshake, uint64_t now, bool has_succeeded)
{
    if (handshake->stage != STORING) {
        return;
    }
    if (!has_succeeded) {
        handshake->has_to_store = true;
        handshake->store_at = later(now, handshake->store_gap);
        handshake->store_gap =
            handshake->store_gap < LONGEST_PAUSE ? 2 * handshake->store_gap : LONGEST_PAUSE;
        return;
    }
    head_came_from(handshake, &handshake->result.session.address, &(nona_address){.size = 0});
    end_handshake(handshake);
    handshake->pause = MINUTE;
    handshake->turn = 0;
    handshake->is_wished = false;
    /* The Head is found, wherever the calls before that came from. */
    handshake->noted = NO_CALL;
    memset(handshake->callers, 0, sizeof handshake->callers);
    handshake->owed = 0;
    memset(handshake->in_vain, 0, sizeof handshake->in_vain);
    begin_session(handshake, now, 0, 0);
}

/* What is due at a node (sections 3.9 and 3.10) */

static bool has_passed(uint64_t now, uint64_t since, uint64_t time)
{
    return time > 0 && now >= later(since, time);
}

/* The node has accepted something. So the Head has the session, whatever the node has thought. */
static void hear_from_head(nona_node_handshake *handshake, uint64_t now)
{
    nona_node_session *session = &handshake->session;
    session->heard_at = now;
    session->is_lost = false;
    session->is_in_doubt = false;
    session->has_question = false;
    handshake->noted = NO_CALL;
    if (session->has_doubted) {
        session->has_doubted = false;
        handshake->quiet_until = later(now, QUIET);
        /* The next time the Head has twice as long as it has needed now. */
        const uint64_t needed = now > session->doubted_at ? now - session->doubted_at : 0;
        handshake->time_to_show = needed < TIME_TO_SHOW / 2        ? TIME_TO_SHOW
                                  : needed < MOST_TIME_TO_SHOW / 2 ? 2 * (uint32_t)needed
                                                                   : MOST_TIME_TO_SHOW;
    }
}

/* Learns how the session goes. */
static void look_at(nona_node_handshake *handshake, uint64_t now, const nona_peer_health *health)
{
    nona_node_session *session = &handshake->session;
    if (health == NULL) {
        *session = (nona_node_session){0};
        return;
    }
    if (!session->is_there) {
        begin_session(handshake, now, health->accepted, health->given_up);
    }
    head_came_from(handshake, &health->seen, &health->other);
    session->is_open = health->is_open;
    session->is_asking = health->is_asking;
    session->is_half_worn = health->is_half_worn;
    session->is_worn_out = health->is_worn_out;
    if (health->accepted != session->accepted) {
        session->accepted = health->accepted;
        hear_from_head(handshake, now);
    }
    /* An answer that the Head has promised may still come. */
    if (session->is_in_doubt && now >= session->doubts_until && !health->is_promised) {
        session->is_in_doubt = false;
        session->is_lost = true;
        session->has_question = false;
    }
    session->is_old = has_passed(now, session->since, handshake->settings.longest_session);
    if (!session->is_lost &&
        has_passed(now, session->heard_at, handshake->settings.longest_silence)) {
        session->heard_at = now;
        if (!session->has_question) {
            raise_question(session, now);
        }
    }
}

/* The earliest of the times for which there is something to wait. */
static uint64_t earlier(uint64_t a, uint64_t b)
{
    return a < b ? a : b;
}

/*
 * Takes up a call (section 3.10). If the session works, that is a reason to doubt it. Otherwise the
 * Head is there, and the next handshake may begin sooner.
 */
static void take_call(nona_node_handshake *handshake, uint64_t now)
{
    if (reason_of(handshake) == IS_URGENT) {
        shorten_wait(handshake, handshake->noted == CALL ? 0 : MORE_IN_VAIN);
        if (handshake->turn > 0) {
            return; /* the next one begins soon anyway, so the call counts once more after that */
        }
    } else {
        doubt_session(handshake, now);
    }
    handshake->noted = NO_CALL;
}

/*
 * When a handshake has to begin, or UINT64_MAX. It does not as long as the node doubts, unless the
 * key is used up, and one that can wait does so until nothing is open, but not for long.
 */
static uint64_t next_handshake(nona_node_handshake *handshake, uint64_t now)
{
    const nona_node_session *session = &handshake->session;
    const nona_address *places[MOST_PLACES];
    const reason why = reason_of(handshake);
    if (why == NO_REASON) {
        handshake->is_held = false;
        return UINT64_MAX;
    }
    if ((session->is_in_doubt && !session->is_worn_out) || !list_places(handshake, places)) {
        return UINT64_MAX;
    }
    if (why == IS_URGENT || !session->is_open || now < handshake->next_at) {
        return handshake->next_at;
    }
    if (!handshake->is_held) {
        handshake->is_held = true;
        handshake->held_since = now;
    }
    return later(handshake->held_since, MOST_PATIENCE);
}

/* What is due while no handshake is under way. Lowers *until if that is something later. */
static nona_node_handshake_due_kind look_around(nona_node_handshake *handshake, nona_moment moment,
                                                const nona_peer_health *health, uint64_t *until)
{
    const uint64_t now = moment.now;
    nona_node_session *session = &handshake->session;
    if (health != NULL && health->given_up != session->given_up) {
        /* The Head may have lost the session. If that was during a handshake, it counts now. */
        session->given_up = health->given_up;
        if (!session->is_lost) {
            doubt_session(handshake, now);
        }
    }
    begin_search(handshake);
    if (handshake->noted != NO_CALL && !session->is_in_doubt) {
        if (now >= handshake->quiet_until) {
            take_call(handshake, now);
        } else {
            *until = earlier(*until, handshake->quiet_until);
        }
    }

    const uint64_t begins_at = next_handshake(handshake, now);
    if (begins_at < UINT64_MAX && now >= begins_at) {
        handshake->began_at = now;
        handshake->soonest = later(now, spread(MINUTE, moment.random));
        handshake->next_at = handshake->soonest;
        handshake->is_held = false;
        return NONA_NODE_HANDSHAKE_BEGIN;
    }
    *until = earlier(*until, begins_at);
    if (!session->is_there) {
        return NONA_NODE_HANDSHAKE_IDLE;
    }
    if (session->has_question && !session->is_asking) {
        if (now >= session->question_at) {
            session->question_at = later(now, session->question_gap);
            session->question_gap = session->question_gap < LONGEST_QUESTION_GAP
                                        ? 2 * session->question_gap
                                        : LONGEST_QUESTION_GAP;
            return NONA_NODE_HANDSHAKE_ASK;
        }
        *until = earlier(*until, session->question_at);
    }
    const nona_node_handshake_settings *settings = &handshake->settings;
    if (settings->longest_silence > 0 && !session->is_lost) {
        *until = earlier(*until, later(session->heard_at, settings->longest_silence));
    }
    if (settings->longest_session > 0 && !session->is_old) {
        *until = earlier(*until, later(session->since, settings->longest_session));
    }
    return NONA_NODE_HANDSHAKE_IDLE;
}

void nona_node_handshake_poll(nona_node_handshake *handshake, nona_moment moment,
                              const nona_peer_health *health, nona_node_handshake_due *due)
{
    *due = (nona_node_handshake_due){.kind = NONA_NODE_HANDSHAKE_IDLE};
    if (handshake->has_empty) {
        handshake->has_empty = false;
        due->kind = NONA_NODE_HANDSHAKE_SEND;
        due->address = handshake->empty_to;
        due->datagram = (nona_bytes){handshake->empty, sizeof handshake->empty};
        return;
    }
    look_at(handshake, moment.now, health);

    uint64_t until = UINT64_MAX;
    if (handshake->stage == FIRST || handshake->stage == SECOND) {
        switch (send_request(handshake, moment, due)) {
        case GOES_OUT: return;
        case IS_GIVEN_UP: fail(handshake, moment); break;
        default: until = handshake->sending.due; break;
        }
    }
    if (handshake->stage == STORING && handshake->has_to_store) {
        until = handshake->store_at;
        if (moment.now >= until) {
            handshake->has_to_store = false;
            due->kind = NONA_NODE_HANDSHAKE_STORE;
            due->result = &handshake->result;
        }
    }
    if (handshake->stage == IDLE) {
        due->kind = look_around(handshake, moment, health, &until);
    }
    if (due->kind != NONA_NODE_HANDSHAKE_IDLE) {
        return;
    }
    /* If this time is over already, the promised answer decides. */
    const nona_node_session *session = &handshake->session;
    if (session->is_in_doubt && moment.now < session->doubts_until) {
        until = earlier(until, session->doubts_until);
    }
    if (until < UINT64_MAX) {
        due->kind = NONA_NODE_HANDSHAKE_WAIT;
        due->until = until;
    }
}

/* The Head that answers */

bool nona_head_handshakes_start(nona_head_handshakes *head, nona_handshake_place *places,
                                size_t place_count, nona_handshake_known *nodes,
                                size_t node_capacity)
{
    *head = (nona_head_handshakes){0};
    if (place_count < FEWEST_PLACES) {
        return false;
    }
    head->places = places;
    head->place_count = place_count;
    head->nodes = nodes;
    head->node_capacity = node_capacity;
    for (size_t i = 0; i < place_count; i++) {
        places[i] = (nona_handshake_place){0};
    }
    return true;
}

static void forget_place(nona_handshake_place *place)
{
    nona_edhoc_stop(&place->edhoc);
    *place = (nona_handshake_place){0};
}

static void forget_accepted(nona_handshake_known *node)
{
    nona_crypto_wipe(&node->accepted, sizeof node->accepted);
}

/* Message 3 has been accepted, and the caller is storing what comes of it. */
static bool is_storing(const nona_handshake_place *place)
{
    return place->has_second && place->message_4_size == 0;
}

/* The place of the handshake that is being stored for this node, or NULL. */
static nona_handshake_place *place_of(const nona_head_handshakes *head,
                                      const nona_handshake_known *node)
{
    for (size_t i = 0; i < head->place_count; i++) {
        nona_handshake_place *place = &head->places[i];
        if (node->accepted.ticket > 0 && place->order == node->accepted.order) {
            return place;
        }
    }
    return NULL;
}

/* What is being stored for this node is of no use any more, and neither is its place. */
static void drop_accepted(nona_head_handshakes *head, nona_handshake_known *node)
{
    nona_handshake_place *place = place_of(head, node);
    if (place != NULL) {
        forget_place(place);
    }
    forget_accepted(node);
}

void nona_head_handshakes_stop(nona_head_handshakes *head)
{
    for (size_t i = 0; i < head->place_count; i++) {
        forget_place(&head->places[i]);
    }
    if (head->node_count > 0) {
        nona_crypto_wipe(head->nodes, head->node_count * sizeof *head->nodes);
    }
    *head = (nona_head_handshakes){0};
}

/* NULL if there is none. */
static nona_handshake_known *find_node(const nona_head_handshakes *head, uint32_t number)
{
    for (size_t i = 0; i < head->node_count; i++) {
        if (head->nodes[i].number == number) {
            return &head->nodes[i];
        }
    }
    return NULL;
}

bool nona_head_handshakes_add(nona_head_handshakes *head, uint32_t number,
                              const nona_edhoc_credentials *credentials,
                              const nona_shared_key *older, const nona_shared_key *newer,
                              const nona_known_addresses *known)
{
    if (head->node_count == head->node_capacity || find_node(head, number) != NULL ||
        !nona_edhoc_are_credentials(credentials) || !is_usable(newer) ||
        (older != NULL && !is_usable(older))) {
        return false;
    }
    known = known != NULL ? known : &NOWHERE;
    nona_handshake_known *node = &head->nodes[head->node_count++];
    *node = (nona_handshake_known){
        .number = number,
        .credentials = *credentials,
        .given = known->given,
        .seen = known->seen,
        .other = known->other,
        .last_order = head->handshakes + 1, /* what has begun before is not for this node */
    };
    /* Not above, where the compiler may put the keys on the stack first, and nobody wipes that. */
    node->newer = *newer;
    if (older != NULL) {
        node->older = *older;
    }
    return true;
}

void nona_head_handshakes_remove(nona_head_handshakes *head, uint32_t number)
{
    nona_handshake_known *node = find_node(head, number);
    if (node == NULL) {
        return;
    }
    drop_accepted(head, node);
    const nona_handshake_known *last = &head->nodes[--head->node_count];
    for (; node < last; node++) {
        *node = node[1];
    }
    nona_crypto_wipe(node, sizeof *node);
}

/* The same as head_came_from, for a node. */
static void node_came_from(nona_handshake_known *node, const nona_address *seen,
                           const nona_address *other)
{
    const nona_address now = other_after(&node->seen, seen, other);
    if (now.size > 0) {
        node->other = now;
    }
    if (seen->size > 0) {
        node->seen = *seen;
    }
}

/* The Head has a reason to doubt that the node has their session, too (section 3.10). */
static void doubt(nona_handshake_known *node)
{
    if (node->is_shown) {
        node->is_shown = false;
        node->gap = FIRST_GAP;
    }
    node->is_owed_a_call = true;
}

/* The node has said something under the session, so it has the newer key. */
static void let_older_go(nona_head_handshakes *head, nona_handshake_known *node)
{
    if (node->older.size == 0) {
        return;
    }
    nona_crypto_wipe(&node->older, sizeof node->older);
    node->has_to_erase = true;
    node->erase_at = 0;
    if (node->accepted.has_used_older) {
        /* Whoever has begun a handshake with the old key since is not the node. */
        drop_accepted(head, node);
    }
}

void nona_head_handshakes_look_at(nona_head_handshakes *head, uint64_t now, uint32_t number,
                                  const nona_peer_health *health)
{
    nona_handshake_known *node = find_node(head, number);
    /* What another session has shown says nothing about this one. */
    if (node == NULL || node->session.size == 0 ||
        !same(id_bytes(&node->session),
              (nona_bytes){health->recipient_id.bytes, health->recipient_id.size})) {
        return;
    }
    if (health->accepted != node->messages) {
        if (!health->is_worn_out) { /* otherwise the Head cannot answer it any more */
            node->is_shown = true;
            node->heard_at = now;
            node->is_owed_a_call = false;
        }
        let_older_go(head, node);
    }
    if (health->given_up != node->given_up || (health->is_worn_out && !node->is_worn_out)) {
        doubt(node);
    }
    node->messages = health->accepted;
    node->given_up = health->given_up;
    node->is_worn_out = health->is_worn_out;
    /* If the key is worn out, a wish does not get through any more. */
    node->needs_another = health->is_half_worn && !health->is_worn_out;
    node_came_from(node, &health->seen, &health->other);
}

/* What goes out from a Head */

/* A datagram that goes out next. So far it goes nowhere. */
static void write_reply(nona_head_handshakes *head, nona_coap_type type, uint16_t id,
                        nona_bytes token, uint8_t code, nona_bytes message)
{
    const nona_bytes datagram = write_datagram((nona_buffer){head->reply, sizeof head->reply},
                                               type, id, token, code, NONE, message);
    head->reply_start = (uint8_t)(datagram.data - head->reply);
    head->reply_size = (uint8_t)datagram.size;
    head->reply_count = 0;
    head->replied = 0;
}

static void send_reply(nona_head_handshakes *head, const nona_address *to, nona_coap_type type,
                       uint16_t id, nona_bytes token, uint8_t code, nona_bytes message)
{
    write_reply(head, type, id, token, code, message);
    head->reply_to[0] = *to;
    head->reply_count = 1;
}

/* Whether there may be another call in this second (section 3.10). */
static bool take(nona_call_budget *budget, uint64_t now)
{
    if (budget->count == 0 || now >= later(budget->since, ONE_SECOND)) {
        *budget = (nona_call_budget){.since = now};
    }
    if (budget->count == CALLS_IN_A_SECOND) {
        return false;
    }
    budget->count++;
    return true;
}

/* The same call goes to each of these addresses. */
static void send_call(nona_head_handshakes *head, const nona_address *const *places, size_t count)
{
    write_reply(head, NONA_COAP_NON, head->calls, NONE, NONA_COAP_POST, NONE);
    for (size_t i = 0; i < count; i++) {
        if (places[i] != NULL) {
            head->reply_to[head->reply_count++] = *places[i];
        }
    }
    head->calls = (uint16_t)((head->calls + 1) & UINT16_MAX);
}

/* Where to call a node, each address once. Returns whether there is any. */
static bool list_addresses(const nona_handshake_known *node,
                           const nona_address *addresses[ADDRESSES_OF_A_NODE])
{
    const nona_address *all[ADDRESSES_OF_A_NODE] = {&node->seen, &node->other, &node->given};
    return leave_out_copies(all, ADDRESSES_OF_A_NODE, addresses);
}

void nona_head_handshakes_set_address(nona_head_handshakes *head, uint32_t number,
                                      const nona_address *address)
{
    nona_handshake_known *node = find_node(head, number);
    if (node == NULL) {
        return;
    }
    const nona_address *addresses[ADDRESSES_OF_A_NODE];
    list_addresses(node, addresses);
    const bool is_new = address != NULL && address->size > 0 &&
                        !is_among(address, addresses, ADDRESSES_OF_A_NODE);
    node->given = address != NULL ? *address : (nona_address){.size = 0};
    node->is_owed_a_call = node->is_owed_a_call || (is_new && !node->is_shown);
}

/*
 * Something protected has come from there that belongs to no session. Somebody believes in one that
 * is not there. That may be any node which was there before.
 */
static void hear_of_lost_session(nona_head_handshakes *head, uint64_t now,
                                 const nona_address *from)
{
    bool is_known = false;
    for (size_t i = 0; i < head->node_count; i++) {
        const nona_address *addresses[ADDRESSES_OF_A_NODE];
        list_addresses(&head->nodes[i], addresses);
        if (is_among(from, addresses, ADDRESSES_OF_A_NODE)) {
            doubt(&head->nodes[i]);
            is_known = true;
        }
    }
    if (!is_known && take(&head->to_others, now)) {
        send_call(head, &from, 1);
    }
}

/* What arrives at a Head (sections 3.7, 3.8 and 3.12) */

/* A request for the path of the handshake. */
struct request {
    uint64_t now;
    const nona_address *from;
    uint16_t id;
    nona_bytes token;
    const uint8_t *random;
    uint8_t digest[NONA_HASH_MAX_SIZE]; /* of its payload */
};

static void answer_request(nona_head_handshakes *head, const struct request *request, uint8_t code,
                           const uint8_t *message, size_t size)
{
    send_reply(head, request->from, NONA_COAP_ACK, request->id, request->token, code,
               (nona_bytes){message, size});
}

/* Frees those whose time is over. */
static void look_at_places(nona_head_handshakes *head, uint64_t now)
{
    for (size_t i = 0; i < head->place_count; i++) {
        nona_handshake_place *place = &head->places[i];
        if (place->order > 0 && !is_storing(place) && now >= place->ends_at) {
            forget_place(place);
        }
    }
}

/*
 * Whether this Head uses an ID already, or the other node does. A handshake whose result is being
 * stored still has its place.
 */
static bool is_taken(const nona_head_handshakes *head, nona_bytes id, const nona_edhoc_id *other)
{
    if (same(id, id_bytes(other))) {
        return true;
    }
    for (size_t i = 0; i < head->place_count; i++) {
        if (head->places[i].order > 0 && same(id, id_bytes(&head->places[i].own_id))) {
            return true;
        }
    }
    for (size_t i = 0; i < head->node_count; i++) {
        if (same(id, id_bytes(&head->nodes[i].session))) {
            return true;
        }
    }
    return false;
}

/*
 * The place for another handshake from this address (section 3.8): a free one, or that of the
 * oldest one, or if half of them or more belong to this address, of the oldest one from there.
 * One whose result is being stored keeps its place. NULL if there is none.
 */
static nona_handshake_place *choose_place(const nona_head_handshakes *head,
                                          const nona_address *from)
{
    nona_handshake_place *oldest = NULL, *oldest_there = NULL;
    size_t there = 0;
    for (size_t i = 0; i < head->place_count; i++) {
        nona_handshake_place *place = &head->places[i];
        if (place->order == 0) {
            return place;
        }
        const bool is_there = same_address(&place->address, from);
        there += is_there;
        if (is_storing(place)) {
            continue;
        }
        if (oldest == NULL || place->order < oldest->order) {
            oldest = place;
        }
        if (is_there && (oldest_there == NULL || place->order < oldest_there->order)) {
            oldest_there = place;
        }
    }
    const bool has_half = there >= head->place_count - there;
    return has_half ? oldest_there : oldest;
}

static nona_edhoc_status receive_1(nona_head_handshakes *head, const struct request *request,
                                   nona_bytes message)
{
    nona_edhoc edhoc;
    nona_edhoc_status status = nona_edhoc_receive_1(&edhoc, SUITE, message);
    if (status != NONA_EDHOC_OK) {
        return status;
    }
    nona_bytes own_id = {request->random + KEY_RANDOM_SIZE, HEAD_ID_SIZE};
    size_t tried = 1;
    while (tried < CANDIDATES && is_taken(head, own_id, &edhoc.other_id)) {
        own_id.data += HEAD_ID_SIZE;
        tried++;
    }
    nona_handshake_place *place = choose_place(head, request->from);
    uint8_t buffer[NONA_EDHOC_MAX_MESSAGE_SIZE] = {0};
    nona_bytes answer = NONE;
    status = place == NULL || is_taken(head, own_id, &edhoc.other_id)
                 ? NONA_EDHOC_FAILED
                 : nona_edhoc_answer_1(&edhoc, own_id,
                                       (nona_bytes){request->random, KEY_RANDOM_SIZE},
                                       (nona_buffer){buffer, sizeof buffer}, &answer);
    if (status != NONA_EDHOC_OK || answer.size > sizeof place->message_2) {
        nona_edhoc_stop(&edhoc);
        return status != NONA_EDHOC_OK ? status : NONA_EDHOC_FAILED;
    }
    forget_place(place);
    place->order = ++head->handshakes;
    place->address = *request->from;
    place->began_at = request->now;
    place->ends_at = later(request->now, TIME_FOR_MESSAGE_3);
    place->own_id = edhoc.own_id;
    place->edhoc = edhoc;
    memcpy(place->first, request->digest, sizeof place->first);
    memcpy(place->message_2, buffer, sizeof place->message_2);
    place->message_2_size = (uint8_t)answer.size;
    answer_request(head, request, NONA_COAP_CHANGED, answer.data, answer.size);
    return NONA_EDHOC_OK;
}

/*
 * Tries every key that has the name in message 3. If one is right, *node is the one that it
 * belongs to, and the handshake goes on in *accepted.
 */
static nona_edhoc_status find_key(nona_head_handshakes *head, nona_edhoc *edhoc,
                                  const nona_edhoc_message_3 *message_3, nona_edhoc *accepted,
                                  nona_handshake_known **node, bool *is_older)
{
    const nona_bytes name = nona_edhoc_name_in(message_3);
    nona_edhoc_status status = NONA_EDHOC_UNKNOWN_KEY;
    for (size_t i = 0; i < 2 * head->node_count; i++) {
        *node = &head->nodes[i / 2];
        *is_older = i % 2 == 0;
        const nona_shared_key *key = *is_older ? &(*node)->older : &(*node)->newer;
        if (key->size == 0 || !same(name, (nona_bytes){key->name, key->name_size})) {
            continue;
        }
        const nona_edhoc_key tried = edhoc_key(key);
        status = nona_edhoc_accept_3(edhoc, message_3, &tried, &(*node)->credentials, accepted);
        if (status != NONA_EDHOC_NOT_AUTHENTIC) {
            break;
        }
    }
    return status;
}

/* What the storage has to hold before the node gets its answer. */
static nona_handshake_store store_of(const nona_handshake_known *node)
{
    return (nona_handshake_store){
        .node = node->number,
        .ticket = node->accepted.ticket,
        .older = node->accepted.has_used_older ? &node->older : &node->newer,
        .newer = &node->accepted.result.next_key,
    };
}

static nona_handshake_status receive_3(nona_head_handshakes *head, const struct request *request,
                                       nona_bytes id, nona_bytes message,
                                       nona_handshake_store *store)
{
    nona_handshake_place *place = NULL;
    for (size_t i = 0; i < head->place_count && place == NULL; i++) {
        nona_handshake_place *candidate = &head->places[i];
        if (candidate->order > 0 && !candidate->has_second &&
            same(id, id_bytes(&candidate->own_id))) {
            place = candidate;
        }
    }
    if (place == NULL) {
        return NONA_HANDSHAKE_UNKNOWN_HANDSHAKE;
    }
    nona_edhoc_message_3 message_3;
    nona_handshake_known *node = NULL;
    nona_edhoc accepted;
    bool has_used_older = false;
    nona_edhoc_status status = nona_edhoc_receive_3(&place->edhoc, message, &message_3);
    if (status == NONA_EDHOC_OK) {
        status = find_key(head, &place->edhoc, &message_3, &accepted, &node, &has_used_older);
    }
    nona_crypto_wipe(&message_3, sizeof message_3); /* it says which key the node has */
    if (status != NONA_EDHOC_OK) {
        return status_of(status);
    }
    if (place->order < node->last_order) {
        nona_edhoc_stop(&accepted);
        return NONA_HANDSHAKE_TOO_OLD;
    }
    uint8_t buffer[NONA_EDHOC_MAX_MESSAGE_SIZE] = {0};
    nona_bytes message_4;
    nona_handshake_result result;
    status = nona_edhoc_answer_3(&accepted, (nona_buffer){buffer, sizeof buffer}, &message_4);
    if (status == NONA_EDHOC_OK && message_4.size > sizeof node->accepted.message_4) {
        status = NONA_EDHOC_FAILED;
    }
    if (status == NONA_EDHOC_OK) {
        status = take_result(&accepted, request->from, &result);
    }
    nona_edhoc_stop(&accepted);
    if (status != NONA_EDHOC_OK) {
        return status_of(status);
    }

    drop_accepted(head, node); /* what the node has begun before */
    place->ends_at = 0;
    place->has_second = true;
    memcpy(place->second, request->digest, sizeof place->second);
    node->last_order = place->order;
    node->accepted.ticket = ++head->tickets;
    node->accepted.order = place->order;
    node->accepted.has_used_older = has_used_older;
    node->accepted.result = result;
    nona_crypto_wipe(&result, sizeof result);
    memcpy(node->accepted.message_4, buffer, sizeof node->accepted.message_4);
    node->accepted.message_4_size = (uint8_t)message_4.size;
    node->accepted.id = request->id;
    node->accepted.token = (nona_token){.size = (uint8_t)request->token.size};
    if (request->token.size > 0) {
        memcpy(node->accepted.token.bytes, request->token.data, request->token.size);
    }
    *store = store_of(node);
    return NONA_HANDSHAKE_OK;
}

/* Whether this is an error (RFC 9528, section 6), a number and one more item. */
static bool is_error(nona_cbor_items message)
{
    nona_cbor_item code, more;
    int64_t number;
    return nona_cbor_next(&message, &code) && nona_cbor_get_int(code, &number) &&
           nona_cbor_next(&message, &more) && message.size == 0;
}

static nona_handshake_status receive_message(nona_head_handshakes *head, struct request *request,
                                             nona_bytes payload, nona_handshake_store *store)
{
    nona_cbor_items items;
    nona_cbor_item front;
    nona_bytes id = NONE;
    bool begins = false;
    if (nona_cbor_read_sequence(payload.data, payload.size, &items) != NONA_CBOR_OK ||
        !nona_cbor_next(&items, &front) || items.size == 0 ||
        !(nona_cbor_get_bool(front, &begins) ? begins : nona_edhoc_get_short(front, &id))) {
        return status_of(NONA_EDHOC_MALFORMED);
    }
    if (!begins && is_error(items)) {
        return NONA_HANDSHAKE_ERROR;
    }
    if (!nona_crypto_digest(NONA_HASH_SHA_256, &payload, 1,
                            (nona_buffer){request->digest, sizeof request->digest})) {
        return status_of(NONA_EDHOC_FAILED);
    }
    /* What has been answered before gets the same answer once more. */
    for (size_t i = 0; i < head->place_count; i++) {
        const nona_handshake_place *place = &head->places[i];
        if (place->order > 0 &&
            memcmp(place->first, request->digest, sizeof place->first) == 0) {
            answer_request(head, request, NONA_COAP_CHANGED, place->message_2,
                           place->message_2_size);
            return NONA_HANDSHAKE_OK;
        }
        if (place->has_second &&
            memcmp(place->second, request->digest, sizeof place->second) == 0) {
            if (place->message_4_size > 0) {
                answer_request(head, request, NONA_COAP_CHANGED, place->message_4,
                               place->message_4_size);
            }
            return NONA_HANDSHAKE_OK;
        }
    }
    const nona_bytes message = {items.data, items.size};
    return begins ? status_of(receive_1(head, request, message))
                  : receive_3(head, request, id, message, store);
}

static nona_handshake_status
receive_datagram(nona_head_handshakes *head, uint64_t now, const nona_address *from,
                 nona_bytes datagram, const uint8_t random[NONA_HEAD_HANDSHAKES_RANDOM_SIZE],
                 nona_handshake_store *store)
{
    static const uint8_t wrong_suite[] = {0x02, 0x02};
    static const uint8_t refused[] = {0x01, 0x67, 'r', 'e', 'f', 'u', 's', 'e', 'd'};
    *store = (nona_handshake_store){0};
    nona_coap_datagram read;
    const nona_coap_status readable = nona_coap_read_datagram(datagram, &read);
    if (readable != NONA_COAP_OK) {
        return (nona_handshake_status)(NONA_HANDSHAKE_COAP + (int)readable);
    }
    nona_bytes protection;
    if (nona_coap_find(read.message.options, NONA_COAP_OSCORE, &protection) > 0) {
        hear_of_lost_session(head, now, from);
        return NONA_HANDSHAKE_UNEXPECTED;
    }
    if (read.type != NONA_COAP_CON || !is_for_handshake(&read.message)) {
        return NONA_HANDSHAKE_UNEXPECTED;
    }
    look_at_places(head, now);
    struct request request = {now, from, read.id, read.token, random, {0}};
    const nona_handshake_status status =
        receive_message(head, &request, read.message.payload, store);
    if (status == status_of(NONA_EDHOC_SUITE)) {
        answer_request(head, &request, NONA_COAP_BAD_REQUEST, wrong_suite, sizeof wrong_suite);
    } else if (status != NONA_HANDSHAKE_OK && status != NONA_HANDSHAKE_ERROR &&
               status != status_of(NONA_EDHOC_FAILED)) {
        answer_request(head, &request, NONA_COAP_BAD_REQUEST, refused, sizeof refused);
    }
    /*
     * An error must not answer an error (RFC 9528, section 6). And if this node cannot do its part
     * now, the other one repeats its message.
     */
    return status;
}

nona_handshake_status
nona_head_handshakes_receive(nona_head_handshakes *head, uint64_t now, const nona_address *from,
                             nona_bytes datagram,
                             uint8_t random[NONA_HEAD_HANDSHAKES_RANDOM_SIZE],
                             nona_handshake_store *store)
{
    const nona_handshake_status status =
        receive_datagram(head, now, from, datagram, random, store);
    nona_crypto_wipe(random, NONA_HEAD_HANDSHAKES_RANDOM_SIZE); /* a private key can be in there */
    return status;
}

bool nona_head_handshakes_stored(nona_head_handshakes *head, uint64_t now, uint32_t number,
                                 uint64_t ticket, bool has_succeeded, nona_session *session)
{
    *session = (nona_session){0};
    nona_handshake_known *node = find_node(head, number);
    if (node == NULL || ticket == 0) {
        return false;
    }
    /* Whichever of the attempts to erase the old key has worked, it is gone. */
    if (has_succeeded && node->first_erasure > 0 && ticket >= node->first_erasure &&
        ticket <= node->last_erasure) {
        node->has_to_erase = false;
        node->first_erasure = 0;
    }
    if (node->accepted.ticket != ticket) {
        return false;
    }
    nona_handshake_place *place = place_of(head, node);
    if (!has_succeeded) {
        /* As if message 3 had not arrived. A copy of it makes the Head try again. */
        if (place != NULL) {
            place->has_second = false;
            place->ends_at = later(place->began_at, TIME_FOR_MESSAGE_3);
        }
        forget_accepted(node);
        return false;
    }
    if (!node->accepted.has_used_older) {
        node->older = node->newer;
    }
    node->newer = node->accepted.result.next_key;
    *session = node->accepted.result.session;
    node->session = session->own_id;
    node_came_from(node, &session->address, &(nona_address){.size = 0});
    node->messages = 0;
    node->given_up = 0;
    node->is_worn_out = false;
    /* The node has some time to show that it has the session, too. */
    node->is_shown = false;
    node->is_owed_a_call = false;
    node->called_at = now;
    node->gap = GAP_AFTER_HANDSHAKE;
    node->has_to_erase = false;
    node->first_erasure = 0;
    node->needs_another = false;
    node->wish_at = 0;
    send_reply(head, &node->seen, NONA_COAP_ACK, node->accepted.id,
               (nona_bytes){node->accepted.token.bytes, node->accepted.token.size},
               NONA_COAP_CHANGED,
               (nona_bytes){node->accepted.message_4, node->accepted.message_4_size});
    if (place != NULL) {
        nona_edhoc_stop(&place->edhoc);
        memcpy(place->message_4, node->accepted.message_4, sizeof place->message_4);
        place->message_4_size = node->accepted.message_4_size;
        place->ends_at = later(now, TIME_FOR_COPIES);
    }
    forget_accepted(node);
    return true;
}

/* What is due at a Head (sections 3.6, 3.9 and 3.10) */

static bool look_for_old_keys(nona_head_handshakes *head, uint64_t now,
                              nona_head_handshakes_due *due)
{
    for (size_t i = 0; i < head->node_count; i++) {
        nona_handshake_known *node = &head->nodes[i];
        /* The last handshake has to be stored before, because that decides which key is old. */
        if (!node->has_to_erase || node->accepted.ticket > 0) {
            continue;
        }
        if (now >= node->erase_at) {
            node->last_erasure = ++head->tickets;
            if (node->first_erasure == 0) {
                node->first_erasure = node->last_erasure;
            }
            node->erase_at = later(now, BETWEEN_ERASURES);
            due->kind = NONA_HEAD_HANDSHAKES_STORE;
            due->store =
                (nona_handshake_store){node->number, node->last_erasure, NULL, &node->newer};
            return true;
        }
        due->until = earlier(due->until, node->erase_at);
    }
    return false;
}

/* When a node has to be called. If it has been quiet for long, the Head doubts, too. */
static uint64_t call_due(const nona_handshake_known *node)
{
    if (node->gap == 0) {
        return 0;
    }
    if (node->is_owed_a_call) {
        return later(node->called_at, ONE_SECOND);
    }
    return node->is_shown ? later(node->heard_at, LONGEST_SILENCE)
                          : later(node->called_at, node->gap);
}

static bool look_for_calls(nona_head_handshakes *head, uint64_t now, nona_head_handshakes_due *due)
{
    /* The one that has waited longest comes first. */
    nona_handshake_known *node = NULL;
    const nona_address *to[ADDRESSES_OF_A_NODE];
    for (size_t i = 0; i < head->node_count; i++) {
        nona_handshake_known *candidate = &head->nodes[i];
        if (list_addresses(candidate, to) &&
            (node == NULL || call_due(candidate) < call_due(node))) {
            node = candidate;
        }
    }
    if (node == NULL) {
        return false;
    }
    if (now < call_due(node)) {
        due->until = earlier(due->until, call_due(node));
        return false;
    }
    if (!take(&head->to_nodes, now)) {
        due->until = earlier(due->until, later(head->to_nodes.since, ONE_SECOND));
        return false;
    }
    if (node->gap == 0 || node->is_shown) {
        node->gap = FIRST_GAP;
    } else if (!node->is_owed_a_call) {
        node->gap = node->gap < LONGEST_GAP / 2 ? 2 * node->gap : LONGEST_GAP;
    }
    node->is_shown = false;
    node->called_at = now;
    node->is_owed_a_call = false;
    list_addresses(node, to);
    send_call(head, to, ADDRESSES_OF_A_NODE);
    return true;
}

static bool look_for_worn_keys(nona_head_handshakes *head, uint64_t now,
                               nona_head_handshakes_due *due)
{
    for (size_t i = 0; i < head->node_count; i++) {
        nona_handshake_known *node = &head->nodes[i];
        if (!node->needs_another) {
            continue;
        }
        if (now >= node->wish_at) {
            node->wish_at = later(now, BETWEEN_WISHES);
            due->kind = NONA_HEAD_HANDSHAKES_RENEW;
            due->node = node->number;
            return true;
        }
        due->until = earlier(due->until, node->wish_at);
    }
    return false;
}

void nona_head_handshakes_poll(nona_head_handshakes *head, uint64_t now,
                               nona_head_handshakes_due *due)
{
    *due = (nona_head_handshakes_due){.kind = NONA_HEAD_HANDSHAKES_IDLE, .until = UINT64_MAX};
    bool has_found = head->replied < head->reply_count;
    if (!has_found) {
        look_at_places(head, now);
        for (size_t i = 0; i < head->place_count; i++) {
            if (head->places[i].ends_at > 0) {
                due->until = earlier(due->until, head->places[i].ends_at);
            }
        }
        /* The first one that finds something ends the search. */
        has_found = look_for_old_keys(head, now, due) || look_for_calls(head, now, due) ||
                    look_for_worn_keys(head, now, due);
    }
    if (head->replied < head->reply_count) {
        due->kind = NONA_HEAD_HANDSHAKES_SEND;
        due->address = head->reply_to[head->replied++];
        due->datagram = (nona_bytes){head->reply + head->reply_start, head->reply_size};
    } else if (!has_found && due->until < UINT64_MAX) {
        due->kind = NONA_HEAD_HANDSHAKES_WAIT;
    }
}
