/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * How two nodes come to the key of their conversation, and when they need another one.
 *
 * The rules are in spec/02-session.md, sections 3.4 to 3.12. One of the two nodes always
 * begins, and the other one answers. Here the first one is called the node and the second one
 * the Head, as in the specification. The handshake itself is in nona/edhoc.h, and the
 * conversation after it in nona/peer.h.
 *
 * Nothing here does any input or output, has a clock or a storage, or allocates memory. The
 * caller says what arrives and what time it is, and after every call asks what has to be done,
 * until there is nothing more. Times are in milliseconds, as in nona_moment.
 *
 * This is how a node goes about it. Whatever arrives and belongs to no conversation goes to
 * nona_node_handshake_receive:
 *
 *     nona_node_handshake_due due;
 *     do {
 *         nona_peer_health health;
 *         const bool has_session = nona_peer_get_health(&peer, &health);
 *         nona_node_handshake_poll(&handshake, now(), has_session ? &health : NULL, &due);
 *         switch (due.kind) {
 *         case NONA_NODE_HANDSHAKE_SEND: send(due.address, due.datagram); break;
 *         case NONA_NODE_HANDSHAKE_BEGIN:
 *             read_from_storage(&key);
 *             fill_with_random_bytes(random);
 *             nona_node_handshake_begin(&handshake, &key, own_id, random);
 *             break;
 *         ...
 *         }
 *     } while (due.kind != NONA_NODE_HANDSHAKE_WAIT && due.kind != NONA_NODE_HANDSHAKE_IDLE);
 */

#ifndef NONA_HANDSHAKE_H
#define NONA_HANDSHAKE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nona/bytes.h"
#include "nona/coap.h"
#include "nona/crypto.h"
#include "nona/edhoc.h"
#include "nona/oscore.h"
#include "nona/peer.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * What came of a call. A reason that another part of the core gives is that part's status plus
 * NONA_HANDSHAKE_COAP or NONA_HANDSHAKE_EDHOC. The names are those of the specification.
 *
 * After anything but the first one, nothing has changed apart from what section 3.12 says.
 */
typedef enum {
    NONA_HANDSHAKE_OK = 0,

    NONA_HANDSHAKE_UNEXPECTED, /* it has nothing to do with a handshake, or nobody waits for it */
    NONA_HANDSHAKE_ERROR,      /* the other one has sent an error, or somebody else has */
    NONA_HANDSHAKE_UNKNOWN_HANDSHAKE, /* none with this ID waits for message 3 */
    NONA_HANDSHAKE_TOO_OLD, /* the node has begun another one since, and that was accepted */
    NONA_HANDSHAKE_BUSY,    /* a handshake is under way */

    NONA_HANDSHAKE_COAP = 0x100,
    NONA_HANDSHAKE_EDHOC = 0x200,
    NONA_HANDSHAKE_LAST = 0x2ff /* no status is higher */
} nona_handshake_status;

/* A key that two nodes share, and what they call it. */
#define NONA_SHARED_KEY_MAX_NAME_SIZE 8
#define NONA_SHARED_KEY_MIN_SIZE NONA_EDHOC_MIN_SECRET_SIZE
#define NONA_SHARED_KEY_MAX_SIZE 64
typedef struct {
    uint8_t name[NONA_SHARED_KEY_MAX_NAME_SIZE];
    uint8_t name_size;
    uint8_t secret[NONA_SHARED_KEY_MAX_SIZE];
    uint8_t size; /* 0 if there is no key */
} nona_shared_key;

/* What the messages after a handshake are protected with. */
typedef struct {
    uint8_t master_secret[16];
    uint8_t master_salt[8];
    nona_edhoc_id own_id;
    nona_edhoc_id other_id;
    /*
     * Where the last message of the handshake came from, for nona_peer_came_from. The other
     * node has made that message, but somebody else can have passed it on.
     */
    nona_address address;
} nona_session;

/*
 * Where another node may be (sections 2.2 and 3.10). The size of an address is 0 if it is not
 * known. The storage should keep all three: the two that were learned in one record, and never in
 * the place of the stated one, because somebody can have passed on the messages that came from
 * there.
 */
typedef struct {
    nona_address given; /* what somebody has stated */
    nona_address seen;  /* where its last message came from: nona_session, nona_peer_health */
    nona_address other; /* the other one that the conversation has learned: nona_peer_health */
} nona_known_addresses;

/*
 * For nona_peer_start and nona_peer_replace_key. The result points into *session. Right after the
 * handshake no number has been used under this key, so the conversation starts with 0. If the
 * session comes from the storage, it goes on with the number that was stored for it, and if that
 * cannot be read, nobody may use the session any more: then there is none.
 */
nona_oscore_parameters nona_session_parameters(const nona_session *session);

/*
 * What a handshake leaves: a session, and the key that takes the place of the shared one. Whoever
 * has a copy of one of them wipes it with nona_crypto_wipe as soon as it is stored and in use.
 */
typedef struct {
    nona_shared_key next_key;
    nona_session session;
} nona_handshake_result;

/*
 * The request with which a Head asks a node for another handshake under the protection of
 * their session (section 3.9), as a message in the form of nona/coap.h. The answer to it is
 * NONA_COAP_CHANGED.
 */
extern const nona_bytes nona_handshake_wish;

/* Whether a protected request is such a wish. */
bool nona_handshake_is_wish(nona_coap_message request);

/* The node that begins */

/* What the owner can choose for a node. 0 stands for never. */
typedef struct {
    uint64_t longest_session; /* then it gets another key; every start begins to count anew */
    uint64_t longest_silence; /* after this time without a word the node asks something */
} nona_node_handshake_settings;

/* What a node knows of its session. The fields are not for the caller. */
typedef struct {
    bool is_there;
    bool is_lost; /* the Head seems not to have it any more */
    bool is_old;
    uint64_t since;
    uint64_t heard_at;

    /* These as in nona_peer_health, when that was looked at last. */
    uint64_t accepted;
    uint64_t given_up;
    bool is_half_worn;
    bool is_worn_out;
    bool is_open;
    bool is_asking;

    /* The node doubts that the Head still has the session, which has some time to show it. */
    bool is_in_doubt;
    uint64_t doubts_until;
    bool has_doubted; /* since the last message that was accepted, and the last time then: */
    uint64_t doubted_at;

    /* The node has to ask something, at this time, and after this wait again. */
    bool has_question;
    uint64_t question_at;
    uint32_t question_gap;
} nona_node_session;

/*
 * What a node does to have a session with one Head. One that has several Heads needs one of
 * these for each. The fields are not for the caller.
 *
 * As long as a handshake is under way, its secrets are in the library of the cryptography. So this
 * must not outlive that, not even in memory that survives a deep sleep: see nona_crypto_start.
 */
#define NONA_NODE_HANDSHAKE_RANDOM_SIZE 44
#define NONA_NODE_HANDSHAKE_MAX_REQUEST_SIZE 88
#define NONA_NODE_HANDSHAKE_CALLERS 3
typedef struct {
    nona_edhoc_credentials credentials;
    nona_node_handshake_settings settings;

    /* Where the Head may be. The size of an address is 0 if it is not known. */
    nona_address given; /* as the caller has said */
    nona_address seen;  /* where the last accepted message came from ... */
    nona_address other; /* ... and the other one that the conversation has learned */
    /* Where calls came from that were from somewhere else (section 3.10), with a bit for each: */
    nona_address callers[NONA_NODE_HANDSHAKE_CALLERS];
    uint8_t owed;  /* it has not had its chance yet, and until then it keeps this place */
    uint8_t asked; /* message 1 of the present handshake has gone there */
    /*
     * Which of all these places has its turn (section 3.7), counted from 1, and which one has the
     * last. 0 if message 1 goes to all of them.
     */
    uint8_t turn;
    uint8_t last_turn;

    /*
     * The pace of section 3.9: when the last handshake has begun, and when the shortest wait after
     * that is over. That one is drawn at the beginning, and nothing makes the next handshake begin
     * sooner. Both are 0 if there was none.
     */
    uint64_t began_at;
    uint64_t soonest;
    uint64_t next_at;
    uint32_t pause; /* the wait after this handshake is twice as long if it fails */
    bool is_searching; /* there was an urgent reason for a handshake when the node looked last */
    bool is_held;      /* a handshake could have begun at that time, but something was open */
    uint64_t held_since;

    nona_node_session session;
    bool is_wished; /* another handshake, by the Head */
    /* A call that the node has not taken up yet. After a doubt that was wrong it has to wait. */
    uint8_t noted; /* the values are in handshake.c; 0 if there is none */
    uint64_t quiet_until;
    /*
     * How many handshakes with the address in each of the places have come to nothing after message
     * 3. If they are too many, another Head seems to have it (section 3.10).
     */
    uint8_t in_vain[NONA_NODE_HANDSHAKE_CALLERS + 3];
    uint32_t time_to_show; /* that the Head still has the session */

    /* The handshake that is under way. */
    uint8_t stage; /* the values are in handshake.c; 0 if there is none */
    nona_edhoc edhoc;
    bool is_answered; /* EDHOC has accepted the answer, but could not go on */
    nona_shared_key key;
    uint8_t names[12]; /* the tokens and the message IDs of both requests */
    nona_address first; /* where the present request goes at first */
    nona_address only;  /* message 1 has gone there and to no other one, or its size is 0 */
    nona_peer_sending sending;
    bool is_heard; /* the answer has to come before sending.due */
    uint8_t request[NONA_NODE_HANDSHAKE_MAX_REQUEST_SIZE];
    uint8_t request_start; /* the datagram does not fill all of that */
    uint8_t request_size;
    nona_handshake_result result;
    bool has_to_store; /* the result once more, at this time, and after that wait again */
    uint64_t store_at;
    uint32_t store_gap;

    bool has_empty; /* an acknowledgement has to go out */
    uint8_t empty[NONA_COAP_EMPTY_SIZE];
    nona_address empty_to;
} nona_node_handshake;

/*
 * Begins with nothing under way. If *handshake is in use already, it has to be stopped before, or
 * the library of the cryptography keeps a key for good. Only if that library was started again
 * since, it must not be stopped: see nona_crypto_start. *credentials says who the node (the
 * initiator) and the Head (the responder) are, and what it points to has to last. settings is NULL
 * for what the specification recommends: a day, and ten minutes. Returns false if the credentials
 * cannot be used.
 *
 * After every start the caller writes once more what it has read from its storage, before it uses
 * the session or the key. Nobody knows whether the last write before the start had worked, and what
 * comes from a cache can be gone after the next loss of power. Then the Head does not have the key
 * any more that comes back (section 3.6). If this write fails, the caller tries again after 1, 2, 4
 * and up to 64 minutes, and uses neither of them until it has worked.
 *
 * A start forgets whatever does not come from the storage: whether the node doubted its session and
 * how much time its Head needs, whose turn it is, which addresses have led nowhere and from where
 * calls came, when the last handshake began and how long the node wanted to wait after that, and
 * since when it has its session. That matters if a node is started at every wake-up:
 *
 * - It may never notice that its Head has lost the session. For that it has to be awake for 15
 *   seconds after a call, and for nearly two minutes if it hears nothing at all.
 * - It may never get to its Head if another one has the last address, because every start begins
 *   with that address again.
 * - If it does not reach any Head, it begins a handshake every time and not less and less often
 *   (section 3.9).
 * - Its session never gets old, so longest_session has no effect.
 *
 * known says where the Head may be. If it is NULL, or if there is no address in it, the node waits
 * for a call.
 *
 * All of this is only for a Head whose credential the node accepts. If it does not any more, the
 * caller stops this and ends the conversation. The shared key stays in the storage. When the node
 * has the new credential of the Head, the caller starts again (spec/01-credentials.md, section 6).
 */
bool nona_node_handshake_start(nona_node_handshake *handshake,
                               const nona_edhoc_credentials *credentials,
                               const nona_known_addresses *known,
                               const nona_node_handshake_settings *settings);

/* Wipes everything. */
void nona_node_handshake_stop(nona_node_handshake *handshake);

/*
 * The caller knows another address of the Head, or, with NULL, none any more. With another one the
 * node looks for its Head from the beginning, if it needs it: soon, and at all addresses.
 */
void nona_node_handshake_set_address(nona_node_handshake *handshake, const nona_address *given);

/* The Head has asked for another handshake with nona_handshake_wish. */
void nona_node_handshake_asked(nona_node_handshake *handshake);

/*
 * Whether the node may send a new request under the session. During a handshake it may not,
 * because its answer could be lost, and before the result is stored it has no session.
 */
bool nona_node_handshake_may_ask(const nona_node_handshake *handshake);

/*
 * Begins a handshake with the shared key that is in the storage now.
 *
 * own_id is the ID that the node wants to have after it, 1 to NONA_PEER_MAX_ID_SIZE bytes. It
 * must be none that this node uses at the moment, in a session or in another handshake, with this
 * Head or with another one. But it must have the same size as those. Choose it at random.
 *
 * random has to come from a cryptographic random number generator. The private key of the
 * handshake is among these bytes. So this wipes them, whatever comes of it, and there must be no
 * other copy. One time in four billion there is no key in them. Then, and if the cryptography
 * fails, the caller can call this again at once with other bytes.
 */
nona_handshake_status
nona_node_handshake_begin(nona_node_handshake *handshake, const nona_shared_key *key,
                          nona_bytes own_id, uint8_t random[NONA_NODE_HANDSHAKE_RANDOM_SIZE]);

/*
 * Takes a datagram that belongs to no conversation.
 *
 * A call does not say which Head it comes from. A node that has several gives it to all of them.
 *
 * *result is NULL, unless the handshake has succeeded. Then the caller puts the next key and
 * the session into the storage, both at once and in the place of the old ones, or the key first.
 * After that it replaces the key of the conversation, and calls nona_node_handshake_stored. If the
 * storage fails, it calls that as well, and uses neither of them. The result is there until that
 * call says that it is stored.
 */
nona_handshake_status nona_node_handshake_receive(nona_node_handshake *handshake, uint64_t now,
                                                  const nona_address *from, nona_bytes datagram,
                                                  const nona_handshake_result **result);

/*
 * The caller has tried to store the result. If that has not succeeded, the node has no session
 * until it has, because the Head has ended the old one. NONA_NODE_HANDSHAKE_STORE says when to try
 * again. A write has failed only when nothing of it can reach the storage any more.
 */
void nona_node_handshake_stored(nona_node_handshake *handshake, uint64_t now, bool has_succeeded);

/* What a node has to do now. */
typedef enum {
    NONA_NODE_HANDSHAKE_IDLE, /* nothing until something else happens */
    /*
     * Nothing before the time until, unless something else happens. As long as a handshake is under
     * way (nona_node_handshake_may_ask says no), a node must not sleep beyond that time. Otherwise
     * the handshake may come to nothing every time (section 3.7). Nor must it sleep so deeply that
     * the library of the cryptography loses its memory, because the secrets of the handshake are
     * there.
     */
    NONA_NODE_HANDSHAKE_WAIT,
    NONA_NODE_HANDSHAKE_SEND, /* send the datagram to the address */
    /*
     * It is time for nona_node_handshake_begin. This comes once. If the node cannot begin now,
     * it comes again after a minute at least.
     */
    NONA_NODE_HANDSHAKE_BEGIN,
    /*
     * Try once more to store the result, and call nona_node_handshake_stored again. This comes
     * once.
     */
    NONA_NODE_HANDSHAKE_STORE,
    /*
     * Ask the Head something under the session. Any request will do. The answer shows that the
     * Head still has the session. If the conversation cannot take it at that moment, this comes
     * again after a second, and then less and less often. It can stay away although the question
     * got no answer: nona/node.h says what to do then.
     */
    NONA_NODE_HANDSHAKE_ASK
} nona_node_handshake_due_kind;

typedef struct {
    nona_node_handshake_due_kind kind;
    uint64_t until;
    nona_address address;
    nona_bytes datagram;                 /* until the next call */
    const nona_handshake_result *result; /* what has to be stored, or NULL */
} nona_node_handshake_due;

/*
 * What has arrived by now should be received before. And what is due in the conversation should
 * be done before: a new one has a number to store before it can ask anything. health is that of
 * the present session, and NULL if there is none.
 */
void nona_node_handshake_poll(nona_node_handshake *handshake, nona_moment moment,
                              const nona_peer_health *health, nona_node_handshake_due *due);

/* The Head that answers */

/* A handshake. The fields are not for the caller. */
typedef struct {
    uint64_t order; /* in which they began; 0 if this place is free */
    nona_address address;
    uint64_t began_at;
    uint64_t ends_at; /* 0 while the result is being stored */
    nona_edhoc_id own_id;
    nona_edhoc edhoc;
    uint8_t first[NONA_HASH_MAX_SIZE];  /* the digest of what came with message 1 ... */
    uint8_t second[NONA_HASH_MAX_SIZE]; /* ... and with message 3 */
    uint8_t message_2[2 + NONA_EDHOC_MAX_KEY_SIZE + 3];
    uint8_t message_4[2 + 8];
    uint8_t message_2_size;
    uint8_t message_4_size; /* 0 as long as nobody may have it */
    bool has_second;        /* and it does not wait for message 3 any more */
} nona_handshake_place;

/* What a Head keeps about a node. The fields are not for the caller. */
typedef struct {
    uint32_t number;
    nona_edhoc_credentials credentials;
    nona_address given;    /* where the node is, as the caller has said ... */
    nona_address seen;     /* ... where the last accepted message came from ... */
    nona_address other;    /* ... and the other one that the conversation has learned */
    nona_shared_key older; /* there is none if the node has shown that it has the newer one */
    nona_shared_key newer;
    uint64_t last_order; /* what has begun before this handshake is too old */

    /* A handshake that was accepted, and whose result is not stored yet. */
    struct {
        uint64_t ticket; /* 0 if there is none */
        uint64_t order;
        bool has_used_older;
        nona_handshake_result result;
        uint8_t message_4[2 + 8];
        uint8_t message_4_size;
        uint16_t id; /* those of the request with message 3 */
        nona_token token;
    } accepted;

    nona_edhoc_id session; /* its ID, by which the node names it; the size is 0 without one */
    uint64_t messages;     /* these three as in nona_peer_health, when that was looked at last */
    uint64_t given_up;
    bool is_worn_out;

    /* When the node is called. */
    bool is_shown;       /* it has the session, too, and there is no reason to doubt that */
    bool is_owed_a_call; /* there is another reason since the last call */
    uint64_t heard_at;   /* when it has shown that the last time */
    uint64_t called_at;  /* when the last call went out, or the last handshake ended ... */
    uint32_t gap;        /* ... and how long it is until the next one; 0 before the first */

    bool has_to_erase;      /* the older key from the storage ... */
    uint64_t erase_at;      /* ... at this time ... */
    uint64_t first_erasure; /* ... or it is happening, with one of these tickets */
    uint64_t last_erasure;

    bool needs_another; /* handshake, and the Head can ask it for that */
    uint64_t wish_at;
} nona_handshake_known;

/* How many calls have gone out in the present second. The fields are not for the caller. */
typedef struct {
    uint64_t since;
    uint8_t count;
} nona_call_budget;

/*
 * What a Head does so that its nodes have a session with it. The sessions themselves belong to
 * the caller. A Head keeps them in memory only, so that nobody can bring one back with a
 * backup. The fields are not for the caller.
 *
 * Every request of a node gets an answer at once, also one that the application does not know. A
 * node that gets none takes the session for lost (section 3.10).
 *
 * The library of the cryptography holds two keys for each session, one for each handshake that
 * waits for message 3, and two or three more for a moment. If it has no place for another one, a
 * node gets no answer. None of this must outlive that library: see nona_crypto_start.
 */
#define NONA_HEAD_HANDSHAKES_RANDOM_SIZE 40
typedef struct {
    nona_handshake_place *places;
    size_t place_count;
    nona_handshake_known *nodes; /* those in use come first, in the order in which they came */
    size_t node_capacity;
    size_t node_count;
    uint64_t handshakes; /* how many there have been */
    uint64_t tickets;    /* how many times something had to be stored */
    uint16_t calls;      /* how many there have been, for the message IDs */
    /* Two of them, so that nobody can use up the calls that the nodes need. */
    nona_call_budget to_nodes;
    nona_call_budget to_others;
    /* The answer to the last datagram, or a call, and where it goes. A call can go to several. */
    uint8_t reply[64 + NONA_COAP_MAX_TOKEN_SIZE];
    uint8_t reply_start; /* it does not fill all of that */
    uint8_t reply_size;
    nona_address reply_to[3];
    uint8_t reply_count;
    uint8_t replied; /* so many of them have it */
} nona_head_handshakes;

/*
 * Begins without nodes. If *head is in use already, it has to be stopped before, or the library
 * of the cryptography keeps keys for good. Only if that library was started again since, it must
 * not be stopped: see nona_crypto_start. The memory belongs to the caller and has to last. There
 * should be twice as many places for handshakes as there are nodes, so that all can come back at
 * the same time, although a node of another Head may try this one by mistake. Returns false if
 * there are fewer than two: then a single address could take them all.
 */
bool nona_head_handshakes_start(nona_head_handshakes *head, nona_handshake_place *places,
                                size_t place_count, nona_handshake_known *nodes,
                                size_t node_capacity);

/* Wipes everything. */
void nona_head_handshakes_stop(nona_head_handshakes *head);

/*
 * Adds a node, with what the storage holds for it. number is the one under which the caller
 * knows it. older is NULL if there is only one key. What the credentials point to has to last.
 *
 * known says where the node may be, and is NULL if nobody knows. If there is an address in it, the
 * Head calls the node: it has no session with it, because it keeps none in the storage. What has
 * begun before this belongs to nobody, so a handshake that somebody has held back cannot push a
 * newer key aside.
 *
 * To add a node once more while the Head is running, remove it first and end its conversation. Wait
 * until no write for it is on its way to the storage any more, and only then read what the storage
 * holds. What was read earlier can lack the key that the node has just got, and then the node is
 * locked out.
 *
 * Returns false if there is no room, if there is a node with this number, or if something about it
 * cannot be used.
 */
bool nona_head_handshakes_add(nona_head_handshakes *head, uint32_t number,
                              const nona_edhoc_credentials *credentials,
                              const nona_shared_key *older, const nona_shared_key *newer,
                              const nona_known_addresses *known);

/*
 * The caller knows another address of this node, or, with NULL, none any more. If this one is new,
 * and the Head doubts that the node has a session, it calls at once.
 */
void nona_head_handshakes_set_address(nona_head_handshakes *head, uint32_t number,
                                      const nona_address *address);

/*
 * Forgets a node and wipes its keys. Its handshakes come to nothing. Its session belongs to the
 * caller and goes on. If the node is out for good, the caller ends it with nona_peer_stop.
 *
 * The same goes for a node whose credential is not accepted at the moment (spec/01-credentials.md,
 * section 6). Its keys stay in the storage then. When the credential is accepted again, add the
 * node with them. If the Head knows an address, it calls the node at once.
 */
void nona_head_handshakes_remove(nona_head_handshakes *head, uint32_t number);

/*
 * Says how the session with this node goes, after everything that has happened there. The
 * first message that was accepted shows that the node has its new key, and then the old one has
 * to go.
 */
void nona_head_handshakes_look_at(nona_head_handshakes *head, uint64_t now, uint32_t number,
                                  const nona_peer_health *health);

/*
 * The shared keys that the storage has to hold for a node from now on, these and no others.
 *
 * They have to be written at once, so that after a loss of power there is either this or what
 * was there before. What belongs to the same node has to be written in the order of the tickets.
 * After that the caller calls nona_head_handshakes_stored.
 *
 * The node waits for its answer a minute at least, and then begins again. So if several results
 * wait, they should go into the storage together, and one that cannot be on its way there within 45
 * seconds should be reported as failed instead (section 3.8).
 *
 * Both keys are only good until the next call for this Head. A caller that writes them later has
 * to copy them, and to wipe the copies.
 */
typedef struct {
    uint32_t node;
    uint64_t ticket;
    const nona_shared_key *older; /* NULL if the node does not need it any more */
    const nona_shared_key *newer; /* NULL if there is nothing to store */
} nona_handshake_store;

/*
 * Takes a datagram that belongs to no conversation. random has to come from a cryptographic
 * random number generator, other bytes with every call. A private key can be among them. So this
 * wipes them, whatever comes of it, and there must be no other copy.
 *
 * If a node has proved who it is, *store says what has to be stored. It gets its answer only
 * after that. Otherwise store->newer is NULL.
 */
nona_handshake_status
nona_head_handshakes_receive(nona_head_handshakes *head, uint64_t now, const nona_address *from,
                             nona_bytes datagram,
                             uint8_t random[NONA_HEAD_HANDSHAKES_RANDOM_SIZE],
                             nona_handshake_store *store);

/*
 * The caller has tried to store something. After a handshake that has succeeded, the result is
 * true and *session is the new one. Whatever the caller has of an old one with this node is
 * over, and it wipes *session as soon as the conversation has it. If the storage has failed,
 * there is no new session, and the node will try again. There is none either if an old key was
 * erased. Then the result is false and *session is empty.
 *
 * A write has failed only when nothing of it can reach the storage any more, or it could take the
 * place of something newer.
 */
bool nona_head_handshakes_stored(nona_head_handshakes *head, uint64_t now, uint32_t node,
                                 uint64_t ticket, bool has_succeeded, nona_session *session);

/* What a Head has to do now. */
typedef enum {
    NONA_HEAD_HANDSHAKES_IDLE, /* nothing until something else happens */
    NONA_HEAD_HANDSHAKES_WAIT, /* nothing before the time until, unless something else happens */
    /*
     * Send the datagram to the address, from the one at which this Head takes message 1. A node
     * notes where a call comes from, with the port, and sends message 1 there.
     */
    NONA_HEAD_HANDSHAKES_SEND,
    NONA_HEAD_HANDSHAKES_STORE, /* the old key of a node has to go */
    /*
     * Half of what the key of this node can bear is used up. Send it nona_handshake_wish. If a
     * request is still open there, this one has to be the next. An application that asks one
     * thing after the other would never leave a gap for it.
     */
    NONA_HEAD_HANDSHAKES_RENEW
} nona_head_handshakes_due_kind;

typedef struct {
    nona_head_handshakes_due_kind kind;
    uint64_t until;
    nona_address address;
    nona_bytes datagram; /* until the next call */
    nona_handshake_store store;
    uint32_t node;
} nona_head_handshakes_due;

/*
 * The caller asks this after every other call, until there is nothing more. Only then it takes the
 * next datagram, or says that something is stored: what goes out because of that takes the place
 * of an answer or a call that has not gone out yet.
 */
void nona_head_handshakes_poll(nona_head_handshakes *head, uint64_t now,
                               nona_head_handshakes_due *due);

#ifdef __cplusplus
}
#endif

#endif /* NONA_HANDSHAKE_H */
