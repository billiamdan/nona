/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The conversation with one other node: CoAP over datagrams, protected with OSCORE.
 *
 * The rules are in spec/02-session.md, section 2. In short: one request at a time, the
 * same bytes when something is repeated, and nothing that is not protected proves
 * anything.
 *
 * Nothing here does any input or output, has a clock or allocates memory. The caller says
 * what arrives and what time it is, and after every call asks with nona_peer_poll what
 * has to be done, until there is nothing more:
 *
 *     nona_peer_due due;
 *     do {
 *         nona_peer_poll(&peer, now(), &due);
 *         switch (due.kind) {
 *         case NONA_PEER_SEND: send(due.address, due.datagram); break;
 *         case NONA_PEER_STORE:
 *             if (store(place_of_this_session, due.number)) {
 *                 nona_peer_stored(&peer, due.key, due.number);
 *             } else {
 *                 try_again_soon(due.key, due.number);
 *             }
 *             break;
 *         ...
 *         }
 *     } while (due.kind != NONA_PEER_WAIT && due.kind != NONA_PEER_IDLE);
 *
 * A node that was asleep takes in what has arrived first, and only then asks what is due.
 * Otherwise it would give up a request whose answer is there already.
 */

#ifndef NONA_PEER_H
#define NONA_PEER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nona/bytes.h"
#include "nona/coap.h"
#include "nona/oscore.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * What came of a call. A reason that another part of the core gives is that part's status
 * plus NONA_PEER_COAP or NONA_PEER_OSCORE. Then, for example, the datagram was
 * NONA_PEER_COAP + NONA_COAP_VERSION, or the message NONA_PEER_OSCORE +
 * NONA_OSCORE_NOT_AUTHENTIC. The names are those of the specification.
 *
 * After anything but the first three, nothing has changed apart from what section 2.11
 * says.
 */
typedef enum {
    NONA_PEER_OK = 0,
    NONA_PEER_LATER,  /* it has to wait; NONA_PEER_BEHIND says when it is time */
    NONA_PEER_NOBODY, /* the other node does not follow this */

    NONA_PEER_UNEXPECTED, /* nobody waits for this answer, acknowledgement or reset */
    NONA_PEER_BUSY,       /* another request is still open */
    NONA_PEER_NO_ADDRESS, /* nobody has said yet where the other node is */
    NONA_PEER_GONE,       /* this is not the last request any more, or it has been answered */
    NONA_PEER_NO_ROOM,    /* there is no place for one more follow */

    NONA_PEER_COAP = 0x100,
    NONA_PEER_OSCORE = 0x200,
    NONA_PEER_LAST = 0x2ff /* no status is higher */
} nona_peer_status;

/*
 * Where another node is, whatever the link uses for that. This only compares addresses
 * and hands them back. size is 0 if there is none, so every address that something comes
 * from has at least one byte. A link without addresses, such as a cable, makes one up. One
 * place should always have the same one. A socket for IPv4 and IPv6 at once, for example,
 * knows two forms of an IPv4 address.
 */
#define NONA_MAX_ADDRESS_SIZE 23
typedef struct {
    uint8_t bytes[NONA_MAX_ADDRESS_SIZE];
    uint8_t size;
} nona_address;

/* When something happens, and a random number in case it is needed. */
typedef struct {
    uint64_t now;    /* milliseconds since any fixed time; it must never go back */
    uint32_t random; /* another one every time; it protects nothing, so it is no secret */
} nona_moment;

typedef struct {
    uint8_t bytes[NONA_COAP_MAX_TOKEN_SIZE];
    uint8_t size;
} nona_token;

/*
 * What stands outside the protection of a message, where anybody can change it. The fields
 * are not for the caller.
 */
typedef struct {
    uint8_t type;
    uint16_t id;
    nona_token token;
    nona_address address;
} nona_peer_outside;

/* Something that this node follows. The fields are not for the caller. */
typedef struct {
    uint64_t follow;  /* 0 if this place is free */
    uint64_t ends_at; /* if there is no news before */
    nona_oscore_exchange exchange;
    nona_token token;
    bool is_over; /* it has ended, and the caller does not know it yet */
} nona_peer_follow;

/* The other node follows something here. The fields are not for the caller. */
typedef struct {
    uint64_t told; /* the place of its last message among all of them; 0 if this is free */
    nona_oscore_origin origin;
    nona_token token;
    uint32_t topic;
    bool is_behind; /* it has changed while its news had to wait */
} nona_peer_follower;

/*
 * The memory of a conversation, which belongs to the caller and has to last as long.
 *
 * content keeps a request as the application has written it, in case it has to be sent
 * again after a challenge. The other three keep what may have to be repeated: the
 * request, an answer and a notification. With NONA_PEER_CONTENT_SIZE and
 * NONA_COAP_MAX_DATAGRAM_SIZE bytes there is room for every message that the
 * specification permits. With less, longer ones are refused as too long.
 *
 * Each of the two arrays has as many places as there can be follows in that direction.
 * That should be as many as there are topics.
 */
#define NONA_PEER_MAX_CONTENT_SIZE 1088
#define NONA_PEER_CONTENT_SIZE (NONA_PEER_MAX_CONTENT_SIZE + 16)
typedef struct {
    nona_buffer content;
    nona_buffer request;
    nona_buffer answer;
    nona_buffer news;
    nona_peer_follow *follows;
    nona_peer_follower *followers;
    size_t places;
} nona_peer_memory;

/* How far a message has got that goes out until it is acknowledged. */
typedef struct {
    uint64_t due;    /* when it has to go out again, or is given up */
    uint64_t latest; /* it does not go out after that */
    uint32_t wait;
    uint16_t id;
    uint8_t left;  /* how often it may still go out */
    uint8_t place; /* of the next address that it goes to at the same time, or 0 */
} nona_peer_sending;

#define NONA_PEER_TAG_SIZE 8

/*
 * What a node keeps about one other node. The fields are not for the caller. If all of them are
 * zero, it is a conversation without a key: nothing belongs to it, nothing is due in it, and
 * whatever is asked of it is refused. Before the first handshake it has to be like that.
 *
 * There is a security context in it. So it must not outlive the library of the cryptography, not
 * even in memory that survives a deep sleep: see nona_crypto_start.
 */
typedef struct {
    nona_oscore_context context;
    nona_peer_memory memory;
    bool knows_tokens;     /* of the other node's requests, without looking at them */
    nona_address given;    /* where the other node is, as the caller has said */
    nona_address seen;     /* where the last accepted message came from, if there was one */
    nona_address other;    /* the last other one, or that of a copy of a request */
    uint64_t keys;         /* how many there have been */
    uint64_t accepted;     /* messages under the present one */
    uint64_t given_up;     /* messages of this node under it, without an answer */
    uint64_t stored;       /* the highest number known to be stored for the present one */
    uint64_t storing;      /* a number on its way to the storage, or 0 */
    uint16_t next_id;
    bool is_challenged; /* and no request with the proof has got through yet */

    /* The request of this node that is still open. */
    struct {
        uint8_t state; /* the values are in peer.c */
        bool has_proof;
        nona_token token;
        nona_bytes content; /* empty if it must not go out in another version */
        nona_oscore_exchange exchange;
        nona_bytes datagram;
        nona_peer_sending sending;
    } asking;

    /* The last request of the other node. */
    struct {
        uint8_t state;                   /* the values are in peer.c */
        nona_peer_outside first;         /* of the copy that came first */
        uint8_t tag[NONA_PEER_TAG_SIZE]; /* the end of its ciphertext, the same in every copy */
        uint64_t arrived_at;
        uint64_t second; /* when the last second began in which copies got replies ... */
        uint8_t replies; /* ... and how many there were in it */
        uint64_t ticket; /* 0 if the application has not got it */
        uint64_t at;     /* when the acknowledgement or the challenge is due */
        nona_oscore_origin origin;
        size_t size;               /* of the protected answer in memory.answer, or 0 */
        uint8_t code;              /* its first byte, which the header takes the place of */
        nona_peer_sending sending; /* if it goes out in a message of its own */
        bool is_due;               /* it has to go once to where the first copy came from ... */
        bool has_copy;             /* ... and as soon as it is there, to the last one: */
        nona_peer_outside copy;
    } asked;

    /* The notification that is on its way. */
    struct {
        bool is_there;
        uint64_t follow; /* the number of the request with which its follow began */
        nona_bytes datagram;
        nona_peer_sending sending;
    } news;

    uint64_t tickets; /* how many requests there have been */
    uint64_t follows; /* how many follows there have been */
    uint64_t told;    /* how many messages to followers there have been */

    uint64_t challenged_at; /* when the last challenge under this key was made */
    bool has_challenged;

    /* An acknowledgement or a reset that has to go out. */
    bool has_empty;
    uint8_t empty[NONA_COAP_EMPTY_SIZE];
    nona_address empty_to;
} nona_peer;

/*
 * Begins the conversation. The parameters and the stored number are those of
 * nona_oscore_start, and so is the result, plus NONA_PEER_OSCORE. address is what somebody has
 * stated, and NULL if nobody has. first_id is the first message ID and should be random.
 *
 * Whatever *peer holds before is lost. If it is in use already, it has to be stopped first, or
 * the library of the cryptography keeps its keys for good. Only if that library was started again
 * since, it must not be stopped: see nona_crypto_start. After a handshake neither of the two is
 * necessary: nona_peer_replace_key goes on with the same conversation.
 *
 * After that it has to learn the addresses that the storage holds: see nona_peer_came_from.
 *
 * A node that talks to several others needs a different recipient_id for each of them, and
 * all of the same size. That is how requests and answers find their conversation. With more
 * than NONA_PEER_MAX_ID_SIZE bytes there it can answer, but not ask.
 *
 * tokens says who chooses those of the other node's requests (section 2.2). If it is a node
 * of Nona, this one knows them without looking, and nobody gains anything by changing one on
 * the way. Another implementation may choose any, and gets back what has arrived.
 */
#define NONA_PEER_MAX_ID_SIZE 5
typedef enum { NONA_PEER_KNOWN_TOKENS, NONA_PEER_ANY_TOKENS } nona_peer_tokens;
nona_peer_status nona_peer_start(nona_peer *peer, const nona_peer_memory *memory,
                                 const nona_oscore_parameters *parameters, uint64_t stored,
                                 const nona_address *address, uint16_t first_id,
                                 nona_peer_tokens tokens);

/* Wipes the keys and forgets everything, also what was still on its way. */
void nona_peer_stop(nona_peer *peer);

/*
 * The caller knows another address of the other node, or, with NULL, none any more. A message
 * goes to where the last accepted one came from, and when it is repeated, to all addresses
 * that this node knows (section 2.2). This is the only one that nobody else can change.
 */
void nona_peer_set_address(nona_peer *peer, const nona_address *address);

/*
 * The last message of the other node came from there: the last one of a handshake, or the last one
 * before this node was started again. So what this node sends goes there from now on, until it
 * learns something better. The address before that becomes the other one.
 *
 * A conversation that begins has to learn first what the storage holds: the field other of
 * nona_peer_health, and then the field seen. If it begins with a handshake, the address of that
 * comes after these. Otherwise somebody who has passed on one message could part the two (section
 * 2.2).
 *
 * This is also why these are not addresses for nona_peer_start and nona_peer_set_address, which
 * nobody else can change.
 */
void nona_peer_came_from(nona_peer *peer, const nona_address *address);

/*
 * Replaces the key. Whatever was open under the old one is over, and nona_peer_poll says so
 * (section 2.10). If the result is not NONA_PEER_OK, there is no key any more.
 */
nona_peer_status nona_peer_replace_key(nona_peer *peer, const nona_oscore_parameters *parameters,
                                       uint64_t stored);

/*
 * This number is stored for this key now, not soon. Both are those of nona_peer_due. If the
 * key has been replaced since, this does nothing.
 *
 * The count of keys begins again with nona_peer_start. So a number that was on its way to
 * the storage when a conversation was stopped must not be reported to the next one.
 */
void nona_peer_stored(nona_peer *peer, uint64_t key, uint64_t number);

/*
 * How the conversation goes under the present key. Whoever decides about another handshake
 * needs to know that. The result is false if there is no key.
 */
typedef struct {
    nona_oscore_id recipient_id; /* of this key, and stands for the session */
    /*
     * How many messages of the other node have been accepted. The first one shows that it has
     * the key, and every further one that it still has it.
     */
    uint64_t accepted;
    /*
     * How many messages of this node it has given up: requests that got no answer, and answers
     * and notifications that got no acknowledgement. A challenge does not count, because
     * anybody can bring one about with an old request.
     */
    uint64_t given_up;
    bool is_half_worn; /* half of what the key can bear is used up */
    bool is_worn_out;  /* all of it is */
    /*
     * A request of either side has no answer yet, or a message of this node no
     * acknowledgement.
     */
    bool is_open;
    bool is_asking;   /* the request is one of this node, which can ask nothing else until then */
    bool is_promised; /* the other node has acknowledged it, and still owes the answer */
    nona_address seen; /* where the last accepted message came from; its size may be 0 */
    /*
     * The other address that this node has learned (section 2.2), if there is one. If somebody
     * has passed on the last message, it can be the right one.
     */
    nona_address other;
} nona_peer_health;
bool nona_peer_get_health(const nona_peer *peer, nona_peer_health *health);

/*
 * Asks the other node something. The request is a whole message in the form of
 * nona/coap.h, and is copied. There is one answer, or none, and until then no other
 * request can go. With an empty Observe option it asks to follow a resource.
 */
nona_peer_status nona_peer_ask(nona_peer *peer, nona_bytes request);

/*
 * Does not wait for the answer any more, because something else is more urgent. Nobody knows
 * then whether the request was carried out, or still will be before the next one arrives.
 */
void nona_peer_give_up(nona_peer *peer);

/*
 * Answers the request with this ticket. If the answer has an Observe option, a follow
 * begins, and topic is the number under which the caller knows the resource.
 *
 * There is always a number for the answer: whatever else this node sends leaves one. And every
 * request should get an answer at once, also one that the application does not know. With some of
 * them the other node only wants to see whether the session still works (section 3.10). If there is
 * no answer, it makes another one, again and again.
 */
nona_peer_status nona_peer_answer(nona_peer *peer, uint64_t ticket, uint32_t topic,
                                  nona_bytes answer);

/*
 * Tells the other node how something is now, if it follows that. As long as it can go on
 * following, state has an empty Observe option. Without it, this is the last news.
 *
 * NONA_PEER_LATER means that other news is on its way, or that a number has to be stored
 * before. NONA_PEER_BEHIND says when to call this again.
 */
nona_peer_status nona_peer_tell(nona_peer *peer, uint32_t topic, nona_bytes state);

/*
 * Does not follow this any more. The other node hears of it when it sends the next news.
 */
void nona_peer_forget(nona_peer *peer, uint64_t follow);

/* What a datagram has brought. */
typedef enum {
    NONA_PEER_NOTHING, /* for the application */
    NONA_PEER_REQUEST, /* number is the ticket for its answer */
    NONA_PEER_ANSWER,  /* to the request of this node */
    NONA_PEER_FOLLOW,  /* the same, and the first news from follow number */
    NONA_PEER_NEWS,    /* from follow number */
    NONA_PEER_END,     /* the answer that ends follow number */
    /*
     * The other node has been restarted, and the request of this node is over. Nobody
     * knows whether it was carried out before. If doing it twice does no harm, the
     * application can ask again.
     */
    NONA_PEER_RESTARTED
} nona_peer_received_kind;

typedef struct {
    nona_peer_received_kind kind;
    uint64_t number; /* tickets and follows count from 1, and none is ever used again */
    nona_coap_message message;
} nona_peer_received;

/*
 * Whether a datagram from this address belongs to this conversation, as far as that can be
 * seen without opening it. It proves nothing and changes nothing.
 *
 * A node with several conversations asks each of them first, and calls nona_peer_receive only
 * where the answer is yes. A datagram that belongs to none can be part of a handshake, or come
 * from a node that believes in a session which is not there (section 3.10): see
 * nona/handshake.h.
 */
bool nona_peer_is_for(const nona_peer *peer, const nona_address *from, nona_bytes datagram);

/*
 * Takes a datagram that has arrived from this address. The content of its message is
 * written into out, which must not overlap with it and should have
 * NONA_COAP_MAX_DATAGRAM_SIZE bytes.
 */
nona_peer_status nona_peer_receive(nona_peer *peer, nona_moment moment, const nona_address *from,
                                   nona_bytes datagram, nona_buffer out,
                                   nona_peer_received *received);

/* What has to be done now. */
typedef enum {
    NONA_PEER_IDLE, /* nothing until something else happens */
    NONA_PEER_WAIT, /* nothing before the time number, unless something else happens */
    NONA_PEER_SEND, /* send the datagram to the address */
    /*
     * Write number into storage that survives a loss of power, over the one before it for the
     * same key, and call nona_peer_stored when it is there.
     *
     * Every key needs a place of its own there, which no other key has ever had (section 2.10).
     * The field key is no name for it: the keys of a conversation are counted from 1, and that
     * begins again with every start. Take the place of the session itself, or a number that is
     * stored together with it and goes up with each one.
     *
     * This comes once for each number. If the write fails, try the same number again soon, in the
     * same place, until it has worked or the key has been replaced. Without it the node can neither
     * ask nor answer anything as soon as the numbers before are used up, and that can last for an
     * hour. But once the key has been replaced, that write must not happen any more: it could take
     * the place of a higher number, which belongs to the next key.
     *
     * A Head keeps its sessions in memory only (section 1.3). So it writes nothing here, and calls
     * nona_peer_stored at once.
     */
    NONA_PEER_STORE,
    /*
     * The request of this node is over without an answer. Nobody knows whether it was
     * carried out.
     */
    NONA_PEER_NO_ANSWER,
    /*
     * The topic number has changed while its news had to wait. Call nona_peer_tell with how
     * it is now.
     */
    NONA_PEER_BEHIND,
    /*
     * Follow number is over. There was no news for too long, or the key was replaced, or the
     * other node has been restarted. Whoever still wants to follow asks again.
     */
    NONA_PEER_SILENT
} nona_peer_due_kind;

typedef struct {
    nona_peer_due_kind kind;
    uint64_t number;
    uint64_t key; /* for which the number is to be stored; only for nona_peer_stored */
    nona_address address;
    nona_bytes datagram; /* until the next call */
} nona_peer_due;

void nona_peer_poll(nona_peer *peer, nona_moment moment, nona_peer_due *due);

#ifdef __cplusplus
}
#endif

#endif /* NONA_PEER_H */
