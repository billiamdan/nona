/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * What a node does when it is asked something: it reads the request, checks it by the descriptor,
 * lets the board do it, and writes the answer. The rules are in spec/03-node-interface.md.
 *
 * It also says when something that is followed has to be reported.
 *
 * Nothing here does any input or output, has a clock or allocates memory. Two calls for the same node
 * must not overlap. So an interrupt only notes that a button was pressed, and the main loop calls
 * nona_node_happened.
 *
 * The requests come from nona/peer.h, and the answers go back there:
 *
 *     case NONA_PEER_REQUEST:
 *         if (nona_handshake_is_wish(received.message)) {
 *             ... the Head wants a new session: nona/handshake.h says what to do and what to answer ...
 *             break;
 *         }
 *         nona_node_serve(&node, now(), received.message, true, out, &answer);
 *         status = nona_peer_answer(&peer, received.number, answer.follows, answer.message);
 *         if (status == NONA_PEER_NO_ROOM) {
 *             nona_node_unfollow(&node, answer.follows);
 *             nona_node_serve(&node, now(), received.message, false, out, &answer);
 *             status = nona_peer_answer(&peer, received.number, 0, answer.message);
 *         }
 *
 * If the library fails there, the same answer can be given once more a little later. The request must
 * not be served again for that, because then a command would be carried out twice. Until then the
 * node reports nothing. The answer still stands in out. And even if it has memory of its own, it can
 * be the one with which a follow begins, and a report that goes before it would get lost. If
 * NONA_PEER_BEHIND comes in that time, nona_node_report_at(&node, number, now()) keeps it for later.
 *
 * After every request, after everything that has happened or changed, and when the time has come that
 * it has said, the node asks what there is to report. But first it goes through nona_peer_poll until
 * there is nothing more to do. Otherwise a report that had to wait could wait for ever. And it looks
 * at the clock only once for all of it, or what changes quickly could keep it busy without end:
 *
 *     const uint64_t time = now();
 *     nona_node_due due;
 *     do {
 *         nona_node_poll(&node, time, out, &due);
 *         if (due.kind == NONA_NODE_REPORT) {
 *             ... the lines below ...
 *         }
 *     } while (due.kind == NONA_NODE_REPORT);
 *
 * A report goes to whoever follows this capability:
 *
 *     status = nona_peer_tell(&peer, due.number, due.message);
 *     if (status == NONA_PEER_NOBODY) {
 *         nona_node_unfollow(&node, due.number);
 *         ... ask the Head something until it answers, and then it begins anew (section 1.3) ...
 *     } else if (status != NONA_PEER_OK && status != NONA_PEER_LATER) {
 *         nona_node_report_at(&node, due.number, time + 1000);
 *     }
 *
 * A node that has to ask something asks until it gets an answer: here, after every start, and
 * whenever nona/handshake.h says NONA_NODE_HANDSHAKE_ASK. Only an answer to a question counts that
 * went out after that. If a question gets none, the node asks again as soon as it has accepted
 * anything from the Head.
 *
 * NONA_PEER_LATER means that the report has to wait, because another one is on its way. When its turn
 * comes, nona_peer_poll says NONA_PEER_BEHIND with its number. Then the node makes a new one, which
 * says how things are by then, and hands that over before it asks what else there is to report:
 *
 *     nona_node_report(&node, now(), number, out, &due);
 *     if (due.kind == NONA_NODE_REPORT) {
 *         ... the lines above ...
 *     }
 *
 * So the topic of a follow is always the number of the capability.
 */

#ifndef NONA_NODE_H
#define NONA_NODE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nona/bytes.h"
#include "nona/coap.h"
#include "nona/descriptor.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * One value. What it means says the descriptor.
 *
 * A text and bytes stay where they are. What the core hands to a board points into the request and is
 * gone when the function returns, so a board that needs it for longer makes a copy. What a board
 * hands to the core has to last until the answer is written, which is when nona_node_serve returns.
 */
typedef struct {
    bool is_there;    /* false: the node does not know it at the moment */
    int64_t number;   /* an integer, the number of a choice, or 0 or 1 for a truth value */
    nona_bytes bytes; /* a text in UTF-8, or bytes. No zero ends a text, and there can be one in it */
} nona_value;

typedef enum {
    NONA_BOARD_DONE = 0,    /* it is done, or has begun */
    NONA_BOARD_UNAVAILABLE, /* it cannot be done now, and has not begun */
    NONA_BOARD_FAILED       /* it has begun, and did not work */
} nona_board_outcome;

/*
 * What a board can do. Each function gets the number of a capability, and as many values as its
 * descriptor says. What it gets has passed every check. It has to return at once: the Head waits,
 * and asks nothing else until then. What takes longer has only begun when it returns.
 */
typedef struct {
    void *context; /* handed to each of the functions */
    /*
     * Gives the values of a property as they are now. All of them are empty at first, and what the
     * board does not know stays so. This is called often, so a slow sensor is measured elsewhere.
     * What the descriptor does not allow is not sent, and neither is a text that is no UTF-8: the
     * Head hears that there is no value. May be NULL if no property can be read.
     */
    void (*read)(void *context, uint8_t number, nona_value values[NONA_MOST_VALUES]);
    /* Gives a property these values. May be NULL if no property can be written. */
    nona_board_outcome (*write)(void *context, uint8_t number,
                                const nona_value values[NONA_MOST_VALUES]);
    /* Does an action. The results are empty at first. May be NULL if there is no action. */
    nona_board_outcome (*invoke)(void *context, uint8_t number,
                                 const nona_value arguments[NONA_MOST_VALUES],
                                 nona_value results[NONA_MOST_VALUES]);
} nona_board;

/* What a node remembers about a capability that can be followed. The fields are not for the caller. */
typedef struct {
    /* What the last report said, or what the last event had to say. */
    int64_t numbers[NONA_MOST_VALUES];
    uint64_t count;       /* how often the event has happened ... */
    uint64_t happened_at; /* ... when that was the last time ... */
    uint64_t count_told;  /* ... and what the last report said about the count */
    uint64_t told_at;     /* when the last report was made ... */
    uint64_t latest;      /* ... and when there is another one in any case */
    uint8_t there;        /* bit n is set if number n is there */
    bool is_followed;
} nona_reported;

/*
 * A node, for one Head. If two of them follow something, each needs a node of its own, with the same
 * descriptor and board: what was reported to one is news to the other. The fields are not for the
 * caller.
 */
typedef struct {
    const nona_descriptor *descriptor;
    const nona_board *board;
    nona_reported *reported; /* one for each capability */
    nona_bytes encoded;
    uint8_t hash[8]; /* the beginning of it */
    char short_hash[4];
    uint64_t random;
} nona_node;

/*
 * Starts it. The descriptor, the board, the space and reported have to last as long as the node is
 * used. The space takes the descriptor as it is sent, so it needs up to NONA_DESCRIPTOR_MAX_SIZE
 * bytes. There have to be as many of reported as there are capabilities.
 *
 * random is a number of 64 bits from the random number generator, another one after every start. A
 * command that has proved to be new before the last start is not new any more, and this number shows
 * that (section 4.2). It is no secret.
 *
 * nona_crypto_start has to have succeeded before, because this computes the hash of the descriptor.
 * If the result is not NONA_DESCRIPTOR_OK, the node must not be used. It is NONA_DESCRIPTOR_BAD_TABLE
 * also if the board has no function for something that the table lists.
 */
nona_descriptor_status nona_node_start(nona_node *node, const nona_descriptor *descriptor,
                                       const nona_board *board, nona_buffer space,
                                       nona_reported *reported, uint64_t random);

typedef struct {
    nona_bytes message; /* the answer, for nona_peer_answer */
    /* The capability that is followed from now on, or 0. This is the topic for nona_peer_answer. */
    uint8_t follows;
} nona_node_answer;

/*
 * Answers a request. There is always an answer. It is written into out, which needs
 * NONA_NODE_ANSWER_SIZE bytes. With less nothing is done, and the message is empty. The request must
 * not lie in the same memory.
 *
 * now is the time in milliseconds since any fixed time, as in nona/peer.h: it never goes back, and it
 * goes on while the node sleeps. Otherwise a command that somebody has held back for hours could
 * pass for a new one. may_follow is false if there is no room for one more follow. Then a request
 * that asks for one is answered as if it had only asked how things are, unless the Head follows this
 * already.
 */
#define NONA_NODE_ANSWER_SIZE 1088
void nona_node_serve(nona_node *node, uint64_t now, nona_coap_message request, bool may_follow,
                     nona_buffer out, nona_node_answer *answer);

/*
 * The event with this number has happened. Text and bytes are not possible here, and what the
 * descriptor does not allow counts as not known. If there is no such event, this does nothing.
 */
void nona_node_happened(nona_node *node, uint64_t now, uint8_t number,
                        const nona_value values[NONA_MOST_VALUES]);

typedef enum {
    NONA_NODE_IDLE,  /* nothing is followed */
    NONA_NODE_WAIT,  /* nothing before the time until, unless something changes */
    NONA_NODE_REPORT /* this message goes to whoever follows this capability */
} nona_node_due_kind;

typedef struct {
    nona_node_due_kind kind;
    uint64_t until;
    uint8_t number;     /* the topic for nona_peer_tell */
    nona_bytes message; /* in out */
} nona_node_due;

/*
 * Says what has to be reported now. It asks the board for the values of everything that is followed.
 * So call it again after every change, and until there is nothing more to report. What it gives out
 * it takes for reported. out needs NONA_NODE_ANSWER_SIZE bytes, as above.
 */
void nona_node_poll(nona_node *node, uint64_t now, nona_buffer out, nona_node_due *due);

/*
 * Reports how this capability is now, whether anything has changed or not: its turn has come, as
 * NONA_PEER_BEHIND says. If nobody follows it, the kind is NONA_NODE_IDLE and there is no message.
 */
void nona_node_report(nona_node *node, uint64_t now, uint8_t number, nona_buffer out,
                      nona_node_due *due);

/*
 * The next report of this is due at that time in any case, or sooner if it was. This is for one that
 * has not gone out because the library has failed.
 */
void nona_node_report_at(nona_node *node, uint8_t number, uint64_t at);

/* Nobody follows this capability any more: NONA_PEER_NOBODY. */
void nona_node_unfollow(nona_node *node, uint8_t number);

#ifdef __cplusplus
}
#endif

#endif /* NONA_NODE_H */
