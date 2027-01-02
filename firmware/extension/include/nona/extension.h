/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The program of an Extension: everything around the core that makes a node of it. It belongs to a
 * realm, has a session with its Head, answers what it is asked, and reports what has changed.
 *
 * The parts of the core only decide. Their headers say in which order they are to be called, and
 * what has to be stored before what. Here that is written once, for every board and every platform:
 *
 *     static nona_extension node;
 *     while (nona_extension_start(&node, &around, &offer, &board, NULL) != NONA_EXTENSION_OK) {
 *         ... what nona_extension_status says ...
 *     }
 *     for (;;) {
 *         const uint64_t until = nona_extension_go_on(&node);
 *         ... wait until the clock says that, or a datagram arrives, or a value has changed, or an
 *             interrupt has noted something ...
 *         for (int i = 0; i < 32 && receive(&from, &datagram); i++) {
 *             nona_extension_receive(&node, &from, datagram);
 *         }
 *         if (button_was_pressed()) {
 *             nona_extension_happened(&node, BUTTON, values);
 *         }
 *     }
 *
 * So the node takes in everything that has arrived, and only then does what is due. After a pause
 * the answer to something that it would give up can be there already (chapter 2, section 2.4). But
 * it must not take in datagrams without end.
 *
 * There is no header of a platform in here. What a node needs from where it runs comes as a few
 * functions, nona_surroundings. So a test can run it with a clock of its own, and cut the power at
 * any write.
 *
 * This is for a node that is always awake and has one Head. What a node keeps through a deep sleep
 * is open (question 47), and so are leases and rules, which have no chapter yet.
 *
 * Nothing here allocates memory. Two calls must not overlap, so an interrupt only notes that
 * something has happened, and the loop calls nona_extension_happened.
 */

#ifndef NONA_EXTENSION_H
#define NONA_EXTENSION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nona/bytes.h"
#include "nona/coap.h"
#include "nona/credential.h"
#include "nona/descriptor.h"
#include "nona/handshake.h"
#include "nona/node.h"
#include "nona/peer.h"

#ifdef __cplusplus
extern "C" {
#endif

/* What a node needs from where it runs. A port has these functions. */
typedef struct {
    void *context; /* handed to each of them */
    /*
     * Milliseconds on a clock that nobody sets, that never goes back, and that goes on while the
     * node sleeps. It may begin anywhere at a start.
     */
    uint64_t (*now)(void *context);
    /*
     * Fills this with random bytes that nobody can predict. Private keys are made of them. If there
     * are none, it must not return.
     */
    void (*random)(void *context, uint8_t *bytes, size_t size);
    /* Sends a datagram, from the address at which the node receives. It can get lost, and nobody
     * says so. */
    void (*send)(void *context, const nona_address *to, nona_bytes datagram);
    /*
     * Puts a record into the storage, in the place of the one with this name. The result is true
     * only if it is there after a loss of power. IF THE RESULT IS FALSE, NOTHING OF THIS WRITE MAY
     * REACH THE STORAGE LATER. It is there by then, or it never will be. Otherwise an old number or
     * key could come back. At any moment there is a whole record, this or the one before. No name
     * has more than NONA_EXTENSION_NAME_SIZE characters, the zero included. There are secrets in
     * some of them, so nobody else should be able to read them.
     */
    bool (*store)(void *context, const char *name, nona_bytes content);
    /*
     * Reads one into the space. *content is empty if there is none. The result is false if there is
     * one and it cannot be read. That is not the same as if there had never been one. The caller
     * wipes the space, also after false.
     */
    bool (*load)(void *context, const char *name, nona_buffer space, nona_bytes *content);
    /*
     * Erases one that nobody needs any more. It does no harm if that does not work now and then.
     * But every session has a record of its own, so if it never works, the storage is full one day.
     */
    void (*erase)(void *context, const char *name);
} nona_surroundings;

#define NONA_EXTENSION_NAME_SIZE 16

typedef enum {
    NONA_EXTENSION_OK = 0,
    NONA_EXTENSION_NOT_ADMITTED, /* it belongs to no realm yet */
    /*
     * It belongs to one already, and has to be reset first. For that the board notes that it is
     * about to do that, and erases everything that was ever stored, and the note at last. If the
     * note is there at a start, it was interrupted, and does all of it once more. After that it is
     * another node.
     */
    NONA_EXTENSION_ADMITTED,
    /* The credential belongs to another node or is no Extension's, or the key cannot be one. */
    NONA_EXTENSION_NOT_MINE,
    /*
     * Something in the storage cannot be read. If that stays so, only a reset helps. That is up to
     * a person, because the owner has to admit the node as another one after it.
     */
    NONA_EXTENSION_DAMAGED,
    /*
     * The storage takes nothing. After every start a node writes once more what it has read, and
     * uses it only when that has worked. The caller tries again after 1, 2, 4 and up to 64 minutes.
     */
    NONA_EXTENSION_NOT_STORED,
    NONA_EXTENSION_BAD_OFFER, /* the table of the board is wrong, or has too much in it, for good */
    NONA_EXTENSION_FAILED,    /* the cryptography could not do its work; try again */
    /* Plus a nona_record_status: the root or a credential is refused. At a start that is damage. */
    NONA_EXTENSION_REFUSED = 0x100,
    NONA_EXTENSION_LAST = 0x1ff /* no status is higher */
} nona_extension_status;

/* What a node gets when it is admitted. */
typedef struct {
    nona_bytes root;       /* of the realm */
    nona_bytes head;       /* the credential of the Head */
    nona_bytes credential; /* its own */
    /* The first key that the two share, and what they call it. Nobody else may know it. */
    nona_bytes key_name;
    nona_bytes key;
    nona_address address; /* where the Head is */
} nona_admission;

/*
 * So many capabilities, and the longest descriptor (that of the M5StickS3 has 337 bytes). A board
 * that has more raises these IN THE SETTINGS OF THE WHOLE BUILD, because both change the size of a
 * node. If only the file of the board knows the other number, extension.c writes over its end.
 */
#ifndef NONA_EXTENSION_PLACES
#define NONA_EXTENSION_PLACES 16
#endif
#ifndef NONA_EXTENSION_DESCRIPTOR_SIZE
#define NONA_EXTENSION_DESCRIPTOR_SIZE 1024
#endif

/*
 * A node. The fields are not for the caller. It must not move after its start, because there are
 * pointers into itself in it.
 */
typedef struct {
    nona_surroundings around;

    nona_peer peer; /* without a key as long as there is no session */
    nona_node_handshake handshake;
    nona_node node;

    /* Who the two are in a handshake, and where the Head is, as somebody has stated. */
    uint8_t credentials[2][NONA_SESSION_CREDENTIAL_SIZE];
    nona_edhoc_credentials pair;
    nona_address given;
    /* Where it was last, as the storage has it, and when that was written. */
    nona_address seen, other;
    uint64_t addresses_at;

    uint64_t count; /* of the sessions that there have been. It names the place of the number. */
    uint32_t begun; /* how many there have been since the start, with a stored one */
    uint64_t given_up; /* as in nona_peer_health, when that was looked at last */
    bool has_changed;  /* something has happened that another part has to look at */
    uint64_t until;    /* what nona_extension_go_on has said last */

    /* A number that could not be stored, for this key. It is tried again at this time. */
    struct {
        bool waits;
        uint64_t key, number, at;
    } number;

    /* An answer that the library could not protect. It still stands in out. */
    struct {
        bool waits;
        uint64_t ticket, at;
        uint8_t follows;
        nona_bytes message;
    } answer;

    /* The Head has to hear from this node, and to answer (chapter 3, section 1.3). */
    struct {
        bool is_due;
        bool is_open; /* one is on its way ... */
        bool counts;  /* ... and it went out after the last reason for one */
        bool waits;   /* the last one got no answer, and nothing was accepted since: */
        uint64_t accepted;
        uint64_t at; /* not before this time, because the conversation did not take it */
    } question;

    /* Memory for the parts of the core. */
    uint8_t content[NONA_PEER_CONTENT_SIZE];
    uint8_t messages[3 * NONA_COAP_MAX_DATAGRAM_SIZE];
    nona_peer_follow follows[NONA_EXTENSION_PLACES];
    nona_peer_follower followers[NONA_EXTENSION_PLACES];
    uint8_t in[NONA_COAP_MAX_DATAGRAM_SIZE];
    uint8_t out[NONA_NODE_ANSWER_SIZE];
    uint8_t descriptor[NONA_EXTENSION_DESCRIPTOR_SIZE];
    nona_reported reported[NONA_EXTENSION_PLACES];
} nona_extension;

/*
 * For a node that wants to be admitted: its public key, as it stands in a record. Its name follows
 * from that. The first time the node makes its key pair, and stores the private key before anybody
 * sees the public one. After that it is always the same, until a reset erases it. space needs
 * NONA_COSE_KEY_MAX_SIZE bytes.
 *
 * If the node belongs to a realm already, it says NONA_EXTENSION_ADMITTED, and that has to be the
 * end of it. Otherwise its Head could take a key for the present one that the node will not take.
 *
 * nona_crypto_start has to have succeeded before this and everything below. *node only lends its
 * memory, and must not have been started.
 */
nona_extension_status nona_extension_identity(nona_extension *node,
                                              const nona_surroundings *around, nona_buffer space,
                                              nona_bytes *key);

/*
 * The node is admitted: it checks what it has got, with the root, and stores it. When this returns
 * NONA_EXTENSION_OK, it belongs to the realm. Otherwise it can be tried again. But a write that has
 * failed may have worked all the same: if nona_extension_identity says NONA_EXTENSION_ADMITTED
 * after NONA_EXTENSION_NOT_STORED, the node belongs to the realm and can be started.
 *
 * Whoever calls this is certain that it comes from the owner: over a cable, for example. How a node
 * proves there that it has the private key of its name, and until when it can be admitted again, is
 * in spec/05-joining.md. This does not follow that chapter yet.
 *
 * *node only lends its memory, and must not have been started.
 */
nona_extension_status nona_extension_admit(nona_extension *node, const nona_surroundings *around,
                                           const nona_admission *admission);

/*
 * Starts the node with what the storage holds. If there was a session, it goes on. The descriptor
 * and the board have to last as long as the node is used. head is where the Head is if that is
 * somewhere else than was said at the admission, and otherwise NULL.
 *
 * Whatever *node holds before is lost, and the library of the cryptography keeps its keys. So stop
 * it first if it is in use.
 */
nona_extension_status nona_extension_start(nona_extension *node, const nona_surroundings *around,
                                           const nona_descriptor *offer, const nona_board *board,
                                           const nona_address *head);

/* Wipes all keys from the memory. */
void nona_extension_stop(nona_extension *node);

/*
 * Does everything that is due, and returns the time until which there is nothing more, or
 * UINT64_MAX. That is a moment on the clock of now, and not how long to wait. Call this after
 * everything that has arrived, after every change of a property or an event, and when that time has
 * come.
 */
uint64_t nona_extension_go_on(nona_extension *node);

/*
 * Takes a datagram that has arrived from this address. The reply to it goes out with the next call
 * of this or of nona_extension_go_on.
 *
 * The caller drops what was sent to more than one node, to a multicast or a broadcast address
 * (chapter 2, section 2.2). And it must not cut a longer datagram down to
 * NONA_COAP_MAX_DATAGRAM_SIZE bytes. If there is one byte more than that in its space, it can hand
 * it over, and the core refuses it.
 */
void nona_extension_receive(nona_extension *node, const nona_address *from, nona_bytes datagram);

/* The event with this number has just happened (nona_node_happened). Its age counts from here. */
void nona_extension_happened(nona_extension *node, uint8_t number,
                             const nona_value values[NONA_MOST_VALUES]);

/*
 * How many sessions the node has had since its start, for whoever wants to show it. If the storage
 * held one, it counts as well.
 */
uint32_t nona_extension_sessions(const nona_extension *node);

#ifdef __cplusplus
}
#endif

#endif /* NONA_EXTENSION_H */
