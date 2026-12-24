/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * What a node needs from a computer with POSIX: a UDP socket, a clock, random numbers,
 * and a place for a number that survives a loss of power. And the lines of the standard
 * input, for a node that is told there what to do. So far this is as much as the tests
 * with other implementations need, over IPv4.
 */

#ifndef NONA_PORT_POSIX_H
#define NONA_PORT_POSIX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nona/peer.h"

/*
 * Opens a UDP socket at this port of 127.0.0.1, so that nobody else can reach it. With 0 the
 * system chooses the port. Returns the socket, or -1, and *port becomes the port.
 */
int nona_posix_open(uint16_t *port);

/* An address of the conversation, here an IPv4 address and a port. */
nona_address nona_posix_local_address(uint16_t port);

bool nona_posix_send(int socket, const nona_address *to, nona_bytes datagram);

/*
 * Takes a datagram that is there already. Returns false if there is none. One that is
 * longer than the buffer has the size of the whole buffer, so that should be one byte
 * more than the longest datagram.
 */
bool nona_posix_receive(int socket, nona_buffer buffer, nona_address *from, nona_bytes *datagram);

/*
 * Waits until a datagram is there, but not longer than until this time of nona_posix_moment.
 * If the node wants input, anything new on the standard input ends the wait as well, and so
 * does its end.
 */
void nona_posix_wait(int socket, bool wants_input, uint64_t until);

/* The standard input. The caller gives a place for a line, and the rest begins with zero. */
typedef struct nona_posix_input {
    char *line;
    size_t room;
    size_t size;    /* of what is there of the next line */
    bool has_ended; /* no other line will come */
} nona_posix_input;

/*
 * Takes the next line if all of it is there already. It stays in input->line until the next
 * call, with a zero in place of its end. Returns false if there is none yet, or if the input
 * has ended. A line for which there is no room is cut, and what comes after it waits.
 */
bool nona_posix_next_line(nona_posix_input *input);

/* The time since the computer was started, and a random number. */
nona_moment nona_posix_moment(void);

/*
 * The number in a file. If there is no such file, it is 0. Returns false if there is one
 * and it cannot be read. Then nobody knows which numbers have been used.
 */
bool nona_posix_load(const char *path, uint64_t *number);

/* Returns true only when the number is on the disk, and would be after a loss of power. */
bool nona_posix_store(const char *path, uint64_t number);

#endif /* NONA_PORT_POSIX_H */
