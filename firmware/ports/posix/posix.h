/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * What a node needs from a computer with POSIX: a UDP socket, a clock, random numbers,
 * and a place for small records that survive a loss of power. And the lines of the standard
 * input, for a node that is told there what to do. So far this is as much as the simulated
 * node and the tests with other nodes need, over IPv4 on this computer.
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

/* An address of the conversation, here an IPv4 address and a port, and its port again. */
nona_address nona_posix_local_address(uint16_t port);
uint16_t nona_posix_port_of(const nona_address *address);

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

/*
 * The time since the computer was started, and a random number. The clock goes on while the
 * computer sleeps, and nobody can set it.
 */
nona_moment nona_posix_moment(void);

/* Random bytes that nobody can predict. */
void nona_posix_random(uint8_t *bytes, size_t size);

/*
 * The text in a file, with a zero at its end. It is empty if there is no such file, and only then.
 * Returns false if there is one and it cannot be read, or if there is no room for all of it. A
 * file that is empty or contains a zero counts as one that cannot be read. Something has happened
 * to it, and that is not the same as if there had never been one.
 */
bool nona_posix_load(const char *path, char *text, size_t room);

/*
 * Puts a text that is not empty into a file, in the place of the one before. Returns true when it is
 * on the disk, and would be there after a loss of power, and false if nothing has changed. If
 * nobody can say which of the two is so, the program ends here. At any moment there is a whole one,
 * this or the one before.
 */
bool nona_posix_store(const char *path, const char *text);

/*
 * The same for bytes, which can be anything. *content is empty if there is no such file, and an
 * empty one counts as one that cannot be read.
 */
bool nona_posix_load_bytes(const char *path, nona_buffer space, nona_bytes *content);
bool nona_posix_store_bytes(const char *path, nona_bytes content);

/*
 * Keeps this folder for one program alone, until that ends. It makes the folder if it is not there,
 * and works in it from then on: the name of a file is enough. If somebody erases the folder
 * meanwhile and makes another one in its place, this program never gets into that. Returns false if
 * the mode of the folder lets other users in, or if another program has it. Two programs with the
 * same session would use the same numbers.
 */
bool nona_posix_take_folder(const char *path);

#endif /* NONA_PORT_POSIX_H */
