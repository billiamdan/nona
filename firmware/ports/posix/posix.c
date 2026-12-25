/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#define _DARWIN_C_SOURCE /* for getentropy on macOS */
#define _DEFAULT_SOURCE  /* and on Linux */

#include "posix.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Four bytes of the IP address and two of the port, as they are on the wire. */
enum { ADDRESS_SIZE = 6 };

static nona_address from_socket_address(const struct sockaddr_in *ip)
{
    nona_address address = {.size = ADDRESS_SIZE};
    memcpy(address.bytes, &ip->sin_addr, 4);
    memcpy(address.bytes + 4, &ip->sin_port, 2);
    return address;
}

static struct sockaddr_in to_socket_address(const nona_address *address)
{
    struct sockaddr_in ip = {.sin_family = AF_INET};
    memcpy(&ip.sin_addr, address->bytes, 4);
    memcpy(&ip.sin_port, address->bytes + 4, 2);
    return ip;
}

nona_address nona_posix_local_address(uint16_t port)
{
    const struct sockaddr_in ip = {.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
                                   .sin_port = htons(port)};
    return from_socket_address(&ip);
}

uint16_t nona_posix_port_of(const nona_address *address)
{
    return ntohs(to_socket_address(address).sin_port);
}

int nona_posix_open(uint16_t *port)
{
    const int new_socket = socket(AF_INET, SOCK_DGRAM, 0);
    const nona_address address = nona_posix_local_address(*port);
    struct sockaddr_in ip = to_socket_address(&address);
    socklen_t size = sizeof ip;
    if (new_socket < 0 || bind(new_socket, (const struct sockaddr *)&ip, sizeof ip) != 0 ||
        getsockname(new_socket, (struct sockaddr *)&ip, &size) != 0) {
        if (new_socket >= 0) {
            close(new_socket);
        }
        return -1;
    }
    *port = ntohs(ip.sin_port);
    return new_socket;
}

bool nona_posix_send(int socket, const nona_address *to, nona_bytes datagram)
{
    if (to->size != ADDRESS_SIZE) {
        return false;
    }
    const struct sockaddr_in ip = to_socket_address(to);
    return sendto(socket, datagram.data, datagram.size, 0, (const struct sockaddr *)&ip,
                  sizeof ip) == (ssize_t)datagram.size;
}

bool nona_posix_receive(int socket, nona_buffer buffer, nona_address *from, nona_bytes *datagram)
{
    struct sockaddr_in ip;
    socklen_t size = sizeof ip;
    ssize_t received;
    do {
        received = recvfrom(socket, buffer.data, buffer.size, MSG_DONTWAIT,
                            (struct sockaddr *)&ip, &size);
        /* The system also reports here that an earlier datagram has found nobody. */
    } while (received < 0 && (errno == ECONNREFUSED || errno == EINTR));
    if (received < 0 || size != sizeof ip) {
        return false;
    }
    *from = from_socket_address(&ip);
    *datagram = (nona_bytes){buffer.data, (size_t)received};
    return true;
}

void nona_posix_wait(int socket, bool wants_input, uint64_t until)
{
    const uint64_t now = nona_posix_moment().now;
    const uint64_t left = until > now ? until - now : 0;
    struct pollfd files[] = {{.fd = socket, .events = POLLIN},
                             {.fd = STDIN_FILENO, .events = POLLIN}};
    poll(files, wants_input ? 2 : 1, left < 60000 ? (int)left : 60000);
}

bool nona_posix_next_line(nona_posix_input *input)
{
    struct pollfd file = {.fd = STDIN_FILENO, .events = POLLIN};
    /* One byte at a time, so that it never takes any of the line after this one. */
    while (!input->has_ended && poll(&file, 1, 0) > 0) {
        char *next = input->line + input->size;
        if (read(STDIN_FILENO, next, 1) != 1) {
            input->has_ended = true;
        } else if (*next == '\n') {
            *next = '\0';
            input->size = 0;
            return true;
        } else if (input->size < input->room - 1) {
            input->size++;
        }
    }
    return false;
}

nona_moment nona_posix_moment(void)
{
    struct timespec time = {0};
    nona_moment moment = {0};
    clock_gettime(CLOCK_MONOTONIC, &time);
    /* Rounded up, so that a wait that has just ended is over. */
    moment.now = (uint64_t)time.tv_sec * 1000 + ((uint64_t)time.tv_nsec + 999999) / 1000000;
    nona_posix_random((uint8_t *)&moment.random, sizeof moment.random);
    return moment;
}

void nona_posix_random(uint8_t *bytes, size_t size)
{
    if (getentropy(bytes, size) != 0) {
        abort(); /* the system always has up to 256 of them */
    }
}

bool nona_posix_load(const char *path, char *text, size_t room)
{
    text[0] = '\0';
    FILE *file = fopen(path, "r");
    if (file == NULL) {
        return errno == ENOENT;
    }
    const size_t size = fread(text, 1, room, file);
    const bool is_whole = size < room && !ferror(file);
    fclose(file);
    text[is_whole ? size : 0] = '\0';
    /* With a zero inside, the caller would take the beginning for all of it. */
    return size > 0 && strlen(text) == size;
}

/* Waits until a file or a folder is on the disk, and not only on its way there. */
static bool reaches_the_disk(int file)
{
#ifdef F_FULLFSYNC
    /* On macOS the other call leaves it in the memory of the disk. */
    if (fcntl(file, F_FULLFSYNC) == 0) {
        return true;
    }
#endif
    return fsync(file) == 0;
}

/* Writes a new file and lets it take the place of the old one. One of the two is always whole. */
bool nona_posix_store(const char *path, const char *text)
{
    char new_path[PATH_MAX], folder[PATH_MAX];
    if ((size_t)snprintf(new_path, sizeof new_path, "%s.new", path) >= sizeof new_path) {
        return false;
    }
    strcpy(folder, new_path);
    FILE *file = fopen(new_path, "w");
    if (file == NULL) {
        return false;
    }
    const bool is_written =
        fputs(text, file) >= 0 && fflush(file) == 0 && reaches_the_disk(fileno(file));
    if (fclose(file) != 0 || !is_written || rename(new_path, path) != 0) {
        return false;
    }
    /* The new name has to be on the disk, too. */
    const int directory = open(dirname(folder), O_RDONLY);
    const bool is_there = directory >= 0 && reaches_the_disk(directory);
    if (directory >= 0) {
        close(directory);
    }
    return is_there;
}
