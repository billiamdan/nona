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
#include <sys/file.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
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

bool nona_posix_is_local(const nona_address *address)
{
    return address->bytes[0] == IN_LOOPBACKNET;
}

/* Whether this can be the address of a single computer. The broadcast address of a network looks like
 * any other, so this does not notice that one. */
static bool is_of_one(const struct sockaddr_in *ip)
{
    const in_addr_t address = ntohl(ip->sin_addr.s_addr);
    return address != INADDR_ANY && address != INADDR_BROADCAST && !IN_MULTICAST(address);
}

bool nona_posix_read_address(const char *text, nona_address *address)
{
    char number[INET_ADDRSTRLEN];
    struct sockaddr_in ip = {0};
    const size_t size = strcspn(text, ":");
    if (size >= sizeof number) {
        return false;
    }
    memcpy(number, text, size);
    number[size] = '\0';
    if (text[size] == ':') {
        const char *digits = text + size + 1;
        char *end;
        const unsigned long port = strtoul(digits, &end, 10);
        if (*digits < '0' || *digits > '9' || *end != '\0' || port == 0 || port > UINT16_MAX) {
            return false;
        }
        ip.sin_port = htons((uint16_t)port);
    }
    if (inet_pton(AF_INET, number, &ip.sin_addr) != 1 || !is_of_one(&ip)) {
        return false;
    }
    *address = from_socket_address(&ip);
    return true;
}

void nona_posix_write_address(const nona_address *address, char text[NONA_POSIX_ADDRESS_SIZE])
{
    const uint8_t *ip = address->bytes;
    snprintf(text, NONA_POSIX_ADDRESS_SIZE, "%u.%u.%u.%u:%u", ip[0], ip[1], ip[2], ip[3],
             nona_posix_port_of(address));
}

static bool listen_at(int socket, struct sockaddr_in *ip)
{
    socklen_t size = sizeof *ip;
    return bind(socket, (const struct sockaddr *)ip, sizeof *ip) == 0 &&
           getsockname(socket, (struct sockaddr *)ip, &size) == 0;
}

/* At the broadcast address of a network a program can listen. But it can send nothing from there,
 * not even to there. */
static bool can_send_from(struct sockaddr_in ip)
{
    const int probe = socket(AF_INET, SOCK_DGRAM, 0);
    ip.sin_port = 0;
    const bool is_sent = probe >= 0 && listen_at(probe, &ip) &&
                         sendto(probe, "", 0, 0, (const struct sockaddr *)&ip, sizeof ip) == 0;
    const int why = errno;
    if (probe >= 0) {
        close(probe);
    }
    errno = why;
    return is_sent;
}

int nona_posix_open(nona_address *address)
{
    struct sockaddr_in ip = to_socket_address(address);
    if (!is_of_one(&ip)) {
        errno = EADDRNOTAVAIL;
        return -1;
    }
    const int new_socket = socket(AF_INET, SOCK_DGRAM, 0);
    if (new_socket < 0 || !listen_at(new_socket, &ip) || !can_send_from(ip)) {
        const int why = errno;
        if (new_socket >= 0) {
            close(new_socket);
        }
        errno = why;
        return -1;
    }
    *address = from_socket_address(&ip);
    return new_socket;
}

bool nona_posix_send(int socket, const nona_address *to, nona_bytes datagram)
{
    if (to->size != ADDRESS_SIZE) {
        errno = EINVAL;
        return false;
    }
    const struct sockaddr_in ip = to_socket_address(to);
    if (!is_of_one(&ip)) {
        errno = EACCES; /* as the system says for a broadcast address */
        return false;
    }
    return sendto(socket, datagram.data, datagram.size, MSG_DONTWAIT,
                  (const struct sockaddr *)&ip, sizeof ip) == (ssize_t)datagram.size;
}

bool nona_posix_receive(int socket, nona_buffer buffer, nona_address *from, nona_bytes *datagram)
{
    struct sockaddr_in ip;
    socklen_t size = sizeof ip;
    ssize_t received;
    bool counts;
    int most = 32; /* or somebody could hold the node up with datagrams that do not count */
    do {
        received = recvfrom(socket, buffer.data, buffer.size, MSG_DONTWAIT,
                            (struct sockaddr *)&ip, &size);
        /* The system also reports here that an earlier datagram has found nobody. */
        counts = received < 0 ? errno != ECONNREFUSED && errno != EINTR
                              : is_of_one(&ip) && ip.sin_port != 0;
    } while (!counts && --most > 0);
    if (!counts || received < 0 || size != sizeof ip) {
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

#ifdef CLOCK_BOOTTIME
static const clockid_t CLOCK = CLOCK_BOOTTIME; /* on Linux the other one stands still in between */
#else
static const clockid_t CLOCK = CLOCK_MONOTONIC_RAW; /* the other one follows the time of day */
#endif

nona_moment nona_posix_moment(void)
{
    struct timespec time = {0};
    nona_moment moment = {0};
    if (clock_gettime(CLOCK, &time) != 0) {
        abort(); /* nobody can say then whether a command is too old */
    }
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

bool nona_posix_load_bytes(const char *path, nona_buffer space, nona_bytes *content)
{
    *content = (nona_bytes){NULL, 0};
    FILE *file = fopen(path, "r");
    if (file == NULL) {
        return errno == ENOENT;
    }
    setvbuf(file, NULL, _IONBF, 0); /* or a copy of it stays somewhere, and it can be a key */
    const size_t size = fread(space.data, 1, space.size, file);
    /* There has to be something, and nothing behind it. */
    const bool is_whole = size > 0 && fgetc(file) == EOF && !ferror(file);
    fclose(file);
    if (is_whole) {
        *content = (nona_bytes){space.data, size};
    }
    return is_whole;
}

bool nona_posix_load(const char *path, char *text, size_t room)
{
    nona_bytes content;
    const nona_buffer space = {(uint8_t *)text, room - 1};
    const bool is_read = nona_posix_load_bytes(path, space, &content);
    text[content.size] = '\0';
    /* With a zero inside, the caller would take the beginning for all of it. */
    return is_read && strlen(text) == content.size;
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
bool nona_posix_store_bytes(const char *path, nona_bytes content)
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
    setvbuf(file, NULL, _IONBF, 0);
    const bool is_written = fwrite(content.data, 1, content.size, file) == content.size &&
                            fflush(file) == 0 && reaches_the_disk(fileno(file));
    if (fclose(file) != 0 || !is_written || rename(new_path, path) != 0) {
        return false;
    }
    /* The new name has to be on the disk, too. */
    const int directory = open(dirname(folder), O_RDONLY);
    const bool is_there = directory >= 0 && reaches_the_disk(directory);
    if (directory >= 0) {
        close(directory);
    }
    if (!is_there) {
        /* It has the name, and nobody knows whether it still has that after a loss of power. A
         * write that has failed must not arrive later, so this one has neither worked nor failed. */
        fprintf(stderr, "%s may not be on the disk. So this ends. Please start it again\n", path);
        exit(1);
    }
    return true;
}

bool nona_posix_store(const char *path, const char *text)
{
    return nona_posix_store_bytes(path, (nona_bytes){(const uint8_t *)text, strlen(text)});
}

bool nona_posix_take_folder(const char *path)
{
    struct stat about;
    if ((mkdir(path, S_IRWXU) != 0 && errno != EEXIST) || chdir(path) != 0 ||
        stat(".", &about) != 0 || (about.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
        return false;
    }
    /* It stays open. The system closes it when the program ends, however that happens. */
    const int file = open("lock", O_WRONLY | O_CREAT | O_CLOEXEC, S_IRUSR | S_IWUSR);
    return file >= 0 && flock(file, LOCK_EX | LOCK_NB) == 0;
}
