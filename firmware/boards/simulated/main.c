/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The simulated node: an Extension that is a program on a computer.
 *
 *     simulated-node FOLDER --admit
 *
 * It wants to join a realm, and nona starts it like this. The two talk over its input and output.
 * THIS IS NOT THE CEREMONY by which real nodes will join (ADR-0021), but a stand-in for the first
 * demo. crates/nona-cli/src/pipe.rs says what goes through that pipe, and what is missing.
 *
 *     simulated-node FOLDER [--head PORT] [--firmware 1|2|3]
 *
 * It runs until somebody stops it. --head is for a Head that listens at another port than when the
 * node was admitted, or for a program in between. board.h says what the three firmwares are. If you
 * type "press" or "long" and Enter, somebody has pressed the button of the third one.
 *
 * The folder holds what has to survive a loss of power, the private key of the node among it. Only
 * this user can open it.
 */

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "board.h"
#include "nona/crypto.h"
#include "nona/extension.h"
#include "posix.h"

static const char USAGE[] =
    "Usage: simulated-node FOLDER [--head PORT] [--firmware 1|2|3]\n"
    "       simulated-node FOLDER --admit\n"
    "\n"
    "A node with a temperature and a relay. It runs until you stop it, and FOLDER holds its keys.\n"
    "\n"
    "  --head PORT       the Head listens at this port now, and not where it was at the admission\n"
    "  --firmware 1|2|3  the second one offers the same as the first, the third one something else\n"
    "  --admit           lets the node join a realm. nona starts it like this:\n"
    "                    nona admit NAME simulated-node FOLDER --admit";

/* Nobody knows what the command line wants. */
static _Noreturn void show_usage(void)
{
    fprintf(stderr, "%s\n", USAGE);
    exit(2);
}

static _Noreturn void give_up(const char *why)
{
    fprintf(stderr, "simulated-node: %s\n", why);
    exit(1);
}

/* What the node needs from this computer. The program works in its folder, so the name of a record
 * is its path. */

typedef struct {
    int udp;
} computer;

static uint64_t read_clock(void *context)
{
    (void)context;
    return nona_posix_moment().now;
}

static void fill_with_random(void *context, uint8_t *bytes, size_t size)
{
    (void)context;
    nona_posix_random(bytes, size);
}

static void send_datagram(void *context, const nona_address *to, nona_bytes datagram)
{
    const computer *here = context;
    nona_posix_send(here->udp, to, datagram); /* if nobody is there, it goes out again */
}

static bool store_record(void *context, const char *name, nona_bytes content)
{
    (void)context;
    return nona_posix_store_bytes(name, content);
}

static bool load_record(void *context, const char *name, nona_buffer space, nona_bytes *content)
{
    (void)context;
    return nona_posix_load_bytes(name, space, content);
}

static void erase_record(void *context, const char *name)
{
    (void)context;
    remove(name);
}

/* The words for what can go wrong at the start. */
static const char *words_for(nona_extension_status status)
{
    switch (status) {
    case NONA_EXTENSION_NOT_ADMITTED:
        return "this node belongs to no realm yet. This admits it: nona admit NAME simulated-node "
               "FOLDER --admit";
    case NONA_EXTENSION_ADMITTED:
        return "this node belongs to a realm already, and can be started. To reset it, erase its "
               "folder";
    case NONA_EXTENSION_NOT_MINE: return "that was meant for another node";
    case NONA_EXTENSION_DAMAGED:
        return "a record in the folder cannot be read. If you have no copy, erase the folder, throw "
               "the node out with nona withdraw, and admit it as a new one";
    case NONA_EXTENSION_NOT_STORED: return "the folder takes nothing. Look whether the disk is full";
    case NONA_EXTENSION_BAD_OFFER: return "the table of the board is wrong";
    case NONA_EXTENSION_FAILED: return "the cryptography does not work";
    default: return "a root or a credential is refused";
    }
}

/* Joining a realm */

static nona_extension node;

static void say_bytes(const char *word, nona_bytes bytes)
{
    printf("%s ", word);
    for (size_t i = 0; i < bytes.size; i++) {
        printf("%02x", bytes.data[i]);
    }
    puts("");
}

/* The value of a digit in hexadecimal, or 16 if it is none. */
static unsigned digit(char c)
{
    return c >= '0' && c <= '9'   ? (unsigned)(c - '0')
           : c >= 'a' && c <= 'f' ? (unsigned)(c - 'a') + 10
                                  : 16;
}

/*
 * Takes the bytes behind the word with which the line has to begin, up to a space or the end, and
 * goes on behind them. Returns false if there is anything else.
 */
static bool take_bytes(const char **line, nona_buffer space, nona_bytes *bytes)
{
    size_t size = 0;
    const char *next = *line;
    while (*next != '\0' && *next != ' ') {
        const unsigned high = digit(next[0]), low = high < 16 ? digit(next[1]) : 16;
        if (low == 16 || size == space.size) {
            return false;
        }
        space.data[size++] = (uint8_t)(high * 16 + low);
        next += 2;
    }
    *line = next + (*next == ' ');
    *bytes = (nona_bytes){space.data, size};
    return size > 0;
}

/* The next line, which has to begin with this word. Returns what stands behind that, or NULL. */
static const char *next_line(char *line, size_t room, const char *word)
{
    const size_t size = strlen(word);
    if (fgets(line, (int)room, stdin) == NULL) {
        return NULL;
    }
    line[strcspn(line, "\n")] = '\0';
    return strncmp(line, word, size) == 0 && line[size] == ' ' ? line + size + 1 : NULL;
}

static int join(const nona_surroundings *around)
{
    static uint8_t root[NONA_ROOT_MAX_SIZE], head[NONA_CREDENTIAL_MAX_SIZE];
    static uint8_t credential[NONA_CREDENTIAL_MAX_SIZE], offer[NONA_DESCRIPTOR_MAX_SIZE];
    static uint8_t name[NONA_SHARED_KEY_MAX_NAME_SIZE], shared[NONA_SHARED_KEY_MAX_SIZE];
    static char line[2 * NONA_CREDENTIAL_MAX_SIZE + 32];
    uint8_t space[NONA_COSE_KEY_MAX_SIZE];
    nona_bytes key, encoded;
    nona_admission admission;

    nona_extension_status status =
        nona_extension_identity(&node, around, (nona_buffer){space, sizeof space}, &key);
    if (status != NONA_EXTENSION_OK) {
        give_up(words_for(status));
    }
    if (nona_descriptor_write(simulated_offer(1), (nona_buffer){offer, sizeof offer}, &encoded) !=
        NONA_DESCRIPTOR_OK) {
        give_up(words_for(NONA_EXTENSION_BAD_OFFER));
    }
    setvbuf(stdin, NULL, _IONBF, 0); /* or a copy of the shared key would stay in the buffer */
    puts("stand-in 1");
    say_bytes("key", key);
    say_bytes("descriptor", encoded);

    /* The owner looks at that. If the answer is no, the pipe ends here. */
    const struct {
        const char *word;
        nona_buffer space;
        nona_bytes *bytes;
    } wanted[] = {{"root", {root, sizeof root}, &admission.root},
                  {"head", {head, sizeof head}, &admission.head},
                  {"credential", {credential, sizeof credential}, &admission.credential}};
    const char *rest;
    for (size_t i = 0; i < 3; i++) {
        rest = next_line(line, sizeof line, wanted[i].word);
        if (rest == NULL || !take_bytes(&rest, wanted[i].space, wanted[i].bytes)) {
            give_up("it was not admitted");
        }
    }
    rest = next_line(line, sizeof line, "shared");
    if (rest == NULL || !take_bytes(&rest, (nona_buffer){name, sizeof name}, &admission.key_name) ||
        !take_bytes(&rest, (nona_buffer){shared, sizeof shared}, &admission.key)) {
        give_up("it was not admitted");
    }
    rest = next_line(line, sizeof line, "port");
    const unsigned long port = rest == NULL ? 0 : strtoul(rest, NULL, 10);
    if (port == 0 || port > UINT16_MAX) {
        give_up("it was not admitted");
    }
    admission.address = nona_posix_local_address((uint16_t)port);
    status = nona_extension_admit(&node, around, &admission);
    nona_crypto_wipe(shared, sizeof shared);
    nona_crypto_wipe(line, sizeof line);
    if (status != NONA_EXTENSION_OK) {
        printf("refused: %s\n", words_for(status));
        return 1;
    }
    puts("admitted");
    return 0;
}

/* Being a node */

/* Shows what has changed since the last time. *sessions is how many of them were shown. */
static void show(const simulated_state *state, uint32_t *sessions)
{
    static bool was_on;
    if (nona_extension_sessions(&node) != *sessions) {
        *sessions = nona_extension_sessions(&node);
        puts("a new session with the Head");
    }
    if (state->is_on != was_on) {
        was_on = state->is_on;
        printf("the relay is %s\n", was_on ? "ON" : "OFF");
    }
}

static void obey(const nona_descriptor *offer, const char *line)
{
    nona_value values[NONA_MOST_VALUES] = {{.is_there = true, .number = 1}};
    bool has_button = false;
    for (size_t i = 0; i < offer->count; i++) {
        has_button = has_button || offer->capabilities[i].number == SIMULATED_BUTTON;
    }
    if (strcmp(line, "long") == 0) {
        values[0].number = 2;
    } else if (strcmp(line, "press") != 0) {
        puts("type \"press\" or \"long\" for the button of firmware 3");
        return;
    }
    if (!has_button) {
        puts("this firmware has no button");
        return;
    }
    nona_extension_happened(&node, SIMULATED_BUTTON, values);
}

static int run(const nona_surroundings *around, computer *here, const nona_descriptor *offer,
               uint16_t head)
{
    static simulated_state state;
    uint16_t port = 0;
    here->udp = nona_posix_open(&port);
    if (here->udp < 0) {
        give_up("there is no UDP port");
    }
    state.now = read_clock(NULL);
    nona_board board = simulated_functions;
    board.context = &state;
    const nona_address stated = nona_posix_local_address(head);
    const nona_extension_status status =
        nona_extension_start(&node, around, offer, &board, head > 0 ? &stated : NULL);
    if (status != NONA_EXTENSION_OK) {
        give_up(words_for(status));
    }
    /* The Head may have lost the one that the folder holds. The node finds that out by itself. */
    uint32_t sessions = nona_extension_sessions(&node);
    printf("ready at the port %u, %s\n", port,
           sessions > 0 ? "with the session from before" : "without a session");

    char line[64];
    nona_posix_input input = {.line = line, .room = sizeof line};
    for (;;) {
        state.now = read_clock(NULL);
        const uint64_t due = nona_extension_go_on(&node), changes = simulated_next_change(&state);
        show(&state, &sessions);
        nona_posix_wait(here->udp, !input.has_ended, due < changes ? due : changes);
        uint8_t datagram[NONA_COAP_MAX_DATAGRAM_SIZE + 1];
        nona_address from;
        nona_bytes received;
        const nona_buffer space = {datagram, sizeof datagram};
        for (int i = 0; i < 32 && nona_posix_receive(here->udp, space, &from, &received); i++) {
            state.now = read_clock(NULL);
            nona_extension_receive(&node, &from, received);
        }
        for (int i = 0; i < 32 && nona_posix_next_line(&input); i++) {
            obey(offer, line);
        }
    }
}

static unsigned long number_behind(int argc, char **argv, int *i, unsigned long most)
{
    char *end = NULL;
    const char *text = *i + 1 < argc ? argv[++*i] : "";
    const unsigned long number = strtoul(text, &end, 10);
    if (*text < '0' || *text > '9' || *end != '\0' || number == 0 || number > most) {
        give_up("behind --head stands a port, and behind --firmware 1, 2 or 3");
    }
    return number;
}

int main(int argc, char **argv)
{
    bool wants_to_join = false;
    uint16_t head = 0;
    unsigned firmware = 1;
    /* Whoever reads the output waits for every line. This has to come before the first one. */
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc == 2 && (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0)) {
        puts(USAGE);
        return 0;
    }
    if (argc < 2 || argv[1][0] == '-') {
        show_usage();
    }
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--admit") == 0) {
            wants_to_join = true;
        } else if (strcmp(argv[i], "--head") == 0) {
            head = (uint16_t)number_behind(argc, argv, &i, UINT16_MAX);
        } else if (strcmp(argv[i], "--firmware") == 0) {
            firmware = (unsigned)number_behind(argc, argv, &i, 3);
        } else {
            show_usage();
        }
    }
    computer here = {.udp = -1};
    const nona_surroundings around = {
        .context = &here,
        .now = read_clock,
        .random = fill_with_random,
        .send = send_datagram,
        .store = store_record,
        .load = load_record,
        .erase = erase_record,
    };
    umask(S_IRWXG | S_IRWXO); /* there will be keys in the files */
    if (!nona_posix_take_folder(argv[1])) {
        give_up("its folder cannot be used, or others can open it, or this node is running already");
    }
    if (!nona_crypto_start()) {
        give_up(words_for(NONA_EXTENSION_FAILED));
    }
    return wants_to_join ? join(&around) : run(&around, &here, simulated_offer(firmware), head);
}
