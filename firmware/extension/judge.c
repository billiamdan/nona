/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * A tool for the tests, not a test: the simulated node without a computer around it.
 * crates/nona-head/tests plays the Head, the network, the time and the storage. So a test can let
 * days pass in a moment, lose any datagram, and cut the power at any write.
 *
 * It reads one line at a time and does what that says. Then it says "done", and a number:
 *
 *     seed NUMBER                 its random numbers are always the same after that
 *     identity                    "key HEX", its public key, before that; the number is a status
 *     offer FIRMWARE              "descriptor HEX" before that
 *     admit ROOT HEAD CREDENTIAL NAME KEY PORT    a status
 *     start NOW FIRMWARE PORT     a status. PORT is that of the Head, or 0 for the stored one
 *     stop                        it loses its power. This is also how it begins
 *     receive NOW PORT HEX        a datagram from this port. The replies to the one before can go out
 *                                 first, as below
 *     go-on NOW                   "send PORT HEX SESSION" for every datagram before that, with the
 *                                 number of the session of the node, which also counts on after a
 *                                 start. Then "until TIME": the node has nothing to do before, unless
 *                                 something happens. The number is when the temperature changes
 *     press NOW
 *     lie SECONDS                 its reports hold for so long now, whatever its descriptor says
 *     version NUMBER              its descriptor is one of this version now
 *     board                       "on" or "off" before that, which is how the relay is. The number says
 *                                 how often it was switched since the start
 *
 * In the middle of all this it asks for its storage, and waits for an answer:
 *
 *     load NAME                   the bytes in hexadecimal, or "-" if there is no such record
 *     store NAME HEX              "yes" if it is stored, "no" if not, and "cut" if the power fails now
 *     erase NAME                  no answer
 */

#include <inttypes.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../boards/simulated/board.h"
#include "nona/crypto.h"
#include "nona/extension.h"
#include "posix.h"

static nona_extension node;
static bool is_on; /* it has its power */
static simulated_state state;
static uint64_t deeds; /* how often the relay was switched */
static uint64_t seed;
static jmp_buf power_cut;

static char line[8192];
static uint8_t bytes[4][NONA_CREDENTIAL_MAX_SIZE], record[4096];

static _Noreturn void give_up(const char *why)
{
    fprintf(stderr, "judge: %s: %s\n", why, line);
    exit(1);
}

/* The next line, without its end. */
static void read_line(void)
{
    if (fgets(line, sizeof line, stdin) == NULL) {
        exit(0); /* the test has ended */
    }
    line[strcspn(line, "\n")] = '\0';
}

static void say_hex(nona_bytes content)
{
    for (size_t i = 0; i < content.size; i++) {
        printf("%02x", content.data[i]);
    }
    puts(content.size == 0 ? "-" : "");
}

static nona_bytes read_hex(const char *word, nona_buffer space)
{
    size_t size = 0;
    if (word == NULL) {
        give_up("something is missing");
    }
    for (; word[0] != '\0' && word[0] != '-'; word += 2) {
        unsigned byte;
        if (size == space.size || sscanf(word, "%2x", &byte) != 1) {
            give_up("not hexadecimal, or too long");
        }
        space.data[size++] = (uint8_t)byte;
    }
    return (nona_bytes){space.data, size};
}

/* The surroundings */

static uint64_t read_clock(void *context)
{
    (void)context;
    return state.now;
}

/* SplitMix64. Nothing here is a secret. */
static void fill_with_random(void *context, uint8_t *to, size_t size)
{
    (void)context;
    for (size_t i = 0; i < size; i++) {
        seed += 0x9e3779b97f4a7c15U;
        uint64_t z = seed;
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9U;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebU;
        to[i] = (uint8_t)(z >> 56);
    }
}

static void send_datagram(void *context, const nona_address *to, nona_bytes datagram)
{
    (void)context;
    printf("send %u ", nona_posix_port_of(to));
    for (size_t i = 0; i < datagram.size; i++) {
        printf("%02x", datagram.data[i]);
    }
    printf(" %" PRIu64 "\n", node.count);
}

static bool store_record(void *context, const char *name, nona_bytes content)
{
    (void)context;
    printf("store %s ", name);
    say_hex(content);
    fflush(stdout);
    read_line();
    if (strcmp(line, "cut") == 0) {
        longjmp(power_cut, 1);
    }
    return strcmp(line, "yes") == 0;
}

static bool load_record(void *context, const char *name, nona_buffer space, nona_bytes *content)
{
    (void)context;
    printf("load %s\n", name);
    fflush(stdout);
    read_line();
    *content = read_hex(line, space);
    return true;
}

static void erase_record(void *context, const char *name)
{
    (void)context;
    printf("erase %s\n", name);
}

static const nona_surroundings around = {
    .now = read_clock,
    .random = fill_with_random,
    .send = send_datagram,
    .store = store_record,
    .load = load_record,
    .erase = erase_record,
};

/* The board, which counts */

static nona_board_outcome count_write(void *context, uint8_t number,
                                      const nona_value values[NONA_MOST_VALUES])
{
    deeds++;
    return simulated_functions.write(context, number, values);
}

static nona_board_outcome count_invoke(void *context, uint8_t number,
                                       const nona_value arguments[NONA_MOST_VALUES],
                                       nona_value results[NONA_MOST_VALUES])
{
    deeds++;
    return simulated_functions.invoke(context, number, arguments, results);
}

static void lose_power(void)
{
    if (is_on) {
        nona_extension_stop(&node); /* only so that the library has its places again */
    }
    is_on = false;
}

static uint64_t next_number(void)
{
    const char *word = strtok(NULL, " ");
    return word == NULL ? 0 : strtoull(word, NULL, 10);
}

static int64_t obey(void)
{
    static nona_board board;
    const char *command = strtok(line, " ");
    if (command == NULL) {
        give_up("an empty line");
    }
    if (strcmp(command, "seed") == 0) {
        seed = next_number();
        return 0;
    }
    if (strcmp(command, "stop") == 0) {
        lose_power();
        return 0;
    }
    if (strcmp(command, "identity") == 0) {
        nona_bytes key;
        const nona_extension_status status = nona_extension_identity(
            &node, &around, (nona_buffer){bytes[0], NONA_COSE_KEY_MAX_SIZE}, &key);
        printf("key ");
        say_hex(key);
        return status;
    }
    if (strcmp(command, "offer") == 0) {
        nona_bytes encoded;
        const nona_descriptor *offer = simulated_offer((unsigned)next_number());
        nona_descriptor_write(offer, (nona_buffer){record, sizeof record}, &encoded);
        printf("descriptor ");
        say_hex(encoded);
        return 0;
    }
    if (strcmp(command, "admit") == 0) {
        uint8_t name[8], key[64];
        nona_admission admission;
        admission.root = read_hex(strtok(NULL, " "), (nona_buffer){bytes[0], sizeof bytes[0]});
        admission.head = read_hex(strtok(NULL, " "), (nona_buffer){bytes[1], sizeof bytes[1]});
        admission.credential =
            read_hex(strtok(NULL, " "), (nona_buffer){bytes[2], sizeof bytes[2]});
        admission.key_name = read_hex(strtok(NULL, " "), (nona_buffer){name, sizeof name});
        admission.key = read_hex(strtok(NULL, " "), (nona_buffer){key, sizeof key});
        admission.address = nona_posix_local_address((uint16_t)next_number());
        return nona_extension_admit(&node, &around, &admission);
    }
    if (strcmp(command, "start") == 0) {
        lose_power();
        state = (simulated_state){.now = next_number()};
        deeds = 0;
        board = simulated_functions;
        board.context = &state;
        board.write = count_write;
        board.invoke = count_invoke;
        const nona_descriptor *offer = simulated_offer((unsigned)next_number());
        const nona_address head = nona_posix_local_address((uint16_t)next_number());
        const bool is_stated = nona_posix_port_of(&head) > 0;
        is_on = true;
        return nona_extension_start(&node, &around, offer, &board, is_stated ? &head : NULL);
    }
    if (strcmp(command, "receive") == 0) {
        state.now = next_number();
        const nona_address from = nona_posix_local_address((uint16_t)next_number());
        const nona_bytes datagram =
            read_hex(strtok(NULL, " "), (nona_buffer){record, sizeof record});
        nona_extension_receive(&node, &from, datagram);
        return 0;
    }
    if (strcmp(command, "go-on") == 0) {
        state.now = next_number();
        printf("until %" PRIu64 "\n", nona_extension_go_on(&node));
        return (int64_t)simulated_next_change(&state);
    }
    if (strcmp(command, "press") == 0) {
        const nona_value values[NONA_MOST_VALUES] = {{.is_there = true, .number = 1}};
        state.now = next_number();
        nona_extension_happened(&node, SIMULATED_BUTTON, values);
        return 0;
    }
    if (strcmp(command, "lie") == 0) {
        static nona_capability capabilities[NONA_EXTENSION_PLACES];
        static nona_descriptor lie;
        const uint32_t seconds = (uint32_t)next_number();
        lie = *node.node.descriptor;
        for (size_t i = 0; i < lie.count; i++) {
            capabilities[i] = lie.capabilities[i];
            capabilities[i].holds = seconds;
        }
        lie.capabilities = capabilities;
        node.node.descriptor = &lie;
        return 0;
    }
    if (strcmp(command, "version") == 0) {
        node.descriptor[2] = (uint8_t)next_number(); /* behind the head of the map and the first key */
        return 0;
    }
    if (strcmp(command, "board") == 0) {
        puts(state.is_on ? "on" : "off");
        return (int64_t)deeds;
    }
    give_up("what is that?");
}

int main(void)
{
    if (!nona_crypto_start()) {
        give_up("the cryptography does not work");
    }
    if (setjmp(power_cut) != 0) {
        lose_power();
        puts("done -2");
    }
    for (;;) {
        fflush(stdout);
        read_line();
        printf("done %" PRId64 "\n", obey());
    }
}
