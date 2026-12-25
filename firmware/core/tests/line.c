/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "line.h"

#include <errno.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

void fail(const struct line *line, const char *why)
{
    fprintf(stderr, "%s: %s\n", why, line->whole);
    exit(1);
}

void split_line(const char *text, struct line *line)
{
    *line = (struct line){.whole = text};
    line->copy = checked(malloc(strlen(text) + 1));
    strcpy(line->copy, text);
    for (char *word = strtok(line->copy, " "); word != NULL; word = strtok(NULL, " ")) {
        if (line->count == MAX_WORDS) {
            fail(line, "too many words");
        }
        line->words[line->count++] = word;
    }
}

void free_line(struct line *line)
{
    for (size_t i = 0; i < MAX_WORDS; i++) {
        free(line->bytes[i]);
    }
    free(line->copy);
}

nona_bytes bytes_at(struct line *line, size_t i)
{
    size_t size = 0;
    if (line->bytes[i] != NULL || read_hex(line->words[i], &line->bytes[i], &size) == NULL) {
        fail(line, "not hexadecimal");
    }
    return (nona_bytes){line->bytes[i], size};
}

uint64_t number_at(const struct line *line, size_t i)
{
    return number_up_to(line, i, UINT64_MAX);
}

uint32_t number_32_at(const struct line *line, size_t i)
{
    return (uint32_t)number_up_to(line, i, UINT32_MAX);
}

uint64_t number_up_to(const struct line *line, size_t i, uint64_t highest)
{
    const char *word = line->words[i];
    char *end;
    errno = 0;
    const uint64_t number = strtoull(word, &end, 10);
    /* strtoull takes a sign, too, and makes a very high number of -1. */
    if (*word < '0' || *word > '9' || *end != '\0') {
        fail(line, "not a number");
    }
    if (errno != 0 || number > highest) {
        fail(line, "too high a number");
    }
    return number;
}

size_t choice_at(const struct line *line, size_t i, const char *const words[])
{
    size_t choice = 0;
    while (words[choice] != NULL && strcmp(words[choice], line->words[i]) != 0) {
        choice++;
    }
    if (words[choice] == NULL) {
        fail(line, "none of the words that can stand there");
    }
    return choice;
}

void add_bytes(struct text *answer, nona_bytes bytes)
{
    if (bytes.size == 0) {
        text_add(answer, "-");
    }
    text_add_hex(answer, bytes.data, bytes.size);
}

void add_number(struct text *answer, uint64_t number)
{
    char shown[24];
    snprintf(shown, sizeof shown, "%" PRIu64, number);
    text_add(answer, shown);
}

nona_buffer buffer_of(size_t size)
{
    nona_buffer buffer = {checked(malloc(size > 0 ? size : 1)), size};
    memset(buffer.data, 0xa5, size > 0 ? size : 1);
    return buffer;
}
