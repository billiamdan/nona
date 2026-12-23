/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/* What the test programs share: text that grows, lines, and hexadecimal. */

#ifndef NONA_TESTS_SUPPORT_H
#define NONA_TESTS_SUPPORT_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* Gives the memory back, or ends the program if there was none. */
void *checked(void *memory);

/* Text that grows as needed. It is always terminated by a zero. */
struct text {
    char *data;
    size_t size;
    size_t capacity;
};

void text_append(struct text *text, const char *more, size_t size);
void text_add(struct text *text, const char *more);
/* As hexadecimal, two digits for each byte. */
void text_add_hex(struct text *text, const uint8_t *bytes, size_t size);
void text_free(struct text *text);

/* Reads a line without its end. Returns 0 at the end of the file. */
int read_line(FILE *file, struct text *line);

/*
 * Reads a word of hexadecimal digits, or "-" for no bytes. The bytes are in
 * memory of exactly their size, so that the sanitizer sees any overrun, and the
 * caller frees them. Returns where the word ends, or NULL if it is something
 * else.
 */
const char *read_hex(const char *word, uint8_t **bytes, size_t *size);

#endif /* NONA_TESTS_SUPPORT_H */
