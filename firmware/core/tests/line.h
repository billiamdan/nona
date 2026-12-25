/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/* A line of the notation of spec/vectors/README.md: its words, and what they stand for. */

#ifndef NONA_TESTS_LINE_H
#define NONA_TESTS_LINE_H

#include "nona/bytes.h"
#include "support.h"

/* The words of a line. Bytes that were read from it are kept until it is done. */
enum { MAX_WORDS = 12 };

/* No sensible line asks for memory for more bytes or places than this. */
enum { MAX_ROOM = 1 << 16 };

struct line {
    char *copy;
    const char *words[MAX_WORDS];
    size_t count;
    uint8_t *bytes[MAX_WORDS];
    const char *whole;
};

void split_line(const char *text, struct line *line);
void free_line(struct line *line);

/* The line makes no sense, so this ends the program. */
_Noreturn void fail(const struct line *line, const char *why);

/* What stands at this place. The bytes are there until the line is freed. */
nona_bytes bytes_at(struct line *line, size_t i);
uint64_t number_at(const struct line *line, size_t i);
uint32_t number_32_at(const struct line *line, size_t i);
/* The same where no number above the highest one makes sense. */
uint64_t number_up_to(const struct line *line, size_t i, uint64_t highest);
/* Which of these words it is, counted from 0. After the last one comes NULL. */
size_t choice_at(const struct line *line, size_t i, const char *const words[]);

void add_bytes(struct text *answer, nona_bytes bytes);
void add_number(struct text *answer, uint64_t number);

/* Memory of exactly this size, filled with something that is not zero. */
nona_buffer buffer_of(size_t size);

#endif /* NONA_TESTS_LINE_H */
