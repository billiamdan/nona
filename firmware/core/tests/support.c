/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "support.h"

#include <stdlib.h>
#include <string.h>

void *checked(void *memory)
{
    if (memory == NULL) {
        fputs("out of memory\n", stderr);
        exit(2);
    }
    return memory;
}

void text_append(struct text *text, const char *more, size_t size)
{
    if (text->size + size + 1 > text->capacity) {
        text->capacity = 2 * (text->size + size + 1);
        text->data = checked(realloc(text->data, text->capacity));
    }
    memcpy(text->data + text->size, more, size);
    text->size += size;
    text->data[text->size] = '\0';
}

void text_add(struct text *text, const char *more)
{
    text_append(text, more, strlen(more));
}

void text_add_hex(struct text *text, const uint8_t *bytes, size_t size)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < size; i++) {
        const char pair[] = {digits[bytes[i] >> 4], digits[bytes[i] & 0x0f]};
        text_append(text, pair, sizeof pair);
    }
}

void text_free(struct text *text)
{
    free(text->data);
    *text = (struct text){0};
}

int read_line(FILE *file, struct text *line)
{
    char part[4096];
    line->size = 0;
    while (fgets(part, sizeof part, file) != NULL) {
        size_t size = strlen(part);
        const int complete = size > 0 && part[size - 1] == '\n';
        text_append(line, part, complete ? size - 1 : size);
        if (complete) {
            return 1;
        }
    }
    return line->size > 0;
}

static int digit(char c)
{
    static const char digits[] = "0123456789abcdef";
    const char *found = c != '\0' ? strchr(digits, c) : NULL;
    return found != NULL ? (int)(found - digits) : -1;
}

const char *read_hex(const char *word, uint8_t **bytes, size_t *size)
{
    *bytes = NULL;
    *size = 0;
    const size_t digits = strcspn(word, " ");
    if (digits == 1 && *word == '-') {
        return word + 1;
    }
    if (digits == 0 || digits % 2 != 0) {
        return NULL;
    }
    uint8_t *read = checked(malloc(digits / 2));
    for (size_t i = 0; i < digits / 2; i++) {
        const int high = digit(word[2 * i]);
        const int low = digit(word[2 * i + 1]);
        if (high < 0 || low < 0) {
            free(read);
            return NULL;
        }
        read[i] = (uint8_t)(high << 4 | low);
    }
    *bytes = read;
    *size = digits / 2;
    return word + digits;
}
