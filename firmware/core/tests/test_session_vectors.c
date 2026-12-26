/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/* The test vectors for chapters 1 and 2 of the specification. The argument is one of their files. */

#include <stdlib.h>
#include <string.h>

#include "answer.h"

int main(int argc, char **argv)
{
    FILE *file = argc == 2 ? fopen(argv[1], "r") : NULL;
    if (file == NULL || !nona_crypto_start()) {
        fputs("cannot open the file with the vectors, or the library does not start\n", stderr);
        return 1;
    }

    static const char story[] = "story ";
    static const char end[] = "cases ";
    long cases = 0;
    long stated = -1;
    int failures = 0;
    struct text line = {0};
    struct text title = {0};
    struct text result = {0};
    text_add(&title, "(no story)");
    while (read_line(file, &line)) {
        if (line.size == 0 || line.data[0] == '#') {
            continue;
        }
        if (strncmp(line.data, end, strlen(end)) == 0 && stated < 0) {
            stated = strtol(line.data + strlen(end), NULL, 10);
            continue;
        }
        if (strncmp(line.data, story, strlen(story)) == 0) {
            title.size = 0;
            text_add(&title, line.data + strlen(story));
            forget_nodes();
            continue;
        }
        char *expected = strstr(line.data, " = ");
        if (expected == NULL || stated >= 0) {
            fprintf(stderr, "not a case: %s\n", line.data);
            failures++;
            continue;
        }
        *expected = '\0';
        expected += strlen(" = ");
        result.size = 0;
        answer(line.data, &result);
        if (strcmp(result.data, expected) != 0) {
            fprintf(stderr, "in \"%s\": %s\n  should be: %s\n  but it is: %s\n", title.data,
                    line.data, expected, result.data);
            failures++;
        }
        cases++;
    }
    if (cases != stated) {
        fprintf(stderr, "%ld cases were read, and the file states %ld\n", cases, stated);
        failures++;
    }
    forget_nodes();
    text_free(&line);
    text_free(&title);
    text_free(&result);
    fclose(file);
    return failures == 0 ? 0 : 1;
}
