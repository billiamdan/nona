/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/* The test vectors of the specification. The argument is their file. */

#include <stdlib.h>
#include <string.h>

#include "cbor_support.h"

int main(int argc, char **argv)
{
    FILE *file = argc == 2 ? fopen(argv[1], "r") : NULL;
    if (file == NULL) {
        fputs("cannot open the file with the vectors\n", stderr);
        return 1;
    }

    static const char end[] = "cases ";
    long cases = 0;
    long stated = -1;
    int failures = 0;
    struct text line = {0};
    struct text verdict = {0};
    while (read_line(file, &line)) {
        if (line.size == 0 || line.data[0] == '#') {
            continue;
        }
        if (strncmp(line.data, end, strlen(end)) == 0) {
            stated = strtol(line.data + strlen(end), NULL, 10);
            continue;
        }
        verdict.size = 0;
        const char *expected = judge_line(line.data, &verdict);
        if (expected == NULL || *expected != ' ' || stated >= 0) {
            fprintf(stderr, "not a case: %s\n", line.data);
            failures++;
            continue;
        }
        expected++;
        /* Nothing stands after "is" for an empty sequence. */
        if (verdict.size > 0 && verdict.data[verdict.size - 1] == ' ') {
            verdict.data[--verdict.size] = '\0';
        }
        if (strcmp(verdict.data, expected) != 0) {
            fprintf(stderr, "%s\n  but the verdict was: %s\n", line.data, verdict.data);
            failures++;
        }
        cases++;
    }
    if (cases != stated) {
        fprintf(stderr, "%ld cases were read, and the file states %ld\n", cases, stated);
        failures++;
    }
    text_free(&line);
    text_free(&verdict);
    fclose(file);
    return failures == 0 ? 0 : 1;
}
