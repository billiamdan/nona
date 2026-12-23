/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * A tool for the tests, not a test: it reads one message per line, such as
 * "item 1864", and answers each with one line, such as "is 100". The Rust
 * test crates/nona-cbor/tests/both_sides.rs compares these answers with its
 * own.
 */

#include "cbor_support.h"

int main(void)
{
    struct text line = {0};
    struct text verdict = {0};
    int result = 0;
    while (read_line(stdin, &line)) {
        verdict.size = 0;
        const char *rest = judge_line(line.data, &verdict);
        if (rest == NULL || *rest != '\0') {
            fprintf(stderr, "not a message: %s\n", line.data);
            result = 1;
            break;
        }
        puts(verdict.data);
    }
    text_free(&line);
    text_free(&verdict);
    return result;
}
