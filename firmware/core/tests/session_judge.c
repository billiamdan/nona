/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * A tool for the tests, not a test: it reads lines in the notation of
 * spec/vectors/README.md for chapters 1 and 2, without their results, and answers
 * each with one line. Rust tests compare these answers with their own: the ones
 * named rust_and_c_agree in crates/nona-crypto, nona-credential, nona-coap,
 * nona-oscore, nona-peer, nona-edhoc and nona-handshake. And oscore_outside.py,
 * edhoc_outside.py and credential_outside.py let this program talk to
 * implementations by other people.
 */

#include "answer.h"

int main(void)
{
    if (!nona_crypto_start()) {
        fputs("the library does not start\n", stderr);
        return 1;
    }
    struct text line = {0};
    struct text result = {0};
    while (read_line(stdin, &line)) {
        result.size = 0;
        answer(line.data, &result);
        puts(result.data);
        fflush(stdout); /* whoever asks may wait for the answer */
    }
    forget_nodes();
    text_free(&line);
    text_free(&result);
    return 0;
}
