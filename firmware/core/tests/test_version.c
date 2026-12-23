/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include <stdio.h>

#include "nona/nona.h"

int main(void)
{
    if (nona_protocol_version() != NONA_PROTOCOL_VERSION) {
        fprintf(stderr, "library reports protocol version %u, header says %u\n",
                (unsigned)nona_protocol_version(), (unsigned)NONA_PROTOCOL_VERSION);
        return 1;
    }
    return 0;
}
