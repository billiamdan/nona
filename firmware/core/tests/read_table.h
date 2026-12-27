/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The table of a board, made from a descriptor. No node needs that, because its table is a constant.
 * But the tests get their nodes this way, and can let the core judge every table that somebody
 * could write.
 */

#ifndef NONA_TESTS_READ_TABLE_H
#define NONA_TESTS_READ_TABLE_H

#include "nona/descriptor.h"

enum { MOST_CAPABILITIES = 255 };

struct table {
    nona_descriptor descriptor;
    nona_capability capabilities[MOST_CAPABILITIES];
    nona_data values[MOST_CAPABILITIES][NONA_MOST_VALUES + 1];
    nona_data results[MOST_CAPABILITIES][NONA_MOST_VALUES + 1];
};

/*
 * Returns NULL if the descriptor is a good one, and otherwise the name of the refusal in
 * spec/04-descriptor.md, section 4. This takes out what it finds. Whether that is right is up to
 * nona_descriptor_write, which has to make the same bytes out of the table.
 */
const char *read_table(nona_bytes encoded, struct table *table);

#endif /* NONA_TESTS_READ_TABLE_H */
