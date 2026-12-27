/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * What a capability in the table of a board has to be: the rules of spec/04-descriptor.md, section 2,
 * in the numbers of the specification. descriptor.c in this folder shows that src/descriptor.c takes
 * exactly these. node.c begins with a node that has been started, so all of its capabilities are
 * like this.
 */

#ifndef NONA_PROOFS_ANY_TABLE_H
#define NONA_PROOFS_ANY_TABLE_H

#include "claims.h"
#include "nona/descriptor.h"

nona_data nondet_data(void);
nona_capability nondet_capability(void);

static bool is_good_data(const nona_data *data)
{
    const bool no_integer = data->unit == 0 && data->decimals == 0 && data->lowest == 0 &&
                            data->highest == 0;
    return (data->type == 1 && no_integer && data->choices == 0 && data->longest == 0) ||
           (data->type == 2 && data->decimals <= 9 && data->lowest <= data->highest &&
            data->choices == 0 && data->longest == 0) ||
           (data->type == 3 && no_integer && data->choices >= 1 && data->longest == 0) ||
           ((data->type == 4 || data->type == 5) && no_integer && data->choices == 0 &&
            data->longest >= 1);
}

/* 4 is a text, and 5 are bytes. */
static bool is_good_number(const nona_data *data)
{
    return is_good_data(data) && data->type <= 3;
}

/* Whether the list is there, and this holds for all in it, of which there are up to four. */
static bool are_all(const nona_data *data, size_t count, bool are_numbers)
{
    return count <= 4 && (count < 1 || data != NULL) &&
           (count < 1 || (are_numbers ? is_good_number(&data[0]) : is_good_data(&data[0]))) &&
           (count < 2 || (are_numbers ? is_good_number(&data[1]) : is_good_data(&data[1]))) &&
           (count < 3 || (are_numbers ? is_good_number(&data[2]) : is_good_data(&data[2]))) &&
           (count < 4 || (are_numbers ? is_good_number(&data[3]) : is_good_data(&data[3])));
}

static bool is_integer_among(const nona_data *data, size_t count)
{
    return (count >= 1 && data[0].type == 2) || (count >= 2 && data[1].type == 2) ||
           (count >= 3 && data[2].type == 2) || (count >= 4 && data[3].type == 2);
}

/* Section 2.3. The step is there if one of the values of a property is an integer. */
static bool is_good_report(const nona_capability *one, bool has_step)
{
    return one->pause >= 100 && one->pause <= 3600000 && one->holds >= 10 && one->holds <= 3600 &&
           (uint64_t)one->pause <= (uint64_t)one->holds * 1000 &&
           (has_step ? one->step >= 1 : one->step == 0);
}

static bool is_good_capability(const nona_capability *one)
{
    const bool no_report = one->pause == 0 && one->holds == 0 && one->step == 0;
    const bool no_action = one->result_count == 0 && !one->is_repeatable && one->about == 0;
    const bool has_tier = one->tier >= 1 && one->tier <= 3;
    if (one->what == 0) {
        return false;
    }
    switch ((int)one->kind) {
    case 1: /* a property: 1, 2, 3, 5 and 7 are the ways to use it */
        return no_action && one->value_count >= 1 &&
               are_all(one->values, one->value_count, one->access >= 4) &&
               (((one->access == 1 || one->access == 5) && one->tier == 0) ||
                ((one->access == 2 || one->access == 3 || one->access == 7) && has_tier)) &&
               (one->access >= 4
                    ? is_good_report(one, is_integer_among(one->values, one->value_count))
                    : no_report);
    case 2: /* an action */
        return one->access == 0 && has_tier && no_report &&
               are_all(one->values, one->value_count, false) &&
               are_all(one->results, one->result_count, false);
    case 3: /* an event */
        return one->access == 0 && one->tier == 0 && no_action &&
               are_all(one->values, one->value_count, true) && is_good_report(one, false);
    default: return false;
    }
}

/* Memory for exactly so many, with anything in it. Without any there may be no address. */
static const nona_data *any_data_of(size_t count)
{
    return count == 0 && nondet_bool() ? NULL
                                       : (const nona_data *)any_memory(count * sizeof(nona_data));
}

/* A list as somebody has written it, with memory for four at most. It can have been forgotten. */
static const nona_data *any_list_of(size_t count)
{
    const nona_data *data = any_data_of(count > 4 ? 4 : count);
    return nondet_bool() ? NULL : data;
}

/* Any capability. Its lists have memory for what it says, but for four at most, or are not there. */
static nona_capability any_capability(void)
{
    nona_capability one = nondet_capability();
    one.values = any_list_of(one.value_count);
    one.results = any_list_of(one.result_count);
    one.is_repeatable = nondet_bool();
    return one;
}

#endif /* NONA_PROOFS_ANY_TABLE_H */
