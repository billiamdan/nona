/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/* What the steps of a computation cost on this chip: time, stack, and memory from the heap. */

#ifndef NONA_MEASURE_H
#define NONA_MEASURE_H

#include <stdbool.h>
#include <stddef.h>

/*
 * One step. It says whether it has done what it should. If one has not, no number of that list is
 * printed. What it works on lies in static memory of this program and is in none of the numbers:
 * borrowed.c and session.c print those sizes by themselves.
 */
struct step {
    const char *name; /* or one of the two below, for a step that is not measured */
    bool (*run)(size_t size);
    size_t size; /* handed to run, for a step that is measured with several sizes */
};

/* It prepares something for the next step, looks at what came out, or cleans up. */
#define ASIDE NULL
/* The other node does something. What that takes from the heap does not count. */
#define THE_OTHER_SIDE ""
/* In the place of run: the sum of the times of all steps before it that were measured. */
#define SUM NULL

/*
 * Goes through the list in its order, as often as rounds says, and prints a line for each step that
 * has a name:
 *
 * - its time: the median, the shortest and the longest one, in microseconds. The caches are as the
 *   step before has left them;
 * - its time if nothing of it is in the caches, as after a long pause (the median of a few rounds);
 * - how deep it gets into the stack, itself and whatever it calls. This is the smallest of a few
 *   rounds, so that an interrupt is seldom in it;
 * - the most memory that it has from the heap at any moment, on top of what was in use before it;
 * - what is in use on the heap after it, on top of what was in use before the list began.
 *
 * What only the first use after a start takes is not in here: measure_once has that.
 */
void measure(const char *title, const struct step *steps, size_t count, unsigned rounds);

/*
 * Goes through the list a single time and prints the same, but only one time for each step, with
 * nothing in the caches. This is for what happens first after a start, when the libraries take the
 * memory that they keep for good.
 */
void measure_once(const char *title, const struct step *steps, size_t count);

/* Prints under which conditions all of this is measured. */
void measure_conditions(void);

#endif /* NONA_MEASURE_H */
