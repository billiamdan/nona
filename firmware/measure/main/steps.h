/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * What is measured. None of this contains anything of the chip, so the steps can also be tried on
 * another computer.
 */

#ifndef NONA_MEASURE_STEPS_H
#define NONA_MEASURE_STEPS_H

#include "measure.h"

/* Before anything else has used the cryptography. */
void measure_first(void);

void measure_borrowed(void);
void measure_session(void);

#endif /* NONA_MEASURE_STEPS_H */
