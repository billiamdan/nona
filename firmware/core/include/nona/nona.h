/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * The portable Nona node core.
 *
 * This library is the C half of the contract between the Extension firmware
 * and the Head (Rust, in crates/). The specification in spec/ is the source
 * of truth, and both implementations are checked against the same test
 * vectors in spec/vectors/ (ADR-0015).
 *
 * The core must not include any header of a chip vendor, a radio or an
 * operating system. Everything it needs from its host comes through a
 * platform interface that each port in firmware/ports/ implements (ADR-0016).
 *
 * Nothing here is stable: the protocol version is 0.
 */

#ifndef NONA_NONA_H
#define NONA_NONA_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Version of the Nona protocol this core implements. 0 means pre-release.
 * Must equal PROTOCOL_VERSION in crates/nona-proto/src/lib.rs; a test there
 * reads this line.
 */
#define NONA_PROTOCOL_VERSION 0

/* Returns the protocol version compiled into the library. */
uint8_t nona_protocol_version(void);

#ifdef __cplusplus
}
#endif

#endif /* NONA_NONA_H */
