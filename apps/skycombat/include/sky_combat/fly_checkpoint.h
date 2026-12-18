/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef SKY_COMBAT_FLY_CHECKPOINT_H
#define SKY_COMBAT_FLY_CHECKPOINT_H

#include <stddef.h>
#include "sky_combat/fly_flight_step.h"

enum { FLY_CHECKPOINT_REVISION = 1 };

/* Capture the state before session.state.tick. Revision 1 uses little-endian
 * 32-bit fields (including booleans), 64-bit actions and a 64-bit checksum.
 * Floats use the live binary32 grid and nonfinite values are refused.
 * Preserve the sign of zero because flight steering uses atan2 at the
 * branch cut. Restore uses the same precision as the live step.
 *
 * Pass a null buffer and zero capacity to measure. The size varies with the
 * number of live objects. A failed save leaves the buffer and size unchanged.
 * Buffers and outputs must be disjoint from the world and each other. */
bool fly_checkpoint_save(const struct fly_flight *flight, void *buffer,
                         size_t capacity, size_t *size);

/* Restore into an initialized roster with the same number of aircraft and
 * allocated aircraft/weapons storage. This retains the destination's local
 * identity and aircraft presentation. The complete image is checked before
 * updating any live state. Course-targeted missiles are outside fly_flight. */
bool fly_checkpoint_load(struct fly_flight *flight, const void *buffer, size_t size);

/* FNV-1a over the canonical image before its checksum, for replay comparison.
 * For a confirmed post-tick digest call after fly_flight_step succeeds. */
bool fly_checkpoint_digest(const struct fly_flight *flight, uint64_t *digest);

#endif
