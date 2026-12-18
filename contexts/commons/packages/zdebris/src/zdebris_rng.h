/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZDEBRIS_RNG_H
#define ZDEBRIS_RNG_H

#include "zdebris/zdebris.h"

/* Uniform in [0, 1). A null rng returns 0. */
float zdb_u01(struct zdb_pcg32 *rng);

/* SplitMix64 expands seed into a PCG32 state and stream. */
void zdb_seed(struct zdb_pcg32 *rng, uint64_t seed);

#endif
