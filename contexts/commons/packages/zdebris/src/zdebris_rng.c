/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdebris_rng.h"

uint64_t zdb_splitmix64(uint64_t *state)
{
    uint64_t z;
    if (!state) return 0;
    z = (*state += UINT64_C(0x9e3779b97f4a7c15));
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}

uint32_t zdb_pcg32_next(struct zdb_pcg32 *rng)
{
    uint64_t old;
    uint32_t xsh, rot;
    if (!rng) return 0;
    old = rng->state;
    rng->state = old * UINT64_C(6364136223846793005) + rng->inc;
    xsh = (uint32_t)(((old >> 18) ^ old) >> 27);
    rot = (uint32_t)(old >> 59);
    return (xsh >> rot) | (xsh << ((-rot) & 31u));
}

void zdb_pcg32_seed(struct zdb_pcg32 *rng, uint64_t seed, uint64_t seq)
{
    if (!rng) return;
    rng->state = 0;
    rng->inc = (seq << 1) | 1u;
    (void)zdb_pcg32_next(rng);
    rng->state += seed;
    (void)zdb_pcg32_next(rng);
}

float zdb_u01(struct zdb_pcg32 *rng)
{
    if (!rng) return 0.f;
    return (float)(zdb_pcg32_next(rng) >> 8) * 0x1p-24f;
}

void zdb_seed(struct zdb_pcg32 *rng, uint64_t seed)
{
    uint64_t sm = seed;
    uint64_t a, b;
    if (!rng) return;
    a = zdb_splitmix64(&sm);
    b = zdb_splitmix64(&sm);
    zdb_pcg32_seed(rng, a, b);
}
