/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfontatlas/zfontatlas.h"

enum { ZFA_DIM_MAX = 4096u };

uint32_t zfa_sdf_scratch_ints(uint32_t w, uint32_t h)
{
    if (w == 0 || h == 0 || w > ZFA_DIM_MAX || h > ZFA_DIM_MAX)
        return 0;
    return w > h ? w : h;
}

uint32_t zfa_sdf_scratch_doubles(uint32_t w, uint32_t h)
{
    uint32_t n = zfa_sdf_scratch_ints(w, h);
    if (n == 0)
        return 0;
    uint64_t cells = (uint64_t)w * (uint64_t)h;
    uint64_t total = cells + (uint64_t)n * 3u + 1u;
    if (total > UINT32_MAX)
        return 0;
    return (uint32_t)total;
}

uint64_t zfa_fnv64(uint64_t hash, const void *bytes, uint32_t n)
{
    const uint8_t *p = bytes;
    if (!p && n)
        return hash;
    for (uint32_t i = 0; i < n; i++)
        hash = (hash ^ p[i]) * UINT64_C(1099511628211);
    return hash;
}
