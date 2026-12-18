/* SPDX-License-Identifier: Apache-2.0 */
#include "zsrf_internal.h"

bool zsr_query(const zsr_grid *g, zsr_vec p, zsr_vec n, zsr_vec *out)
{
    if (!zsrf_valid(g) || !zsrf_point(p) || !zsrf_normal(n) ||
        !zsrf_external(g, out, sizeof *out))
        return false;
    zsrf_sample s = zsrf_lookup(g, p, n, 0);
    if (s.total > 0)
        for (int k = 0; k < 3; ++k)
            s.sum.v[k] /= s.total;
    *out = s.sum;
    return true;
}

static bool inside(zsr_vec p, zsr_vec lo, zsr_vec hi)
{
    for (int k = 0; k < 3; ++k)
        if (p.v[k] < lo.v[k] || p.v[k] > hi.v[k])
            return false;
    return true;
}

bool zsr_invalidate_aabb(zsr_grid *g, zsr_vec lo, zsr_vec hi)
{
    if (!zsrf_valid(g) || !zsrf_point(lo) || !zsrf_point(hi) || !inside(lo, lo, hi))
        return false;
    for (uint32_t i = 0; i < g->capacity; ++i)
        if (g->slots[i].active && inside(g->slots[i].disk.pos, lo, hi))
            zsrf_remove(g, i);
    return true;
}
