// SPDX-License-Identifier: Apache-2.0
#include "zshw_internal.h"
#include <float.h>
#include <string.h>

bool zshw_valid_cell(zshw_cell q)
{
    if (!isfinite(q.h) || !isfinite(q.hu) || !isfinite(q.hv) || q.h < 0)
        return false;
    if (!q.h)
        return !q.hu && !q.hv;
    return isfinite(q.hu / q.h) && isfinite(q.hv / q.h);
}

static bool geometry(const zshw_grid *g)
{
    return g && g->cells && g->bed && g->nx && g->nz &&
           SIZE_MAX / sizeof(zshw_cell) / g->nx >= g->nz &&
           g->dx > 0 && isfinite(g->dx * g->nx) && isfinite(g->dx * g->nz) &&
           g->gravity > 0 && isfinite(g->gravity);
}

bool zshw_limit(const zshw_grid *g, double *dt)
{
    if (!dt || !geometry(g))
        return false;
    double speed = 0;
    for (size_t i = 0; i < g->nx * g->nz; ++i) {
        zshw_cell q = g->cells[i];
        if (!zshw_valid_cell(q) || !isfinite(q.h + g->bed[i]))
            return false;
        if (q.h > 0) {
            double a = fmax(fabs(q.hu), fabs(q.hv)) / q.h + sqrt(g->gravity * q.h);
            speed = fmax(speed, a);
        }
    }
    double limit = speed ? 0.45 * g->dx / speed : DBL_MAX;
    if (!(limit > 0))
        return false;
    *dt = fmin(limit, DBL_MAX);
    return true;
}

double zshw_volume(const zshw_grid *g)
{
    double dt;
    if (!zshw_limit(g, &dt))
        return NAN;
    long double total = 0;
    for (size_t i = 0; i < g->nx * g->nz; ++i)
        total += g->cells[i].h;
    return (double)(total * g->dx * g->dx);
}

static uint64_t mix(uint64_t state, uint64_t bits)
{
    for (unsigned i = 0; i < 8; ++i) {
        state = (state ^ (bits & 255)) * UINT64_C(1099511628211);
        bits >>= 8;
    }
    return state;
}

static uint64_t real_bits(double x)
{
    uint64_t bits;
    static_assert(sizeof bits == sizeof x);
    memcpy(&bits, &x, sizeof bits);
    return bits;
}

uint64_t zshw_digest(const zshw_grid *g)
{
    double dt;
    if (!zshw_limit(g, &dt))
        return 0;
    uint64_t hash = mix(UINT64_C(14695981039346656037), g->nx);
    hash = mix(mix(mix(hash, g->nz), real_bits(g->dx)), real_bits(g->gravity));
    for (size_t i = 0; i < g->nx * g->nz; ++i) {
        zshw_cell q = g->cells[i];
        hash = mix(mix(hash, real_bits(g->bed[i])), real_bits(q.h));
        hash = mix(mix(hash, real_bits(q.hu)), real_bits(q.hv));
    }
    return hash;
}
