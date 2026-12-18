/* SPDX-License-Identifier: Apache-2.0 */
#include "zfluid/zfluid.h"

#include <string.h>

static uint64_t zfl_mix(uint64_t h, uint32_t value)
{
    h ^= (uint64_t)value;
    h *= UINT64_C(0x100000001b3);
    return h ^ (h >> 29);
}

static uint64_t zfl_digest_floats(uint64_t h, const float *field, uint32_t n)
{
    for (uint32_t i = 0u; i < n; ++i) {
        uint32_t bits;
        memcpy(&bits, &field[i], sizeof bits);
        h = zfl_mix(h, bits);
    }
    return h;
}

uint64_t zfl_digest2d(const zfl_grid2d *g)
{
    uint64_t h = UINT64_C(0xcbf29ce484222325);
    uint32_t n;
    if (g == NULL || g->width < 3u || g->height < 3u ||
        g->width > ZFL2D_MAX || g->height > ZFL2D_MAX)
        return 0u;
    n = g->width * g->height;
    h = zfl_mix(zfl_mix(h, g->width), g->height);
    h = zfl_digest_floats(h, g->u, n);
    h = zfl_digest_floats(h, g->v, n);
    h = zfl_digest_floats(h, g->density, n);
    h = zfl_digest_floats(h, g->temperature, n);
    h = zfl_digest_floats(h, g->fuel, n);
    for (uint32_t i = 0u; i < n; ++i)
        h = zfl_mix(h, g->solid[i]);
    return h;
}

uint64_t zfl_digest3d(const zfl_grid3d *g)
{
    uint64_t h = UINT64_C(0xcbf29ce484222325);
    uint32_t n;
    if (g == NULL || g->width < 3u || g->height < 3u || g->depth < 3u ||
        g->width > ZFL3D_MAX || g->height > ZFL3D_MAX || g->depth > ZFL3D_MAX)
        return 0u;
    n = g->width * g->height * g->depth;
    h = zfl_mix(zfl_mix(zfl_mix(h, g->width), g->height), g->depth);
    h = zfl_digest_floats(h, g->u, n);
    h = zfl_digest_floats(h, g->v, n);
    h = zfl_digest_floats(h, g->w, n);
    h = zfl_digest_floats(h, g->density, n);
    h = zfl_digest_floats(h, g->temperature, n);
    h = zfl_digest_floats(h, g->fuel, n);
    for (uint32_t i = 0u; i < n; ++i)
        h = zfl_mix(h, g->solid[i]);
    return h;
}
