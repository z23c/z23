/* SPDX-License-Identifier: Apache-2.0 */
#include "zscene/zscene.h"

#include <math.h>

static bool axis(double p, double size, int32_t *out)
{
    double x = floor(p / size);
    if (!isfinite(x) || x < INT32_MIN || x > INT32_MAX)
        return false;
    *out = p < 0 && x == 0 ? -1 : (int32_t)x;
    return true;
}

bool zsc_cells_locate(const struct zsc_cell_grid *g, struct zsc_vec3 p,
                      struct zsc_coord *out)
{
    if (!g || !out || !isfinite(g->cell_size_m) || g->cell_size_m <= 0)
        return false;
    struct zsc_coord c;
    if (!axis(p.x, g->cell_size_m, &c.cx) ||
        !axis(p.y, g->cell_size_m, &c.cy) ||
        !axis(p.z, g->cell_size_m, &c.cz))
        return false;
    *out = c;
    return true;
}

static uint32_t distance_axis(int32_t a, int32_t b)
{
    int64_t d = (int64_t)a - b;
    return (uint32_t)(d < 0 ? -d : d);
}

static uint32_t radius(struct zsc_coord a, struct zsc_coord b)
{
    uint32_t x = distance_axis(a.cx, b.cx);
    uint32_t y = distance_axis(a.cy, b.cy);
    uint32_t z = distance_axis(a.cz, b.cz);
    uint32_t xy = x > y ? x : y;
    return xy > z ? xy : z;
}

static enum zsc_residency transition(enum zsc_residency old, bool full, bool lod,
                                     bool prefetch)
{
    if (!lod && !prefetch)
        return old == ZSC_UNLOADED || old == ZSC_UNLOADING ? ZSC_UNLOADED : ZSC_UNLOADING;
    if (old == ZSC_UNLOADED || old == ZSC_UNLOADING)
        return ZSC_LOADING;
    return full ? ZSC_ACTIVE_FULL : ZSC_ACTIVE_LOD;
}

static uint32_t budget(const struct zsc_cell_grid *g, enum zsc_residency state)
{
    if (state == ZSC_ACTIVE_FULL)
        return g->full_budget;
    return state == ZSC_ACTIVE_LOD ? g->lod_budget : 0;
}

bool zsc_cells_update_interest(struct zsc_cell_grid *g, struct zsc_vec3 p,
                               struct zsc_vec3 v, double seconds,
                               uint32_t full_radius, uint32_t lod_radius)
{
    struct zsc_coord here, ahead;
    if (!g || !g->cells || full_radius > lod_radius || !isfinite(seconds) ||
        seconds < 0 || !zsc_cells_locate(g, p, &here))
        return false;
    struct zsc_vec3 predicted = {
        fma(v.x, seconds, p.x), fma(v.y, seconds, p.y), fma(v.z, seconds, p.z)
    };
    if (!zsc_cells_locate(g, predicted, &ahead))
        return false;
    for (uint32_t i = 0; i < g->count; ++i) {
        struct zsc_cell *c = &g->cells[i];
        uint32_t d = radius(c->coord, here);
        c->prefetch = d > lod_radius && radius(c->coord, ahead) <= lod_radius;
        c->state = transition(c->state, d <= full_radius, d <= lod_radius, c->prefetch);
        c->budget = budget(g, c->state);
    }
    return true;
}
