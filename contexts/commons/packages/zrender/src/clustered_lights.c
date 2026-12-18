/* SPDX-License-Identifier: Apache-2.0 */
#include "zrender/zrender.h"
#include <float.h>
#include <math.h>
#include <stddef.h>

static bool valid_grid(zrender_grid g)
{
    if (!g.x || g.x > 16 || !g.y || g.y > 9 || !g.z || g.z > 24)
        return false;
    return g.near_depth > 0 && g.far_depth > g.near_depth &&
           isfinite(g.far_depth) && g.tan_half_x > 0 && g.tan_half_y > 0 &&
           (double)g.tan_half_x * g.far_depth <= FLT_MAX &&
           (double)g.tan_half_y * g.far_depth <= FLT_MAX;
}

static void bounds(zrender_cluster *c, unsigned axis, unsigned i, unsigned n, double slope)
{
    double left = slope * (2.0 * i / n - 1);
    double right = slope * (2.0 * (i + 1) / n - 1);
    c->min[axis] = (float)(-left * (left < 0 ? c->min[2] : c->max[2]));
    c->max[axis] = (float)(-right * (right > 0 ? c->min[2] : c->max[2]));
}

bool zrender_clusters_build(zrender_clusters *out, zrender_grid g)
{
    if (!out || !valid_grid(g))
        return false;
    float depth[25] = {g.near_depth};
    for (unsigned k = 1; k <= g.z; ++k) {
        depth[k] = k == g.z ? g.far_depth : (float)(g.near_depth *
            pow((double)g.far_depth / g.near_depth, (double)k / g.z));
        if (depth[k] <= depth[k - 1])
            return false;
    }
    out->grid = g;
    out->written = out->overflow = 0;
    for (unsigned i = 0; i < g.x * g.y * g.z; ++i) {
        unsigned k = i / (g.x * g.y);
        zrender_cluster *c = &out->cells[i];
        *c = (zrender_cluster){0};
        c->min[2] = -depth[k + 1];
        c->max[2] = -depth[k];
        bounds(c, 0, i % g.x, g.x, g.tan_half_x);
        bounds(c, 1, i / g.x % g.y, g.y, g.tan_half_y);
    }
    return true;
}

/* Minimize squared distance to the frustum over depth. For each subset
 * of active side constraints try its quadratic minimum clamped to near/far.
 * Evaluating the true distance there also handles edges and corners. */
static bool intersects(zrender_grid g, const zrender_light *l)
{
    double x = fabs(l->center[0]), y = fabs(l->center[1]), z = -l->center[2];
    double a = g.tan_half_x, b = g.tan_half_y;
    for (unsigned i = 0; i < 4; ++i) {
        double u = i & 1 ? a : 0, v = i & 2 ? b : 0;
        double d = (z + u*x + v*y) / (1 + u*u + v*v);
        d = fmax(g.near_depth, fmin(g.far_depth, d));
        double dx = fmax(0, x - a*d), dy = fmax(0, y - b*d);
        if (dx*dx + dy*dy + (z-d)*(z-d) <= (double)l->radius * l->radius)
            return true;
    }
    return false;
}

static double gap2(const zrender_cluster *c, unsigned axis, double x)
{
    double d = x < c->min[axis] ? c->min[axis] - x :
               x > c->max[axis] ? x - c->max[axis] : 0;
    return d*d;
}

static void visit(zrender_clusters *out, const zrender_light *l, uint16_t id,
                  uint16_t *indices)
{
    zrender_grid g = out->grid;
    double r2 = (double)l->radius * l->radius;
    for (unsigned k = 0; k < g.z; ++k) {
        zrender_cluster *slice = out->cells + k * g.x * g.y;
        double dz = gap2(slice, 2, l->center[2]);
        if (dz > r2)
            continue;
        for (unsigned j = 0; j < g.y; ++j) {
            zrender_cluster *row = slice + j * g.x;
            double dy = gap2(row, 1, l->center[1]);
            if (dy + dz > r2)
                continue;
            for (unsigned i = 0; i < g.x; ++i) {
                zrender_cluster *c = row + i;
                if (gap2(c, 0, l->center[0]) + dy + dz > r2)
                    continue;
                if (!indices)
                    ++c->count;
                else if (c->count) {
                    indices[c->offset++] = id;
                    --c->count;
                }
            }
        }
    }
}

static bool valid_light(const zrender_light *l)
{
    return isfinite(l->radius) && l->radius >= 0 && isfinite(l->center[0]) &&
           isfinite(l->center[1]) && isfinite(l->center[2]);
}

static void reserve_lists(zrender_clusters *out, unsigned cells, uint32_t capacity)
{
    out->written = out->overflow = 0;
    for (unsigned i = 0; i < cells; ++i) {
        zrender_cluster *c = out->cells + i;
        c->offset = out->written;
        uint32_t room = capacity - out->written;
        uint32_t take = c->count < room ? c->count : room;
        c->dropped = c->count - take;
        out->overflow += c->dropped;
        out->written += take;
        c->count = take;
    }
}

/* During scatter the offset is the write cursor and count is remaining
 * room. Recover the original ranges from adjacent end cursors. */
static void scatter(zrender_clusters *out, const zrender_light *lights, unsigned n,
                    const bool *active, uint16_t *indices, unsigned cells)
{
    for (unsigned i = 0; i < n; ++i)
        if (active[i])
            visit(out, lights + i, i, indices);
    uint32_t start = 0;
    for (unsigned i = 0; i < cells; ++i) {
        zrender_cluster *c = out->cells + i;
        c->count = c->offset - start;
        c->offset = start;
        start += c->count;
    }
}

bool zrender_clusters_assign_lights(zrender_clusters *out, const zrender_light *lights,
                                    uint32_t n, uint16_t *indices, uint32_t capacity)
{
    if (!out || !valid_grid(out->grid) || n > ZRENDER_MAX_LIGHTS ||
        (n && !lights) || (capacity && !indices))
        return false;
    for (unsigned i = 0; i < n; ++i)
        if (!valid_light(lights + i))
            return false;
    zrender_grid g = out->grid;
    unsigned cells = g.x * g.y * g.z;
    for (unsigned i = 0; i < cells; ++i)
        out->cells[i].count = out->cells[i].dropped = 0;
    bool active[ZRENDER_MAX_LIGHTS];
    for (unsigned i = 0; i < n; ++i) {
        active[i] = intersects(g, lights + i);
        if (active[i])
            visit(out, lights + i, i, NULL);
    }
    reserve_lists(out, cells, capacity);
    if (out->written)
        scatter(out, lights, n, active, indices, cells);
    return true;
}
