/* SPDX-License-Identifier: Apache-2.0 */
#include "zbio_internal.h"
#include <string.h>

typedef struct zbio_point vec;
struct state {
    const struct zbio_scatter *cfg;
    vec *points;
    size_t *active, *grid;
    size_t width, height, used, live;
    uint64_t seed;
};

static double uniform(struct state *s)
{
    uint64_t x = (s->seed += UINT64_C(0x9e3779b97f4a7c15));
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return (double)((x ^ (x >> 31)) >> 11) * 0x1p-53;
}

static size_t cells(double span, double radius)
{
    double n = ceil(span / (0.7 * radius));
    return n >= 1 && n <= UINT32_MAX ? (size_t)n : 0;
}

size_t zbio_grid_size(const struct zbio_scatter *c)
{
    if (!c || !valid_point(c->min) || !valid_point(c->max) ||
        !(c->min_dist >= 1e-6 && c->min_dist <= 1e9))
        return 0;
    size_t w = cells(c->max.x-c->min.x, c->min_dist);
    size_t h = cells(c->max.z-c->min.z, c->min_dist);
    return w && h <= SIZE_MAX / sizeof(size_t) / w ? w*h : 0;
}

static bool filters(const struct zbio_scatter *c)
{
    if (c->road_count && !c->roads)
        return false;
    for (size_t i = 0; i < c->road_count; ++i) {
        double d, w;
        if (!zbio_road_distance(c->roads+i, c->min, &d, &w))
            return false;
    }
    return !c->sample || (c->min_elevation >= -1 && c->min_elevation <= c->max_elevation &&
           c->max_elevation <= 1 && c->max_slope >= 0 && c->max_slope <= 1 &&
           c->biome_mask && c->biome_mask < (1u << ZBIO_SURFACE_COUNT));
}

static bool habitat(const struct zbio_scatter *c, vec p)
{
    if (!c->sample)
        return true;
    struct zbio_site v = {0};
    struct zbio_surface surface;
    return c->sample(p, c->context, &v) &&
           zbio_surface_eval(v.elevation, v.temperature, v.moisture, v.slope, &surface) &&
           v.elevation >= c->min_elevation && v.elevation <= c->max_elevation &&
           v.slope <= c->max_slope && (c->biome_mask & (1u << surface.kind));
}

static bool clear(const struct zbio_scatter *c, vec p)
{
    for (size_t i = 0; i < c->road_count; ++i) {
        double d, w;
        if (!zbio_road_distance(c->roads+i, p, &d, &w) || !(d > 1e-5))
            return false;
    }
    return true;
}

/* A cell diagonal is strictly shorter than the radius. Cells three
   indices away are separated by at least 1.4 radii along one axis. */
static bool separated(const struct state *s, size_t x, size_t z, vec p)
{
    for (size_t j = z > 2 ? z-2 : 0; j <= z+2 && j < s->height; ++j) {
        for (size_t i = x > 2 ? x-2 : 0; i <= x+2 && i < s->width; ++i) {
            size_t k = s->grid[j*s->width+i];
            if (k) {
                vec q = s->points[k-1];
                if (hypot(p.x-q.x, p.z-q.z) <= s->cfg->min_dist)
                    return false;
            }
        }
    }
    return true;
}

static bool place(struct state *s, vec p)
{
    const struct zbio_scatter *c = s->cfg;
    if (!(p.x >= c->min.x && p.z >= c->min.z && p.x < c->max.x && p.z < c->max.z))
        return false;
    double step = 0.7 * c->min_dist;
    size_t x = (size_t)((p.x-c->min.x)/step), z = (size_t)((p.z-c->min.z)/step);
    if (x >= s->width || z >= s->height || s->grid[z*s->width+x] ||
        !separated(s,x,z,p) || !habitat(c,p) || !clear(c,p))
        return false;
    s->active[s->live++] = s->used;
    s->points[s->used++] = p;
    s->grid[z*s->width+x] = s->used;
    return true;
}

static void grow(struct state *s)
{
    size_t index = (size_t)(uniform(s)*s->live);
    vec center = s->points[s->active[index]];
    for (int i = 0; i < 30; ++i) {
        double a = uniform(s)*6.283185307179586;
        double r = s->cfg->min_dist * sqrt(1 + 3*uniform(s));
        if (place(s, (vec){center.x+r*cos(a), center.z+r*sin(a)}))
            return;
    }
    s->active[index] = s->active[--s->live];
}

bool zbio_scatter_points(const struct zbio_scatter *c, vec *points, size_t capacity,
                         size_t *active, size_t *grid, size_t grid_size, size_t *count)
{
    if (!count)
        return false;
    *count = 0;
    size_t n = zbio_grid_size(c);
    if (!n || !points || !capacity || !active || !grid || grid_size < n || !filters(c))
        return false;
    memset(grid, 0, n*sizeof *grid);
    size_t width = cells(c->max.x-c->min.x, c->min_dist);
    struct state s = {c, points, active, grid, width, n/width, 0, 0, c->seed};
    /* Bounded restarts reach disconnected habitat across wide roads. */
    for (int i = 0; i < 256 && s.used < capacity; ++i) {
        double x = c->min.x + uniform(&s)*(c->max.x-c->min.x);
        double z = c->min.z + uniform(&s)*(c->max.z-c->min.z);
        place(&s, (vec){x,z});
        while (s.live && s.used < capacity)
            grow(&s);
    }
    *count = s.used;
    return true;
}
