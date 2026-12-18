/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "znb_internal.h"
#include <float.h>

typedef struct { double x0, y0, x1, y1; } footprint;
typedef struct { double height, dx, dy; } surface;

static bool valid_point(znb_vec p)
{
    return fabs(p.x) <= 1e9 && fabs(p.y) <= 1e9 && fabs(p.z) <= 1e9;
}

bool znb_valid_box(znb_box b)
{
    return valid_point(b.min) && valid_point(b.max)
        && b.min.x <= b.max.x && b.min.y <= b.max.y && b.min.z <= b.max.z;
}

bool znb_valid_geometry(const znb_geometry *g)
{
    if (!g || (g->triangle_count && !g->triangles) || (g->box_count && !g->boxes)
        || g->triangle_count > SIZE_MAX / sizeof *g->triangles
        || g->box_count > SIZE_MAX / sizeof *g->boxes)
        return false;
    for (size_t i = 0; i < g->triangle_count; ++i) {
        znb_triangle t = g->triangles[i];
        if (!valid_point(t.a) || !valid_point(t.b) || !valid_point(t.c))
            return false;
    }
    for (size_t i = 0; i < g->box_count; ++i)
        if (!znb_valid_box(g->boxes[i]))
            return false;
    return true;
}

static znb_vec plane(znb_triangle t)
{
    znb_vec u = {t.b.x - t.a.x, t.b.y - t.a.y, t.b.z - t.a.z};
    znb_vec v = {t.c.x - t.a.x, t.c.y - t.a.y, t.c.z - t.a.z};
    return (znb_vec){u.y * v.z - u.z * v.y, u.z * v.x - u.x * v.z,
                     u.x * v.y - u.y * v.x};
}

static bool walkable(znb_vec n, double slope)
{
    return n.z > 0 && hypot(n.x, n.y) <= n.z * slope * (1 + 4 * DBL_EPSILON);
}

static double orient(znb_vec a, znb_vec b, double x, double y)
{
    return (b.x - a.x) * (y - a.y) - (b.y - a.y) * (x - a.x);
}

static double plane_height(znb_vec a, znb_vec n, double x, double y)
{
    return a.z - (n.x * (x - a.x) + n.y * (y - a.y)) / n.z;
}

static bool triangle_near(znb_triangle t, footprint f)
{
    return fmin(t.a.x, fmin(t.b.x, t.c.x)) <= f.x1
        && fmax(t.a.x, fmax(t.b.x, t.c.x)) >= f.x0
        && fmin(t.a.y, fmin(t.b.y, t.c.y)) <= f.y1
        && fmax(t.a.y, fmax(t.b.y, t.c.y)) >= f.y0;
}

static surface triangle_support(znb_triangle t, double x, double y, double slope)
{
    if (!triangle_near(t, (footprint){x, y, x, y}))
        return (surface){.height = INFINITY};
    znb_vec n = plane(t);
    if (!walkable(n, slope))
        return (surface){.height = INFINITY};
    if (orient(t.a, t.b, x, y) < 0 || orient(t.b, t.c, x, y) < 0
        || orient(t.c, t.a, x, y) < 0)
        return (surface){.height = INFINITY};
    return (surface){plane_height(t.a, n, x, y), -n.x / n.z, -n.y / n.z};
}

static bool covers(znb_box b, double x, double y)
{
    return x >= b.min.x && x < b.max.x && y >= b.min.y && y < b.max.y;
}

static bool lower_support(surface a, surface b)
{
    if (a.height != b.height)
        return a.height < b.height;
    if (a.dx != b.dx)
        return a.dx < b.dx;
    return a.dy < b.dy;
}

static surface support(const znb_geometry *g, double x, double y, double slope)
{
    surface floor = {.height = INFINITY};
    for (size_t i = 0; i < g->triangle_count; ++i) {
        surface facet = triangle_support(g->triangles[i], x, y, slope);
        if (lower_support(facet, floor))
            floor = facet;
    }
    for (size_t i = 0; i < g->box_count; ++i)
        if (covers(g->boxes[i], x, y) && g->boxes[i].max.z <= floor.height)
            floor = (surface){.height = g->boxes[i].max.z};

    /* Each pass can only lift an embedded surface to a distinct box top. */
    double prior;
    do {
        prior = floor.height;
        for (size_t i = 0; i < g->box_count; ++i) {
            znb_box b = g->boxes[i];
            if (covers(b, x, y) && b.min.z <= floor.height && floor.height < b.max.z)
                floor = (surface){.height = b.max.z};
        }
    } while (floor.height > prior);
    return floor;
}

static double axis(znb_vec p, bool y)
{
    return y ? p.y : p.x;
}

/* Clip a triangle to the vertical voxel prism, retaining its z interval. */
static size_t clip(const znb_vec *in, size_t count, znb_vec *out,
                   bool y, double bound, double sign)
{
    size_t used = 0;
    znb_vec a = in[count - 1];
    for (size_t i = 0; i < count; ++i) {
        znb_vec b = in[i];
        double d0 = axis(a, y) - bound, d1 = axis(b, y) - bound;
        if ((d0 * sign > 0) != (d1 * sign > 0)) {
            double t = d0 / (d0 - d1);
            out[used++] = (znb_vec){a.x + t * (b.x - a.x), a.y + t * (b.y - a.y),
                                    a.z + t * (b.z - a.z)};
        }
        if (d1 * sign <= 0)
            out[used++] = b;
        a = b;
    }
    return used;
}

static bool has_area(const znb_vec *p, size_t count)
{
    double area = 0;
    for (size_t i = 2; i < count; ++i)
        area += orient(p[0], p[i - 1], p[i].x, p[i].y);
    return area != 0;
}

static bool has_extent(const znb_vec *p, size_t count)
{
    for (size_t i = 1; i < count; ++i)
        if (p[i].x != p[0].x || p[i].y != p[0].y)
            return true;
    return false;
}

static bool same_plane(znb_triangle t, znb_vec n, footprint f, surface floor)
{
    double x = (f.x0 + f.x1) / 2, y = (f.y0 + f.y1) / 2;
    return fabs(plane_height(t.a, n, x, y) - floor.height) <= 1e-8
        && fabs(-n.x / n.z - floor.dx) <= 1e-8
        && fabs(-n.y / n.z - floor.dy) <= 1e-8;
}

static bool on_far_face(znb_triangle t, footprint f)
{
    return (t.a.x == f.x1 && t.b.x == f.x1 && t.c.x == f.x1)
        || (t.a.y == f.y1 && t.b.y == f.y1 && t.c.y == f.y1);
}

static bool triangle_blocks(znb_triangle t, footprint f, surface floor,
                            double height, double slope)
{
    if (!triangle_near(t, f) || on_far_face(t, f))
        return false;
    znb_vec n = plane(t);
    if (walkable(n, slope) && same_plane(t, n, f, floor))
        return false;
    znb_vec points[2][8] = {{t.a, t.b, t.c}};
    double bounds[] = {f.x0, f.x1, f.y0, f.y1};
    size_t count = 3;
    for (size_t i = 0; i < 4 && count; ++i)
        count = clip(points[i % 2], count, points[1 - i % 2],
                     i >= 2, bounds[i], i % 2 ? 1 : -1);
    double lo = INFINITY, hi = -INFINITY;
    for (size_t i = 0; i < count; ++i) {
        lo = fmin(lo, points[0][i].z);
        hi = fmax(hi, points[0][i].z);
    }
    if (n.z != 0 ? !has_area(points[0], count) : !has_extent(points[0], count))
        return false;
    return hi > floor.height + 1e-8 && lo < floor.height + height;
}

static bool box_overlaps(znb_box b, footprint f)
{
    return b.max.x > f.x0 && b.min.x < f.x1 && b.max.y > f.y0 && b.min.y < f.y1;
}

static bool box_blocks(znb_box b, footprint f, double floor, double height)
{
    return b.max.z > floor && b.min.z < floor + height && box_overlaps(b, f);
}

static footprint cell_footprint(int x, int y, double radius)
{
    return (footprint){x - radius, y - radius, x + 1 + radius, y + 1 + radius};
}

static double voxel(const znb_geometry *g, const znb_config *c, int x, int y, double slope)
{
    surface ground = support(g, x + 0.5, y + 0.5, slope);
    double floor = ground.height;
    if (!isfinite(floor))
        return NAN;
    footprint f = cell_footprint(x, y, 0);
    for (size_t i = 0; i < g->box_count; ++i) {
        znb_box b = g->boxes[i];
        if (b.min.z <= floor && b.max.z - floor <= c->max_climb_m)
            continue;
        if (box_blocks(b, f, floor, c->agent_height_m))
            return NAN;
    }
    for (size_t i = 0; i < g->triangle_count; ++i)
        if (triangle_blocks(g->triangles[i], f, ground, c->agent_height_m, slope))
            return NAN;
    return floor;
}

bool znb_cylinder_hits(znb_box b, int x, int y, int side, double radius)
{
    double rx = (b.max.x - b.min.x) / 2, ry = (b.max.y - b.min.y) / 2;
    double cx = b.min.x + rx, cy = b.min.y + ry;
    double dx = fmax(0, fmax(x - cx, cx - (x + side)));
    double dy = fmax(0, fmax(y - cy, cy - (y + side)));
    return hypot(dx, dy) < fmin(rx, ry) + radius;
}

static bool obstacle_blocks(const znb_obstacle *o, const znb_config *c,
                            int x, int y, double floor)
{
    znb_box b = o->bounds;
    if ((o->kind == ZNB_DOOR && o->open) || b.max.z <= floor
        || b.min.z >= floor + c->agent_height_m)
        return false;
    if (o->kind == ZNB_CYLINDER)
        return znb_cylinder_hits(b, x, y, 1, c->agent_radius_m);
    return box_overlaps(b, cell_footprint(x, y, c->agent_radius_m));
}

static bool obstacles_block(const znb_cache *cache, int x, int y, double floor)
{
    for (size_t i = 0; i < cache->obstacle_capacity; ++i) {
        const znb_obstacle_slot *slot = &cache->obstacles[i];
        if (slot->used && obstacle_blocks(&slot->obstacle, &cache->config, x, y, floor))
            return true;
    }
    return false;
}

/* Halo samples come from static geometry even before adjacent tiles exist. */
static bool eroded(const znb_workspace *work, const znb_config *c, int x, int y, int halo)
{
    int width = c->tiles_x * ZNVM_SIDE, height = c->tiles_y * ZNVM_SIDE;
    if (x < halo || y < halo || x + halo >= width || y + halo >= height)
        return true;
    double floor = work->field[y][x];
    for (int dy = -halo; dy <= halo; ++dy) {
        for (int dx = -halo; dx <= halo; ++dx) {
            double ax = fabs((double)dx), ay = fabs((double)dy);
            double distance = hypot(fmax(0, ax - 1), fmax(0, ay - 1));
            if (distance >= c->agent_radius_m)
                continue;
            double climb = c->max_climb_m * fmax(1, ax + ay);
            if (!znb_step(floor, work->field[y + dy][x + dx], climb))
                return true;
        }
    }
    return false;
}

static void rasterize(const znb_config *c, const znb_geometry *g, int x, int y,
                      int halo, znb_workspace *work)
{
    int x0 = (int)fmax(0, x - halo), y0 = (int)fmax(0, y - halo);
    int x1 = (int)fmin(c->tiles_x * ZNVM_SIDE, x + ZNVM_SIDE + halo);
    int y1 = (int)fmin(c->tiles_y * ZNVM_SIDE, y + ZNVM_SIDE + halo);
    double slope = tan(c->max_slope_deg * (0.017453292519943295));
    for (int gy = y0; gy < y1; ++gy)
        for (int gx = x0; gx < x1; ++gx)
            work->field[gy][gx] = voxel(g, c, gx, gy, slope);
}

znb_status znb_prepare(const znb_cache *cache, const znb_geometry *geometry,
                       int tx, int ty, znb_workspace *work, znb_candidate *out)
{
    int x0 = tx * ZNVM_SIDE, y0 = ty * ZNVM_SIDE;
    int halo = (int)ceil(cache->config.agent_radius_m);
    rasterize(&cache->config, geometry, x0, y0, halo, work);
    memset(&out->tile, 0, sizeof out->tile);
    out->tile.tx = tx;
    out->tile.ty = ty;
    for (int y = 0; y < ZNVM_SIDE; ++y) {
        for (int x = 0; x < ZNVM_SIDE; ++x) {
            int gx = x0 + x, gy = y0 + y;
            double floor = work->field[gy][gx];
            if (isfinite(floor) && (eroded(work, &cache->config, gx, gy, halo)
                || obstacles_block(cache, gx, gy, floor)))
                floor = NAN;
            out->heights[y][x] = floor;
        }
    }
    return znb_rectangles(out, cache->config.max_climb_m);
}
