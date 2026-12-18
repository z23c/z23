/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "coast_internal.h"

#include <math.h>

typedef struct {
    zsh_xz point[3];
    double y[3];
} coast_triangle;

typedef struct {
    size_t x0, z0, x1, z1; /* Half-open range of quads. */
} quad_rect;

typedef struct {
    zsh_xz point, toward_land;
    double best;
    bool exact_contact;
} coast_search;

static coast_triangle triangle(const zsh_terrain *t, size_t x, size_t z, bool upper)
{
    size_t a = z * t->width + x;
    return (coast_triangle){
        .point = {{x, z}, {x + !upper, z + upper}, {x + 1, z + 1}},
        .y = {t->heights_m[a] - t->sea_level_m,
              t->heights_m[a + (upper ? t->width : 1)] - t->sea_level_m,
              t->heights_m[a + t->width + 1] - t->sea_level_m}
    };
}

static zsh_xz triangle_rise(coast_triangle tri)
{
    double first = tri.y[1] - tri.y[0], second = tri.y[2] - tri.y[1];
    return tri.point[1].x == tri.point[0].x ? (zsh_xz){second, first}
                                           : (zsh_xz){first, second};
}

zsh_bed zsh_bed_at(const zsh_terrain *t, zsh_xz grid)
{
    size_t x = (size_t)grid.x, z = (size_t)grid.z;
    if (x == t->width - 1) --x;
    if (z == t->height - 1) --z;
    double u = grid.x - (double)x, v = grid.z - (double)z;
    coast_triangle tri = triangle(t, x, z, v > u);
    double a = fmax(u, v), b = fmin(u, v);
    return (zsh_bed){
        .elevation = (1 - a) * tri.y[0] + (a - b) * tri.y[1] + b * tri.y[2],
        .rise = triangle_rise(tri)
    };
}

static zsh_xz unit(zsh_xz v)
{
    double scale = fmax(fabs(v.x), fabs(v.z));
    if (scale == 0) return (zsh_xz){0};
    double x = v.x / scale, z = v.z / scale;
    double len = hypot(x, z);
    return (zsh_xz){x / len, z / len};
}

static size_t crossings(coast_triangle tri, zsh_xz point, zsh_xz ends[3])
{
    size_t count = 0;
    for (size_t i = 0; i < 3; ++i) {
        size_t j = (i + 1) % 3;
        double a = tri.y[i], b = tri.y[j];
        zsh_xz p = {tri.point[i].x - point.x, tri.point[i].z - point.z};
        zsh_xz q = {tri.point[j].x - point.x, tri.point[j].z - point.z};
        if (a == 0) {
            ends[count++] = p;
        } else if ((a < 0 && b > 0) || (a > 0 && b < 0)) {
            double f = fmin(fabs(a), fabs(b)) / (fabs(a) + fabs(b));
            zsh_xz step = {tri.point[j].x - tri.point[i].x, tri.point[j].z - tri.point[i].z};
            ends[count++] = fabs(a) <= fabs(b) ? (zsh_xz){p.x + f * step.x, p.z + f * step.z}
                                               : (zsh_xz){q.x - f * step.x, q.z - f * step.z};
        }
    }
    return count;
}

static void consider_segment(coast_search *s, zsh_xz a, zsh_xz b, zsh_xz rise)
{
    if (hypot(a.x, a.z) > hypot(b.x, b.z)) {
        zsh_xz swap = a;
        a = b;
        b = swap;
    }
    zsh_xz ab = {b.x - a.x, b.z - a.z};
    zsh_xz along = unit(ab);
    double offset = fmin(hypot(ab.x, ab.z), fmax(0, -a.x * along.x - a.z * along.z));
    zsh_xz delta = {-a.x - offset * along.x, -a.z - offset * along.z};
    double dist = hypot(delta.x, delta.z);
    if (dist < s->best) {
        s->best = dist;
        s->exact_contact = dist == 0;
        s->toward_land = s->exact_contact ? unit(rise) : unit(delta);
    }
}

static void consider_triangle(coast_search *s, coast_triangle tri)
{
    zsh_xz ends[3];
    size_t count = crossings(tri, s->point, ends);
    if (count == 0) return;
    zsh_xz rise = triangle_rise(tri);
    consider_segment(s, ends[0], ends[count == 1 ? 0 : 1], rise);
    if (count == 3) {
        consider_segment(s, ends[1], ends[2], rise);
        consider_segment(s, ends[2], ends[0], rise);
    }
}

static bool has_contour(const zsh_coast *c, quad_rect r)
{
    const size_t *p = c->contour_index;
    size_t w = c->terrain.width;
    return p[r.z1 * w + r.x1] - p[r.z0 * w + r.x1] !=
           p[r.z1 * w + r.x0] - p[r.z0 * w + r.x0];
}

static double rect_distance(zsh_xz p, quad_rect r)
{
    double dx = fmax(0, fmax((double)r.x0 - p.x, p.x - (double)r.x1));
    double dz = fmax(0, fmax((double)r.z0 - p.z, p.z - (double)r.z1));
    return hypot(dx, dz);
}

static void search_rect(const zsh_coast *c, quad_rect r, coast_search *s)
{
    if (rect_distance(s->point, r) > s->best || !has_contour(c, r)) return;
    size_t w = r.x1 - r.x0, h = r.z1 - r.z0;
    if (w == 1 && h == 1) {
        consider_triangle(s, triangle(&c->terrain, r.x0, r.z0, false));
        consider_triangle(s, triangle(&c->terrain, r.x0, r.z0, true));
        return;
    }
    quad_rect a = r, b = r;
    if (w >= h) a.x1 = b.x0 = r.x0 + w / 2;
    else a.z1 = b.z0 = r.z0 + h / 2;
    if (rect_distance(s->point, a) <= rect_distance(s->point, b)) {
        search_rect(c, a, s);
        search_rect(c, b, s);
    } else {
        search_rect(c, b, s);
        search_rect(c, a, s);
    }
}

zsh_cell zsh_distance_at(const zsh_coast *c, zsh_xz grid, zsh_bed bed, double bound)
{
    if (bed.elevation == 0) {
        zsh_xz normal = unit(bed.rise);
        return (zsh_cell){0, normal.x, normal.z};
    }
    quad_rect r = {0, 0, c->terrain.width - 1, c->terrain.height - 1};
    /* One extra grid interval protects the chamfer upper bound from rounding. */
    double limit = bound + 1;
    coast_search s = {.point = grid, .best = limit};
    double sign = bed.elevation < 0 ? -1 : 1;
    if (!has_contour(c, r))
        return (zsh_cell){sign * hypot((double)r.x1, (double)r.z1) * c->terrain.cell_size_m, 0, 0};
    search_rect(c, r, &s);
    double magnitude = s.best * c->terrain.cell_size_m;
    /* Keep a representable sign even when a subcell distance rounds to zero. */
    if (magnitude == 0) magnitude = nextafter(0, 1);
    double direction = s.exact_contact ? 1 : sign;
    return (zsh_cell){sign * magnitude, direction * s.toward_land.x, direction * s.toward_land.z};
}
