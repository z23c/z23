/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

zs_vec zrm_add(zs_vec a, zs_vec b)
{
    return (zs_vec){a.x + b.x, a.y + b.y, a.z + b.z};
}

zs_vec zrm_sub(zs_vec a, zs_vec b)
{
    return (zs_vec){a.x - b.x, a.y - b.y, a.z - b.z};
}

zs_vec zrm_mul(zs_vec a, double k)
{
    return (zs_vec){a.x * k, a.y * k, a.z * k};
}

zs_vec zrm_mix(zs_vec a, zs_vec b, double t)
{
    return zrm_add(a, zrm_mul(zrm_sub(b, a), t));
}

double zrm_length(zs_vec a)
{
    return hypot(hypot(a.x, a.z), a.y);
}

bool zrm_finite(zs_vec a)
{
    return isfinite(a.x) && isfinite(a.y) && isfinite(a.z);
}

double zrm_smooth(double t)
{
    t = fmax(0, fmin(1, t));
    return t * t * (3 - 2 * t);
}

double zrm_left(const zrm_segment_desc *s)
{
    return -((double)(s->edge.lanes - s->forward_lanes)) * s->lane_width - s->shoulder_width;
}

double zrm_right(const zrm_segment_desc *s)
{
    return s->forward_lanes * s->lane_width + s->shoulder_width;
}

zrm_point zrm_offset(zrm_row row, double t, double rise)
{
    zs_vec p = zrm_add(row.p, zrm_mul(row.lateral, t));
    p.y += rise;
    return (zrm_point){p, row.s, t};
}

static zs_vec cross(zs_vec a, zs_vec b)
{
    return (zs_vec){a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z,
                    a.x * b.y - a.y * b.x};
}

static bool deck(zrm_surface_kind kind)
{
    return kind != ZRM_TUNNEL_LINER && kind != ZRM_EMBANKMENT;
}

bool zrm_face(zrm_output *o, zrm_point a, zrm_point b, zrm_point c,
              zrm_surface_kind kind, zrm_structure structure, uint32_t lane)
{
    zs_vec n = cross(zrm_sub(b.p, a.p), zrm_sub(c.p, a.p));
    double len = zrm_length(n);
    if (!(len > 0) || !isfinite(len) || (deck(kind) && n.y == 0))
        return false;
    if (deck(kind) && n.y < 0) {
        zrm_point swap = b;
        b = c;
        c = swap;
        n = zrm_mul(n, -1);
    }
    if (o->vertex_cap - o->vertex_count < 3 || o->triangle_count == o->triangle_cap)
        return false;
    n = (zs_vec){n.x / len, n.y / len, n.z / len};
    if (deck(kind) && !(n.y > 0))
        return false;
    uint32_t at = (uint32_t)o->vertex_count;
    o->triangles[o->triangle_count++] = (zrm_triangle){{at, at + 1, at + 2}, lane, kind, structure};
    zrm_point face[] = {a, b, c};
    for (size_t i = 0; i < 3; ++i)
        o->vertices[o->vertex_count++] = (zrm_vertex){face[i].p, n, face[i].u, face[i].v};
    return true;
}

bool zrm_quad(zrm_output *o, zrm_point a, zrm_point b, zrm_point c, zrm_point d,
              zrm_surface_kind kind, zrm_structure structure, uint32_t lane)
{
    if (deck(kind)) {
        zs_vec ac = zrm_sub(c.p, a.p);
        double first = cross(zrm_sub(b.p, a.p), ac).y;
        double second = cross(ac, zrm_sub(d.p, a.p)).y;
        if ((first > 0) != (second > 0))
            return false;
    }
    return zrm_face(o, a, b, c, kind, structure, lane) &&
           zrm_face(o, a, c, d, kind, structure, lane);
}

static bool nav_triangle(zrm_output *o, zs_vec a, zs_vec b, zs_vec c)
{
    double area = cross(zrm_sub(c, a), zrm_sub(b, a)).y;
    if (o->nav_count == o->nav_cap || !isfinite(area) || area == 0)
        return false;
    if (area < 0) {
        zs_vec swap = b;
        b = c;
        c = swap;
    }
    o->nav[o->nav_count++] = (znvm_polygon){3, {{a.x, a.z}, {b.x, b.z}, {c.x, c.z}}};
    return true;
}

bool zrm_nav_quad(zrm_output *o, zrm_point a, zrm_point b, zrm_point c, zrm_point d)
{
    return nav_triangle(o, a.p, b.p, c.p) && nav_triangle(o, a.p, c.p, d.p);
}

bool zrm_bound_range(zrm_output *o, size_t first)
{
    if (o->bounds_count == o->bounds_cap)
        return false;
    zrm_bounds box = {INFINITY, INFINITY, -INFINITY, -INFINITY, first, o->triangle_count - first, 0, 0};
    for (size_t i = first; i < o->triangle_count; ++i) {
        const zrm_triangle *t = &o->triangles[i];
        if (!deck(t->kind))
            continue;
        for (size_t j = 0; j < 3; ++j) {
            zs_vec p = o->vertices[t->index[j]].position;
            box.min_x = fmin(box.min_x, p.x);
            box.max_x = fmax(box.max_x, p.x);
            box.min_z = fmin(box.min_z, p.z);
            box.max_z = fmax(box.max_z, p.z);
        }
    }
    o->bounds[o->bounds_count++] = box;
    return true;
}

static size_t branch(zrm_output *o, size_t first, size_t count)
{
    if (count == 1)
        return first;
    size_t half = count / 2;
    size_t left = branch(o, first, half);
    size_t right = branch(o, first + half, count - half);
    zrm_bounds a = o->bounds[left], b = o->bounds[right];
    size_t id = o->bounds_count++;
    o->bounds[id] = (zrm_bounds){fmin(a.min_x, b.min_x), fmin(a.min_z, b.min_z),
                                fmax(a.max_x, b.max_x), fmax(a.max_z, b.max_z),
                                0, 0, left, right};
    return id;
}

bool zrm_build_bounds(zrm_output *o)
{
    size_t leaves = o->bounds_count;
    if (!leaves || leaves - 1 > o->bounds_cap - leaves)
        return false;
    branch(o, 0, leaves);
    return true;
}

static void hit(const zrm_output *o, const zrm_triangle *t, double x, double z,
                zrm_surface *best)
{
    const zrm_vertex *v = o->vertices;
    zs_vec a = v[t->index[0]].position;
    zs_vec ab = zrm_sub(v[t->index[1]].position, a), ac = zrm_sub(v[t->index[2]].position, a);
    double det = cross(ab, ac).y;
    double u = ((z - a.z) * ac.x - (x - a.x) * ac.z) / det;
    double w = (ab.z * (x - a.x) - ab.x * (z - a.z)) / det;
    const double epsilon = 1e-12;
    if (u < -epsilon || w < -epsilon || u + w > 1 + epsilon)
        return;
    double y = a.y + u * ab.y + w * ac.y;
    if (y > best->height)
        *best = (zrm_surface){y, v[t->index[0]].normal, t->kind, t->structure, t->lane_id};
}

static void find(const zrm_output *o, size_t id, double x, double z, zrm_surface *best)
{
    const double e = 1e-10;
    const zrm_bounds *b = &o->bounds[id];
    if (x < b->min_x - e || x > b->max_x + e || z < b->min_z - e || z > b->max_z + e)
        return;
    /* Each sweep band or junction emits a leaf with count > 0. */
    if (b->count == 0) {
        find(o, b->left, x, z, best);
        find(o, b->right, x, z, best);
        return;
    }
    for (size_t i = b->first; i < b->first + b->count; ++i) {
        const zrm_triangle *t = &o->triangles[i];
        if (deck(t->kind))
            hit(o, t, x, z, best);
    }
}

bool zrm_sample_surface(const zrm_output *o, double x, double z, zrm_surface *surface)
{
    if (!o || !surface || !o->bounds_count || !isfinite(x) || !isfinite(z))
        return false;
    zrm_surface best = {.height = -INFINITY};
    find(o, o->bounds_count - 1, x, z, &best);
    if (!isfinite(best.height))
        return false;
    *surface = best;
    return true;
}
