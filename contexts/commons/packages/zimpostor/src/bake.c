/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zimpostor_internal.h"

typedef struct { zimp_vec normal; double limit; } clip_plane;
typedef struct {
    clip_plane planes[9];
    unsigned count;
    const zmat_pbr *material;
} volume;
typedef struct {
    double t;
    zimp_vec normal;
    const zmat_pbr *material;
} ray_hit;

static bool proxy_valid(const zimp_proxy *p)
{
    if (p->shape != ZIMP_BUILDING && p->shape != ZIMP_CONIFER)
        return false;
    struct zcol_vec3 c = p->bounds.center, e = p->half_extents;
    double radius = p->bounds.radius;
    if (!zimp_finite((zimp_vec){c.x, c.y, c.z}) || !isfinite(radius) || radius <= 0)
        return false;
    double hx = e.x / radius, hy = e.y / radius, hz = e.z / radius;
    return isfinite(hx) && isfinite(hy) && isfinite(hz) &&
           hx >= 1e-6 && hy >= 1e-6 && hz >= 1e-6 &&
           hx * hx + hy * hy + hz * hz <= 1.0 + 1e-12 &&
           zmat_pbr_validate(&p->surface) &&
           (p->shape == ZIMP_BUILDING || zmat_pbr_validate(&p->trunk));
}

static volume box(zimp_vec half, double center_y, const zmat_pbr *mat)
{
    return (volume){
        .planes = {{{1,0,0}, half.x}, {{-1,0,0}, half.x},
                   {{0,1,0}, half.y + center_y}, {{0,-1,0}, half.y - center_y},
                   {{0,0,1}, half.z}, {{0,0,-1}, half.z}},
        .count = 6, .material = mat
    };
}

static volume crown(zimp_vec half, double lower, double upper, const zmat_pbr *mat)
{
    const double d = 0x1.6a09e667f3bcdp-1;
    const zimp_oct ring[] = {{1,0}, {d,d}, {0,1}, {-d,d}, {-1,0}, {-d,-d}, {0,-1}, {d,-d}};
    volume result = {.count = 9, .material = mat};
    double slope = 1/(upper - lower);
    for (unsigned i = 0; i < 8; ++i) {
        zimp_vec n = {ring[i].u/half.x, slope, ring[i].v/half.z};
        result.planes[i] = (clip_plane){n, upper*slope};
    }
    result.planes[8] = (clip_plane){{0,-1,0}, -lower};
    return result;
}

static unsigned make_volumes(const zimp_proxy *p, volume volumes[3])
{
    double r = p->bounds.radius;
    zimp_vec h = {p->half_extents.x/r, p->half_extents.y/r, p->half_extents.z/r};
    if (p->shape == ZIMP_BUILDING) {
        volumes[0] = box(h, 0, &p->surface);
        return 1;
    }
    volumes[0] = box((zimp_vec){h.x*0.18, h.y*0.55, h.z*0.18}, -h.y*0.45, &p->trunk);
    volumes[1] = crown((zimp_vec){h.x*0.9, 0, h.z*0.9}, -0.55*h.y, 0.65*h.y, &p->surface);
    volumes[2] = crown((zimp_vec){h.x*0.68, 0, h.z*0.68}, -0.05*h.y, h.y, &p->surface);
    return 3;
}

/* Clip the capture ray to the convex volume and retain its entry face. */
static void trace(const volume *v, zimp_vec origin, zimp_vec dir, ray_hit *hit)
{
    double entry = -INFINITY, exit = hit->t;
    zimp_vec normal = {0};
    for (unsigned i = 0; i < v->count; ++i) {
        clip_plane p = v->planes[i];
        double rate = zimp_dot(p.normal, dir);
        double space = p.limit - zimp_dot(p.normal, origin);
        if (rate < 0) {
            double t = space/rate;
            if (t > entry) {
                entry = t;
                normal = p.normal;
            }
        } else if (rate > 0) {
            exit = fmin(exit, space/rate);
        } else if (space < 0) {
            return;
        }
        if (exit < entry)
            return;
    }
    if (entry <= exit && entry >= -1e-12 && entry < hit->t) {
        hit->t = fmax(0, entry);
        hit->normal = normal;
        hit->material = v->material;
    }
}

static ray_hit cast(const volume *volumes, unsigned count, zimp_basis b, double x, double y)
{
    zimp_vec origin = zimp_add_scaled(zimp_add_scaled(b.forward, b.right, x), b.up, y);
    zimp_vec dir = {-b.forward.x, -b.forward.y, -b.forward.z};
    ray_hit hit = {.t = 2 + 1e-12};
    for (unsigned i = 0; i < count; ++i) {
        if (volumes[i].material->base_color[3] > 0)
            trace(&volumes[i], origin, dir, &hit);
    }
    return hit;
}

static uint8_t unorm8(double v)
{
    return (uint8_t)round(zimp_clamp(v, 0, 1)*255);
}

static zimp_texel bake_pixel(const volume *volumes, unsigned count, zimp_basis b,
                             unsigned side, unsigned x, unsigned y)
{
    const double step = 2.0/side;
    ray_hit nearest = {.t = INFINITY};
    double coverage = 0, rgb[3] = {0};
    for (unsigned i = 0; i < 4; ++i) {
        double u = -1 + step*(x + ((i & 1) ? 0.75 : 0.25));
        double v = -1 + step*(y + ((i & 2) ? 0.75 : 0.25));
        ray_hit hit = cast(volumes, count, b, u, v);
        if (!hit.material)
            continue;
        double opacity = hit.material->base_color[3];
        coverage += opacity;
        for (unsigned c = 0; c < 3; ++c)
            rgb[c] += opacity*hit.material->base_color[c];
        if (hit.t < nearest.t)
            nearest = hit;
    }
    zimp_texel texel = {.alpha = unorm8(coverage*0.25)};
    if (texel.alpha) {
        zimp_oct normal = {0};
        if (zimp_dir_to_oct(FULL_OCTAHEDRON, nearest.normal, &normal) != ZCONTRACT_OK)
            normal = (zimp_oct){0, 0};
        for (unsigned c = 0; c < 3; ++c)
            texel.albedo[c] = unorm8(rgb[c]/coverage);
        texel.normal_oct[0] = unorm8(normal.u*0.5 + 0.5);
        texel.normal_oct[1] = unorm8(normal.v*0.5 + 0.5);
        texel.depth = (uint16_t)round(zimp_clamp(1 - nearest.t*0.5, 0, 1)*65535);
    }
    return texel;
}

enum zcontract_err zimp_bake_atlas(zimp_atlas_layout layout, const zimp_proxy *proxy,
                                   zimp_texel *texels, size_t capacity)
{
    size_t total = zimp_texel_count(layout);
    if (!total || !proxy || !texels)
        return ZCONTRACT_INVALID_ARG;
    if (capacity < total)
        return ZCONTRACT_CAPACITY;
    if (capacity > SIZE_MAX / sizeof *texels ||
        zimp_overlap(proxy, sizeof *proxy, texels, capacity*sizeof *texels) ||
        !proxy_valid(proxy))
        return ZCONTRACT_INVALID_ARG;

    volume volumes[3];
    unsigned count = make_volumes(proxy, volumes);
    unsigned side = layout.tile_side;
    unsigned frames = layout.views.grid*layout.views.grid;
    for (unsigned frame = 0; frame < frames; ++frame) {
        zimp_basis b = zimp_frame_basis(layout.views, frame);
        for (unsigned y = 0; y < side; ++y)
            for (unsigned x = 0; x < side; ++x)
                *texels++ = bake_pixel(volumes, count, b, side, x, y);
    }
    return ZCONTRACT_OK;
}
