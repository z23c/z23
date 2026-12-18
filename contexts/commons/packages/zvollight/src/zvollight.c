/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvl_internal.h"

#include <string.h>

static_assert(sizeof(zvl_rgba) == 4 * sizeof(float), "packed RGBA required");

bool zvl_rgba_valid(zvl_rgba v, float max_alpha)
{
    for (size_t c = 0; c < 3; ++c) {
        if (!(v.rgb[c] >= 0 && v.rgb[c] <= FLT_MAX)) {
            return false;
        }
    }
    return v.a >= 0 && v.a <= max_alpha;
}

bool zvl_pack(zvl_wide_rgba v, zvl_rgba *out)
{
    if (!(v.a >= 0 && v.a <= FLT_MAX)) {
        return false;
    }
    zvl_rgba packed = {.a = (float)v.a};
    for (size_t c = 0; c < 3; ++c) {
        if (!(v.rgb[c] >= 0 && v.rgb[c] <= FLT_MAX)) {
            return false;
        }
        packed.rgb[c] = (float)v.rgb[c];
    }
    *out = packed;
    return true;
}

typedef struct { size_t lo, hi; double fraction; } zvl_axis;

static zvl_axis lookup_axis(double position, size_t count)
{
    position = zvl_clamp(position, 0, (double)(count - 1));
    size_t lo = (size_t)position;
    size_t hi = lo + (lo < count - 1);
    return (zvl_axis){lo, hi, position - (double)lo};
}

static zvl_rgba rgba_mix(zvl_rgba a, zvl_rgba b, double t)
{
    zvl_rgba out = {.a = (float)zvl_mix(a.a, b.a, t)};
    for (size_t c = 0; c < 3; ++c) {
        out.rgb[c] = (float)zvl_mix(a.rgb[c], b.rgb[c], t);
    }
    return out;
}

static bool interpolate_row(const zvl_rgba *row, zvl_axis x, float max_alpha,
                            zvl_rgba *out)
{
    if (!zvl_rgba_valid(row[x.lo], max_alpha) || !zvl_rgba_valid(row[x.hi], max_alpha)) {
        return false;
    }
    *out = rgba_mix(row[x.lo], row[x.hi], x.fraction);
    return true;
}

static bool interpolate_plane(const zvl_grid *g, const zvl_rgba *plane,
                              zvl_axis x, zvl_axis y, float max_alpha,
                              zvl_rgba *out)
{
    zvl_rgba lo, hi;
    if (!interpolate_row(plane + y.lo * g->nx, x, max_alpha, &lo)
        || !interpolate_row(plane + y.hi * g->nx, x, max_alpha, &hi)) {
        return false;
    }
    *out = rgba_mix(lo, hi, y.fraction);
    return true;
}

bool zvl_trilinear(const zvl_grid *g, size_t depth, const zvl_rgba *cells,
                   zvl_vec3 index, float max_alpha, zvl_rgba *out)
{
    zvl_axis x = lookup_axis(index.x, g->nx);
    zvl_axis y = lookup_axis(index.y, g->ny);
    zvl_axis z = lookup_axis(index.z, depth);
    size_t stride = (size_t)g->nx * g->ny;
    zvl_rgba lo, hi;
    if (!interpolate_plane(g, cells + z.lo * stride, x, y, max_alpha, &lo)
        || !interpolate_plane(g, cells + z.hi * stride, x, y, max_alpha, &hi)) {
        return false;
    }
    *out = rgba_mix(lo, hi, z.fraction);
    return true;
}

bool zvl_sample_volume(const zvl_grid *g, const zvl_rgba *integrated,
                       size_t capacity, double u, double v, double view_z,
                       zvl_rgba *sample)
{
    zvl_projection p;
    if (!sample || !integrated || !isfinite(u) || !isfinite(v) || !isfinite(view_z)
        || !zvl_prepare(g, &p) || capacity < p.planes) {
        return false;
    }
    zvl_vec3 index = {zvl_clamp(u, 0, 1) * g->nx - 0.5,
                      zvl_clamp(v, 0, 1) * g->ny - 0.5,
                      zvl_slice(&p, zvl_clamp(view_z, g->near_z, g->far_z))};
    return zvl_trilinear(g, (size_t)g->nz + 1, integrated, index, 1, sample);
}

static bool medium_valid(zvl_medium m)
{
    return zvl_rgba_valid((zvl_rgba){{m.density, 0, 0}, m.albedo[0]}, 1)
        && m.albedo[1] >= 0 && m.albedo[1] <= 1
        && m.albedo[2] >= 0 && m.albedo[2] <= 1;
}

static bool volume_valid(zvl_fog_volume v)
{
    return zvl_position(v.center) && v.radius > 0 && isfinite(v.radius)
        && medium_valid(v.medium);
}

static bool scene_parameters_valid(const zvl_scene *s)
{
    return s->anisotropy > -1 && s->anisotropy < 1
        && medium_valid(s->height_fog.medium) && isfinite(s->height_fog.base_height)
        && isfinite(s->height_fog.falloff) && s->height_fog.falloff >= 0;
}

static bool scene_valid(const zvl_scene *s)
{
    if (!s || !scene_parameters_valid(s) || (s->volume_count && !s->volumes)
        || (s->light_count && !s->lights) || s->volume_count > SIZE_MAX / sizeof(zvl_fog_volume)
        || s->light_count > SIZE_MAX / sizeof(zvl_light)) {
        return false;
    }
    for (size_t i = 0; i < s->volume_count; ++i) {
        if (!volume_valid(s->volumes[i])) {
            return false;
        }
    }
    for (size_t i = 0; i < s->light_count; ++i) {
        if (!zvl_light_valid(s->lights[i])) {
            return false;
        }
    }
    return true;
}

typedef struct { const void *data; size_t bytes; } zvl_range;

static bool overlap(zvl_range a, zvl_range b)
{
    if (!a.bytes || !b.bytes) {
        return false;
    }
    uintptr_t start_a = (uintptr_t)a.data, start_b = (uintptr_t)b.data;
    if (start_a <= start_b) {
        return start_b - start_a < a.bytes;
    }
    return start_a - start_b < b.bytes;
}

static bool ranges_valid(const zvl_projection *p, const zvl_scene *s,
                         const zvl_history *h, size_t history_cells,
                         zvl_frame_buffers b)
{
    size_t raw_bytes = p->cells * sizeof(zvl_rgba);
    zvl_range outputs[] = {{b.raw, raw_bytes}, {b.filtered, raw_bytes},
                           {b.integrated, p->planes * sizeof(zvl_rgba)}};
    zvl_range inputs[] = {
        {p->grid, sizeof(*p->grid)}, {s, sizeof(*s)}, {h, h ? sizeof(*h) : 0},
        {h ? h->cells : NULL, history_cells * sizeof(zvl_rgba)},
        {s->volumes, s->volume_count * sizeof(zvl_fog_volume)},
        {s->lights, s->light_count * sizeof(zvl_light)}
    };
    for (size_t i = 0; i < sizeof(outputs) / sizeof(outputs[0]); ++i) {
        for (size_t j = 0; j < i; ++j) {
            if (overlap(outputs[i], outputs[j])) {
                return false;
            }
        }
        for (size_t j = 0; j < sizeof(inputs) / sizeof(inputs[0]); ++j) {
            if (overlap(outputs[i], inputs[j])) {
                return false;
            }
        }
    }
    return true;
}

static bool frame_capacity(const zvl_projection *p, zvl_frame_buffers b)
{
    return b.raw && b.filtered && b.integrated && b.raw_capacity >= p->cells
        && b.filtered_capacity >= p->cells && b.integrated_capacity >= p->planes;
}

static bool prepare_history(const zvl_history *h, zvl_projection *p)
{
    if (!h) {
        return true;
    }
    if (!h->cells || !zvl_prepare(&h->grid, p) || h->capacity < p->cells) {
        return false;
    }
    for (size_t i = 0; i < p->cells; ++i) {
        if (!zvl_rgba_valid(h->cells[i], FLT_MAX)) {
            return false;
        }
    }
    return true;
}

static bool inject(const zvl_projection *p, const zvl_scene *s, uint32_t frame,
                   zvl_rgba *raw)
{
    const zvl_grid *g = p->grid;
    zvl_vec3 shift = zvl_jitter(frame);
    size_t i = 0;
    for (size_t z = 0; z < g->nz; ++z) {
        for (size_t y = 0; y < g->ny; ++y) {
            for (size_t x = 0; x < g->nx; ++x, ++i) {
                zvl_vec3 f = {(double)x + shift.x, (double)y + shift.y,
                              (double)z + shift.z};
                zvl_vec3 world = zvl_unproject(p, f);
                zvl_wide_rgba medium;
                zvl_material(s, world, &medium);
                if (!zvl_lighting(s, g, world, medium, &raw[i])) {
                    return false;
                }
            }
        }
    }
    return true;
}

bool zvl_step_frame(const zvl_grid *g, const zvl_scene *s, uint32_t frame,
                    const zvl_history *h, float alpha, zvl_frame_buffers b)
{
    zvl_projection p, prev = {0};
    if (!(alpha >= 0 && alpha <= 1) || !zvl_prepare(g, &p)
        || !frame_capacity(&p, b) || !scene_valid(s)) {
        return false;
    }
    if (!prepare_history(h, &prev)) {
        return false;
    }
    if (!ranges_valid(&p, s, h, prev.cells, b) || !inject(&p, s, frame, b.raw)) {
        return false;
    }
    if (h && alpha < 1) {
        if (!zvl_reproject(&p, &prev, b.raw, h->cells, alpha, b.filtered)) {
            return false;
        }
    } else {
        memcpy(b.filtered, b.raw, p.cells * sizeof(*b.raw));
    }
    return zvl_integrate(&p, b.filtered, b.integrated);
}
