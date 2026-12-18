/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zsdf_private.h"

zsdf_bounds zsdf_object_bounds(const zsdf_object *o)
{
    zsdf_vec3 h = zsdf_object_half(o);
    return (zsdf_bounds){zsdf_sub(o->center, h), zsdf_add(o->center, h)};
}

static bool grid_ready(zsdf_grid g)
{
    size_t n = zsdf_volume(g.nx, g.ny, g.nz);
    return g.samples && n && n <= g.count &&
           g.nx >= 2 && g.ny >= 2 && g.nz >= 2 &&
           g.nx <= ZSDF_MAX_SIDE && g.ny <= ZSDF_MAX_SIDE && g.nz <= ZSDF_MAX_SIDE &&
           isfinite(g.slope) && g.slope > 0;
}

static bool object_ready(const zsdf_object *o)
{
    if (!o || !zsdf_finite(o->center)) return false;
    zsdf_vec3 h = zsdf_object_half(o);
    if (!zsdf_finite(h) || h.x <= 0 || h.y <= 0 || h.z <= 0) return false;
    if (!zsdf_bounds_valid(zsdf_object_bounds(o))) return false;
    if (o->shape == ZSDF_GRID) return grid_ready(o->grid);
    return o->shape == ZSDF_SPHERE || o->shape == ZSDF_BOX;
}

static bool grid_sample_valid(zsdf_grid g, uint32_t x, uint32_t y, uint32_t z)
{
    float d = g.samples[zsdf_index(x, y, z, g.nx, g.ny)];
    bool edge = x == 0 || y == 0 || z == 0 || x == g.nx - 1 ||
                y == g.ny - 1 || z == g.nz - 1;
    return isfinite(d) && (d >= 0 || !edge);
}

bool zsdf_object_valid(const zsdf_object *o)
{
    if (!object_ready(o)) return false;
    if (o->shape != ZSDF_GRID) return true;
    zsdf_grid g = o->grid;
    for (uint32_t z = 0; z < g.nz; ++z)
        for (uint32_t y = 0; y < g.ny; ++y)
            for (uint32_t x = 0; x < g.nx; ++x)
                if (!grid_sample_valid(g, x, y, z)) return false;
    return true;
}

static float box_distance(zsdf_vec3 p, zsdf_vec3 half)
{
    zsdf_vec3 q = zsdf_sub(zsdf_v(fabsf(p.x), fabsf(p.y), fabsf(p.z)), half);
    return zsdf_length(zsdf_nonnegative(q)) +
           fminf(0, fmaxf(q.x, fmaxf(q.y, q.z)));
}

static float trilinear(const float *samples, uint32_t nx, uint32_t ny, uint32_t nz,
                       zsdf_vec3 q)
{
    uint32_t x = (uint32_t)fminf(q.x, (float)(nx - 2));
    uint32_t y = (uint32_t)fminf(q.y, (float)(ny - 2));
    uint32_t z = (uint32_t)fminf(q.z, (float)(nz - 2));
    size_t base = zsdf_index(x, y, z, nx, ny);
    size_t plane = (size_t)nx * ny;
    float rows[4];
    for (unsigned i = 0; i < 4; ++i) {
        size_t row = base + (i / 2u) * plane + (i % 2u) * nx;
        rows[i] = zsdf_mix(samples[row], samples[row + 1], q.x - (float)x);
    }
    float a = zsdf_mix(rows[0], rows[1], q.y - (float)y);
    float b = zsdf_mix(rows[2], rows[3], q.y - (float)y);
    return zsdf_mix(a, b, q.z - (float)z);
}

static float grid_distance(const zsdf_object *o, zsdf_vec3 p)
{
    zsdf_vec3 h = o->half;
    zsdf_vec3 clamped = zsdf_v(zsdf_clamp(p.x, -h.x, h.x),
                               zsdf_clamp(p.y, -h.y, h.y),
                               zsdf_clamp(p.z, -h.z, h.z));
    zsdf_grid g = o->grid;
    zsdf_vec3 q = zsdf_v((clamped.x / h.x + 1) * 0.5f * (float)(g.nx - 1),
                         (clamped.y / h.y + 1) * 0.5f * (float)(g.ny - 1),
                         (clamped.z / h.z + 1) * 0.5f * (float)(g.nz - 1));
    return trilinear(g.samples, g.nx, g.ny, g.nz, q) +
           zsdf_length(zsdf_sub(p, clamped));
}

static float object_distance(const zsdf_object *o, zsdf_vec3 p)
{
    p = zsdf_sub(p, o->center);
    switch (o->shape) {
    case ZSDF_SPHERE: return zsdf_length(p) - o->half.x;
    case ZSDF_BOX: return box_distance(p, o->half);
    case ZSDF_GRID: return grid_distance(o, p);
    }
    return NAN;
}

float zsdf_object_distance(const zsdf_object *o, zsdf_vec3 p)
{
    return object_ready(o) && zsdf_finite(p) ? object_distance(o, p) : NAN;
}

zsdf_vec3 zsdf_object_normal(const zsdf_object *o, zsdf_vec3 p, float e)
{
    if (!object_ready(o) || !zsdf_finite(p) || !(e > 0) || !isfinite(e))
        return (zsdf_vec3){0};
    if (o->shape == ZSDF_SPHERE) return zsdf_unit(zsdf_sub(p, o->center));
    const zsdf_vec3 x = {e, 0, 0}, y = {0, e, 0}, z = {0, 0, e};
    return zsdf_unit(zsdf_v(
        object_distance(o, zsdf_add(p, x)) - object_distance(o, zsdf_sub(p, x)),
        object_distance(o, zsdf_add(p, y)) - object_distance(o, zsdf_sub(p, y)),
        object_distance(o, zsdf_add(p, z)) - object_distance(o, zsdf_sub(p, z))));
}

static float lipschitz(const zsdf_object *o)
{
    return o->shape == ZSDF_GRID ? o->grid.slope + 1 : 1;
}

static float bounded_distance(const zsdf_object *o, zsdf_vec3 p, float d)
{
    if (o->shape != ZSDF_GRID) return d;
    float bounds = box_distance(zsdf_sub(p, o->center), o->half);
    return fmaxf(d / lipschitz(o), bounds);
}

static bool clip_level_valid(const zsdf_clipmap_level *l)
{
    if (!l->samples || !zsdf_lattice_valid(l->origin, l->spacing, l->side))
        return false;
    size_t cells = zsdf_volume(l->side, l->side, l->side);
    return cells && cells <= l->count && isfinite(l->band) && l->band > 0;
}

static bool clip_level_ok(const void *p)
{
    return clip_level_valid(p);
}

static bool clip_valid(const zsdf_clipmap *c)
{
    return c && zsdf_levels_ok(c->levels, c->count, sizeof *c->levels, clip_level_ok);
}

static float bake_sample(const zsdf_object *objects, size_t count, zsdf_vec3 p,
                         float band)
{
    float distance = band;
    for (size_t i = 0; i < count; ++i) {
        float bounds = box_distance(zsdf_sub(p, objects[i].center), zsdf_object_half(&objects[i]));
        if (bounds >= band) continue;
        float d = object_distance(&objects[i], p);
        distance = fminf(distance, bounded_distance(&objects[i], p, d));
    }
    return fmaxf(-band, distance);
}

static void update_level(zsdf_clipmap_level *l, const zsdf_object *objects,
                         size_t count, const zsdf_bounds *dirty)
{
    uint32_t lo[3] = {0}, hi[3] = {l->side, l->side, l->side};
    if (dirty) {
        zsdf_vec3 a = zsdf_coords(dirty->min, l->origin, l->spacing);
        zsdf_vec3 b = zsdf_coords(dirty->max, l->origin, l->spacing);
        float margin = l->band / l->spacing + 1;
        for (unsigned i = 0; i < 3; ++i) {
            float start = floorf(zsdf_component(a, i) - margin);
            float end = ceilf(zsdf_component(b, i) + margin) + 1;
            lo[i] = (uint32_t)zsdf_clamp(start, 0, (float)l->side);
            hi[i] = (uint32_t)zsdf_clamp(end, 0, (float)l->side);
        }
    }
    for (uint32_t z = lo[2]; z < hi[2]; ++z)
        for (uint32_t y = lo[1]; y < hi[1]; ++y)
            for (uint32_t x = lo[0]; x < hi[0]; ++x) {
                zsdf_vec3 p = zsdf_lattice(l->origin, l->spacing, x, y, z);
                l->samples[zsdf_index(x, y, z, l->side, l->side)] =
                    bake_sample(objects, count, p, l->band);
            }
}

bool zsdf_clipmap_update(zsdf_clipmap *c, const zsdf_object *objects,
                         size_t count, const zsdf_bounds *dirty)
{
    if (!clip_valid(c) || (count && !objects) || (dirty && !zsdf_bounds_valid(*dirty)))
        return false;
    for (size_t i = 0; i < count; ++i)
        if (!object_ready(&objects[i])) return false;
    for (size_t i = 0; i < c->count; ++i) update_level(&c->levels[i], objects, count, dirty);
    return true;
}

static float clip_sample(const zsdf_clipmap_level *l, zsdf_vec3 p)
{
    zsdf_vec3 q = zsdf_coords(p, l->origin, l->spacing);
    zsdf_bounds limits = {{0}, {(float)(l->side - 1), (float)(l->side - 1),
                               (float)(l->side - 1)}};
    if (!zsdf_inside(limits, q)) return NAN;
    return trilinear(l->samples, l->side, l->side, l->side, q);
}

float zsdf_clipmap_distance(const zsdf_clipmap *c, zsdf_vec3 p)
{
    if (!clip_valid(c) || !zsdf_finite(p)) return NAN;
    float finest = INFINITY, d = NAN;
    for (size_t i = 0; i < c->count; ++i) {
        const zsdf_clipmap_level *l = &c->levels[i];
        if (l->spacing >= finest) continue;
        float sample = clip_sample(l, p);
        if (isfinite(sample)) {
            d = sample;
            finest = l->spacing;
        }
    }
    return d;
}

static float clip_clearance(const zsdf_clipmap *c, zsdf_vec3 p)
{
    float lower = 0;
    if (!c || !c->levels) return lower;
    for (size_t i = 0; i < c->count; ++i) {
        const zsdf_clipmap_level *l = &c->levels[i];
        if (!clip_level_valid(l)) continue;
        /* Trilinear weights bound the mean corner distance by sqrt(3)/2
           spacings. Round the bound up. */
        lower = fmaxf(lower, clip_sample(l, p) - 0.875f * l->spacing);
    }
    return lower;
}

typedef struct { float distance, step; size_t object; } trace_sample;

static trace_sample sample_scene(const zsdf_scene *scene, zsdf_vec3 p, float radius)
{
    trace_sample s = {INFINITY, INFINITY, SIZE_MAX};
    for (size_t i = 0; i < scene->count; ++i) {
        const zsdf_object *o = &scene->objects[i];
        float raw = object_distance(o, p);
        float d = radius > 0 ? bounded_distance(o, p, raw) : raw;
        if (d < s.distance) {
            s.distance = d;
            s.object = i;
        }
        float step = radius > 0 ? d - radius : d / lipschitz(o);
        s.step = fminf(s.step, step);
    }
    return s;
}

static zsdf_vec3 grid_surface(const zsdf_object *o, zsdf_vec3 p, float e)
{
    zsdf_bounds b = zsdf_object_bounds(o);
    p = zsdf_v(zsdf_clamp(p.x, b.min.x, b.max.x), zsdf_clamp(p.y, b.min.y, b.max.y),
               zsdf_clamp(p.z, b.min.z, b.max.z));
    for (unsigned i = 0; i < 8; ++i) {
        float d = object_distance(o, p);
        if (fabsf(d) <= e) break;
        zsdf_vec3 n = zsdf_object_normal(o, p, e);
        float slope = (object_distance(o, zsdf_add(p, zsdf_scale(n, e))) -
                       object_distance(o, zsdf_sub(p, zsdf_scale(n, e)))) / (2 * e);
        if (!(slope > 0)) break;
        zsdf_vec3 next = zsdf_sub(p, zsdf_scale(n, d / slope));
        if (!zsdf_inside(b, next) || fabsf(object_distance(o, next)) >= fabsf(d)) break;
        p = next;
    }
    return p;
}

static void finish_hit(zsdf_hit *hit, const zsdf_scene *scene, trace_sample s,
                       zsdf_vec3 dir, float epsilon, float radius)
{
    const zsdf_object *o = &scene->objects[s.object];
    hit->status = ZSDF_HIT;
    hit->obj_id = s.object;
    if (o->shape == ZSDF_GRID && s.distance > 0)
        hit->position = grid_surface(o, hit->position, epsilon);
    hit->normal = zsdf_object_normal(o, hit->position, epsilon);
    if (zsdf_dot(hit->normal, hit->normal) == 0) hit->normal = zsdf_scale(dir, -1);
    if (s.distance > 0 && o->shape != ZSDF_GRID)
        hit->position = zsdf_sub(hit->position, zsdf_scale(hit->normal, s.distance));
    if (s.distance <= 0 || radius == 0) hit->visibility = 0;
}

static float march_step(zsdf_hit *hit, const zsdf_scene *scene, zsdf_vec3 dir,
                        float radius, zsdf_trace_opts opts)
{
    float lower = clip_clearance(scene->clipmap, hit->position);
    if (lower > 2 * radius + opts.epsilon) return lower - radius;
    trace_sample s = sample_scene(scene, hit->position, radius);
    if (radius > 0)
        hit->visibility = fminf(hit->visibility, zsdf_clamp(s.distance / radius / 2, 0, 1));
    if (s.object != SIZE_MAX && s.distance <= radius + opts.epsilon) {
        finish_hit(hit, scene, s, dir, opts.epsilon, radius);
        return 0;
    }
    return s.step;
}

zsdf_hit zsdf_trace_cone(const zsdf_scene *scene, zsdf_vec3 origin, zsdf_vec3 direction,
                        float slope, zsdf_trace_opts opts)
{
    zsdf_hit hit = {.status = ZSDF_TRACE_INVALID, .obj_id = SIZE_MAX, .visibility = 1};
    if (!zsdf_scene_valid(scene) || !zsdf_trace_valid(opts) || !zsdf_finite(origin) ||
        !zsdf_finite(direction) || !isfinite(slope) || slope < 0 ||
        !isfinite(slope * opts.distance)) return hit;
    zsdf_vec3 dir = zsdf_unit(direction);
    if (zsdf_dot(dir, dir) == 0) return hit;

    hit.status = ZSDF_TRACE_LIMIT;
    for (uint32_t i = 0; i < opts.steps; ++i) {
        hit.position = zsdf_add(origin, zsdf_scale(dir, hit.t));
        float step = march_step(&hit, scene, dir, slope * hit.t, opts) / (1 + slope);
        if (hit.status == ZSDF_HIT) return hit;
        if (step > opts.distance - hit.t || hit.t == opts.distance) {
            hit.status = ZSDF_MISS;
            return hit;
        }
        float next = fminf(hit.t + step, opts.distance);
        if (next <= hit.t) return hit;
        hit.t = next;
    }
    hit.position = zsdf_add(origin, zsdf_scale(dir, hit.t));
    return hit;
}

zsdf_hit zsdf_trace_ray(const zsdf_scene *scene, zsdf_vec3 origin, zsdf_vec3 direction,
                       zsdf_trace_opts opts)
{
    return zsdf_trace_cone(scene, origin, direction, 0, opts);
}
