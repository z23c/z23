/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Adapted from github.com/nim442/cdmx-eagle, MIT, Copyright (c) 2026 nim442
 * 94d5096d864e3847968b1efdf0bc9f74d928d27a, src/native/shaders/cull.wgsl and scene.js */
#include "zins_internal.h"
#include <string.h>

static_assert(sizeof(zins_bound) == 32 && sizeof(zins_hull) == 32);
static_assert(sizeof(zins_geometry) == 12 && sizeof(zins_pass) == 132);

bool zins_bound_valid(zins_bound b)
{
    zins_sphere s = b.sphere;
    return isfinite(s.x) && isfinite(s.y) && isfinite(s.z) &&
           isfinite(s.radius) && s.radius >= 0 && b.near_distance >= 0 &&
           b.near_distance <= b.far_distance && isfinite(b.far_distance);
}

static bool valid_pass(const zins_pass *v)
{
    for (unsigned i = 0; i < 6; ++i) {
        zins_plane p = v->plane[i];
        float n = p.x*p.x + p.y*p.y + p.z*p.z;
        if (!(n <= 1.00001f) || !isfinite(p.d))
            return false;
    }
    return isfinite(v->x) && isfinite(v->y) && isfinite(v->z) &&
           v->bias >= 0 && isfinite(v->bias) && v->far_distance >= 0 &&
           isfinite(v->far_distance) && v->lod[0] >= 0 &&
           v->lod[0] <= v->lod[1] && v->lod[1] <= v->lod[2] && isfinite(v->lod[2]);
}

static bool buffers(const zins_stream *s, const zins_pass *v, zins_output *o)
{
    zins_ranges r = {0};
    if (!zins_add(&r, s, 1, sizeof *s) || !zins_add(&r, v, 1, sizeof *v) ||
        !zins_buffers(&r, o) || !s->group || s->fixed > s->count ||
        s->families > UINT32_MAX/4 || o->buckets < s->families*4 || o->capacity < s->count)
        return false;
    if (!zins_add(&r, s->bounds, s->count, sizeof *s->bounds) ||
        !zins_add(&r, s->geometry, s->families*4, sizeof *s->geometry))
        return false;
    return !s->fixed || (zins_add(&r, s->order, s->fixed, sizeof *s->order) &&
           zins_add(&r, s->pages, 1+(s->fixed-1)/s->group, sizeof *s->pages));
}

static bool prepare(const zins_stream *s, zins_output *o)
{
    for (uint32_t i = 0; i < s->families*4; ++i) {
        zins_geometry g = s->geometry[i];
        if (!g.index_count || g.index_count%3 || g.first_index > UINT32_MAX-g.index_count)
            return false;
    }
    uint64_t total = 0;
    for (uint32_t i = 0; i < s->count; ++i) {
        zins_bound b = s->bounds[i];
        if (!zins_bound_valid(b) || b.family >= s->families)
            return false;
        total += s->geometry[b.family*4].index_count/3;
    }
    o->authored_triangles = total;
    o->tested = o->visible = o->clusters_skipped = 0;
    memset(o->cursor, 0, s->families*4*sizeof *o->cursor);
    return true;
}

static float distance_to(const zins_pass *v, zins_sphere s)
{
    float x = s.x-v->x, y = s.y-v->y, z = s.z-v->z;
    if (fabsf(x) > 1e18f || fabsf(y) > 1e18f || fabsf(z) > 1e18f)
        return hypotf(hypotf(x, y), z);
    return sqrtf(x*x + y*y + z*z);
}

static bool outside(const zins_pass *v, zins_sphere s, float radius)
{
    for (unsigned i = 0; i < 6; ++i) {
        zins_plane p = v->plane[i];
        if (p.x*s.x + p.y*s.y + p.z*s.z + p.d < -radius)
            return true;
    }
    return false;
}

static bool skip(const zins_pass *v, zins_hull h)
{
    float d = distance_to(v, h.centers), r = h.centers.radius;
    // A broad-phase rejection must survive rounding at large world coordinates.
    if (!isfinite(d) || d > 1e18f)
        return false;
    r += 0.00002f * (r + d + fabsf(h.centers.x) + fabsf(h.centers.y) + fabsf(h.centers.z));
    float lower = (d-r)*v->bias;
    return !(h.mask & v->mask) || lower > h.far_distance ||
           lower > v->far_distance+h.max_radius ||
           (v->bias > 0 && (d+r)*v->bias < h.near_distance) ||
           outside(v, h.centers, r+h.max_radius);
}

static void classify_one(const zins_stream *s, const zins_pass *v, zins_output *o, uint32_t id)
{
    zins_bound b = s->bounds[id];
    ++o->tested;
    float d = v->bias == 0 ? 0 : distance_to(v, b.sphere)*v->bias;
    if (!(v->mask & b.mask) || (v->bias > 0 && d < b.near_distance) ||
        d >= b.far_distance || d > v->far_distance+b.sphere.radius ||
        outside(v, b.sphere, b.sphere.radius))
        return;
    uint32_t lod = (d >= v->lod[0]) + (d >= v->lod[1]) + (d >= v->lod[2]);
    uint32_t key = b.family*4+lod;
    o->items[o->visible++] = (struct zins_item){id, key};
    ++o->cursor[key];
}

bool zins_classify(const zins_stream *s, const zins_pass *v, zins_output *o)
{
    if (!buffers(s, v, o) || !valid_pass(v) || !prepare(s, o))
        return false;
    for (uint32_t i = 0; i < s->fixed;) {
        uint32_t n = s->fixed-i < s->group ? s->fixed-i : s->group;
        if (skip(v, s->pages[i/s->group])) {
            ++o->clusters_skipped;
            i += n;
            continue;
        }
        for (uint32_t j = 0; j < n; ++j) {
            uint32_t id = s->order[i++];
            if (id >= s->fixed)
                return false;
            classify_one(s, v, o, id);
        }
    }
    for (uint32_t i = s->fixed; i < s->count; ++i)
        classify_one(s, v, o, i);
    zins_world w = {.geometry = s->geometry, .meshes = s->families, .materials = 1};
    zins_compact(&w, o);
    return true;
}
