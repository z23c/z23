/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSDF_PRIVATE_H
#define ZSDF_PRIVATE_H

#include <math.h>
#include "zsdfgi/zsdfgi.h"

#define ZSDF_PI 3.14159265358979323846f
#define ZSDF_MAX_SIDE 4096u

static inline zsdf_vec3 zsdf_v(float x, float y, float z)
{
    return (zsdf_vec3){x, y, z};
}
static inline zsdf_vec3 zsdf_add(zsdf_vec3 a, zsdf_vec3 b)
{
    return zsdf_v(a.x + b.x, a.y + b.y, a.z + b.z);
}
static inline zsdf_vec3 zsdf_sub(zsdf_vec3 a, zsdf_vec3 b)
{
    return zsdf_v(a.x - b.x, a.y - b.y, a.z - b.z);
}
static inline zsdf_vec3 zsdf_mul(zsdf_vec3 a, zsdf_vec3 b)
{
    return zsdf_v(a.x * b.x, a.y * b.y, a.z * b.z);
}
static inline zsdf_vec3 zsdf_scale(zsdf_vec3 a, float s)
{
    return zsdf_v(a.x * s, a.y * s, a.z * s);
}
static inline float zsdf_dot(zsdf_vec3 a, zsdf_vec3 b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}
static inline zsdf_vec3 zsdf_cross(zsdf_vec3 a, zsdf_vec3 b)
{
    return zsdf_v(a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z,
                  a.x * b.y - a.y * b.x);
}
static inline float zsdf_length(zsdf_vec3 a)
{
    return sqrtf(zsdf_dot(a, a));
}
static inline zsdf_vec3 zsdf_unit(zsdf_vec3 a)
{
    float largest = fmaxf(fabsf(a.x), fmaxf(fabsf(a.y), fabsf(a.z)));
    if (!(largest > 0 && isfinite(largest))) return (zsdf_vec3){0};
    a = zsdf_v(a.x / largest, a.y / largest, a.z / largest);
    return zsdf_scale(a, 1.0f / zsdf_length(a));
}
static inline float zsdf_clamp(float x, float lo, float hi)
{
    return fminf(hi, fmaxf(lo, x));
}
static inline bool zsdf_finite(zsdf_vec3 a)
{
    return isfinite(a.x) && isfinite(a.y) && isfinite(a.z);
}
static inline bool zsdf_inside(zsdf_bounds b, zsdf_vec3 p)
{
    return p.x >= b.min.x && p.y >= b.min.y && p.z >= b.min.z &&
           p.x <= b.max.x && p.y <= b.max.y && p.z <= b.max.z;
}
static inline bool zsdf_bounds_valid(zsdf_bounds b)
{
    return zsdf_finite(b.min) && zsdf_finite(b.max) && zsdf_inside(b, b.min);
}
static inline size_t zsdf_volume(uint32_t x, uint32_t y, uint32_t z)
{
    if (!x || !y || !z || SIZE_MAX / x < y || SIZE_MAX / x / y < z) return 0;
    return (size_t)x * y * z;
}
static inline size_t zsdf_index(uint32_t x, uint32_t y, uint32_t z,
                               uint32_t nx, uint32_t ny)
{
    return ((size_t)z * ny + y) * nx + x;
}
static inline bool zsdf_trace_valid(zsdf_trace_opts opts)
{
    return isfinite(opts.epsilon) && opts.epsilon > 0 && isfinite(opts.distance) &&
           opts.distance >= 0 && opts.steps > 0;
}
static inline bool zsdf_scene_valid(const zsdf_scene *scene)
{
    return scene && (scene->objects || !scene->count);
}
static inline bool zsdf_atlas_valid(const zsdf_card_atlas *atlas, size_t objects)
{
    if (!atlas || !atlas->texels) return false;
    size_t per_object = zsdf_card_count(atlas->side, 1);
    return per_object && objects <= atlas->count / per_object;
}
static inline float zsdf_mix(float a, float b, float t)
{
    return (1 - t) * a + t * b;
}
static inline unsigned zsdf_axis(zsdf_vec3 n)
{
    float x = fabsf(n.x), y = fabsf(n.y), z = fabsf(n.z);
    if (x >= y && x >= z) return 0;
    return y >= z ? 1u : 2u;
}
static inline float zsdf_component(zsdf_vec3 p, unsigned axis)
{
    const float v[] = {p.x, p.y, p.z};
    return v[axis];
}
static inline zsdf_vec3 zsdf_splat(float s)
{
    return zsdf_v(s, s, s);
}
static inline zsdf_vec3 zsdf_nonnegative(zsdf_vec3 p)
{
    return zsdf_v(fmaxf(0, p.x), fmaxf(0, p.y), fmaxf(0, p.z));
}
static inline bool zsdf_lattice_valid(zsdf_vec3 origin, float spacing, uint32_t side)
{
    if (side < 2 || side > ZSDF_MAX_SIDE || !(spacing > 0) || !isfinite(spacing))
        return false;
    zsdf_vec3 end = zsdf_add(origin, zsdf_splat(spacing * (float)(side - 1)));
    return zsdf_finite(origin) && zsdf_finite(end) &&
           end.x > origin.x && end.y > origin.y && end.z > origin.z;
}
static inline zsdf_vec3 zsdf_lattice(zsdf_vec3 origin, float h,
                                    uint32_t x, uint32_t y, uint32_t z)
{
    return zsdf_add(origin, zsdf_scale(zsdf_v((float)x, (float)y, (float)z), h));
}
static inline zsdf_vec3 zsdf_coords(zsdf_vec3 p, zsdf_vec3 origin, float spacing)
{
    zsdf_vec3 d = zsdf_sub(p, origin);
    return zsdf_v(d.x / spacing, d.y / spacing, d.z / spacing);
}
static inline zsdf_vec3 zsdf_object_half(const zsdf_object *o)
{
    return o->shape == ZSDF_SPHERE ? zsdf_splat(o->half.x) : o->half;
}
static inline bool zsdf_levels_ok(const void *levels, size_t count,
                                  size_t stride, bool (*valid)(const void *))
{
    if (!levels || !count) return false;
    const uint8_t *base = levels;
    for (size_t i = 0; i < count; ++i)
        if (!valid(base + i * stride)) return false;
    return true;
}

#endif
