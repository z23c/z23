/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRTGI_INTERNAL_H
#define ZRTGI_INTERNAL_H

#include "zrtgi/zrtgi.h"

#include <math.h>

#define ZRTGI_PI 3.14159265358979323846f
#define ZRTGI_LIMIT 1.0e12f
#define ZRTGI_EPS 0.0001f
#define ZRTGI_MAX_PASSES 5u

static inline zrtgi_vec3 zr_vec(float x, float y, float z)
{
    return (zrtgi_vec3){{x, y, z}};
}

static inline zrtgi_vec3 zr_add(zrtgi_vec3 a, zrtgi_vec3 b)
{
    return zr_vec(a.v[0]+b.v[0], a.v[1]+b.v[1], a.v[2]+b.v[2]);
}

static inline zrtgi_vec3 zr_sub(zrtgi_vec3 a, zrtgi_vec3 b)
{
    return zr_vec(a.v[0]-b.v[0], a.v[1]-b.v[1], a.v[2]-b.v[2]);
}

static inline zrtgi_vec3 zr_scale(zrtgi_vec3 a, float s)
{
    return zr_vec(a.v[0]*s, a.v[1]*s, a.v[2]*s);
}

static inline zrtgi_vec3 zr_mul(zrtgi_vec3 a, zrtgi_vec3 b)
{
    return zr_vec(a.v[0]*b.v[0], a.v[1]*b.v[1], a.v[2]*b.v[2]);
}

static inline float zr_dot(zrtgi_vec3 a, zrtgi_vec3 b)
{
    return a.v[0]*b.v[0] + a.v[1]*b.v[1] + a.v[2]*b.v[2];
}

static inline zrtgi_vec3 zr_cross(zrtgi_vec3 a, zrtgi_vec3 b)
{
    return zr_vec(a.v[1]*b.v[2]-a.v[2]*b.v[1], a.v[2]*b.v[0]-a.v[0]*b.v[2],
                  a.v[0]*b.v[1]-a.v[1]*b.v[0]);
}

static inline zrtgi_vec3 zr_unit(zrtgi_vec3 a)
{
    float scale = fmaxf(fabsf(a.v[0]), fmaxf(fabsf(a.v[1]), fabsf(a.v[2])));
    if (!(scale > 0)) return zr_vec(0, 0, 0);
    zrtgi_vec3 b = zr_vec(a.v[0]/scale, a.v[1]/scale, a.v[2]/scale);
    return zr_scale(b, 1.0f/sqrtf(zr_dot(b, b)));
}

static inline bool zr_bounded(float x)
{
    return fabsf(x) <= ZRTGI_LIMIT;
}

static inline bool zr_vector(zrtgi_vec3 a)
{
    return zr_bounded(a.v[0]) && zr_bounded(a.v[1]) && zr_bounded(a.v[2]);
}

static inline bool zr_color(zrtgi_vec3 a, float max)
{
    return a.v[0] >= 0 && a.v[0] <= max && a.v[1] >= 0 && a.v[1] <= max &&
           a.v[2] >= 0 && a.v[2] <= max;
}

static inline bool zr_normal(zrtgi_vec3 a)
{
    return fabsf(zr_dot(a, a) - 1.0f) <= 0.001f;
}

static inline bool zr_surface(const zrtgi_surface *s)
{
    return s->depth >= 0 && zr_bounded(s->depth) && zr_vector(s->position) &&
           zr_vector(s->normal) && zr_color(s->albedo, 1) &&
           zr_bounded(s->motion_x) && zr_bounded(s->motion_y) &&
           (s->depth == 0 || zr_normal(s->normal));
}

static inline bool zr_sample(const zrtgi_sample *s)
{
    return zr_vector(s->position) && zr_normal(s->normal) &&
           zr_color(s->radiance, ZRTGI_LIMIT);
}

static inline float zr_luma(zrtgi_vec3 a)
{
    return zr_dot(a, zr_vec(0.2126f, 0.7152f, 0.0722f));
}

static inline bool zr_size(size_t width, size_t height, size_t *pixels)
{
    if (!width || !height || width > INT32_MAX || height > INT32_MAX ||
        width > SIZE_MAX / sizeof(zrtgi_reservoir) / height) return false;
    *pixels = width * height;
    return true;
}

static inline bool zr_tree(const zrtgi_bvh *bvh)
{
    return bvh && bvh->nodes && bvh->indices && bvh->triangles &&
           bvh->node_count && bvh->triangle_count;
}

bool zr_reservoir_valid(const zrtgi_reservoir *r);
float zr_jacobian(const zrtgi_sample *sample, zrtgi_vec3 from, zrtgi_vec3 to);
zrtgi_trace_result zr_closest(const zrtgi_bvh *bvh, const zrtgi_ray *ray, zrtgi_hit *hit);
zrtgi_trace_result zr_any(const zrtgi_bvh *bvh, const zrtgi_ray *ray);

#endif
