/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZVKM_INTERNAL_H
#define ZVKM_INTERNAL_H

#include <zvkmesh/zvkmesh.h>
#include <float.h>
#include <math.h>

struct zvkm_span { const void *ptr; size_t size; };
struct zvkm_vec { double x, y, z; };
struct zvkm_clip { double coord[4]; };

static inline struct zvkm_vec zvkm_vec(const float p[3])
{
    return (struct zvkm_vec){p[0], p[1], p[2]};
}

static inline struct zvkm_vec zvkm_add(struct zvkm_vec a, struct zvkm_vec b)
{
    return (struct zvkm_vec){a.x+b.x, a.y+b.y, a.z+b.z};
}

static inline struct zvkm_vec zvkm_sub(struct zvkm_vec a, struct zvkm_vec b)
{
    return (struct zvkm_vec){a.x-b.x, a.y-b.y, a.z-b.z};
}

static inline struct zvkm_vec zvkm_scale(struct zvkm_vec a, double k)
{
    return (struct zvkm_vec){a.x*k, a.y*k, a.z*k};
}

static inline double zvkm_dot(struct zvkm_vec a, struct zvkm_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static inline struct zvkm_vec zvkm_cross(struct zvkm_vec a, struct zvkm_vec b)
{
    return (struct zvkm_vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static inline double zvkm_len(struct zvkm_vec a)
{
    return sqrt(zvkm_dot(a, a));
}

static inline bool zvkm_depth_valid(float depth)
{
    return depth >= 0.0f && depth <= 1.0f;
}

bool zvkm_disjoint(const struct zvkm_span *spans, size_t count);
size_t zvkm_pixels(uint32_t width, uint32_t height);
bool zvkm_finite(const float *values, size_t count);
bool zvkm_geometry_valid(const struct zvkm_meshlet *meshlet);
double zvkm_clip_distance(const double p[4], unsigned plane);
struct zvkm_clip zvkm_transform(const float m[16], struct zvkm_vec p);
bool zvkm_hiz_valid(const struct zvkm_hiz_pyramid *hiz, uint32_t w, uint32_t h);
bool zvkm_hiz_occluded(const struct zvkm_hiz_pyramid *hiz,
                       const float matrix[16], const struct zvkm_meshlet *meshlet);

#endif
