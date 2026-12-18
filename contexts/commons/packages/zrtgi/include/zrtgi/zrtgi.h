/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRTGI_H
#define ZRTGI_H

#include <float.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct { float v[3]; } zrtgi_vec3;
typedef struct { zrtgi_vec3 a, b, c, albedo; } zrtgi_triangle;
typedef struct { zrtgi_vec3 origin, direction; float t_min, t_max; } zrtgi_ray;
typedef struct { float t, u, v; uint32_t triangle; } zrtgi_hit;

typedef enum { ZRTGI_INVALID = -1, ZRTGI_MISS, ZRTGI_HIT } zrtgi_trace_result;

/* std430: vec4, vec4, uvec4, uvec4. A leaf has arity zero. */
typedef struct {
    _Alignas(64) float lo[4];
    float hi[4];
    uint32_t child[4];
    uint32_t first, count, arity, reserved;
} zrtgi_bvh_node;

_Static_assert(sizeof(float) == 4 && FLT_RADIX == 2 && FLT_MANT_DIG == 24 &&
              FLT_MAX_EXP == 128, "zrtgi requires binary32 floats");
_Static_assert(sizeof(zrtgi_bvh_node) == 64 && _Alignof(zrtgi_bvh_node) == 64,
              "zrtgi node stride and alignment");
_Static_assert(offsetof(zrtgi_bvh_node, hi) == 16 &&
              offsetof(zrtgi_bvh_node, child) == 32 &&
              offsetof(zrtgi_bvh_node, first) == 48, "zrtgi node offsets");

typedef struct {
    const zrtgi_triangle *triangles;
    const zrtgi_bvh_node *nodes;
    const uint32_t *indices;
    uint32_t triangle_count, node_count;
} zrtgi_bvh;

/* All ranges are disjoint. Build borrows the buffers until the BVH is retired. */
bool zrtgi_bvh_build(zrtgi_bvh *out, const zrtgi_triangle *triangles,
                     uint32_t count, unsigned arity, zrtgi_bvh_node *nodes,
                     uint32_t node_capacity, uint32_t *indices, uint32_t index_capacity);
zrtgi_trace_result zrtgi_intersect(const zrtgi_triangle *triangle,
                                  const zrtgi_ray *ray, zrtgi_hit *hit);
zrtgi_trace_result zrtgi_closest(const zrtgi_bvh *bvh, const zrtgi_ray *ray, zrtgi_hit *hit);
zrtgi_trace_result zrtgi_any(const zrtgi_bvh *bvh, const zrtgi_ray *ray);

typedef struct {
    zrtgi_vec3 position, normal, albedo;
    float depth; /* Linear depth. Zero denotes background. */
    float motion_x, motion_y; /* Previous minus current pixel, in pixels. */
} zrtgi_surface;

typedef struct {
    zrtgi_vec3 position, normal, radiance; /* Outgoing radiance at the secondary hit. */
} zrtgi_sample;

typedef struct {
    zrtgi_sample sample;
    double weight_sum;
    float target;
    uint32_t count;
} zrtgi_reservoir;

/* Start with a zero reservoir. Zero-target draws still count. u is in [0, 1). */
bool zrtgi_reservoir_update(zrtgi_reservoir *r, const zrtgi_sample *sample,
                            float target, double weight, uint32_t count, float u);
double zrtgi_reservoir_weight(const zrtgi_reservoir *r);
bool zrtgi_compatible(const zrtgi_surface *a, const zrtgi_surface *b);
float zrtgi_jacobian(const zrtgi_sample *sample, zrtgi_vec3 from, zrtgi_vec3 to);
bool zrtgi_reproject(const zrtgi_surface *current, const zrtgi_surface *previous,
                     size_t width, size_t height, size_t pixel, size_t *match);

/* All ranges are disjoint. Initialize ping with input. The result is in ping
 * for even passes and pong for odd passes. */
bool zrtgi_denoise(const zrtgi_surface *surfaces, const float *variance, size_t width,
                   size_t height, zrtgi_vec3 *ping, zrtgi_vec3 *pong,
                   size_t capacity, unsigned passes);

typedef struct {
    zrtgi_vec3 corner, edge_u, edge_v, radiance; /* Oriented by edge_u × edge_v. */
} zrtgi_light;

typedef struct {
    zrtgi_reservoir *spatial, *history;
    zrtgi_vec3 *raw, *ping, *pong;
    float *variance;
    size_t capacity;
} zrtgi_buffers;

typedef struct {
    const zrtgi_surface *surfaces, *previous_surfaces;
    const zrtgi_reservoir *previous_history;
    size_t width, height; /* Input arrays each contain width × height entries. */
    uint64_t seed;
    unsigned passes;
} zrtgi_frame;

/* Buffers are disjoint and previous inputs are both present or both absent.
 * The output history contains temporal reservoirs only, avoiding spatial feedback. */
bool zrtgi_trace_frame(const zrtgi_bvh *bvh, const zrtgi_light *light,
                       const zrtgi_frame *frame, const zrtgi_buffers *buffers,
                       uint64_t *rays);

#endif
