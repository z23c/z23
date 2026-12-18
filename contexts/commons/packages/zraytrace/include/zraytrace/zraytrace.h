/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRAYTRACE_H
#define ZRAYTRACE_H

#include <stddef.h>
#include <stdint.h>

enum { ZRT_BACKEND_CPU_REF = 1, ZRT_MAX_TRIANGLES = 4096, ZRT_MAX_SPP = 256,
       ZRT_MAX_PIXELS = 1048576 };

typedef double zrt_vec[3];
typedef struct {
    zrt_vec a, b, c, rgb;
    double f0;
} zrt_triangle;

typedef struct {
    zrt_vec origin, dir;
    double t_min, t_max;
} zrt_ray;

typedef struct {
    double t, u, v;
    size_t tri_idx;
    zrt_vec pos, normal;
} zrt_hit;

typedef struct {
    zrt_vec lo, hi;
    size_t first, count, child;
} zrt_node;

/* Treat as immutable after build. Triangles are borrowed for its lifetime. */
typedef struct {
    const zrt_triangle *triangles;
    size_t count, used;
    unsigned backend;
    size_t order[ZRT_MAX_TRIANGLES];
    zrt_node nodes[2 * ZRT_MAX_TRIANGLES];
} zrt_bvh;

typedef struct {
    zrt_vec eye, forward, up, to_light;
    double vertical_fov_deg, ao_radius_m;
    unsigned spp;
    uint64_t seed;
} zrt_camera;

bool zrt_bvh_build(zrt_bvh *tree, const zrt_triangle *triangles, size_t count);
bool zrt_trace_closest(const zrt_bvh *tree, const zrt_ray *ray, zrt_hit *hit);
bool zrt_trace_any_hit(const zrt_bvh *tree, const zrt_ray *ray);
/* Reference primitive for linear sweeps. */
bool zrt_intersect(const zrt_triangle *tri, const zrt_ray *ray, zrt_hit *hit);
/* AO is visibility. One means open sky. */
bool zrt_eval_ao(const zrt_bvh *tree, const zrt_hit *hit, double radius_m,
                 unsigned spp, uint64_t seed, double *visibility);
/* Incoming direction points toward hit. Diffuse and result are linear RGB. */
bool zrt_trace_reflection(const zrt_bvh *tree, const zrt_hit *hit,
                          const zrt_vec incoming, const zrt_vec diffuse, zrt_vec result);
bool zrt_render_tile(const zrt_bvh *tree, const zrt_camera *camera,
                     size_t width, size_t height, float *rgb, size_t float_count);

/* zrt_bvh_build builds the eight-bin hierarchy. Optional tests counts
 * primitive intersections attempted by this query, including misses. */
bool zrt_bvh_intersect(const zrt_bvh *, const zrt_ray *, zrt_hit *, size_t *tests);
bool zrt_bvh_occluded(const zrt_bvh *, const zrt_ray *);

enum { ZRT_DIFFUSE, ZRT_GGX_METAL, ZRT_GGX_DIELECTRIC, ZRT_GLASS };
typedef struct {
    unsigned kind;
    double roughness, ior;
    zrt_vec emission;
} zrt_material;

/* Immutable after init. Borrow one material per triangle in original order.
 * RGB is diffuse albedo, metal F0 or glass tint. Dielectric GGX uses scalar
 * triangle f0. Lights emit on both sides. Glass winding faces outwards. */
typedef struct {
    const zrt_bvh *tree;
    const zrt_material *materials;
    zrt_vec environment;
    size_t lights[ZRT_MAX_TRIANGLES], count;
} zrt_path_scene;

bool zrt_path_init(zrt_path_scene *, const zrt_bvh *, const zrt_material *,
                   size_t material_count, const zrt_vec environment);
bool zrt_path_trace(const zrt_path_scene *, const zrt_ray *, unsigned spp,
                    uint64_t seed, zrt_vec rgb);
/* Unit incoming direction, opposing normal, relative incident/transmitted
 * index. Returns reflection probability and writes transmission or TIR. */
double zrt_glass(const zrt_vec incoming, const zrt_vec normal, double eta,
                 zrt_vec outgoing);

typedef struct {
    int32_t cell[3];
    zrt_vec rgb;
    bool used;
} zrt_probe;
typedef struct {
    zrt_probe *probes;
    size_t capacity;
    double spacing, alpha;
} zrt_rcache;

bool zrt_rcache_init(zrt_rcache *, zrt_probe *, size_t capacity,
                     double spacing, double alpha);
bool zrt_rcache_insert(zrt_rcache *, const zrt_vec position, const zrt_vec rgb);
bool zrt_rcache_query(const zrt_rcache *, const zrt_vec position, zrt_vec rgb);
#endif
