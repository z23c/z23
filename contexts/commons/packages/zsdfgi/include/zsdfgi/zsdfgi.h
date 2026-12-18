/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSDFGI_H
#define ZSDFGI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct { float x, y, z; } zsdf_vec3;
typedef struct { zsdf_vec3 min, max; } zsdf_bounds;
typedef struct { zsdf_vec3 albedo, emissive; } zsdf_material;
typedef enum { ZSDF_SPHERE, ZSDF_BOX, ZSDF_GRID } zsdf_shape;
typedef struct {
    const float *samples;
    size_t count;
    uint32_t nx, ny, nz;
    float slope; /* Upper bound on the interior trilinear gradient magnitude. */
} zsdf_grid;
typedef struct {
    zsdf_shape shape;
    zsdf_vec3 center, half; /* Sphere uses half.x for radius. */
    zsdf_grid grid;
    zsdf_material material;
} zsdf_object;

typedef struct {
    zsdf_vec3 origin;
    float spacing, band;
    uint32_t side;
    float *samples;
    size_t count;
} zsdf_clipmap_level;
typedef struct { zsdf_clipmap_level *levels; size_t count; } zsdf_clipmap;
typedef struct {
    const zsdf_object *objects;
    size_t count;
    const zsdf_clipmap *clipmap; /* Optional, current bake of these objects. */
} zsdf_scene;

typedef enum { ZSDF_MISS, ZSDF_HIT, ZSDF_TRACE_LIMIT, ZSDF_TRACE_INVALID } zsdf_status;
typedef struct { float distance, epsilon; uint32_t steps; } zsdf_trace_opts;
typedef struct {
    zsdf_status status;
    size_t obj_id;
    zsdf_vec3 position, normal;
    float t, visibility;
} zsdf_hit;

bool zsdf_object_valid(const zsdf_object *object);
zsdf_bounds zsdf_object_bounds(const zsdf_object *object);
float zsdf_object_distance(const zsdf_object *object, zsdf_vec3 p);
zsdf_vec3 zsdf_object_normal(const zsdf_object *object, zsdf_vec3 p, float epsilon);
bool zsdf_clipmap_update(zsdf_clipmap *clipmap, const zsdf_object *objects,
                         size_t count, const zsdf_bounds *dirty);
float zsdf_clipmap_distance(const zsdf_clipmap *clipmap, zsdf_vec3 p);
zsdf_hit zsdf_trace_ray(const zsdf_scene *scene, zsdf_vec3 origin, zsdf_vec3 direction,
                       zsdf_trace_opts opts);
zsdf_hit zsdf_trace_cone(const zsdf_scene *scene, zsdf_vec3 origin, zsdf_vec3 direction,
                        float slope, zsdf_trace_opts opts);

typedef struct {
    zsdf_vec3 position, normal, albedo, emissive, direct, radiance;
    bool valid;
} zsdf_texel;
typedef struct {
    zsdf_texel *texels;
    size_t count;
    uint32_t side;
} zsdf_card_atlas;
typedef struct { zsdf_vec3 position, intensity; } zsdf_light;

size_t zsdf_card_count(uint32_t side, size_t objects);
bool zsdf_capture_cards(zsdf_card_atlas *atlas, const zsdf_scene *scene, size_t obj_id,
                        float epsilon);
bool zsdf_inject_direct(zsdf_card_atlas *atlas, const zsdf_scene *scene,
                        const zsdf_light *lights, size_t count, zsdf_trace_opts opts);
bool zsdf_sample_card(const zsdf_card_atlas *atlas, const zsdf_scene *scene,
                      const zsdf_hit *hit, zsdf_vec3 *radiance);

typedef struct {
    zsdf_trace_opts trace;
    uint32_t rays, seed;
    zsdf_vec3 sky;
    float hysteresis, sigma;
} zsdf_settings;
typedef struct { zsdf_vec3 diffuse, glossy; float visibility; } zsdf_gi;
typedef struct { zsdf_vec3 mean, variance; bool valid; } zsdf_history;
zsdf_vec3 zsdf_temporal(zsdf_history *history, zsdf_vec3 sample, float hysteresis,
                        float sigma);
zsdf_gi zsdf_solve_gi(const zsdf_scene *scene, const zsdf_card_atlas *atlas,
                     zsdf_vec3 p, zsdf_vec3 normal, zsdf_vec3 view, float roughness,
                     zsdf_settings settings);
bool zsdf_bounce_cards(zsdf_card_atlas *atlas, const zsdf_scene *scene,
                       zsdf_vec3 *scratch, size_t count, zsdf_settings settings);

typedef struct { zsdf_vec3 position, normal; zsdf_history history; } zsdf_probe;
typedef struct {
    zsdf_vec3 origin;
    float spacing;
    uint32_t side;
    zsdf_probe *probes;
    size_t count;
} zsdf_radiance_level;
typedef struct { zsdf_radiance_level *levels; size_t count; } zsdf_radiance_cache;
bool zsdf_radiance_reset(zsdf_radiance_cache *cache, const zsdf_bounds *dirty);
bool zsdf_radiance_store(zsdf_radiance_cache *cache, zsdf_vec3 p, zsdf_vec3 normal,
                         zsdf_vec3 sample, float hysteresis, float sigma);
bool zsdf_radiance_sample(const zsdf_radiance_cache *cache, zsdf_vec3 p,
                          zsdf_vec3 normal, zsdf_vec3 *radiance);
zsdf_gi zsdf_solve_cached(const zsdf_scene *scene, const zsdf_card_atlas *atlas,
                         zsdf_radiance_cache *cache, zsdf_vec3 p, zsdf_vec3 normal,
                         zsdf_vec3 view, float roughness, zsdf_settings settings);

typedef struct {
    _Alignas(16) float position[4];
    float normal[4], albedo[4], emissive[4], direct[4], radiance[4];
} zsdf_gpu_texel;
typedef struct {
    _Alignas(16) float position[4];
    float normal[4], radiance[4], variance[4];
} zsdf_gpu_probe;
typedef struct {
    _Alignas(16) float origin_spacing[4];
    uint32_t side_offset[4]; /* side, first sample in a flattened buffer, 0, 0 */
} zsdf_gpu_level;

_Static_assert(sizeof(float) == 4, "std430 float");
_Static_assert(sizeof(zsdf_gpu_texel) == 96 && _Alignof(zsdf_gpu_texel) == 16,
               "std430 texel stride");
_Static_assert(offsetof(zsdf_gpu_texel, normal) == 16 &&
               offsetof(zsdf_gpu_texel, albedo) == 32 &&
               offsetof(zsdf_gpu_texel, emissive) == 48 &&
               offsetof(zsdf_gpu_texel, direct) == 64 &&
               offsetof(zsdf_gpu_texel, radiance) == 80, "std430 texel offsets");
_Static_assert(sizeof(zsdf_gpu_probe) == 64 && _Alignof(zsdf_gpu_probe) == 16,
               "std430 probe stride");
_Static_assert(offsetof(zsdf_gpu_probe, normal) == 16 &&
               offsetof(zsdf_gpu_probe, radiance) == 32 &&
               offsetof(zsdf_gpu_probe, variance) == 48, "std430 probe offsets");
_Static_assert(sizeof(zsdf_gpu_level) == 32 && _Alignof(zsdf_gpu_level) == 16 &&
               offsetof(zsdf_gpu_level, side_offset) == 16, "std430 level layout");

zsdf_gpu_texel zsdf_pack_texel(zsdf_texel texel);
zsdf_gpu_probe zsdf_pack_probe(zsdf_probe probe);
zsdf_gpu_level zsdf_pack_level(zsdf_vec3 origin, float spacing, uint32_t side,
                              uint32_t offset);

#endif
