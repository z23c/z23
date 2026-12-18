/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTILEBAKE_H
#define ZTILEBAKE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    ZTB_MAX_TARGETS = 1 << 16,
    ZTB_MAX_UNITS = 1 << 20,
    ZTB_MAX_ELEMENTS = 1 << 28,
    ZTB_LIGHTMAP = 1,
    ZTB_PROBE = 2
};

typedef enum {
    ZTB_OK = 0,
    ZTB_ERR_ARG,
    ZTB_ERR_CAPACITY,
    ZTB_ERR_OVERFLOW,
    ZTB_ERR_ALIAS,
    ZTB_ERR_STATE,
    ZTB_ERR_MISMATCH,
    ZTB_ERR_TILE,
    ZTB_ERR_RANGE,
    ZTB_ERR_DUPLICATE,
    ZTB_ERR_OVERLAP,
    ZTB_ERR_VALUE
} ztb_status;

/* This complete value, not a digest or worker-supplied alias, names work. */
typedef struct {
    uint64_t world_root_hash;
    uint64_t light_config_hash;
    uint32_t integrator_version;
    uint32_t tile_id;
    uint64_t sample_start;
    uint64_t sample_count;
} ztb_key;

/* Lightmap tile ids are row-major. Probe ids follow all lightmap tile ids. */
typedef struct {
    uint64_t world_root_hash;
    uint64_t light_config_hash;
    uint32_t integrator_version;
    uint32_t tiles_x, tiles_y;
    uint32_t tile_width, tile_height;
    uint32_t probe_count;
    uint64_t total_samples;
    uint64_t samples_per_chunk;
} ztb_job;

typedef struct {
    ztb_key key;
    uint32_t kind, tx, ty;
    uint32_t element_count;
    size_t offset;
} ztb_unit;

/* rgb_sum has 3 * element_count linear HDR sums; counts has element_count. */
typedef struct {
    ztb_key key;
    uint32_t element_count;
    const double *rgb_sum;
    const uint64_t *sample_counts;
} ztb_result;

typedef struct {
    double *rgb;
    size_t rgb_cap;
    uint64_t *counts;
    size_t count_cap;
    uint8_t *admitted;
    size_t admitted_cap;
    uint8_t *dirty;
    size_t dirty_cap;
} ztb_storage;

typedef struct {
    ztb_job job;
    ztb_unit *units;
    size_t unit_count;
    size_t staged_elements;
    size_t target_count;
    ztb_storage store;
    size_t admitted_count;
    uint64_t state_tag;
} ztb_bake;

typedef struct {
    double *rgb_sum;
    size_t rgb_sum_cap;
    double *rgb_mean;
    size_t rgb_mean_cap;
    uint64_t *sample_counts;
    size_t sample_count_cap;
} ztb_output;

typedef struct {
    size_t target_count, dirty_count;
    size_t unit_count, admitted_count;
    int complete;
} ztb_progress_info;

typedef struct {
    double min[3], max[3];
} ztb_aabb;

/* All capacities are element counts, not byte counts. A NULL units pointer
 * with zero capacity queries the required counts without writing units. */
ztb_status ztb_plan(const ztb_job *job, ztb_unit *units, size_t capacity,
                    size_t *unit_count, size_t *staged_elements);
ztb_status ztb_init(ztb_bake *bake, const ztb_job *job, ztb_unit *units,
                    size_t unit_count, const ztb_storage *storage);

/* Every rejection leaves the complete bake and its storage unchanged. */
ztb_status ztb_admit(ztb_bake *bake, const ztb_result *result);

/* Output texels are atlas row-major, followed by probes. Missing work is zero. */
size_t ztb_output_elements(const ztb_job *job);
ztb_status ztb_merge(const ztb_bake *bake, const ztb_output *output);
ztb_status ztb_progress(const ztb_bake *bake, ztb_progress_info *progress);

/* Resolves output, then hashes configuration, admission, dirt and output. */
ztb_status ztb_digest(const ztb_bake *bake, const ztb_output *output,
                      uint64_t *digest);

/* One bounds entry per lightmap tile, then one per probe. Either box may be
 * NULL. Touching after expansion by bounce_margin counts as intersection.
 * A hit clears that target, marks it dirty and advances light_config_hash. */
ztb_status ztb_invalidate(ztb_bake *bake, const ztb_aabb *bounds,
                          size_t bounds_count, const ztb_aabb *old_box,
                          const ztb_aabb *new_box, double bounce_margin,
                          uint64_t change_tag, size_t *dirty_count);

enum {
    ZTB_MAX_SURFACES = 16,
    ZTB_MAX_LIGHTS = 8,
    ZTB_LIGHT_POINT = 1,
    ZTB_LIGHT_AREA = 2
};

/* Axis-aligned box. Albedo is diffuse reflectance in [0, 1]. */
typedef struct ztb_surface {
    ztb_aabb box;
    float albedo[3];
    float roughness;
    float emissive[3];
} ztb_surface;

/* Point radiance is intensity. Area radiance is exitant radiance over the
 * parallelogram position + s * edge_u + t * edge_v, s,t in [0, 1]. */
typedef struct ztb_light {
    uint32_t kind;
    float position[3];
    float edge_u[3];
    float edge_v[3];
    float radiance[3];
} ztb_light;

/* Caller-owned room. The lightmap is the receiver parallelogram
 * origin + u * receiver_u + v * receiver_v, u,v in [0, 1], normal receiver_n.
 * Tile ids are row-major across tiles_x * tiles_y. */
typedef struct ztb_scene {
    ztb_surface surfaces[ZTB_MAX_SURFACES];
    ztb_light lights[ZTB_MAX_LIGHTS];
    float sky[3];
    float receiver_origin[3];
    float receiver_u[3];
    float receiver_v[3];
    float receiver_n[3];
    float receiver_albedo[3];
    float receiver_roughness;
    float receiver_emissive[3];
    uint32_t surface_count;
    uint32_t light_count;
    uint32_t tiles_x;
    uint32_t tiles_y;
} ztb_scene;

/* Mean linear RGB for each texel of this tile, length tile_w * tile_h * 3.
 * Sample s is seeded only from the key, the texel and the absolute sample
 * index, so any partition of the range matches. */
ztb_status ztb_trace_unit(const ztb_scene *scene, const ztb_key *key,
                          uint32_t tile_w, uint32_t tile_h,
                          float *out_rgb, size_t out_floats);

/* Writes the max absolute error when the buffers are valid and distinct.
 * A rejected call leaves every output byte unchanged. */
ztb_status ztb_verify_equivalence(const float *single_rgb, const float *dist_rgb,
                                  size_t float_count, float max_abs_tol,
                                  float *out_max_err);

#ifdef __cplusplus
}
#endif

#endif
