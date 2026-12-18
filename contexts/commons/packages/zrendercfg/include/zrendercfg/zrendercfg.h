/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRENDERCFG_H
#define ZRENDERCFG_H

#include <stdint.h>

/* All outputs must be disjoint from inputs and are unchanged on failure.
 * All angles are radians. Matrices are row-major acting on column vectors. */
typedef struct { double x, y, z; } zrc_vec3;
typedef struct { float x, y, z; } zrc_gpu3;
typedef struct { double m[3][3]; } zrc_mat3;
typedef struct { double m[4][4]; } zrc_mat4;

typedef enum { ZRC_SRGB, ZRC_REC709, ZRC_REC2020, ZRC_ACESCG } zrc_space;
bool zrc_convert(zrc_space from, zrc_space to, zrc_vec3 rgb, zrc_vec3 *out);
bool zrc_point_cd(double lm, double *out);
bool zrc_spot_cd(double lm, double full_angle, double *out);
bool zrc_area_nits(double lm, double area_m2, double *out);
/* Unit diffuse response at normal incidence, scaled by linear exposure. */
bool zrc_sun_radiance(double lux, double exposure, double *out);

typedef struct {
    zrc_vec3 albedo, normal, emissive;
    double roughness, metallic, ao;
} zrc_material;
bool zrc_material_valid(const zrc_material *material);

typedef struct {
    zrc_vec3 camera_world, model_world;
    zrc_mat3 world_to_view, model_to_world;
    double vertical_fov, aspect, near_m;
} zrc_frame;
typedef struct { double x, y, depth, depth_delta; } zrc_motion;

bool zrc_relative(zrc_vec3 world, zrc_vec3 camera, zrc_gpu3 *out);
bool zrc_projection(double vertical_fov, double aspect, double near_m, zrc_mat4 *out);
/* Negative infinity denotes the far limit only in this scalar depth query. */
bool zrc_depth(double near_m, double view_z, double *out);
/* Current minus previous NDC and reversed depth at a shared local point. */
bool zrc_velocity(const zrc_frame *prev, const zrc_frame *curr,
                  zrc_vec3 local, zrc_motion *out);

enum { ZRC_VERTEX = 1, ZRC_FRAGMENT = 2, ZRC_COMPUTE = 4 };
typedef enum { ZRC_UNIFORM, ZRC_STORAGE, ZRC_TEXTURE, ZRC_SAMPLER } zrc_kind;
typedef enum { ZRC_F32, ZRC_F32X2, ZRC_F32X3, ZRC_F32X4, ZRC_U32 } zrc_format;
typedef struct {
    uint32_t set, binding, stages, stride;
    zrc_kind kind;
} zrc_descriptor;
typedef struct { uint32_t offset, size, stages; } zrc_push;
typedef struct {
    uint32_t location, binding, offset, stride;
    zrc_format format;
} zrc_attribute;
enum { ZRC_MAX_DESCRIPTORS = 64, ZRC_MAX_PUSH = 16, ZRC_MAX_ATTRIBUTES = 32 };
typedef struct {
    uint32_t descriptors, pushes, attributes;
    zrc_descriptor descriptor[ZRC_MAX_DESCRIPTORS];
    zrc_push push[ZRC_MAX_PUSH];
    zrc_attribute attribute[ZRC_MAX_ATTRIBUTES];
} zrc_schema;
bool zrc_compatible(const zrc_schema *shader, const zrc_schema *pipeline);

typedef enum {
    TIER_LOW_FALLBACK, TIER_MEDIUM_RASTER, TIER_HIGH_HYBRID, TIER_ULTRA_RT
} zrc_tier;
typedef struct {
    uint32_t vram_mb, max_texture_dim;
    bool mesh_shader, hw_rt, fp16, bindless, reversed_z;
} zrc_caps;
typedef struct {
    zrc_tier tier;
    uint32_t frame_mb, shadow_px, probe_px, reflection_px;
    bool reversed_z, fp16, bindless, hw_rt, mesh_shader;
} zrc_budget;
bool zrc_select(const zrc_caps *caps, zrc_budget *out);

/* Stable, non-cryptographic fingerprint of the selected rendering policy. */
bool zrc_digest(const zrc_caps *caps, uint64_t *out);
#endif
