// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#ifndef ZLIGHTBIND_H
#define ZLIGHTBIND_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZLB_SH_COUNT 9
#define ZLB_MAX_GRID_AXIS 256
#define ZLB_MAX_LIGHTS 64
#define ZLB_MAX_OCCLUDERS 64
#define ZLB_MAX_REFLECTIONS 32
#define ZLB_MAX_APERTURES 1024
#define ZLB_MAX_TARGETS 65536
#define ZLB_MAX_TARGET_LINKS 16

typedef struct { float v[3]; } zlb_vec3;
typedef zlb_vec3 zlb_rgb;
typedef struct { zlb_rgb coefficient[ZLB_SH_COUNT]; } zlb_sh;

// Direction is normalized internally. Solid angle is in steradians.
bool zlb_sh_project(zlb_sh *sh, zlb_vec3 direction, zlb_rgb radiance,
                    float solid_angle);
// The three columns describe a proper rotation of the incident field.
bool zlb_sh_rotate(const zlb_sh *sh, const zlb_vec3 columns[3], zlb_sh *out);
bool zlb_sh_irradiance(const zlb_sh *sh, zlb_vec3 normal, zlb_rgb *out);

typedef struct {
    zlb_sh radiance;
    float mean_distance;
    float distance_variance;
    uint32_t region;
    uint32_t aperture_target; // One-based, zero for none.
} zlb_probe;

// The caller may use a static scene trace or baked visibility lookup here.
typedef bool (*zlb_probe_visible)(const void *user, zlb_vec3 probe, zlb_vec3 point);

typedef struct {
    const zlb_probe *probes;
    size_t count;
    size_t size[3]; // X varies fastest. All dimensions zero for an empty grid.
    zlb_vec3 origin;
    zlb_vec3 spacing;
    zlb_probe_visible visible;
    const void *user;
} zlb_grid;

typedef enum { ZLB_DIRECTIONAL, ZLB_POINT, ZLB_SPOT } zlb_light_kind;
typedef struct {
    zlb_light_kind kind;
    zlb_vec3 position;
    zlb_vec3 direction; // Direction of travel for directional lights and spots.
    zlb_rgb intensity;
    float range;
    float source_radius; // Near-field regularization for local lights.
    float inner_cos;
    float outer_cos;
} zlb_light;

typedef struct {
    zlb_vec3 a;
    zlb_vec3 b; // a == b gives a sphere.
    float radius;
    float softness; // Width of the direct shadow penumbra in scene units.
    float opacity;
} zlb_occluder;

typedef zlb_rgb (*zlb_cubemap_sample)(const void *user, zlb_vec3 direction, float mip);
typedef struct {
    zlb_vec3 min;
    zlb_vec3 max;
    zlb_vec3 capture;
    float fade;
    unsigned mip_count;
    zlb_cubemap_sample sample;
    const void *user;
} zlb_reflection;

typedef float (*zlb_shadow_sample)(const void *user, size_t light, zlb_vec3 point,
                                   zlb_vec3 toward_light, float distance);

typedef struct {
    uint32_t aperture; // Zero-based index in open_ratios.
    zlb_rgb probe_irradiance; // Fully open, including baked transport.
    float lightmap_weight; // Fully open, relative to the surface's bounce map.
} zlb_aperture_link;

typedef struct {
    size_t first_link;
    size_t link_count;
    zlb_rgb probe_irradiance;
    float lightmap_weight;
} zlb_aperture_target;

typedef struct {
    float *open_ratios;
    size_t aperture_count;
    const zlb_aperture_link *links;
    size_t link_count;
    zlb_aperture_target *targets;
    size_t target_count;
    size_t cursor;
    size_t pending;
} zlb_apertures;

// Initialize ratios and cached target outputs to zero. Preserve authored spans.
// A changed ratio schedules a sweep. Each step visits at most budget targets.
bool zlb_aperture_set(zlb_apertures *state, size_t aperture, float open_ratio);
bool zlb_aperture_step(zlb_apertures *state, size_t budget, size_t *updated);

typedef struct {
    zlb_grid grid;
    const zlb_light *lights;
    size_t light_count;
    const zlb_occluder *occluders;
    size_t occluder_count;
    const zlb_reflection *reflections;
    size_t reflection_count;
    const zlb_apertures *apertures;
    zlb_shadow_sample shadow;
    const void *shadow_user;
} zlb_world;

typedef struct {
    zlb_vec3 position;
    zlb_vec3 normal;
    zlb_vec3 to_view;
    uint32_t region;
    uint32_t aperture_target; // One-based for lightmap bounce, zero for none.
    zlb_rgb lightmap;
    zlb_rgb lightmap_bounce;
    float lightmap_mix; // Zero selects probes, one selects the lightmap.
    float roughness; // Perceptual roughness in [0, 1].
} zlb_surface;

typedef struct {
    zlb_rgb direct;
    zlb_rgb indirect;
    zlb_rgb specular;
    float ambient_visibility;
    float bounce_visibility;
} zlb_lighting;

// Returns false with a zero result on invalid input or invalid sampled data.
bool zlb_eval_surface(const zlb_world *world, const zlb_surface *surface,
                      zlb_lighting *out);

#endif
