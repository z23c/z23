/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZATMOSPHERE_H
#define ZATMOSPHERE_H

#include <stdint.h>

/* All queries clear supplied outputs on failure. Use distinct output buffers. */
struct zatm_vec3 { float x, y, z; };

struct zatm_planet_cfg {
    float planet_radius_m, atmosphere_radius_m;
    float rayleigh_coeff[3], mie_coeff, mie_g;
    float rayleigh_scale_h, mie_scale_h, sun_intensity, sun_angular_radius_rad;
};

struct zatm_fog_cfg {
    float density, height_falloff, base_height_m, inscatter_color[3], max_opacity;
};

struct zatm_cloud_cfg {
    float bottom_alt_m, top_alt_m, coverage, density_scale;
    float wind_offset_x, wind_offset_z;
    uint32_t seed;
};

void zatm_earth_default(struct zatm_planet_cfg *out);

/* Sky positions are planet-centered, on or outside the surface. Directions
 * point toward the sample and sun. Both midpoint counts must be in [1,64]. */
bool zatm_eval_sky(const struct zatm_planet_cfg *cfg, struct zatm_vec3 view_pos_m,
                   struct zatm_vec3 view_dir, struct zatm_vec3 sun_dir,
                   uint32_t view_steps, uint32_t sun_steps,
                   float out_radiance[3], float out_transmittance[3]);

/* Local Y-up coordinates in metres. Fog supports in-place scene blending. */
bool zatm_apply_height_fog(const struct zatm_fog_cfg *fog, struct zatm_vec3 cam_pos,
                           struct zatm_vec3 target_pos, const float scene_rgb[3],
                           float out_rgb[3]);

/* Horizontal slab, sampled up to 32 km from entry. Coverage in [0,1], density scale in inverse metres. */
bool zatm_sample_cloud_layer(const struct zatm_cloud_cfg *cloud, struct zatm_vec3 origin,
                             struct zatm_vec3 dir, float *out_transmittance,
                             float *out_inscatter);

#endif
