/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZHEADLIGHT_H
#define ZHEADLIGHT_H

#include <stddef.h>
#include <stdint.h>
#include "zcontract/zcontract.h"

/* Municipal vehicle lighting, volumetric snowfall scattering, rotating amber
 * beacons, wet-asphalt Fresnel specular, and std140 GPU UBO packing.
 * Right-handed coordinates (+Y up, -Z forward, metres, radians).
 * All storage is caller-owned; zero heap allocations. */

enum {
    ZHDL_HEADLIGHT_LEFT = 0,
    ZHDL_HEADLIGHT_RIGHT = 1,
    ZHDL_HEADLIGHT_COUNT = 2,
    ZHDL_BEACON_LEFT = 0,
    ZHDL_BEACON_RIGHT = 1,
    ZHDL_BEACON_COUNT = 2,
    ZHDL_FRUSTUM_PLANES = 6,
    ZHDL_UBO_FLOAT_COUNT = 96
};

enum zhdl_beam_mode {
    ZHDL_BEAM_OFF = 0,
    ZHDL_BEAM_LOW = 1,
    ZHDL_BEAM_HIGH = 2
};

enum zhdl_beacon_mode {
    ZHDL_BEACON_OFF = 0,
    ZHDL_BEACON_ROTATOR = 1,
    ZHDL_BEACON_STROBE = 2,
    ZHDL_BEACON_ALTERNATING = 3
};

enum zhdl_depth_range {
    ZHDL_DEPTH_OPENGL_NEG1_1 = 0,
    ZHDL_DEPTH_VULKAN_0_1 = 1
};

struct zhdl_vec3 {
    float x;
    float y;
    float z;
};

struct zhdl_rgb {
    float r;
    float g;
    float b;
};

struct zhdl_pose {
    struct zhdl_vec3 position;
    float yaw_rad;
    float pitch_rad;
    float roll_rad;
};

struct zhdl_headlight_cfg {
    struct zhdl_vec3 local_offset;
    struct zhdl_rgb color;
    float intensity_cd;
    float range_m;
    float inner_half_angle_rad;
    float outer_half_angle_rad;
    float low_cutoff_pitch_rad;
    float curb_kickup_slope;
    float curb_kickup_max_rad;
    float core_radius_m;
    float shadow_near_m;
    float shadow_far_m;
    float shadow_aspect;
};

struct zhdl_beacon_cfg {
    struct zhdl_vec3 local_offset;
    struct zhdl_rgb color;
    enum zhdl_beacon_mode mode;
    float intensity_cd;
    float range_m;
    float rpm;
    float flash_hz;
    float phase_offset_rad;
    float beam_half_angle_rad;
};

struct zhdl_snow_medium {
    float scattering_coeff;
    float absorption_coeff;
    float hg_asymmetry_g;
    float snowfall_rate;
};

struct zhdl_wet_asphalt_cfg {
    float wetness;
    float snow_cover;
    float base_roughness;
    float water_ior;
    float base_reflectance;
    float wet_darken_min;
};

struct zhdl_rig_cfg {
    enum zhdl_beam_mode beam_mode;
    enum zhdl_depth_range depth_range;
    struct zhdl_headlight_cfg headlights[ZHDL_HEADLIGHT_COUNT];
    struct zhdl_beacon_cfg beacons[ZHDL_BEACON_COUNT];
    struct zhdl_snow_medium snow;
    struct zhdl_wet_asphalt_cfg asphalt;
};

/* Column-major 4x4 shadow-map matrices and normalized clip planes (ax+by+cz+d >= 0). */
struct zhdl_shadow_frustum {
    float view[16];
    float proj[16];
    float view_proj[16];
    float planes[ZHDL_FRUSTUM_PLANES][4];
    float near_m;
    float far_m;
    float fov_y_rad;
    float aspect;
};

struct zhdl_headlight_state {
    struct zhdl_vec3 world_pos;
    struct zhdl_vec3 world_dir;
    struct zhdl_vec3 world_right;
    struct zhdl_vec3 world_up;
    struct zhdl_rgb effective_color;
    float range_m;
    float cos_inner;
    float cos_outer;
    float cutoff_pitch_rad;
    float curb_kickup_slope;
    float curb_kickup_max_rad;
    float core_radius_m;
    struct zhdl_shadow_frustum shadow;
};

struct zhdl_beacon_state {
    struct zhdl_vec3 world_pos;
    struct zhdl_vec3 world_dir;
    struct zhdl_rgb effective_color;
    float range_m;
    float phase_rad;
    float flash_envelope;
    float peak_intensity;
    float cos_beam;
};

struct zhdl_wet_surface_params {
    float wetness;
    float effective_roughness;
    float f0_dielectric;
    float albedo_darken;
};

struct zhdl_wet_surface_eval {
    float fresnel;
    float specular_lobe;
    float diffuse_factor;
    float effective_roughness;
};

struct zhdl_volumetric_sample {
    struct zhdl_rgb inscatter;
    float transmittance;
};

struct zhdl_rig_state {
    struct zhdl_pose vehicle_pose;
    enum zhdl_beam_mode beam_mode;
    float time_sec;
    struct zhdl_headlight_state headlights[ZHDL_HEADLIGHT_COUNT];
    struct zhdl_beacon_state beacons[ZHDL_BEACON_COUNT];
    struct zhdl_snow_medium snow;
    struct zhdl_wet_surface_params wet_params;
};

/* std140-aligned GPU Uniform Buffer Object (384 bytes = 96 floats = 24 vec4s).
 * Ready for direct glBufferSubData (GLSL 330) or Vulkan UBO upload. */
struct zhdl_gpu_ubo {
    float headlight_view_proj[ZHDL_HEADLIGHT_COUNT][16];
    float headlight_pos_range[ZHDL_HEADLIGHT_COUNT][4];
    float headlight_dir_inner[ZHDL_HEADLIGHT_COUNT][4];
    float headlight_color_outer[ZHDL_HEADLIGHT_COUNT][4];
    float headlight_asym_params[ZHDL_HEADLIGHT_COUNT][4];
    float beacon_pos_range[ZHDL_BEACON_COUNT][4];
    float beacon_dir_phase[ZHDL_BEACON_COUNT][4];
    float beacon_color_intensity[ZHDL_BEACON_COUNT][4];
    float wet_asphalt_params[4];
    float fog_vol_params[4];
};

/* Populate canonical municipal snowplow lighting rig defaults (Headlight_L/R, Beacon_L/R). */
void zhdl_default_rig_cfg(struct zhdl_rig_cfg *cfg);

/* Evaluate full lighting rig at vehicle pose and simulation time t_sec. */
enum zcontract_err zhdl_eval_rig(const struct zhdl_rig_cfg *cfg,
                                 const struct zhdl_pose *pose,
                                 float time_sec,
                                 struct zhdl_rig_state *out);

/* Build shadow-map view, projection, view_proj and 6 frustum planes for one headlight. */
enum zcontract_err zhdl_build_shadow_frustum(const struct zhdl_headlight_state *lamp,
                                             float near_m,
                                             float far_m,
                                             float fov_y_rad,
                                             float aspect,
                                             enum zhdl_depth_range depth_range,
                                             struct zhdl_shadow_frustum *out);

/* Evaluate inverse-square + asymmetric ECE/SAE beam profile attenuation in [0, +inf). */
float zhdl_headlight_attenuation(const struct zhdl_headlight_state *lamp,
                                 enum zhdl_beam_mode mode,
                                 struct zhdl_vec3 world_point);

/* Evaluate rotating/strobing amber beacon attenuation at a world point. */
float zhdl_beacon_attenuation(const struct zhdl_beacon_state *beacon,
                              struct zhdl_vec3 world_point);

/* Evaluate total RGB direct illumination from all active headlights and beacons. */
struct zhdl_rgb zhdl_eval_point_lighting(const struct zhdl_rig_state *state,
                                         struct zhdl_vec3 world_point);

/* Henyey-Greenstein phase function p(cos_theta, g). */
float zhdl_hg_phase(float cos_theta, float g);

/* Ray-march volumetric cone scattering through snow along [t_near, t_far]. */
enum zcontract_err zhdl_march_volumetric_snow(const struct zhdl_rig_state *state,
                                              struct zhdl_vec3 ray_origin,
                                              struct zhdl_vec3 ray_dir,
                                              float t_near,
                                              float t_far,
                                              uint32_t steps,
                                              struct zhdl_volumetric_sample *out);

/* Compute wet-asphalt surface parameters using zreflect dielectric Fresnel + snow blend. */
enum zcontract_err zhdl_wet_asphalt_params(const struct zhdl_wet_asphalt_cfg *cfg,
                                           struct zhdl_wet_surface_params *out);

/* Evaluate wet-asphalt Fresnel specular (zreflect + Schlick) & GGX lobe for view/light/normal. */
enum zcontract_err zhdl_eval_wet_asphalt(const struct zhdl_wet_asphalt_cfg *cfg,
                                         struct zhdl_vec3 normal,
                                         struct zhdl_vec3 view_dir,
                                         struct zhdl_vec3 light_dir,
                                         struct zhdl_wet_surface_eval *out);

/* Pack evaluated rig state into std140 GPU UBO struct. */
enum zcontract_err zhdl_pack_ubo(const struct zhdl_rig_state *state,
                                 struct zhdl_gpu_ubo *out);

/* Pack evaluated rig state into a flat caller-owned float array (>= ZHDL_UBO_FLOAT_COUNT). */
enum zcontract_err zhdl_pack_ubo_floats(const struct zhdl_rig_state *state,
                                        float *out_floats,
                                        size_t float_cap,
                                        size_t *out_written);

/* Deterministic quantized digest of a packed GPU UBO using zcontract_digest. */
uint64_t zhdl_ubo_digest(const struct zhdl_gpu_ubo *ubo);

#endif
