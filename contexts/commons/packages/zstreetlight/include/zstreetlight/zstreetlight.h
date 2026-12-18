/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSTREETLIGHT_H
#define ZSTREETLIGHT_H

#include "zcontract/zcontract.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Caller-owned municipal downtown streetlight network.
 * Generates cobra-head, heritage globe, and pedestrian bollard poles across
 * four downtown blocks, evaluates volumetric snowfall halos and wet-asphalt
 * reflection streaks, and answers top-K radius queries as packed GPU Forward+
 * shader uniforms. */

enum {
    ZSTL_MAX_LIGHTS = 256,
    ZSTL_MAX_QUERY_K = 32,
    ZSTL_DEFAULT_BLOCKS = 4
};

enum zstl_fixture_type {
    ZSTL_FIXTURE_COBRA_HEAD = 0,
    ZSTL_FIXTURE_HERITAGE_GLOBE = 1,
    ZSTL_FIXTURE_BOLLARD = 2,
    ZSTL_FIXTURE_COUNT = 3
};

enum zstl_lamp_spectrum {
    ZSTL_LAMP_HPS_2200K = 0,
    ZSTL_LAMP_HERITAGE_2400K = 1,
    ZSTL_LAMP_LED_3000K = 2,
    ZSTL_LAMP_LED_4000K = 3,
    ZSTL_LAMP_COUNT = 4
};

struct zstl_fixture_preset {
    enum zstl_fixture_type type;
    enum zstl_lamp_spectrum spectrum;
    float mount_height_m;
    float arm_reach_m;
    float intensity_cd;
    float range_m;
    float inner_cone_deg;
    float outer_cone_deg;
    float color_rgb[3];
    float kelvin;
    float halo_radius_m;
    float halo_mie_g;
};

struct zstl_pole {
    uint32_t id;
    enum zstl_fixture_type type;
    enum zstl_lamp_spectrum spectrum;
    float pole_pos[3];
    float lamp_pos[3];
    float aim_dir[3];
    float color_rgb[3];
    float intensity_cd;
    float range_m;
    float cos_inner;
    float cos_outer;
    float halo_radius_m;
    float halo_mie_g;
    uint8_t block_index;
    uint8_t active;
    uint8_t is_intersection;
    uint8_t reserved;
};

struct zstl_downtown_spec {
    uint32_t grid_cols;
    uint32_t grid_rows;
    float block_size_m;
    float road_width_m;
    float sidewalk_width_m;
    float globe_spacing_m;
    float bollard_spacing_m;
    enum zstl_lamp_spectrum intersection_lamp;
    enum zstl_lamp_spectrum sidewalk_lamp;
    enum zstl_lamp_spectrum bollard_lamp;
};

struct zstl_weather_opt {
    float snowfall_density;
    float fog_density;
    float road_wetness;
    float road_roughness;
    float night_factor;
};

struct zstl_halo_params {
    float halo_radius_m;
    float halo_intensity;
    float scatter_rgb[3];
    float mie_anisotropy_g;
    float extinction_coeff;
};

struct zstl_wet_streak {
    float streak_intensity;
    float streak_length_m;
    float streak_width_m;
    float fresnel_boost;
    float tint_rgb[3];
};

/* Packed 64-byte Forward+ GPU uniform layout (4 x float4). */
struct zstl_gpu_light {
    alignas(16) float pos_range[4];
    float dir_cos_outer[4];
    float color_intensity[4];
    float halo_streak[4];
};

_Static_assert(sizeof(struct zstl_gpu_light) == 64u, "zstl_gpu_light must be 64 bytes");

struct zstl_network {
    struct zstl_pole poles[ZSTL_MAX_LIGHTS];
    uint32_t count;
    uint32_t active_count;
};

enum zcontract_err zstl_spectrum_rgb(enum zstl_lamp_spectrum spectrum,
                                     float out_rgb[3],
                                     float *out_kelvin);

enum zcontract_err zstl_fixture_preset_get(enum zstl_fixture_type type,
                                           enum zstl_lamp_spectrum spectrum,
                                           struct zstl_fixture_preset *out);

enum zcontract_err zstl_default_downtown_spec(struct zstl_downtown_spec *out);
enum zcontract_err zstl_network_init(struct zstl_network *net);

enum zcontract_err zstl_network_add_pole(struct zstl_network *net,
                                         enum zstl_fixture_type type,
                                         enum zstl_lamp_spectrum spectrum,
                                         const float pole_pos[3],
                                         float yaw_rad,
                                         uint8_t block_index,
                                         bool is_intersection,
                                         uint32_t *out_id);

enum zcontract_err zstl_network_generate_downtown(struct zstl_network *net,
                                                  const struct zstl_downtown_spec *spec);

enum zcontract_err zstl_network_set_active(struct zstl_network *net,
                                           uint32_t id,
                                           bool active);

enum zcontract_err zstl_eval_halo(const struct zstl_pole *pole,
                                  const struct zstl_weather_opt *weather,
                                  struct zstl_halo_params *out);

enum zcontract_err zstl_eval_wet_streak(const struct zstl_pole *pole,
                                        const float camera_pos[3],
                                        const struct zstl_weather_opt *weather,
                                        struct zstl_wet_streak *out);

enum zcontract_err zstl_query_nearest_gpu(const struct zstl_network *net,
                                          const float query_pos[3],
                                          const float camera_pos[3],
                                          float radius_m,
                                          const struct zstl_weather_opt *weather,
                                          uint32_t max_k,
                                          struct zstl_gpu_light *out_lights,
                                          uint32_t *out_count);

enum zcontract_err zstl_network_digest(const struct zstl_network *net,
                                       uint64_t *out_digest);

const char *zstl_fixture_name(enum zstl_fixture_type type);

#ifdef __cplusplus
}
#endif

#endif
