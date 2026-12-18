/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWEATHERLIGHT_H
#define ZWEATHERLIGHT_H

#include <stdint.h>
#include <zclouds/zclouds.h>
#include <zocean/zocean.h>
#include <zskyatmos/zskyatmos.h>
#include <zvolfog/zvolfog.h>
#include <zweather/zweather.h>
#include <zwindfield/zwindfield.h>

/* Local coordinates are east, up, south in metres. Wind is measured at 10 m. */
typedef struct {
    zw_vec wind_m_s;
    double temp_c, humidity, cloud_cover, precipitation;
} zwl_weather;

typedef struct {
    double latitude_deg, longitude_deg, altitude_m, utc_seconds;
    int day_of_year;
    uint32_t seed;
    double response_s;
} zwl_config;

typedef struct {
    uint64_t epoch;
    double elapsed_s, utc_seconds;
    int day_of_year;
    zwl_weather weather;
    zwx_sky sky;
    zwx_conditions conditions;
    zsky_rgb clear_sun, direct_sun, sky_zenith, sky_horizon, horizon_transmission;
    double cloud_transmission, cloud_offset_x_m, cloud_offset_z_m;
    zw_vec wind_reference_m_s;
    double fog_extinction, fog_height_falloff;
    double wetness, snow, snow_depth_m;
    zoc_ocean ocean;
    double significant_wave_height_m;
    unsigned beaufort;
} zwl_state;

/* Initialize once. Read fields between steps. Keep writes serialized with reads. */
typedef struct {
    zwl_state state;
    zwl_config config;
    zsky_tables tables;
    bool ready;
} zwl_env;

typedef struct {
    uint64_t epoch;
    zsky_rgb direct_sun, reflection_tint;
    double cloud_transmission, ambient_intensity;
    zw_vec wind_m_s, gust_m_s;
    zv_medium fog;
    zv_result fog_unit_path;
    double wetness, snow;
} zwl_point;

typedef struct {
    zsky_rgb albedo;
    double roughness, grip, wetness, snow;
} zwl_surface;

/* Humidity, cover, and precipitation are fractions. Temperature is in [-100,100]
 * and each wind component is in [-100,100]. Altitude is in [0,20000] metres.
 * A step advances up to 86400 seconds. A failed step preserves the snapshot. */
bool zwl_init(zwl_env *env, const zwl_config *config, const zwl_weather *initial);
bool zwl_step(zwl_env *env, const zwl_weather *target, double dt_s);
/* The point is in metres within +/-1e8 on each axis. */
bool zwl_query_point(const zwl_env *env, zw_vec position, zwl_point *out);
/* All material inputs are in [0,1]. Grip is a dry-surface multiplier. */
bool zwl_surface_response(const zwl_env *env, zsky_rgb dry_albedo, double dry_roughness,
                          double porosity, zwl_surface *out);

#endif
