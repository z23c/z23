// SPDX-License-Identifier: Apache-2.0
#ifndef ZWEATHER_H
#define ZWEATHER_H

#include <stdint.h>

typedef struct { double x, y, z; } zwx_vec3;
typedef struct {
    zwx_vec3 sun, moon;
    double elevation_deg, azimuth_deg, luminance, cct_k;
} zwx_sky;

typedef enum {
    ZWX_CLEAR, ZWX_PARTLY_CLOUDY, ZWX_OVERCAST, ZWX_LIGHT_RAIN,
    ZWX_THUNDERSTORM, ZWX_FOG, ZWX_SNOWFALL
} zwx_regime;

typedef struct {
    double cloud_cover, rain_rate_mm_h, snow_rate_mm_h, fog_density, barometric_hpa;
} zwx_conditions;

typedef struct {
    zwx_conditions from, current;
    zwx_regime target;
    double elapsed_s, duration_s, clock_s, next_flash_s, pending_thunder_s;
    double distance_m, flash_s, thunder_s;
    uint32_t seed, flashes, thunders;
} zwx_weather;

typedef struct {
    double wetness, puddle_depth, snow_depth_m, roughness, grip;
} zwx_surface;

// East, up, south. Longitude positive east. Day 1..366, seconds [0,86400).
bool zwx_ephemeris(double latitude_deg, double longitude_deg, int day_of_year,
                   double utc_seconds, zwx_sky *out);

bool zwx_init(zwx_weather *weather, zwx_regime regime, uint32_t seed);
// Start a blend from rest. Zero duration switches immediately.
bool zwx_transition(zwx_weather *weather, zwx_regime target, double duration_s);
// Event counts are per step. Timestamps retain the latest event of each type.
bool zwx_step(zwx_weather *weather, double dt_s);

// Mean velocity at 10 m in m/s. Gust amplitude is in m/s.
bool zwx_wind(zwx_vec3 position_m, double time_s, zwx_vec3 mean,
              double gust, zwx_vec3 *out);
// Initialize surface to zero for dry ground. Snow rate is water equivalent.
bool zwx_integrate(zwx_surface *surface, const zwx_conditions *conditions,
                   double temperature_c, double sunlight, double wind_m_s, double dt_s);
// Replay fingerprint of all weather fields. Zero for a null pointer.
uint64_t zwx_digest(const zwx_weather *weather);

#endif
