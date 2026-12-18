/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "sky_combat/openworld_weather.h"

#include <math.h>
#include <string.h>

static const zwl_weather profiles[] = {
    [OW_WEATHER_CLEAR] = {{3, 0, 0}, 14, 0.25, 0.10, 0},
    [OW_WEATHER_OVERCAST] = {{6, 0, 2}, 12, 0.78, 0.92, 0},
    [OW_WEATHER_RAIN] = {{11, 0, 3}, 13, 0.93, 0.86, 0.72},
    [OW_WEATHER_STORM] = {{24, -1, 7}, 11, 0.98, 1, 1},
    [OW_WEATHER_SNOW] = {{8, 0, -2}, -6, 0.90, 0.90, 0.85},
};

static bool preset_ok(enum ow_weather_preset preset)
{
    return (unsigned)preset < OW_WEATHER_PRESET_COUNT;
}

static uint8_t encode_channel(double linear)
{
    if (!isfinite(linear) || linear <= 0) return 0;
    linear = fmin(1, linear);
    double srgb = linear <= 0.0031308 ? 12.92 * linear :
                  1.055 * pow(linear, 1 / 2.4) - 0.055;
    return (uint8_t)lround(255 * fmin(1, srgb));
}

static void encode_rgb(zsky_rgb color, uint8_t rgb[3])
{
    if (!rgb) return;
    for (unsigned k = 0; k < 3; ++k) rgb[k] = encode_channel(color.c[k]);
}

static bool sample_surfaces(struct ow_weather_rig *rig, zw_vec position)
{
    static const zsky_rgb asphalt = {{0.05450, 0.06846, 0.10033}};
    static const zsky_rgb grass = {{0.19072, 0.41724, 0.11706}};
    zwl_point point;
    zwl_surface road, ground;
    if (!zwl_query_point(&rig->env, position, &point) ||
        !zwl_surface_response(&rig->env, asphalt, 0.82, 0.88, &road) ||
        !zwl_surface_response(&rig->env, grass, 0.94, 0.58, &ground))
        return false;
    rig->point = point;
    rig->road = road;
    rig->ground = ground;
    return true;
}

bool ow_weather_init(struct ow_weather_rig *rig, enum ow_weather_preset preset)
{
    if (!rig || !preset_ok(preset)) return false;
    *rig = (struct ow_weather_rig){.preset = preset};
    const zwl_config config = {
        .latitude_deg = 30, .longitude_deg = 0, .altitude_m = 20,
        .utc_seconds = 43200, .day_of_year = 172, .seed = 42,
        .response_s = 120,
    };
    if (!zwl_init(&rig->env, &config, &profiles[preset])) return false;
    return sample_surfaces(rig, (zw_vec){0});
}

bool ow_weather_step(struct ow_weather_rig *rig, float dt,
                     float player_x, float player_y, float player_z)
{
    if (!rig || !rig->env.ready || !preset_ok(rig->preset) || !isfinite(dt) || dt < 0)
        return false;
    double weather_dt = fmin(86400, 60 * (double)dt);
    if (!zwl_step(&rig->env, &profiles[rig->preset], weather_dt)) return false;
    return sample_surfaces(rig, (zw_vec){player_x, player_y, player_z});
}

bool ow_weather_set_preset(struct ow_weather_rig *rig, enum ow_weather_preset preset)
{
    if (!rig || !rig->env.ready || !preset_ok(preset)) return false;
    rig->preset = preset;
    return true;
}

static uint64_t hash_word(uint64_t hash, uint64_t word)
{
    for (unsigned k = 0; k < 8; ++k) {
        hash = (hash ^ (word & 0xffu)) * UINT64_C(0x100000001b3);
        word >>= 8;
    }
    return hash;
}

static uint64_t hash_double(uint64_t hash, double value)
{
    static_assert(sizeof(double) == sizeof(uint64_t));
    uint64_t bits;
    memcpy(&bits, &value, sizeof bits);
    return hash_word(hash, bits);
}

uint64_t ow_weather_digest(const struct ow_weather_rig *rig)
{
    if (!rig || !rig->env.ready) return 0;
    const zwl_state *s = &rig->env.state;
    const zwl_point *p = &rig->point;
    const double values[] = {
        s->sky.sun.x, s->sky.sun.y, s->sky.sun.z,
        s->sky_zenith.c[0], s->sky_zenith.c[1], s->sky_zenith.c[2],
        s->sky_horizon.c[0], s->sky_horizon.c[1], s->sky_horizon.c[2],
        s->direct_sun.c[0], s->direct_sun.c[1], s->direct_sun.c[2],
        p->direct_sun.c[0], p->direct_sun.c[1], p->direct_sun.c[2],
        p->wind_m_s.x, p->wind_m_s.y, p->wind_m_s.z,
        p->gust_m_s.x, p->gust_m_s.y, p->gust_m_s.z,
        p->fog.scattering, p->fog.absorption, p->fog.source,
        p->fog_unit_path.transmission, s->weather.temp_c, s->weather.humidity,
        s->weather.cloud_cover, s->weather.precipitation, s->wetness, s->snow,
        rig->road.albedo.c[0], rig->road.albedo.c[1], rig->road.albedo.c[2],
        rig->road.roughness, rig->road.grip, rig->road.wetness, rig->road.snow,
        rig->ground.albedo.c[0], rig->ground.albedo.c[1], rig->ground.albedo.c[2],
        rig->ground.roughness, rig->ground.grip, rig->ground.wetness, rig->ground.snow,
    };
    uint64_t hash = hash_word(UINT64_C(0xcbf29ce484222325), (unsigned)rig->preset);
    hash = hash_word(hash, s->epoch);
    for (unsigned k = 0; k < sizeof values / sizeof *values; ++k)
        hash = hash_double(hash, values[k]);
    return hash;
}

void ow_weather_sky_rgb(const struct ow_weather_rig *rig, uint8_t rgb[3])
{
    zsky_rgb color = {0};
    if (rig) {
        for (unsigned k = 0; k < 3; ++k)
            color.c[k] = 0.65 * rig->env.state.sky_horizon.c[k] +
                         0.35 * rig->env.state.sky_zenith.c[k];
    }
    encode_rgb(color, rgb);
}

void ow_weather_ground_rgb(const struct ow_weather_rig *rig, uint8_t rgb[3])
{
    encode_rgb(rig ? rig->ground.albedo : (zsky_rgb){0}, rgb);
}

void ow_weather_road_rgb(const struct ow_weather_rig *rig, uint8_t rgb[3])
{
    encode_rgb(rig ? rig->road.albedo : (zsky_rgb){0}, rgb);
}

void ow_weather_sun_rgb(const struct ow_weather_rig *rig, uint8_t rgb[3])
{
    encode_rgb(rig ? rig->point.direct_sun : (zsky_rgb){0}, rgb);
}

const char *ow_weather_preset_name(enum ow_weather_preset preset)
{
    static const char *const names[] = {"clear", "overcast", "rain", "storm", "snow"};
    return preset_ok(preset) ? names[preset] : "invalid";
}

bool ow_weather_preset_parse(const char *name, enum ow_weather_preset *preset)
{
    if (!name || !preset) return false;
    for (unsigned k = 0; k < OW_WEATHER_PRESET_COUNT; ++k) {
        if (!strcmp(name, ow_weather_preset_name((enum ow_weather_preset)k))) {
            *preset = (enum ow_weather_preset)k;
            return true;
        }
    }
    return false;
}
