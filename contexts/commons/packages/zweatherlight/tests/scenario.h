/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWL_SCENARIO_H
#define ZWL_SCENARIO_H

#include <math.h>
#include <stdio.h>
#include <string.h>
#include "zweatherlight/zweatherlight.h"

#define ZWL_CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "weather scenario failed at line %d: %s\n", __LINE__, #condition); \
        return false; \
    } \
} while (0)

static const zw_vec probe = {240, 10, -320};
static const zsky_rgb albedo = {{0.5, 0.4, 0.3}};
static const zwl_weather clear = {{3, 0, 0}, 14, 0.25, 0.1, 0};

static bool sample(const zwl_env *env, zwl_point *point, zwl_surface *surface)
{
    ZWL_CHECK(zwl_query_point(env, probe, point));
    ZWL_CHECK(zwl_surface_response(env, albedo, 0.8, 0.8, surface));
    return true;
}

static double sun_total(zwl_point p)
{
    return p.direct_sun.c[0] + p.direct_sun.c[1] + p.direct_sun.c[2];
}

static double wave_energy(zoc_ocean ocean)
{
    enum { n = 16 };
    zoc_surface grid[n * n];
    zoc_complex scratch[2 * n * n];
    if (!zoc_ocean_build(&ocean, n, 0, grid, scratch))
        return NAN;
    double energy = 0;
    for (unsigned i = 0; i < n * n; ++i)
        energy += grid[i].height * grid[i].height;
    return energy / (n * n);
}

static bool same_values(const double *a, const double *b, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        if (memcmp(a + i, b + i, sizeof *a))
            return false;
    }
    return true;
}

static size_t point_values(zwl_point p, double values[24])
{
    const double fields[] = {
        p.direct_sun.c[0], p.direct_sun.c[1], p.direct_sun.c[2],
        p.reflection_tint.c[0], p.reflection_tint.c[1], p.reflection_tint.c[2],
        p.ambient_intensity, p.cloud_transmission,
        p.wind_m_s.x, p.wind_m_s.y, p.wind_m_s.z, p.gust_m_s.x, p.gust_m_s.y, p.gust_m_s.z,
        p.fog.scattering, p.fog.absorption, p.fog.source, p.fog_unit_path.radiance,
        p.fog_unit_path.transmission, p.wetness, p.snow,
    };
    memcpy(values, fields, sizeof fields);
    return sizeof fields / sizeof *fields;
}

static bool valid_sky(const zwl_state *s)
{
    for (unsigned k = 0; k < 3; ++k) {
        ZWL_CHECK(isfinite(s->sky_zenith.c[k]) && s->sky_zenith.c[k] >= 0);
        ZWL_CHECK(isfinite(s->sky_horizon.c[k]) && s->sky_horizon.c[k] >= 0);
    }
    return true;
}

static bool observe(uint64_t *digest, zwl_point p, zwl_surface surface, const zwl_state *s)
{
    double values[24];
    size_t count = point_values(p, values);
    for (size_t i = 0; i < count; ++i) {
        ZWL_CHECK(isfinite(values[i]));
        ZWL_CHECK((i >= 8 && i < 14) || values[i] >= 0);
    }
    ZWL_CHECK(p.wetness <= 1 && p.snow <= 1 && p.cloud_transmission <= 1);
    ZWL_CHECK(valid_sky(s));
    values[count++] = surface.roughness;
    values[count++] = surface.grip;
    values[count++] = s->significant_wave_height_m;
    for (size_t i = 0; i < count; ++i) {
        /* Hash observable values at fixed precision across optimization levels. */
        uint64_t word = (uint64_t)llround(values[i] * 1000000);
        for (unsigned byte = 0; byte < 8; ++byte) {
            *digest = (*digest ^ (word & 255)) * UINT64_C(1099511628211);
            word >>= 8;
        }
    }
    return true;
}

static bool storm_transition(zwl_env *env, uint64_t *digest, zwl_point *p, zwl_surface *surface)
{
    const zwl_weather storm = {{22, 0, 0}, 12, 0.96, 0.95, 0.9};
    double wet = surface->wetness, rough = surface->roughness;
    for (unsigned tick = 0; tick < 120; ++tick) {
        ZWL_CHECK(zwl_step(env, &storm, 10));
        ZWL_CHECK(sample(env, p, surface));
        ZWL_CHECK(p->wetness >= wet && surface->roughness <= rough);
        ZWL_CHECK(observe(digest, *p, *surface, &env->state));
        wet = p->wetness;
        rough = surface->roughness;
    }
    return true;
}

static bool sea_grew(const zwl_state *s, const zwl_state *calm)
{
    double calm_energy = wave_energy(calm->ocean);
    ZWL_CHECK(calm_energy > 0 && wave_energy(s->ocean) > 2 * calm_energy);
    ZWL_CHECK(s->significant_wave_height_m > calm->significant_wave_height_m);
    ZWL_CHECK(s->beaufort > calm->beaufort);
    return true;
}

static bool storm_scenario(zwl_env *env, uint64_t *digest)
{
    zwl_point noon, p;
    zwl_surface dry;
    ZWL_CHECK(sample(env, &noon, &dry));
    ZWL_CHECK(sun_total(noon) > 0.5);
    zwl_state calm = env->state;
    zwl_surface surface = dry;
    ZWL_CHECK(storm_transition(env, digest, &p, &surface));
    ZWL_CHECK(sun_total(p) < 0.25 * sun_total(noon));
    ZWL_CHECK(p.fog.scattering > 3 * noon.fog.scattering);
    ZWL_CHECK(p.cloud_transmission < 0.3 * noon.cloud_transmission);
    ZWL_CHECK(p.ambient_intensity < noon.ambient_intensity);
    ZWL_CHECK(sea_grew(&env->state, &calm));
    ZWL_CHECK(env->state.cloud_offset_x_m > 10000);
    ZWL_CHECK(surface.wetness > 0.5 && surface.roughness < 0.6);
    ZWL_CHECK(surface.albedo.c[0] < dry.albedo.c[0] && surface.grip < dry.grip);
    return true;
}

static bool thaw_scenario(zwl_env *env, uint64_t *digest)
{
    const zwl_weather thaw = {{3, 0, 0}, 10, 0.25, 0.1, 0};
    zwl_point p;
    zwl_surface surface;
    double snow = env->state.snow, wet = env->state.wetness;
    ZWL_CHECK(zwl_step(env, &thaw, 600));
    double thaw_wet = env->state.wetness;
    for (unsigned tick = 0; tick < 120; ++tick) {
        ZWL_CHECK(zwl_step(env, &thaw, 90));
        ZWL_CHECK(sample(env, &p, &surface));
        ZWL_CHECK(p.snow <= snow && snow - p.snow < 0.04 && p.wetness <= thaw_wet);
        ZWL_CHECK(observe(digest, p, surface, &env->state));
        snow = p.snow;
        thaw_wet = p.wetness;
    }
    ZWL_CHECK(snow == 0 && thaw_wet < wet && thaw_wet < 0.1);
    return true;
}

static bool blizzard_scenario(zwl_env *env, uint64_t *digest)
{
    const zwl_weather freeze = {{15, 0, 0}, -5, 0.9, 0.95, 1};
    zwl_point p;
    zwl_surface surface;
    double snow = 0, wet = env->state.wetness;
    /* Cool first so liquid precipitation stops before the blizzard begins. */
    zwl_weather cold = freeze;
    cold.precipitation = 0;
    ZWL_CHECK(zwl_step(env, &cold, 600));
    for (unsigned tick = 0; tick < 120; ++tick) {
        ZWL_CHECK(zwl_step(env, &freeze, 10));
        ZWL_CHECK(sample(env, &p, &surface));
        ZWL_CHECK(p.snow >= snow && p.wetness <= wet);
        ZWL_CHECK(observe(digest, p, surface, &env->state));
        snow = p.snow;
        wet = p.wetness;
    }
    ZWL_CHECK(snow > 0.4);
    return thaw_scenario(env, digest);
}

static bool spatial_scenario(const zwl_env *env, zwl_point renderer)
{
    zwl_point elevated, distant;
    ZWL_CHECK(zwl_query_point(env, (zw_vec){probe.x, 6000, probe.z}, &elevated));
    ZWL_CHECK(zwl_query_point(env, (zw_vec){probe.x + 15000, probe.y, probe.z}, &distant));
    ZWL_CHECK(elevated.cloud_transmission == 1 && sun_total(elevated) > sun_total(renderer));
    ZWL_CHECK(distant.cloud_transmission > 0 && distant.cloud_transmission < 1);
    ZWL_CHECK(fabs(renderer.cloud_transmission - distant.cloud_transmission) > 0.001);
    ZWL_CHECK(elevated.fog.scattering < renderer.fog.scattering);
    return true;
}

static bool consistency_scenario(zwl_env *env)
{
    zwl_point renderer, physics;
    ZWL_CHECK(zwl_query_point(env, probe, &renderer));
    ZWL_CHECK(spatial_scenario(env, renderer));
    ZWL_CHECK(zwl_query_point(env, probe, &physics));
    double a[24], b[24];
    size_t count = point_values(renderer, a);
    ZWL_CHECK(point_values(physics, b) == count && same_values(a, b, count));
    ZWL_CHECK(renderer.epoch == physics.epoch && renderer.epoch == env->state.epoch);
    ZWL_CHECK(!zwl_step(env, &clear, NAN) && env->state.epoch == physics.epoch);
    ZWL_CHECK(zwl_step(env, &clear, 0) && env->state.epoch == physics.epoch);
    return true;
}

static bool solar_boundaries(zwl_env *env)
{
    zwl_config config = {.latitude_deg = -22.916205430751212, .longitude_deg = 126.5625,
                         .day_of_year = 1, .utc_seconds = 12825};
    ZWL_CHECK(zwl_init(env, &config, &clear));
    ZWL_CHECK(env->state.sky.sun.y > 0.9999);
    config = (zwl_config){.day_of_year = 366, .utc_seconds = nextafter(86400, 0)};
    ZWL_CHECK(zwl_init(env, &config, &clear));
    ZWL_CHECK(zwl_step(env, &clear, 86400));
    ZWL_CHECK(env->state.day_of_year == 1 && env->state.utc_seconds == config.utc_seconds);
    zwl_point night;
    ZWL_CHECK(zwl_query_point(env, probe, &night) && sun_total(night) == 0);
    return true;
}

static bool run_scenario(uint64_t *digest)
{
    static zwl_env env;
    const zwl_config config = {.latitude_deg = 30, .utc_seconds = 43200,
                               .day_of_year = 172, .seed = 42, .response_s = 55};
    *digest = UINT64_C(14695981039346656037);
    return zwl_init(&env, &config, &clear) &&
           storm_scenario(&env, digest) && consistency_scenario(&env) &&
           blizzard_scenario(&env, digest) && solar_boundaries(&env);
}

#endif
