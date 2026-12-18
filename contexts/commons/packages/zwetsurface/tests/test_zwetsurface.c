/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwetsurface/zwetsurface.h"

#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "line %d: %s\n", __LINE__, #condition); \
        return false; \
    } \
} while (0)

static const zmat_pbr asphalt = {{0.25f, 0.23f, 0.21f, 1}, 0, 0.91f, 0.5f, {0}, 1, 1};
static const zws_surface road = {{0, 1, 0}, 0.86, 0, 2, 12};
static const zrc_vec3 up = {0, 1, 0};
static const zws_ripple still = {0};

static zws_air weather(zwx_regime regime, double humidity, double temp, double wind)
{
    zwx_weather weather;
    if (!zwx_init(&weather, regime, 1))
        return (zws_air){.humidity = NAN};
    return (zws_air){weather.current, humidity, temp, wind};
}

static uint64_t hash_value(uint64_t digest, double value)
{
    /* Quantize results before hashing bytes in low-to-high order. */
    uint64_t bits = (uint64_t)llround(value * 1000000);
    for (unsigned i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)bits) * UINT64_C(1099511628211);
        bits >>= 8;
    }
    return digest;
}

static bool unit(zrc_vec3 n)
{
    return fabs(sqrt(n.x * n.x + n.y * n.y + n.z * n.z) - 1) < 1e-6;
}

static bool bounded(const zmat_pbr *dry, const zws_sample *sample)
{
    CHECK(zmat_pbr_validate(&sample->material));
    CHECK(unit(sample->normal));
    CHECK(sample->material.roughness >= 0.02f && sample->material.roughness <= 1);
    for (unsigned i = 0; i < 3; ++i)
        CHECK(sample->material.base_color[i] <= dry->base_color[i]);
    CHECK(sample->material.base_color[3] == dry->base_color[3]);
    return true;
}

static bool wet_road(zws_state state, const zws_air *rain, uint64_t *digest)
{
    zws_sample sample;
    const zrc_vec3 tilted = {0.25, 1, -0.13};
    CHECK(state.puddle_depth_mm >= 1);
    CHECK(zws_apply(&state, &road, &asphalt, &tilted, &still, &sample) == ZCONTRACT_OK);
    CHECK(bounded(&asphalt, &sample));
    CHECK(sample.material.base_color[0] < 0.5f * asphalt.base_color[0]);
    CHECK(sample.material.roughness == 0.02f);
    CHECK(fabs(0.16 * sample.material.reflectance * sample.material.reflectance
               - ZWS_WATER_F0) < 1e-8);
    CHECK(sample.normal.x == 0 && sample.normal.y == 1 && sample.normal.z == 0);

    bool perturbed = false;
    for (unsigned i = 0; i < 48; ++i) {
        zws_ripple ripple = {0.23, -0.37, 298 + i * 0.0625,
                             rain->weather.rain_rate_mm_h, 7};
        CHECK(zws_apply(&state, &road, &asphalt, &tilted, &ripple, &sample) == ZCONTRACT_OK);
        CHECK(bounded(&asphalt, &sample));
        zrc_vec3 plane;
        CHECK(zws_ripple_normal(&ripple, &plane) == ZCONTRACT_OK);
        CHECK(fabs(plane.x - sample.normal.x) < 1e-15);
        CHECK(fabs(plane.z - sample.normal.z) < 1e-15);
        perturbed |= hypot(plane.x, plane.z) > 1e-4;
        *digest = hash_value(*digest, plane.x);
        *digest = hash_value(*digest, plane.z);
    }
    CHECK(perturbed);
    return true;
}

static bool cycle_surface(zws_surface surface, zmat_pbr dry, unsigned index,
                          uint64_t *digest)
{
    zws_air rain = weather(ZWX_THUNDERSTORM, 0.92, 17, 4);
    zws_air sun = weather(ZWX_CLEAR, 0.30, 29, 9);
    zws_state state = {0};
    for (unsigned i = 0; i < 300; ++i) {
        CHECK(zws_step(&state, &surface, &rain, 1) == ZCONTRACT_OK);
        if (i % 30 == 0) {
            *digest = hash_value(*digest, state.wetness);
            *digest = hash_value(*digest, state.puddle_depth_mm);
        }
    }
    if (index == 0)
        CHECK(wet_road(state, &rain, digest));
    else
        CHECK(state.puddle_depth_mm == 0);
    CHECK(surface.shelter == 1 ? state.wetness == 0 : state.wetness > 0.9);

    zws_sample sample;
    CHECK(zws_apply(&state, &surface, &dry, &surface.geometric_normal, &still,
                    &sample) == ZCONTRACT_OK);
    CHECK(bounded(&dry, &sample));
    if (dry.metallic == 1)
        CHECK(sample.material.base_color[0] == dry.base_color[0]);
    *digest = hash_value(*digest, sample.material.base_color[0]);
    *digest = hash_value(*digest, sample.material.roughness);

    for (unsigned i = 0; i < 600; ++i) {
        zws_state before = state;
        CHECK(zws_step(&state, &surface, &sun, 1) == ZCONTRACT_OK);
        CHECK(state.wetness <= before.wetness);
        CHECK(state.puddle_depth_mm <= before.puddle_depth_mm);
        if (i % 30 == 0) {
            *digest = hash_value(*digest, state.wetness);
            *digest = hash_value(*digest, state.puddle_depth_mm);
        }
    }
    CHECK(state.wetness == 0 && state.puddle_depth_mm == 0);
    return true;
}

static bool storm_cycle(uint64_t *digest)
{
    zws_surface surfaces[] = {
        road,
        {{0, 1, 1}, 0.77, 0, 2, 12},
        {{0, 1, 0.1}, 0.01, 0, 0, 12},
        {{0, 1, 0}, 0.65, 1, 2, 12},
        {{1, 0, 0}, 0.77, 0, 2, 90}
    };
    zmat_pbr brick = {{0.4f, 0.15f, 0.08f, 1}, 0, 0.86f, 0.5f, {0}, 1, 1};
    zmat_pbr materials[] = {asphalt, brick, {.base_color = {0}}, {.base_color = {0}}, brick};
    CHECK(zmat_pbr_preset(ZMAT_PRESET_STEEL, &materials[2]));
    CHECK(zmat_pbr_preset(ZMAT_PRESET_CONCRETE, &materials[3]));
    for (unsigned i = 0; i < sizeof surfaces / sizeof *surfaces; ++i)
        CHECK(cycle_surface(surfaces[i], materials[i], i, digest));
    return true;
}

static bool material_bounds(void)
{
    const zrc_vec3 extreme = {DBL_MAX, DBL_MAX, -DBL_MAX};
    zws_state state = {0.7, 0.4};
    zws_sample sample;
    for (unsigned i = 0; i < ZMAT_PRESET_COUNT; ++i) {
        zmat_pbr dry;
        CHECK(zmat_pbr_preset((zmat_preset)i, &dry));
        CHECK(zws_apply(&state, &road, &dry, &extreme, &still, &sample) == ZCONTRACT_OK);
        CHECK(bounded(&dry, &sample));
    }

    zmat_pbr smooth = {{1, 0, 1, 0}, 0, 0, 0, {1, 0, 1}, 1, 1};
    zws_state dry = {0};
    const zrc_vec3 tiny = {0, DBL_TRUE_MIN, 0};
    CHECK(zws_apply(&dry, &road, &smooth, &tiny, &still, &sample) == ZCONTRACT_OK);
    CHECK(bounded(&smooth, &sample));
    CHECK(sample.normal.y == 1);

    zws_surface glass = road;
    glass.porosity = 0;
    CHECK(zmat_pbr_preset(ZMAT_PRESET_GLASS, &smooth));
    CHECK(zws_apply(&(zws_state){1, 0}, &glass, &smooth, &up, &still, &sample) == ZCONTRACT_OK);
    CHECK(bounded(&smooth, &sample));
    CHECK(sample.material.base_color[0] == smooth.base_color[0]);
    return true;
}

static bool step_edges(void)
{
    zws_air rain = weather(ZWX_THUNDERSTORM, 0.92, 17, 4);
    zws_state state = {0}, split = {0};
    CHECK(zws_step(&state, &road, &rain, 149) == ZCONTRACT_OK);
    for (unsigned i = 0; i < 149; ++i)
        CHECK(zws_step(&split, &road, &rain, 1) == ZCONTRACT_OK);
    CHECK(fabs(split.wetness - state.wetness) < 1e-12);
    CHECK(fabs(split.puddle_depth_mm - state.puddle_depth_mm) < 1e-12);

    zws_surface slope = road;
    slope.geometric_normal = (zrc_vec3){1, 1, 0};
    slope.puddle_max_slope_deg = 45;
    CHECK(zws_step(&state, &slope, &rain, 300) == ZCONTRACT_OK);
    CHECK(state.puddle_depth_mm > 0);
    slope.geometric_normal.y = -1;
    CHECK(zws_step(&state, &slope, &rain, 0) == ZCONTRACT_OK);
    CHECK(state.puddle_depth_mm > 0);
    CHECK(zws_step(&state, &slope, &rain, 1) == ZCONTRACT_OK);
    CHECK(state.puddle_depth_mm == 0);

    rain.weather.rain_rate_mm_h = DBL_MAX;
    CHECK(zws_step(&state, &road, &rain, DBL_MAX) == ZCONTRACT_OK);
    CHECK(state.wetness == 1 && state.puddle_depth_mm == road.cavity_mm);
    return true;
}

static bool ripple_edges(void)
{
    zws_ripple ripple = {0.23, -0.37, 298, 40, 7};
    bool perturbed = false;
    for (unsigned i = 0; i < 48; ++i) {
        ripple.time_s += 0.0625;
        zrc_vec3 wet, light, replay;
        CHECK(zws_ripple_normal(&ripple, &wet) == ZCONTRACT_OK);
        CHECK(zws_ripple_normal(&ripple, &replay) == ZCONTRACT_OK);
        CHECK(wet.x == replay.x && wet.y == replay.y && wet.z == replay.z);
        zws_ripple lighter = ripple;
        lighter.rain_rate_mm_h *= 0.5;
        CHECK(zws_ripple_normal(&lighter, &light) == ZCONTRACT_OK);
        CHECK(unit(wet) && unit(light));
        CHECK(fabs(wet.x / wet.y - 2 * light.x / light.y) < 1e-15);
        CHECK(fabs(wet.z / wet.y - 2 * light.z / light.y) < 1e-15);
        perturbed |= hypot(wet.x, wet.z) > 1e-4;
    }
    CHECK(perturbed);
    zrc_vec3 flat;
    CHECK(zws_ripple_normal(&still, &flat) == ZCONTRACT_OK);
    CHECK(flat.x == 0 && flat.y == 1 && flat.z == 0);
    return true;
}

static bool bad_steps(void)
{
    zws_air air = weather(ZWX_CLEAR, 0.30, 29, 9);
    zws_state state = {0.7, 0.3};
    CHECK(zws_step(NULL, &road, &air, 1) == ZCONTRACT_INVALID_ARG);
    CHECK(zws_step(&state, NULL, &air, 1) == ZCONTRACT_INVALID_ARG);
    CHECK(zws_step(&state, &road, NULL, 1) == ZCONTRACT_INVALID_ARG);
    const double times[] = {-1, NAN, INFINITY};
    for (unsigned i = 0; i < sizeof times / sizeof *times; ++i)
        CHECK(zws_step(&state, &road, &air, times[i]) == ZCONTRACT_INVALID_ARG);

    zws_surface invalid[] = {road, road, road, road, road};
    invalid[0].porosity = 1.1;
    invalid[1].shelter = -0.1;
    invalid[2].geometric_normal.y = 0;
    invalid[3].cavity_mm = INFINITY;
    invalid[4].puddle_max_slope_deg = NAN;
    for (unsigned i = 0; i < sizeof invalid / sizeof *invalid; ++i)
        CHECK(zws_step(&state, &invalid[i], &air, 1) == ZCONTRACT_INVALID_ARG);

    zws_air bad_air[] = {air, air, air, air, air};
    bad_air[0].weather.rain_rate_mm_h = -1;
    bad_air[1].weather.rain_rate_mm_h = INFINITY;
    bad_air[2].temperature_c = NAN;
    bad_air[3].humidity = 1.1;
    bad_air[4].wind_m_s = -1;
    for (unsigned i = 0; i < sizeof bad_air / sizeof *bad_air; ++i)
        CHECK(zws_step(&state, &road, &bad_air[i], 1) == ZCONTRACT_INVALID_ARG);
    CHECK(state.wetness == 0.7 && state.puddle_depth_mm == 0.3);

    state.wetness = -0.1;
    CHECK(zws_step(&state, &road, &air, 1) == ZCONTRACT_INVALID_ARG);
    CHECK(state.wetness == -0.1 && state.puddle_depth_mm == 0.3);
    return true;
}

static bool bad_samples(void)
{
    const zws_state state = {0.7, 0.3};
    zws_sample sample;
    unsigned char before[sizeof sample];
    memset(&sample, 0x5a, sizeof sample);
    memcpy(before, &sample, sizeof sample);

    CHECK(zws_apply(NULL, &road, &asphalt, &up, &still, &sample) == ZCONTRACT_INVALID_ARG);
    CHECK(zws_apply(&state, NULL, &asphalt, &up, &still, &sample) == ZCONTRACT_INVALID_ARG);
    CHECK(zws_apply(&state, &road, NULL, &up, &still, &sample) == ZCONTRACT_INVALID_ARG);
    CHECK(zws_apply(&state, &road, &asphalt, NULL, &still, &sample) == ZCONTRACT_INVALID_ARG);
    CHECK(zws_apply(&state, &road, &asphalt, &up, NULL, &sample) == ZCONTRACT_INVALID_ARG);
    CHECK(zws_apply(&state, &road, &asphalt, &up, &still, NULL) == ZCONTRACT_INVALID_ARG);

    const zrc_vec3 normals[] = {{0, 0, 0}, {0, NAN, 0}, {INFINITY, 1, 0}};
    for (unsigned i = 0; i < sizeof normals / sizeof *normals; ++i)
        CHECK(zws_apply(&state, &road, &asphalt, &normals[i], &still,
                        &sample) == ZCONTRACT_INVALID_ARG);

    const zws_state invalid = {1.01, 0.3};
    CHECK(zws_apply(&invalid, &road, &asphalt, &up, &still,
                    &sample) == ZCONTRACT_INVALID_ARG);
    const zws_ripple bad = {.x_m = NAN};
    CHECK(zws_apply(&state, &road, &asphalt, &up, &bad, &sample) == ZCONTRACT_INVALID_ARG);
    CHECK(memcmp(before, &sample, sizeof sample) == 0);

    zrc_vec3 output = {2, 3, 4};
    CHECK(zws_ripple_normal(NULL, &output) == ZCONTRACT_INVALID_ARG);
    CHECK(zws_ripple_normal(&still, NULL) == ZCONTRACT_INVALID_ARG);
    CHECK(zws_ripple_normal(&bad, &output) == ZCONTRACT_INVALID_ARG);
    CHECK(zws_ripple_normal(&(zws_ripple){.time_s = INFINITY}, &output)
          == ZCONTRACT_INVALID_ARG);
    CHECK(zws_ripple_normal(&(zws_ripple){.rain_rate_mm_h = -1}, &output)
          == ZCONTRACT_INVALID_ARG);
    CHECK(output.x == 2 && output.y == 3 && output.z == 4);
    return true;
}

int main(void)
{
    uint64_t digest = UINT64_C(14695981039346656037);
    if (!storm_cycle(&digest) || !material_bounds() || !step_edges()
        || !ripple_edges() || !bad_steps() || !bad_samples())
        return 1;

    printf("%016" PRIx64 "\n", digest);
    return digest == UINT64_C(0x7c9da47e8605d612) ? 0 : 1;
}
