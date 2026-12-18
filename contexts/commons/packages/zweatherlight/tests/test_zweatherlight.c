/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include <inttypes.h>
#include "scenario.h"

static bool reject_config(zwl_env *env, const zwl_config *config)
{
    ZWL_CHECK(!zwl_init(NULL, config, &clear));
    ZWL_CHECK(!zwl_init(env, NULL, &clear));
    ZWL_CHECK(!zwl_init(env, config, NULL));
    zwl_config invalid = *config;
    invalid.altitude_m = -1;
    ZWL_CHECK(!zwl_init(env, &invalid, &clear));
    invalid.altitude_m = 20001;
    ZWL_CHECK(!zwl_init(env, &invalid, &clear));
    invalid = *config;
    invalid.response_s = -1;
    ZWL_CHECK(!zwl_init(env, &invalid, &clear));
    invalid.response_s = 86401;
    ZWL_CHECK(!zwl_init(env, &invalid, &clear));
    return true;
}

static bool reject_weather(zwl_env *env, const zwl_config *config)
{
    const zwl_weather invalid[] = {
        {{101, 0, 0}, 14, 0.25, 0.1, 0},
        {{3, 0, 0}, -101, 0.25, 0.1, 0},
        {{3, 0, 0}, 14, 1.01, 0.1, 0},
        {{3, 0, 0}, 14, 0.25, -0.01, 0},
        {{3, 0, 0}, 14, 0.25, 0.1, 1.01},
    };
    uint64_t epoch = env->state.epoch;
    ZWL_CHECK(!zwl_step(NULL, &clear, 1));
    ZWL_CHECK(!zwl_step(env, NULL, 1));
    ZWL_CHECK(!zwl_step(env, &clear, 86401));
    for (size_t i = 0; i < sizeof invalid / sizeof *invalid; ++i) {
        ZWL_CHECK(!zwl_init(env, config, &invalid[i]));
        ZWL_CHECK(!zwl_step(env, &invalid[i], 1));
    }
    ZWL_CHECK(env->ready && env->state.epoch == epoch);
    return true;
}

static bool reject_queries(const zwl_env *env)
{
    zwl_point point = {.epoch = UINT64_MAX};
    zwl_surface surface = {.grip = -1};
    ZWL_CHECK(!zwl_query_point(NULL, probe, &point));
    ZWL_CHECK(!zwl_query_point(env, probe, NULL));
    ZWL_CHECK(!zwl_query_point(env, (zw_vec){1e8 + 1, 0, 0}, &point));
    ZWL_CHECK(!zwl_query_point(env, (zw_vec){0, -1e8 - 1, 0}, &point));
    ZWL_CHECK(!zwl_query_point(env, (zw_vec){0, 0, 1e8 + 1}, &point));
    ZWL_CHECK(point.epoch == UINT64_MAX);
    ZWL_CHECK(!zwl_surface_response(NULL, albedo, 0.8, 0.8, &surface));
    ZWL_CHECK(!zwl_surface_response(env, albedo, 0.8, 0.8, NULL));
    ZWL_CHECK(!zwl_surface_response(env, (zsky_rgb){{0.5, 0.4, 1.1}}, 0.8, 0.8, &surface));
    ZWL_CHECK(!zwl_surface_response(env, albedo, -0.1, 0.8, &surface));
    ZWL_CHECK(!zwl_surface_response(env, albedo, 0.8, 1.1, &surface));
    ZWL_CHECK(surface.grip == -1);
    return true;
}

static bool rejection_tests(void)
{
    static zwl_env env;
    const zwl_config config = {.day_of_year = 172, .utc_seconds = 43200,
                               .altitude_m = 20000, .response_s = 86400};
    ZWL_CHECK(reject_config(&env, &config));
    ZWL_CHECK(zwl_init(&env, &config, &clear));
    ZWL_CHECK(zwl_step(&env, &clear, 1));
    return reject_weather(&env, &config) && reject_queries(&env);
}

int main(void)
{
    const uint64_t golden = UINT64_C(0xcb36c2bcfbafac54);
    uint64_t digest;
    if (!rejection_tests() || !run_scenario(&digest))
        return 1;
    if (digest != golden) {
        fprintf(stderr, "weather digest %016" PRIx64 ", expected %016" PRIx64 "\n",
                digest, golden);
        return 1;
    }
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
