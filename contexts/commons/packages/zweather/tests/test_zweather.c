// SPDX-License-Identifier: Apache-2.0
#include "zweather/zweather.h"
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>

static double norm(zwx_vec3 p)
{
    return hypot(hypot(p.x, p.y), p.z);
}

static void astronomy(void)
{
    zwx_sky noon, dusk, night, dawn;
    assert(zwx_ephemeris(40, 0, 80, 43200, &noon));
    assert(fabs(noon.elevation_deg - 50) < 0.5);
    assert(fabs(noon.azimuth_deg - 180) < 1e-6);
    assert(zwx_ephemeris(40, 0, 80, 64800, &dusk));
    assert(zwx_ephemeris(40, 0, 80, 21600, &dawn));
    assert(zwx_ephemeris(40, 0, 80, 0, &night));
    assert(dawn.sun.x > 0 && dusk.sun.x < 0);
    assert(dusk.cct_k < noon.cct_k && dusk.cct_k >= 2000);
    assert(noon.luminance > dusk.luminance && dusk.luminance > night.luminance);
    for (int lat = -90; lat <= 90; lat += 5) {
        assert(zwx_ephemeris(lat, 0, 80, 43200, &noon));
        assert(fabs(noon.elevation_deg - (90 - abs(lat))) < 0.5);
        assert(fabs(norm(noon.sun) - 1) < 1e-6);
        for (int day = 1; day <= 366; ++day) {
            assert(zwx_ephemeris(lat, 135, day, 12345, &dawn));
            assert(fabs(norm(dawn.sun) - 1) < 1e-6);
            assert(fabs(norm(dawn.moon) - 1) < 1e-6);
        }
    }
    assert(zwx_ephemeris(0, 0, 94, 43200, &noon));
    assert(noon.sun.y > 0.98 && noon.moon.y < -0.95);
}

static void storm(void)
{
    zwx_weather w, replay;
    zwx_surface road = {0};
    assert(zwx_init(&w, ZWX_THUNDERSTORM, 541));
    assert(zwx_init(&replay, ZWX_THUNDERSTORM, 541));
    unsigned heard = 0;
    for (int i = 0; i < 600; ++i) {
        double before = road.wetness;
        assert(zwx_step(&w, 1) && zwx_step(&replay, 1));
        assert(zwx_digest(&w) == zwx_digest(&replay));
        if (w.thunders) {
            assert(fabs(w.thunder_s - w.flash_s - w.distance_m / 343) < 1e-3);
            assert(w.thunder_s > i && w.thunder_s <= i + 1);
            heard++;
        }
        assert(zwx_integrate(&road, &w.current, 12, 0, 5, 1));
        assert(road.wetness > before && road.wetness <= 1);
    }
    assert(heard > 0 && road.wetness > 0.9);
    assert(road.puddle_depth > 0 && road.puddle_depth <= 1);
    double grip = road.grip, rough = road.roughness;
    assert(zwx_transition(&w, ZWX_CLEAR, 0));
    for (int i = 0; i < 600; ++i) {
        double before = road.wetness;
        assert(zwx_integrate(&road, &w.current, 25, 1, 10, 1));
        assert(road.wetness < before && road.wetness >= 0);
    }
    assert(road.grip > grip && road.roughness > rough);
}

static void transitions(void)
{
    zwx_weather w;
    assert(zwx_init(&w, ZWX_CLEAR, 541));
    assert(zwx_transition(&w, ZWX_THUNDERSTORM, 4));
    assert(zwx_step(&w, 1));
    assert(w.current.rain_rate_mm_h == 42 * 0.15625);
    assert(!zwx_transition(&w, ZWX_FOG, 1));
    assert(zwx_step(&w, 1));
    assert(w.current.barometric_hpa == 1004 && w.current.cloud_cover == 0.51);
    assert(w.current.fog_density == 0.125);
    assert(zwx_step(&w, 3) && w.flashes == 1 && w.thunders == 0);
    assert(zwx_transition(&w, ZWX_CLEAR, 0));
    assert(zwx_step(&w, 120) && w.thunders == 1 && w.flashes == 0);
    assert(zwx_init(&w, ZWX_THUNDERSTORM, 541));
    assert(zwx_step(&w, 600) && w.flashes >= 10 && w.thunders >= 9);
    assert(zwx_digest(&w) == UINT64_C(0x7baf4fe447a6e1a3));
}

static void wind_snow(void)
{
    zwx_vec3 low, high, later, mean = {5, 0, 1};
    assert(zwx_wind((zwx_vec3){0, 2, 0}, 0, mean, 0, &low));
    assert(zwx_wind((zwx_vec3){0, 50, 0}, 0, mean, 0, &high));
    assert(norm(high) > norm(low));
    assert(zwx_wind((zwx_vec3){0, 2, 0}, 0, mean, 2, &low));
    assert(zwx_wind((zwx_vec3){1, 2, 0}, 0, mean, 2, &high));
    assert(zwx_wind((zwx_vec3){0, 2, 0}, 1, mean, 2, &later));
    assert(low.x != high.x && low.y != later.y);
    zwx_surface s = {0};
    zwx_weather w;
    assert(zwx_init(&w, ZWX_SNOWFALL, 0));
    assert(zwx_integrate(&s, &w.current, -5, 0, 0, 0));
    assert(s.grip == 1 && s.roughness == 0.8 && s.snow_depth_m == 0);
    assert(zwx_integrate(&s, &w.current, -5, 0, 0, 3600));
    assert(s.snow_depth_m == 0.04 && s.wetness == 0);
    assert(zwx_transition(&w, ZWX_CLEAR, 0));
    assert(zwx_integrate(&s, &w.current, 20, 1, 0, 3600));
    assert(s.snow_depth_m == 0 && s.wetness > 0);
}

static void invalid(void)
{
    zwx_sky sky;
    zwx_vec3 v = {0};
    zwx_weather w;
    zwx_surface s = {0};
    assert(zwx_init(&w, ZWX_CLEAR, 0));
    uint64_t before = zwx_digest(&w);
    assert(!zwx_ephemeris(-91, 0, 80, 0, &sky));
    assert(!zwx_ephemeris(NAN, 0, 80, 0, &sky));
    assert(!zwx_ephemeris(0, INFINITY, 80, 0, &sky));
    assert(!zwx_ephemeris(0, 0, 0, 0, &sky));
    assert(!zwx_wind((zwx_vec3){0, NAN, 0}, 0, v, 1, &v));
    assert(!zwx_wind((zwx_vec3){INFINITY, 0, 0}, 0, v, 1, &v));
    assert(!zwx_transition(&w, ZWX_FOG, -1));
    assert(!zwx_step(&w, NAN));
    assert(!zwx_step(&w, INFINITY));
    assert(!zwx_step(&w, -1));
    assert(zwx_digest(&w) == before);
    assert(!zwx_integrate(&s, &w.current, 0, 0, 0, NAN));
    assert(!zwx_integrate(&s, &w.current, 0, 0, 0, -1));
}

int main(void)
{
    astronomy();
    storm();
    transitions();
    wind_snow();
    invalid();
    puts("zweather tests passed");
    return 0;
}
