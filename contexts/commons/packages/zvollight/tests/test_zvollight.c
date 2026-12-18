/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvollight/zvollight.h"

#include <float.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(test) do { \
    if (!(test)) { \
        fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #test); \
        exit(1); \
    } \
} while (0)

static zvl_grid grid(uint32_t nx, uint32_t ny, uint32_t nz)
{
    return (zvl_grid){nx, ny, nz, {0, 0, 0}, {1, 0, 0}, {0, 1, 0}, {0, 0, 1},
                      1, 1, 1, 16};
}

static void near(double got, double expected, double tolerance)
{
    if (!(fabs(got - expected) <= tolerance)) {
        fprintf(stderr, "got %.17g, expected %.17g (within %.3g)\n",
                got, expected, tolerance);
        exit(1);
    }
}

static double phase(double mu, double g)
{
    double result;
    CHECK(zvl_phase_hg(mu, g, &result));
    return result;
}

static void test_phase(void)
{
    const double pi = 3.14159265358979323846;
    const double anisotropy[] = {-0.9, -0.5, 0, 0.5, 0.9};
    const int steps = 200000;
    for (size_t k = 0; k < sizeof(anisotropy) / sizeof(anisotropy[0]); ++k) {
        double g = anisotropy[k], sum = 0;
        for (int i = 0; i < steps; ++i) {
            double mu = -1 + 2 * (i + 0.5) / steps;
            sum += phase(mu, g);
        }
        near(sum * 4 * pi / steps, 1, 2e-7);
        near(phase(0.88, g), phase(-0.88, -g), 1e-14);
    }
    CHECK(phase(1, 0.75) > 30 * phase(-1, 0.75));
    CHECK(isfinite(phase(1, nextafter(1, 0))));
}

static void test_mapping(void)
{
    zvl_grid g = grid(4, 6, 2);
    g.origin = (zvl_vec3){3, -5, 7};
    g.right = (zvl_vec3){0, 0, -1};
    g.forward = (zvl_vec3){1, 0, 0};
    g.tan_half_y = 0.5f;
    size_t cells, planes;
    CHECK(zvl_grid_sizes(&g, &cells, &planes));
    CHECK(cells == 48 && planes == 72);
    zvl_vec3 world, f;
    CHECK(zvl_froxel_to_world(&g, (zvl_vec3){1, 4.5, 1}, &world));
    near(world.x, 7, 1e-12);
    near(world.y, -4, 1e-12);
    near(world.z, 9, 1e-12);
    CHECK(zvl_world_to_froxel(&g, world, &f));
    near(f.x, 1, 1e-12);
    near(f.y, 4.5, 1e-12);
    near(f.z, 1, 1e-12);
    CHECK(zvl_froxel_to_world(&g, (zvl_vec3){4, 6, 2}, &world));
    CHECK(zvl_world_to_froxel(&g, world, &f));
    near(f.z, 2, 1e-12);
    CHECK(!zvl_world_to_froxel(&g, (zvl_vec3){2, -5, 7}, &f));
    CHECK(!zvl_world_to_froxel(&g, (zvl_vec3){7, -5, 20}, &f));
}

static void test_rotated_frustum_edges(void)
{
    zvl_grid g = grid(4, 6, 2);
    double angle = 0.017453292519943295;
    g.origin = (zvl_vec3){3, -5, 7};
    g.right = (zvl_vec3){-sin(angle), 0, cos(angle)};
    g.forward = (zvl_vec3){cos(angle), 0, sin(angle)};
    zvl_vec3 world, f;
    CHECK(zvl_froxel_to_world(&g, (zvl_vec3){4, 6, 2}, &world));
    CHECK(zvl_world_to_froxel(&g, world, &f));
    near(f.x, 4, 1e-12);
    near(f.y, 6, 1e-12);
    near(f.z, 2, 1e-12);
    world.x += 1e-8 * g.forward.x;
    world.z += 1e-8 * g.forward.z;
    CHECK(!zvl_world_to_froxel(&g, world, &f));
}

static void test_segment(void)
{
    zvl_rgba src = {{1, 2, 3}, 0}, sum = {{1, 0, 0}, 0.5f};
    CHECK(zvl_integrate_segment(&sum, src, 2));
    near(sum.rgb[0], 2, 0);
    near(sum.rgb[1], 2, 0);
    near(sum.rgb[2], 3, 0);
    near(sum.a, 0.5, 0);

    src.a = FLT_TRUE_MIN;
    CHECK(zvl_integrate_segment(&sum, src, 2));
    near(sum.rgb[0], 3, 1e-7);
    near(sum.a, 0.5, 0);

    src.a = 0.5f;
    sum = (zvl_rgba){.a = 1};
    for (int i = 1; i <= 8; ++i) {
        float previous = sum.a;
        CHECK(zvl_integrate_segment(&sum, src, 0.25));
        CHECK(sum.a > 0 && sum.a < previous);
        near(sum.a, exp(-0.125 * i), 1e-7);
        near(sum.rgb[2], -6 * expm1(-0.125 * i), 5e-7);
    }
}

static void test_lookup(void)
{
    const zvl_grid g = grid(2, 2, 1);
    zvl_rgba volume[8];
    for (size_t i = 0; i < 8; ++i) {
        volume[i] = (zvl_rgba){{(float)i, 2 * (float)i, 3 * (float)i}, 1 - (float)i / 8};
    }
    zvl_rgba s;
    CHECK(zvl_sample_volume(&g, volume, 8, 0.5, 0.5, 4, &s));
    near(s.rgb[0], 3.5, 1e-6);
    near(s.rgb[1], 7, 1e-6);
    near(s.rgb[2], 10.5, 1e-6);
    near(s.a, 0.5625, 1e-6);
    CHECK(zvl_sample_volume(&g, volume, 8, -5, 20, -100, &s));
    near(s.rgb[0], 2, 0);
    CHECK(zvl_sample_volume(&g, volume, 8, 100, 5, DBL_MAX, &s));
    near(s.rgb[0], 7, 0);
}

static const zvl_light sun = {.type = ZVL_DIRECTIONAL, .rgb = {2, 2, 2},
                              .direction = {0, 0, -1}};

static float window(void *user, size_t index, zvl_vec3 p, zvl_vec3 to_light,
                    double distance)
{
    (void)user;
    CHECK(index == 0 && isinf(distance) && to_light.z == 1);
    double hit = p.x + (20 - p.z) * to_light.x / to_light.z;
    return (float)(fabs(hit) < 2.5);
}

static void test_shaft(void)
{
    enum { NX = 9, NY = 3, NZ = 8, CELLS = NX * NY * NZ, PLANES = NX * NY * (NZ + 1) };
    const zvl_grid g = grid(NX, NY, NZ);
    const zvl_scene s = {.height_fog = {{0.2f, {1, 1, 1}}, 0, 0},
                         .lights = &sun, .light_count = 1, .anisotropy = 0.75f,
                         .visibility = window};
    zvl_rgba raw[CELLS], filtered[2][CELLS], volume[PLANES];
    zvl_frame_buffers b = {raw, filtered[0], volume, CELLS, CELLS, PLANES};
    zvl_history h = {.capacity = CELLS, .grid = g};
    for (uint32_t i = 0; i < 6; ++i) {
        b.filtered = filtered[i % 2];
        CHECK(zvl_step_frame(&g, &s, i, i ? &h : NULL, 0.25f, b));
        h.cells = b.filtered;
        zvl_rgba lit, dark, base;
        CHECK(zvl_sample_volume(&g, volume, PLANES, 0.5, 0.5, 16, &lit));
        CHECK(zvl_sample_volume(&g, volume, PLANES, 7.5 / 9, 0.5, 16, &dark));
        CHECK(zvl_sample_volume(&g, volume, PLANES, 0.5, 0.5, 1, &base));
        CHECK(lit.rgb[0] > dark.rgb[0] + 0.5);
        near(base.a, 1, 0);
        near(base.rgb[0], 0, 0);
        near(lit.a, exp(-(double)s.height_fog.medium.density * 15), 1e-7);
        near(dark.a, exp(-(double)s.height_fog.medium.density * 15 * hypot(1, 6.0 / 9)), 1e-7);
    }
}

static float ramp(void *user, size_t index, zvl_vec3 p, zvl_vec3 to_light,
                  double distance)
{
    (void)user;
    (void)index;
    (void)to_light;
    (void)distance;
    return (float)(0.5 + 0.5 * p.x / p.z);
}

static void test_history(void)
{
    const zvl_grid g = grid(3, 1, 1);
    const zvl_scene s = {.height_fog = {{1, {1, 1, 1}}, 0, 0},
                         .lights = &sun, .light_count = 1, .visibility = ramp};
    zvl_rgba raw[3], filtered[2][3], volume[6], old[3];
    zvl_frame_buffers b = {raw, filtered[0], volume, 3, 3, 6};
    CHECK(zvl_step_frame(&g, &s, 0, NULL, 1, b));
    old[0] = raw[0];
    old[1] = raw[2];
    old[2] = raw[2];
    zvl_history h = {old, 3, g};
    h.grid.right.x = -1;
    h.grid.up.y = -1;
    CHECK(zvl_step_frame(&g, &s, 0, &h, 0, b));
    near(b.filtered[0].rgb[0], raw[1].rgb[0], 1e-8); /* Reproject, then clamp. */
    near(b.filtered[2].rgb[0], raw[1].rgb[0], 1e-8);
    h.grid = g;
    h.grid.origin.x = 100;
    CHECK(zvl_step_frame(&g, &s, 0, &h, 0, b));
    CHECK(memcmp(b.filtered, raw, sizeof(raw)) == 0);

    h.grid = g;
    double initial_error = old[1].rgb[0] - raw[1].rgb[0];
    for (uint32_t i = 0; i < 6; ++i) {
        b.filtered = filtered[i % 2];
        CHECK(zvl_step_frame(&g, &s, 0, &h, 0.25f, b));
        near(b.filtered[1].rgb[0] - raw[1].rgb[0], initial_error * pow(0.75, i + 1), 1e-8);
        h.cells = b.filtered;
    }
}

static float local_visibility(void *user, size_t index, zvl_vec3 p, zvl_vec3 to_light,
                              double distance)
{
    (void)p;
    CHECK(index == 0);
    near(to_light.x, 0, 1e-12);
    near(to_light.y, 0, 1e-12);
    near(to_light.z, 1, 1e-12);
    near(distance, 2, 1e-12);
    return *(const float *)user;
}

static void test_local_media_and_lights(void)
{
    const zvl_grid g = grid(1, 1, 1);
    zvl_vec3 center;
    CHECK(zvl_froxel_to_world(&g, (zvl_vec3){0.5, 1.0 / 3, 0.2}, &center));
    zvl_fog_volume fog = {.center = center, .radius = 0.5f, .medium = {0.5f, {1, 0, 0}}};
    zvl_light light = {.type = ZVL_SPOT, .rgb = {1, 1, 1}, .direction = {0, 0, -1},
                       .position = {center.x, center.y, center.z + 2},
                       .range = 5, .inner_cos = 0.95f, .outer_cos = 0.8f};
    float visibility = 0.25f;
    zvl_scene s = {.volumes = &fog, .volume_count = 1, .lights = &light, .light_count = 1,
                   .visibility = local_visibility, .visibility_user = &visibility};
    zvl_rgba raw, filtered, volume[2];
    zvl_frame_buffers b = {&raw, &filtered, volume, 1, 1, 2};
    CHECK(zvl_step_frame(&g, &s, 0, NULL, 1, b));
    near(raw.a, 0.5, 0);
    double attenuated = 0.25 * 0.5 * phase(0, 0) * pow(1 - 4.0 / 25, 2) / 5;
    near(raw.rgb[0], attenuated, 1e-9);
    near(raw.rgb[1], 0, 0);
    light.direction.z = 1;
    CHECK(zvl_step_frame(&g, &s, 0, NULL, 1, b));
    near(raw.rgb[0], 0, 0);
    light.type = ZVL_POINT;
    CHECK(zvl_step_frame(&g, &s, 0, NULL, 1, b));
    near(raw.rgb[0], attenuated, 1e-9);
    visibility = 0;
    CHECK(zvl_step_frame(&g, &s, 0, NULL, 1, b));
    near(raw.rgb[0], 0, 0);
    visibility = 1;
    light.range = 1;
    CHECK(zvl_step_frame(&g, &s, 0, NULL, 1, b));
    near(raw.rgb[0], 0, 0);
    fog.center.x += 1;
    s.height_fog = (zvl_height_fog){{0.5f, {0, 0, 0}}, -1, 0.5f};
    CHECK(zvl_step_frame(&g, &s, 0, NULL, 1, b));
    near(raw.a, 0.5 * exp(-0.5 * (center.y + 1)), 1e-7);
}

static float invalid_visibility(void *user, size_t index, zvl_vec3 p, zvl_vec3 d,
                                double distance)
{
    (void)index;
    (void)p;
    (void)d;
    (void)distance;
    return *(const float *)user;
}

static void test_invalid_frame(void)
{
    zvl_grid g = grid(1, 1, 1);
    zvl_scene s = {0};
    zvl_rgba raw[2], filtered, volume[2], old = {.a = INFINITY};
    zvl_frame_buffers b = {raw, &filtered, volume, 1, 1, 2};
    CHECK(!zvl_step_frame(NULL, &s, 0, NULL, 0, b));
    CHECK(!zvl_step_frame(&g, NULL, 0, NULL, 0, b));
    CHECK(!zvl_step_frame(&g, &s, 0, NULL, NAN, b));
    CHECK(!zvl_step_frame(&g, &s, 0, NULL, 1.01f, b));
    b.raw_capacity = 0;
    CHECK(!zvl_step_frame(&g, &s, 0, NULL, 0, b));
    b.raw_capacity = 1;
    b.filtered = NULL;
    CHECK(!zvl_step_frame(&g, &s, 0, NULL, 0, b));
    b.filtered = raw;
    CHECK(!zvl_step_frame(&g, &s, 0, NULL, 0, b));
    b.filtered = &filtered;
    zvl_history h = {&old, 1, g};
    CHECK(!zvl_step_frame(&g, &s, 0, &h, 0, b));
    h.cells = raw;
    raw[0] = (zvl_rgba){0};
    CHECK(!zvl_step_frame(&g, &s, 0, &h, 0, b));
    s.volume_count = 1;
    CHECK(!zvl_step_frame(&g, &s, 0, NULL, 0, b));
    s.volume_count = 0;
    s.height_fog.medium.albedo[0] = NAN;
    CHECK(!zvl_step_frame(&g, &s, 0, NULL, 0, b));
    s.height_fog.medium.albedo[0] = 1;
    s.lights = &sun;
    s.light_count = 1;
    s.visibility = invalid_visibility;
    float visibility = NAN;
    s.visibility_user = &visibility;
    CHECK(!zvl_step_frame(&g, &s, 0, NULL, 0, b));
    visibility = INFINITY;
    CHECK(!zvl_step_frame(&g, &s, 0, NULL, 0, b));
    visibility = -0.01f;
    CHECK(!zvl_step_frame(&g, &s, 0, NULL, 0, b));
}

static void test_invalid_sampling(void)
{
    zvl_grid g = grid(1, 1, 1);
    zvl_rgba data[2] = {{.a = 1}, {.a = 0.5f}}, sample = {.a = 1};
    CHECK(!zvl_sample_volume(&g, NULL, 2, 0, 0, 1, &sample));
    CHECK(!zvl_sample_volume(&g, data, 1, 0, 0, 1, &sample));
    CHECK(!zvl_sample_volume(&g, data, 2, 0, 0, 1, NULL));
    CHECK(!zvl_sample_volume(&g, data, 2, NAN, 0, 1, &sample));
    CHECK(!zvl_sample_volume(&g, data, 2, 0, 0, INFINITY, &sample));
    data[1].rgb[0] = INFINITY;
    CHECK(!zvl_sample_volume(&g, data, 2, 0, 0, 16, &sample));
    CHECK(!zvl_integrate_segment(&sample, data[1], 1));
    CHECK(!zvl_integrate_segment(NULL, data[0], 1));
    CHECK(!zvl_integrate_segment(&sample, data[0], INFINITY));
    near(sample.a, 1, 0);
    double result;
    CHECK(!zvl_phase_hg(0, 1, &result));
    CHECK(!zvl_phase_hg(NAN, 0, &result));
    CHECK(!zvl_phase_hg(0, 0, NULL));
    size_t cells, planes;
    g.tan_half_x = INFINITY;
    CHECK(!zvl_grid_sizes(&g, &cells, &planes));
    g = grid(UINT32_MAX, UINT32_MAX, UINT32_MAX);
    CHECK(!zvl_grid_sizes(&g, &cells, &planes));
    g = grid(0, 1, 1);
    CHECK(!zvl_grid_sizes(&g, &cells, &planes));
}

int main(void)
{
    test_phase();
    test_mapping();
    test_rotated_frustum_edges();
    test_segment();
    test_lookup();
    test_shaft();
    test_history();
    test_local_media_and_lights();
    test_invalid_frame();
    test_invalid_sampling();
    puts("zvollight tests passed");
    return 0;
}
