/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zsdfgi/zsdfgi.h"

#undef NDEBUG
#include <assert.h>
#include <math.h>
#include <stdio.h>

static const zsdf_vec3 zero = {0}, up = {0, 1, 0};
static const zsdf_trace_opts trace = {12, 0.001f, 160};
static const zsdf_settings settings = {
    .trace = {12, 0.001f, 160}, .rays = 256, .seed = 31
};

static void near(float value, float expected, float tolerance)
{
    assert(fabsf(value - expected) <= tolerance);
}

static void vec_near(zsdf_vec3 value, zsdf_vec3 expected, float tolerance)
{
    near(value.x, expected.x, tolerance);
    near(value.y, expected.y, tolerance);
    near(value.z, expected.z, tolerance);
}

static zsdf_object box(zsdf_vec3 center, zsdf_vec3 half, zsdf_vec3 albedo)
{
    return (zsdf_object){.shape = ZSDF_BOX, .center = center, .half = half,
                         .material = {.albedo = albedo}};
}

static zsdf_object sphere(zsdf_vec3 center, float radius)
{
    return (zsdf_object){.shape = ZSDF_SPHERE, .center = center,
                         .half = {radius, radius, radius}};
}

static void analytic_distances(void)
{
    zsdf_object ball = sphere((zsdf_vec3){1, 2, 3}, 2);
    assert(zsdf_object_valid(&ball));
    near(zsdf_object_distance(&ball, ball.center), -2, 1e-6f);
    near(zsdf_object_distance(&ball, (zsdf_vec3){4, 6, 3}), 3, 1e-6f);
    vec_near(zsdf_object_bounds(&ball).min, (zsdf_vec3){-1, 0, 1}, 1e-6f);
    vec_near(zsdf_object_normal(&ball, (zsdf_vec3){1, 4, 3}, 0.001f), up, 1e-5f);

    zsdf_object cuboid = box(zero, (zsdf_vec3){1, 2, 3}, zero);
    assert(zsdf_object_valid(&cuboid));
    near(zsdf_object_distance(&cuboid, (zsdf_vec3){0, 1.5f, 0}), -0.5f, 1e-6f);
    near(zsdf_object_distance(&cuboid, (zsdf_vec3){4, 6, 3}), 5, 1e-6f);
    near(zsdf_object_distance(&cuboid, (zsdf_vec3){1, 0, 0}), 0, 1e-6f);
}

static void grid_distances(void)
{
    float samples[27];
    for (size_t i = 0; i < 27; ++i) samples[i] = 1;
    samples[13] = -1;
    samples[14] = 2;
    const zsdf_object grid = {.shape = ZSDF_GRID, .half = {1, 1, 1},
                              .grid = {samples, 27, 3, 3, 3, 5}};
    assert(zsdf_object_valid(&grid));
    near(zsdf_object_distance(&grid, zero), -1, 1e-6f);
    near(zsdf_object_distance(&grid, (zsdf_vec3){1, 0, 0}), 2, 1e-6f);
    /* Corrections to the baseline 1 come from the center and its +X neighbor. */
    near(zsdf_object_distance(&grid, (zsdf_vec3){0.25f, 0.5f, 0.75f}), 0.84375f, 1e-6f);
    zsdf_scene scene = {.objects = &grid, .count = 1};
    zsdf_hit hit = zsdf_trace_ray(&scene, (zsdf_vec3){3, 0, 0}, (zsdf_vec3){-1, 0, 0},
                                  trace);
    assert(hit.status == ZSDF_HIT);
    near(hit.t, 3 - 1.0f / 3, trace.epsilon);
    /* The cone covers (.5, 0, 0) at t=1 despite a field value of 2 on its axis. */
    samples[14] = 1;
    zsdf_trace_opts short_trace = trace;
    short_trace.distance = 1;
    hit = zsdf_trace_cone(&scene, (zsdf_vec3){3, 1, 0}, (zsdf_vec3){-1, 0, 0},
                          1.85f, short_trace);
    assert(hit.status == ZSDF_HIT && hit.t <= 1 && hit.visibility < 1);
    samples[0] = -1;
    assert(!zsdf_object_valid(&grid));
}

static void ray_precision(void)
{
    zsdf_object objects[] = {sphere((zsdf_vec3){0, 0, 4}, 1),
                             sphere(zero, 1)};
    const zsdf_scene scene = {.objects = objects, .count = 2};
    zsdf_vec3 origin = {0.6f, 0, -3}, direction = {0, 0, 2};
    zsdf_hit hit = zsdf_trace_ray(&scene, origin, direction, trace);
    assert(hit.status == ZSDF_HIT);
    assert(hit.obj_id == 1);
    /* At incidence cosine 0.8, the ray parameter error can exceed epsilon. */
    near(hit.t, 2.2f, 1.5f * trace.epsilon);
    vec_near(hit.position, (zsdf_vec3){0.6f, 0, -0.8f}, 1.5f * trace.epsilon);
    vec_near(hit.normal, (zsdf_vec3){0.6f, 0, -0.8f}, 0.002f);
    zsdf_hit cone = zsdf_trace_cone(&scene, origin, direction, 0, trace);
    assert(cone.status == ZSDF_HIT);
    near(cone.t, hit.t, trace.epsilon);
    assert(zsdf_trace_ray(&scene, origin, direction, (zsdf_trace_opts){2, 0.001f, 160})
               .status == ZSDF_MISS);
    assert(zsdf_trace_ray(&scene, origin, direction, (zsdf_trace_opts){12, 0.001f, 0})
               .status == ZSDF_TRACE_INVALID);
    assert(zsdf_trace_ray(&scene, origin, direction, (zsdf_trace_opts){12, 0.001f, 1})
               .status == ZSDF_TRACE_LIMIT);
}

static void cone_footprint(void)
{
    const zsdf_object ball = sphere(zero, 1);
    const zsdf_scene scene = {.objects = &ball, .count = 1};
    const zsdf_vec3 origin = {1.2f, 0, -3}, forward = {0, 0, 1};
    const float slope = 0.2f;
    assert(zsdf_trace_ray(&scene, origin, forward, trace).status == ZSDF_MISS);
    zsdf_hit hit = zsdf_trace_cone(&scene, origin, forward, slope, trace);
    assert(hit.status == ZSDF_HIT);
    assert(hit.t < 3);
    zsdf_vec3 axis = {origin.x, 0, origin.z + hit.t};
    near(zsdf_object_distance(&ball, axis), slope * hit.t, trace.epsilon);
    assert(hit.visibility <= 0.51f);
}

static void dirty_clipmap(void)
{
    enum { SIDE = 9, COUNT = SIDE * SIDE * SIDE };
    float a[COUNT], b[COUNT];
    zsdf_clipmap_level partial = {{-4, -4, -4}, 1, 2, SIDE, a, COUNT};
    zsdf_clipmap_level full = partial;
    full.samples = b;
    zsdf_clipmap updated = {&partial, 1}, rebuilt = {&full, 1};
    zsdf_object ball = sphere((zsdf_vec3){-1, 0, 0}, 0.5f);
    assert(zsdf_clipmap_update(&updated, &ball, 1, nullptr));
    float previous = zsdf_clipmap_distance(&updated, ball.center);
    ball.center.x = 1;
    zsdf_bounds dirty = {{-1.5f, -0.5f, -0.5f}, {1.5f, 0.5f, 0.5f}};
    assert(zsdf_clipmap_update(&updated, &ball, 1, &dirty));
    assert(zsdf_clipmap_update(&rebuilt, &ball, 1, nullptr));
    for (size_t i = 0; i < COUNT; ++i) near(a[i], b[i], 0);
    near(zsdf_clipmap_distance(&updated, (zsdf_vec3){0.5f, 0, 0}), 0, 1e-6f);
    const zsdf_scene scene = {.objects = &ball, .count = 1, .clipmap = &updated};
    zsdf_hit hit = zsdf_trace_ray(&scene, (zsdf_vec3){-3, 0, 0}, (zsdf_vec3){1, 0, 0},
                                  trace);
    assert(zsdf_clipmap_distance(&updated, (zsdf_vec3){-1, 0, 0}) > previous);
    assert(hit.status == ZSDF_HIT);
    near(hit.t, 3.5f, trace.epsilon);
}

static void card_projection(void)
{
    enum { SIDE = 3, AREA = SIDE * SIDE, COUNT = 6 * AREA };
    zsdf_texel texels[COUNT] = {0};
    zsdf_card_atlas atlas = {texels, COUNT, SIDE};
    zsdf_object wall = box((zsdf_vec3){2, -1, 3}, (zsdf_vec3){1, 2, 3},
                           (zsdf_vec3){0.7f, 0.2f, 0.1f});
    zsdf_scene scene = {.objects = &wall, .count = 1};
    assert(zsdf_card_count(SIDE, 1) == COUNT);
    assert(zsdf_capture_cards(&atlas, &scene, 0, trace.epsilon));

    const zsdf_vec3 axes[] = {{1, 0, 0}, {-1, 0, 0}, {0, 1, 0},
                               {0, -1, 0}, {0, 0, 1}, {0, 0, -1}};
    for (size_t face = 0; face < 6; ++face) {
        for (size_t cell = 0; cell < AREA; ++cell) {
            zsdf_texel *texel = &texels[face * AREA + cell];
            assert(texel->valid);
            vec_near(texel->normal, axes[face], 0.001f);
            near(zsdf_object_distance(&wall, texel->position), 0, trace.epsilon);
            vec_near(texel->albedo, wall.material.albedo, 1e-6f);
            texel->radiance = (zsdf_vec3){(float)(face + 1), (float)cell, 0.25f};
        }
        const zsdf_texel *off_center = &texels[face * AREA + 1];
        zsdf_hit hit = {.status = ZSDF_HIT, .obj_id = 0, .position = off_center->position,
                        .normal = off_center->normal};
        zsdf_vec3 radiance;
        assert(zsdf_sample_card(&atlas, &scene, &hit, &radiance));
        vec_near(radiance, off_center->radiance, 0.01f);
        const zsdf_vec3 center = texels[face * AREA + 4].position;
        hit.position = (zsdf_vec3){(hit.position.x + center.x) / 2,
                                   (hit.position.y + center.y) / 2,
                                   (hit.position.z + center.z) / 2};
        assert(zsdf_sample_card(&atlas, &scene, &hit, &radiance));
        vec_near(radiance, (zsdf_vec3){(float)(face + 1), 2.5f, 0.25f}, 0.01f);
    }
}

static void capture_all(zsdf_card_atlas *atlas, const zsdf_scene *scene)
{
    for (size_t i = 0; i < scene->count; ++i)
        assert(zsdf_capture_cards(atlas, scene, i, trace.epsilon));
}

static float energy(zsdf_vec3 rgb)
{
    return rgb.x + rgb.y + rgb.z;
}

static void cornell_box(void)
{
    enum { SIDE = 5, COUNT = 6 * 6 * SIDE * SIDE };
    zsdf_vec3 neutral = {0.75f, 0.75f, 0.75f};
    zsdf_object room[] = {
        box((zsdf_vec3){-2.1f, 0, 0}, (zsdf_vec3){0.1f, 2, 2}, (zsdf_vec3){0.85f, 0, 0}),
        box((zsdf_vec3){2.1f, 0, 0}, (zsdf_vec3){0.1f, 2, 2}, (zsdf_vec3){0, 0.85f, 0}),
        box((zsdf_vec3){0, -2.1f, 0}, (zsdf_vec3){2, 0.1f, 2}, neutral),
        box((zsdf_vec3){0, 2.1f, 0}, (zsdf_vec3){2, 0.1f, 2}, neutral),
        box((zsdf_vec3){0, 0, -2.1f}, (zsdf_vec3){2, 2, 0.1f}, neutral),
        box((zsdf_vec3){0, 0, 2.1f}, (zsdf_vec3){2, 2, 0.1f}, neutral)
    };
    zsdf_texel texels[COUNT] = {0};
    zsdf_vec3 scratch[COUNT];
    zsdf_card_atlas atlas = {texels, COUNT, SIDE};
    zsdf_scene scene = {.objects = room, .count = sizeof room / sizeof room[0]};
    zsdf_light light = {{0, 1.7f, 0}, {18, 18, 18}};
    capture_all(&atlas, &scene);
    assert(zsdf_inject_direct(&atlas, &scene, &light, 1, trace));

    /* Horizontally oriented receivers just inside the colored walls. */
    zsdf_vec3 left = {-1.5f, -1.95f, 0}, right = {1.5f, -1.95f, 0};
    zsdf_gi red = zsdf_solve_gi(&scene, &atlas, left, up, up, 0.7f, settings);
    zsdf_gi green = zsdf_solve_gi(&scene, &atlas, right, up, up, 0.7f, settings);
    assert(red.diffuse.x > red.diffuse.y + 0.01f);
    assert(green.diffuse.y > green.diffuse.x + 0.01f);

    zsdf_vec3 center = {0, -1.95f, 0};
    float direct = energy(zsdf_solve_gi(&scene, &atlas, center, up, up, 0.7f, settings).diffuse);
    assert(zsdf_bounce_cards(&atlas, &scene, scratch, COUNT, settings));
    float first = energy(zsdf_solve_gi(&scene, &atlas, center, up, up, 0.7f, settings).diffuse);
    assert(zsdf_bounce_cards(&atlas, &scene, scratch, COUNT, settings));
    float second = energy(zsdf_solve_gi(&scene, &atlas, center, up, up, 0.7f, settings).diffuse);
    assert(direct > 0.01f);
    assert(first > direct + 0.01f);
    assert(second > first + 0.01f);
}

static void moving_occluder(void)
{
    enum {
        SIDE = 3, AREA = SIDE * SIDE, COUNT = 3 * 6 * AREA,
        MAP_SIDE = 13, MAP_COUNT = MAP_SIDE * MAP_SIDE * MAP_SIDE
    };
    zsdf_vec3 white = {0.8f, 0.8f, 0.8f};
    zsdf_object objects[] = {
        box((zsdf_vec3){0, -0.1f, 0}, (zsdf_vec3){2, 0.1f, 2}, white),
        box((zsdf_vec3){0, 2.1f, 0}, (zsdf_vec3){2, 0.1f, 2}, white),
        box((zsdf_vec3){6, 0.5f, 0}, (zsdf_vec3){1.5f, 0.1f, 1.5f}, zero)
    };
    float field[MAP_COUNT];
    zsdf_clipmap_level level = {{-4, -4, -4}, 1, 2, MAP_SIDE, field, MAP_COUNT};
    zsdf_clipmap clipmap = {&level, 1};
    zsdf_scene scene = {.objects = objects, .count = 3, .clipmap = &clipmap};
    zsdf_texel texels[COUNT] = {0};
    zsdf_card_atlas atlas = {texels, COUNT, SIDE};
    zsdf_light light = {{0, 1.3f, 0}, {5, 5, 5}};
    zsdf_vec3 receiver = {0, 0.01f, 0};
    zsdf_bounds dirty = {{-1.5f, 0.39f, -1.5f}, {7.5f, 0.61f, 1.5f}};
    assert(zsdf_clipmap_update(&clipmap, objects, scene.count, nullptr));
    capture_all(&atlas, &scene);
    assert(zsdf_inject_direct(&atlas, &scene, &light, 1, trace));
    float lit = energy(texels[2 * AREA + AREA / 2].direct);
    zsdf_gi open = zsdf_solve_gi(&scene, &atlas, receiver, up, up, 0, settings);
    assert(lit > 0.1f);
    assert(energy(open.diffuse) > 0.1f);
    assert(energy(open.glossy) > 0.01f);

    objects[2].center.x = 0;
    assert(zsdf_clipmap_update(&clipmap, objects, scene.count, &dirty));
    assert(zsdf_capture_cards(&atlas, &scene, 2, trace.epsilon));
    assert(zsdf_inject_direct(&atlas, &scene, &light, 1, trace));
    float shadow = energy(texels[2 * AREA + AREA / 2].direct);
    zsdf_gi blocked = zsdf_solve_gi(&scene, &atlas, receiver, up, up, 0, settings);
    assert(shadow < 0.01f * lit);
    assert(energy(blocked.diffuse) < 0.25f * energy(open.diffuse));
    assert(energy(blocked.glossy) < 0.01f * energy(open.glossy));

    objects[2].center.x = 6;
    assert(zsdf_clipmap_update(&clipmap, objects, scene.count, &dirty));
    assert(zsdf_capture_cards(&atlas, &scene, 2, trace.epsilon));
    assert(zsdf_inject_direct(&atlas, &scene, &light, 1, trace));
    near(energy(texels[2 * AREA + AREA / 2].direct), lit, 1e-6f);
    zsdf_gi restored = zsdf_solve_gi(&scene, &atlas, receiver, up, up, 0, settings);
    vec_near(restored.diffuse, open.diffuse, 1e-6f);
    vec_near(restored.glossy, open.glossy, 1e-6f);
}

static void temporal_stability(void)
{
    zsdf_history history = {0};
    zsdf_vec3 steady = {0.4f, 0.8f, 1.6f}, result;
    vec_near(zsdf_temporal(&history, steady, 0.9f, 2), steady, 1e-6f);
    for (uint32_t frame = 0; frame < 24; ++frame)
        vec_near(zsdf_temporal(&history, steady, 0.9f, 2), steady, 1e-6f);
    zsdf_vec3 flash = {4, 8, 16};
    result = zsdf_temporal(&history, flash, 0.9f, 2);
    assert(result.x >= steady.x);
    assert(result.x < steady.x + 0.18f);
    for (uint32_t frame = 0; frame < 64; ++frame)
        result = zsdf_temporal(&history, steady, 0.9f, 2);
    vec_near(result, steady, 0.02f);
}

static void radiance_cache(void)
{
    enum { SIDE = 2, COUNT = 6 * SIDE * SIDE * SIDE };
    zsdf_probe probes[COUNT] = {0};
    zsdf_radiance_level level = {zero, 1, SIDE, probes, COUNT};
    zsdf_radiance_cache cache = {&level, 1};
    zsdf_vec3 red = {1, 0, 0}, green = {0, 1, 0}, down = {0, -1, 0};
    zsdf_vec3 far = {1, 1, 1}, actual;
    assert(zsdf_radiance_reset(&cache, nullptr));
    assert(!zsdf_radiance_sample(&cache, zero, up, &actual));
    assert(zsdf_radiance_store(&cache, zero, up, red, 0.9f, 2));
    assert(zsdf_radiance_store(&cache, zero, down, green, 0.9f, 2));
    assert(zsdf_radiance_store(&cache, far, up, red, 0.9f, 2));
    assert(zsdf_radiance_sample(&cache, zero, up, &actual));
    vec_near(actual, red, 1e-6f);
    assert(zsdf_radiance_sample(&cache, zero, down, &actual));
    vec_near(actual, green, 1e-6f);
    zsdf_bounds dirty = {{-0.25f, -0.25f, -0.25f}, {0.25f, 0.25f, 0.25f}};
    assert(zsdf_radiance_reset(&cache, &dirty));
    assert(!zsdf_radiance_sample(&cache, zero, up, &actual));
    assert(zsdf_radiance_sample(&cache, far, up, &actual));
    vec_near(actual, red, 1e-6f);
    zsdf_settings open = settings;
    open.sky = green;
    const zsdf_scene empty = {0};
    zsdf_gi gi = zsdf_solve_cached(&empty, nullptr, &cache, zero, up, up, 0, open);
    vec_near(gi.diffuse, green, 1e-6f);
    assert(zsdf_radiance_sample(&cache, zero, up, &actual));
    vec_near(actual, green, 1e-6f);
}

static_assert(sizeof(zsdf_gpu_texel[2]) == 192, "std430 array stride for cards");
static_assert(offsetof(zsdf_gpu_texel, radiance) == 80, "std430 card radiance");
static_assert(sizeof(zsdf_gpu_probe[2]) == 128, "std430 array stride for probes");
static_assert(offsetof(zsdf_gpu_probe, variance) == 48, "std430 probe variance");
static_assert(sizeof(zsdf_gpu_level[2]) == 64, "std430 array stride for levels");
static_assert(offsetof(zsdf_gpu_level, side_offset) == 16, "std430 level metadata");

static void gpu_packing(void)
{
    zsdf_gpu_texel texel = zsdf_pack_texel((zsdf_texel){.position = {1, 2, 3}, .normal = up,
                                                        .radiance = {4, 5, 6}, .valid = true});
    zsdf_gpu_probe probe = zsdf_pack_probe((zsdf_probe){.position = {7, 8, 9}, .normal = up,
                                                       .history = {{1, 2, 3}, {4, 5, 6}, true}});
    zsdf_gpu_level level = zsdf_pack_level((zsdf_vec3){1, 2, 3}, 0.5f, 32, 512);
    near(texel.position[2], 3, 0);
    near(texel.position[3], 1, 0);
    near(texel.normal[1], 1, 0);
    near(texel.radiance[2], 6, 0);
    near(probe.position[2], 9, 0);
    near(probe.position[3], 1, 0);
    near(probe.radiance[0], 1, 0);
    near(probe.variance[1], 5, 0);
    near(probe.variance[3], 0, 0);
    near(zsdf_pack_texel((zsdf_texel){0}).position[3], 0, 0);
    near(zsdf_pack_probe((zsdf_probe){0}).position[3], 0, 0);
    near(level.origin_spacing[0], 1, 0);
    near(level.origin_spacing[3], 0.5f, 0);
    assert(level.side_offset[0] == 32);
    assert(level.side_offset[1] == 512);
    assert(level.side_offset[2] == 0);
    assert(level.side_offset[3] == 0);
}

int main(void)
{
    analytic_distances();
    grid_distances();
    ray_precision();
    cone_footprint();
    dirty_clipmap();
    card_projection();
    cornell_box();
    moving_occluder();
    temporal_stability();
    radiance_cache();
    gpu_packing();
    puts("zsdfgi tests passed");
    return 0;
}
