/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPL_SCENARIO_H
#define ZPL_SCENARIO_H

#include "zphysicslod/zphysicslod.h"
#include <math.h>
#include <stdio.h>

enum { stack_count = 16, moving_count = 40, prop_count = 200,
       body_count = stack_count + moving_count + prop_count };

typedef struct {
    unsigned sleep_tick, idle_tick, reaction_tick;
    uint64_t awake_work, idle_work, green_work, red_work, digest;
    size_t green_full, red_full;
    double top_rise;
} scenario_report;

static zpl_world scene;
static zpl_scratch scratch;
static zphysics_body bodies[body_count];
static const zphysics_vec3 observer = {0, 0.5, 0};

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        return false; \
    } \
} while (0)

static zphysics_body crate(double x, double y, double z)
{
    return (zphysics_body){.position = {x, y, z}, .inv_mass = 1,
                          .motion = ZPHYSICS_DYNAMIC, .shape = ZPHYSICS_AABB,
                          .half_extents = {0.5, 0.5, 0.5}, .friction = 0.3};
}

static uint64_t hash_word(uint64_t digest, uint64_t word)
{
    for (unsigned byte = 0; byte < 8; ++byte) {
        digest = (digest ^ (uint8_t)word) * UINT64_C(1099511628211);
        word >>= 8;
    }
    return digest;
}

/* Quantize physical state before hashing fixed-width little-endian words. */
static uint64_t hash_vector(uint64_t digest, zphysics_vec3 v)
{
    const double components[] = {v.x, v.y, v.z};
    for (size_t i = 0; i < 3; ++i)
        digest = hash_word(digest, (uint64_t)(int64_t)llround(components[i] * 100000));
    return digest;
}

static void hash_scene(scenario_report *report)
{
    uint64_t digest = hash_word(report->digest, scene.count);
    digest = hash_word(digest, scene.telemetry.solver_work_units);
    for (size_t i = 0; i < scene.count; ++i) {
        digest = hash_word(digest, scene.slots[i].tier);
        digest = hash_vector(digest, bodies[i].position);
        digest = hash_vector(digest, bodies[i].velocity);
    }
    report->digest = digest;
}

static bool same_vector(zphysics_vec3 a, zphysics_vec3 b)
{
    return a.x == b.x && a.y == b.y && a.z == b.z;
}

static bool same_body(zphysics_body a, zphysics_body b)
{
    return same_vector(a.position, b.position) && same_vector(a.velocity, b.velocity) &&
           same_vector(a.half_extents, b.half_extents) && a.shape == b.shape &&
           a.radius == b.radius && a.half_height == b.half_height &&
           a.inv_mass == b.inv_mass && a.motion == b.motion && a.sleeping == b.sleeping &&
           a.restitution == b.restitution && a.friction == b.friction;
}

static void fill_scene(void)
{
    for (size_t i = 0; i < stack_count; ++i)
        bodies[i] = crate(0, 0.5 + (double)i, 0);
    for (size_t i = 0; i < moving_count; ++i) {
        zphysics_body *body = &bodies[stack_count + i];
        *body = crate(30 + 3 * (double)(i % 8), 0.5, 3 * (double)(i / 8));
        body->velocity = (zphysics_vec3){0, 0, 1};
    }
    for (size_t i = 0; i < prop_count; ++i) {
        zphysics_body *body = &bodies[stack_count + moving_count + i];
        *body = crate(90 + 3 * (double)(i % 20), 0.5, 3 * (double)(i / 20));
        body->shape = ZPHYSICS_SPHERE;
        body->radius = 0.5;
    }
}

static bool settle_stack(const zss_governor *green, scenario_report *report)
{
    zpl_config config = zpl_defaults();
    fill_scene();
    CHECK(zpl_init(&scene, &scratch, bodies, body_count, &config));
    CHECK(zpl_focus(&scene, observer, green));
    CHECK(scene.telemetry.full_count == stack_count);
    CHECK(scene.telemetry.reduced_count == moving_count);
    CHECK(scene.telemetry.proxy_count == prop_count);
    double mover_z = bodies[stack_count].position.z;
    for (unsigned tick = 1; tick <= 600; ++tick) {
        CHECK(zpl_step(&scene, observer, green, config.physics.dt));
        hash_scene(report);
        if (tick < config.reduced_divisor)
            CHECK(bodies[stack_count].position.z == mover_z);
        if (tick == config.reduced_divisor)
            CHECK(bodies[stack_count].position.z > mover_z);
        if (scene.telemetry.sleeping_count != 0) {
            if (scene.telemetry.sleeping_count != stack_count)
                fprintf(stderr, "Tick %u slept %zu bodies (bottom vy %.6f, top vy %.6f)\n",
                        tick, scene.telemetry.sleeping_count,
                        bodies[0].velocity.y, bodies[stack_count - 1].velocity.y);
            CHECK(scene.telemetry.sleeping_count == stack_count);
            CHECK(scene.telemetry.reduced_count == moving_count);
            CHECK(scene.telemetry.proxy_count == prop_count);
            report->sleep_tick = tick;
            return true;
        }
        if (tick == 1)
            report->awake_work = scene.telemetry.solver_work_units;
    }
    CHECK(report->sleep_tick != 0);
    return true;
}

static bool idle_stack(const zss_governor *green, scenario_report *report)
{
    zphysics_body still[stack_count];
    for (size_t i = 0; i < stack_count; ++i) {
        CHECK(bodies[i].sleeping);
        still[i] = bodies[i];
    }
    for (unsigned tick = 1; tick <= scene.config.reduced_divisor; ++tick) {
        CHECK(zpl_step(&scene, observer, green, scene.config.physics.dt));
        hash_scene(report);
        for (size_t i = 0; i < stack_count; ++i)
            CHECK(same_body(bodies[i], still[i]));
        if (scene.telemetry.solver_work_units == 0) {
            report->idle_work = scene.telemetry.solver_work_units;
            report->idle_tick = report->sleep_tick + tick;
            return true;
        }
    }
    CHECK(report->idle_tick != 0);
    return true;
}

static bool impact_stack(const zss_governor *green, scenario_report *report)
{
    const size_t top = stack_count - 1;
    double start_y = bodies[top].position.y;
    zphysics_vec3 start_velocity = bodies[top].velocity;
    CHECK(zpl_impulse(&scene, 0, (zphysics_vec3){0, 12, 0}));
    CHECK(scene.telemetry.sleeping_count == 0);
    CHECK(scene.telemetry.full_count == stack_count);
    for (size_t i = 0; i < stack_count; ++i)
        CHECK(!bodies[i].sleeping);
    CHECK(bodies[top].position.y == start_y);
    CHECK(same_vector(bodies[top].velocity, start_velocity));
    for (unsigned tick = 1; tick <= 30; ++tick) {
        CHECK(zpl_step(&scene, observer, green, scene.config.physics.dt));
        hash_scene(report);
        double rise = bodies[top].position.y - start_y;
        if (rise > 0.01 && bodies[top].velocity.y > 0.01) {
            report->top_rise = rise;
            report->reaction_tick = tick;
            return true;
        }
    }
    CHECK(report->reaction_tick != 0);
    return true;
}

static bool focus_distance(double distance, zpl_tier tier, zphysics_body saved,
                           const zss_governor *green)
{
    zphysics_vec3 p = saved.position;
    CHECK(zpl_focus(&scene, (zphysics_vec3){p.x - distance, p.y, p.z}, green));
    CHECK(scene.slots[0].tier == tier);
    CHECK(same_body(saved, bodies[0]));
    return true;
}

static bool promote_and_jitter(const zss_governor *green, scenario_report *report)
{
    zpl_config config = zpl_defaults();
    bodies[0] = crate(100, 3.5, 0);
    bodies[0].shape = ZPHYSICS_CAPSULE;
    bodies[0].radius = 0.375;
    bodies[0].half_height = 0.75;
    bodies[0].velocity = (zphysics_vec3){0.25, -0.5, 0.75};
    bodies[1] = crate(100, 0.75, 0);
    bodies[1].motion = ZPHYSICS_STATIC;
    bodies[1].half_extents = (zphysics_vec3){2, 0.75, 2};
    CHECK(zpl_init(&scene, &scratch, bodies, 2, &config));
    CHECK(zpl_step(&scene, observer, green, config.physics.dt));
    CHECK(scene.slots[0].tier == ZPL_PROXY);
    zphysics_body saved = bodies[0];
    CHECK(focus_distance(config.reduced_enter - 1, ZPL_REDUCED, saved, green));
    CHECK(focus_distance(config.full_enter - 1, ZPL_FULL, saved, green));
    for (unsigned i = 0; i < 8; ++i) {
        double distance = config.full_enter + (i % 2 == 0 ? 1 : -1);
        CHECK(focus_distance(distance, ZPL_FULL, saved, green));
        hash_scene(report);
    }
    CHECK(focus_distance(config.full_exit + 1, ZPL_REDUCED, saved, green));
    CHECK(focus_distance(config.full_exit - 1, ZPL_REDUCED, saved, green));
    CHECK(focus_distance(config.full_enter - 1, ZPL_FULL, saved, green));
    hash_scene(report);
    for (unsigned i = 0; i < 60; ++i) {
        CHECK(zpl_step(&scene, saved.position, green, config.physics.dt));
        CHECK(bodies[0].position.y >= 2.60 && fabs(bodies[0].velocity.y) < 8);
    }
    CHECK(fabs(bodies[0].position.y - 2.625) < 0.025);
    CHECK(fabs(bodies[0].velocity.y) < 0.01);
    hash_scene(report);
    return true;
}

static bool pressure_sample(const zss_governor *governor, size_t full, uint64_t *work,
                            scenario_report *report)
{
    zpl_config config = zpl_defaults();
    const double distances[] = {7, 16, 21, 27};
    for (size_t i = 0; i < sizeof(distances) / sizeof(*distances); ++i)
        bodies[i] = crate(distances[i], 0.5, 0);
    CHECK(zpl_init(&scene, &scratch, bodies, 4, &config));
    CHECK(zpl_step(&scene, observer, governor, config.physics.dt));
    CHECK(scene.telemetry.full_count == full);
    CHECK(scene.telemetry.reduced_count == 4 - full);
    for (size_t i = 0; i < 4; ++i)
        CHECK(scene.slots[i].tier == (i < full ? ZPL_FULL : ZPL_REDUCED));
    *work = scene.telemetry.solver_work_units;
    for (unsigned tick = 1; tick < config.reduced_divisor; ++tick) {
        CHECK(zpl_step(&scene, observer, governor, config.physics.dt));
        *work += scene.telemetry.solver_work_units;
        hash_scene(report);
    }
    return true;
}

static bool shed_load(const zss_governor *green, scenario_report *report)
{
    /* Governors are 10312 bytes each: static, like the scene above. */
    static zss_governor red;
    zss_config config = zss_default_config();
    CHECK(zss_init(&red, &config));
    for (unsigned i = 0; i < 32; ++i)
        CHECK(zss_step_governor(&red, config.target_ms * 4, 4, 0));
    CHECK(red.tier == ZSS_PRESSURE_RED);
    CHECK(pressure_sample(green, 3, &report->green_work, report));
    report->green_full = scene.telemetry.full_count;
    CHECK(pressure_sample(&red, 1, &report->red_work, report));
    report->red_full = scene.telemetry.full_count;
    CHECK(report->red_work > 0 && report->red_work < report->green_work);
    return true;
}

static bool run_scenario(scenario_report *report)
{
    static zss_governor green;
    zss_config config = zss_default_config();
    config.entity_budget = 2 * body_count;
    *report = (scenario_report){.digest = UINT64_C(14695981039346656037)};
    CHECK(zss_init(&green, &config));
    CHECK(zss_step_governor(&green, 0, body_count, 0));
    CHECK(green.tier == ZSS_PRESSURE_GREEN);
    CHECK(settle_stack(&green, report));
    CHECK(report->awake_work > 0);
    CHECK(idle_stack(&green, report));
    CHECK(impact_stack(&green, report));
    CHECK(promote_and_jitter(&green, report));
    CHECK(shed_load(&green, report));
    return true;
}

#endif
