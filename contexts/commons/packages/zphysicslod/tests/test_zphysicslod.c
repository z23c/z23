/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scenario.h"
#include <inttypes.h>
#include <string.h>

static unsigned char saved_world[sizeof(scene)];
static unsigned char saved_bodies[sizeof(bodies)];
static const uint64_t scenario_golden = UINT64_C(0x01e75c4f61ce59e0);

/* zss_governor is 10312 bytes. Every test keeps its governor in static
 * storage so no function frame approaches the 16 KiB stack limit. */

static bool impulse_uses_current_time(void)
{
    static zss_governor green;
    zss_config policy = zss_default_config();
    zpl_config config = zpl_defaults();
    config.physics.gravity = (zphysics_vec3){0};
    config.physics.damping = 0;
    CHECK(zss_init(&green, &policy));
    bodies[0] = crate(40, 0.5, 0);
    CHECK(zpl_init(&scene, &scratch, bodies, 1, &config));
    for (unsigned tick = 1; tick < config.reduced_divisor; ++tick)
        CHECK(zpl_step(&scene, observer, &green, config.physics.dt));
    CHECK(zpl_impulse(&scene, 0, ((zphysics_vec3){1, 0, 0})));
    CHECK(zpl_step(&scene, observer, &green, config.physics.dt));
    CHECK(fabs(bodies[0].position.x - 40 - config.physics.dt) < 1e-12);
    return true;
}

static bool snapshot_unchanged(void)
{
    return memcmp(saved_world, &scene, sizeof(scene)) == 0 &&
           memcmp(saved_bodies, bodies, sizeof(bodies)) == 0;
}

#define REJECT(call) CHECK(!(call) && snapshot_unchanged())

static bool reject_invalid(void)
{
    static zss_governor green;
    zss_config policy = zss_default_config();
    zpl_config config = zpl_defaults();
    const zphysics_constraint link = {0, 1, 2};
    const zphysics_constraint bad_link = {0, SIZE_MAX, 2};
    const zphysics_constraint nan_link = {0, 1, NAN};
    CHECK(zss_init(&green, &policy));
    bodies[0] = crate(0, 0.5, 0);
    bodies[1] = crate(2, 0.5, 0);
    CHECK(zpl_init(&scene, &scratch, bodies, 2, &config));
    CHECK(zpl_set_constraints(&scene, &link, 1));
    memcpy(saved_world, &scene, sizeof(scene));
    memcpy(saved_bodies, bodies, sizeof(bodies));
    zphysics_body malformed = bodies[0];
    malformed.velocity.x = INFINITY;
    REJECT(zpl_set_body(&scene, 0, &malformed, 0.5));
    REJECT(zpl_set_body(&scene, SIZE_MAX, &bodies[0], 0.5));
    REJECT(zpl_focus(&scene, ((zphysics_vec3){NAN, 0, 0}), &green));
    REJECT(zpl_step(&scene, observer, &green, INFINITY));
    REJECT(zpl_impulse(&scene, 0, ((zphysics_vec3){0, INFINITY, 0})));
    REJECT(zpl_wake(&scene, SIZE_MAX));
    REJECT(zpl_set_constraints(&scene, &bad_link, 1));
    REJECT(zpl_set_constraints(&scene, &nan_link, 1));
    REJECT(zpl_set_constraints(&scene, &link, ZPL_MAX_CONSTRAINTS + 1));
    REJECT(zpl_init(&scene, &scratch, bodies, ZPL_MAX_BODIES + 1, &config));
    config.full_enter = NAN;
    REJECT(zpl_init(&scene, &scratch, bodies, 2, &config));
    return true;
}

static bool projectile_wakes(void)
{
    static zss_governor green;
    zss_config policy = zss_default_config();
    zpl_config config = zpl_defaults();
    config.sleep_ticks = 2;
    config.physics.gravity = (zphysics_vec3){0};
    CHECK(zss_init(&green, &policy));
    bodies[0] = crate(0, 0.5, 0);
    bodies[1] = crate(1, 0.5, 0);
    bodies[2] = crate(-4, 0.5, 0);
    bodies[2].shape = ZPHYSICS_SPHERE;
    bodies[2].radius = 0.25;
    bodies[2].velocity.x = 6;
    CHECK(zpl_init(&scene, &scratch, bodies, 3, &config));
    for (unsigned tick = 0; tick < config.sleep_ticks; ++tick)
        CHECK(zpl_step(&scene, observer, &green, config.physics.dt));
    CHECK(bodies[0].sleeping && bodies[1].sleeping);
    for (unsigned tick = 0; tick < 60; ++tick) {
        CHECK(zpl_step(&scene, observer, &green, config.physics.dt));
        if (bodies[1].velocity.x > 0.1) {
            CHECK(!bodies[0].sleeping && !bodies[1].sleeping);
            return true;
        }
    }
    CHECK(bodies[1].velocity.x > 0.1);
    return true;
}

static bool link_change_wakes(void)
{
    static zss_governor green;
    zss_config policy = zss_default_config();
    zpl_config config = zpl_defaults();
    config.sleep_ticks = 2;
    config.physics.gravity = (zphysics_vec3){0};
    CHECK(zss_init(&green, &policy));
    bodies[0] = crate(0, 0.5, 0);
    bodies[1] = crate(2, 0.5, 0);
    CHECK(zpl_init(&scene, &scratch, bodies, 2, &config));
    zphysics_constraint link = {0, 1, 2};
    CHECK(zpl_set_constraints(&scene, &link, 1));
    for (unsigned tick = 0; tick < config.sleep_ticks; ++tick)
        CHECK(zpl_step(&scene, observer, &green, config.physics.dt));
    CHECK(scene.telemetry.sleeping_count == 2);
    CHECK(zpl_set_constraints(&scene, &link, 1));
    CHECK(scene.telemetry.sleeping_count == 2);
    link.distance = 1.75;
    CHECK(zpl_set_constraints(&scene, &link, 1));
    CHECK(scene.telemetry.full_count == 2);
    CHECK(!bodies[0].sleeping && !bodies[1].sleeping);
    return true;
}

static bool static_anchor_keeps_constraint(void)
{
    static zss_governor green;
    zss_config policy = zss_default_config();
    zpl_config config = zpl_defaults();
    config.physics.gravity = (zphysics_vec3){4, 0, 0};
    zphysics_constraint link = {0, 1, 4};
    CHECK(zss_init(&green, &policy));
    bodies[0] = crate(104, 0.5, 0);
    bodies[1] = crate(100, 0.5, 0);
    bodies[1].motion = ZPHYSICS_STATIC;
    CHECK(zpl_init(&scene, &scratch, bodies, 2, &config));
    CHECK(zpl_focus(&scene, observer, &green));
    CHECK(scene.slots[0].tier == ZPL_PROXY);
    CHECK(zpl_set_constraints(&scene, &link, 1));
    for (unsigned tick = 1; tick <= 10; ++tick) {
        CHECK(zpl_step(&scene, observer, &green, config.physics.dt));
        /* Installing the link wakes the body for its first solve. */
        CHECK(scene.slots[0].preferred == ZPL_PROXY);
        CHECK(scene.slots[0].tier == (tick == 1 ? ZPL_FULL : ZPL_REDUCED));
        CHECK(fabs(bodies[0].position.x - bodies[1].position.x - link.distance) < 0.002);
        CHECK(fabs(bodies[0].velocity.x) < 1e-12);
    }
    CHECK(scene.telemetry.solver_work_units > 0);
    return true;
}

static bool proxy_hits_static_wall(void)
{
    static zss_governor green;
    zss_config policy = zss_default_config();
    zpl_config config = zpl_defaults();
    config.physics.gravity = (zphysics_vec3){0};
    config.physics.damping = 0;
    CHECK(zss_init(&green, &policy));
    bodies[0] = crate(96, 0.5, 0);
    bodies[0].velocity.x = 120;
    bodies[1] = crate(104, 0.5, 0);
    bodies[1].motion = ZPHYSICS_STATIC;
    bodies[1].half_extents.x = 0.125;
    double contact_x = bodies[1].position.x - bodies[1].half_extents.x -
                       bodies[0].half_extents.x;
    CHECK(zpl_init(&scene, &scratch, bodies, 2, &config));
    CHECK(zpl_step(&scene, observer, &green, config.physics.dt));
    CHECK(scene.slots[0].tier == ZPL_PROXY && bodies[0].position.x == 98);
    CHECK(zpl_step(&scene, observer, &green, config.physics.dt));
    CHECK(scene.slots[0].tier == ZPL_FULL && bodies[0].position.x < contact_x);
    for (unsigned tick = 0; tick < 4; ++tick) {
        CHECK(zpl_step(&scene, observer, &green, config.physics.dt));
        CHECK(bodies[0].position.x <= contact_x + 0.001);
    }
    CHECK(fabs(bodies[0].position.x - contact_x) < 0.001);
    CHECK(fabs(bodies[0].velocity.x) < 1e-12);
    return true;
}

static bool proxy_projectile_wakes_island(void)
{
    static zss_governor green;
    zss_config policy = zss_default_config();
    zpl_config config = zpl_defaults();
    config.sleep_ticks = 5;
    config.physics.gravity = (zphysics_vec3){0};
    config.physics.damping = 0;
    CHECK(zss_init(&green, &policy));
    bodies[0] = crate(100, 0.5, 0);
    bodies[1] = crate(101, 0.5, 0);
    bodies[2] = crate(180, 0.5, 0);
    bodies[2].velocity.x = -120;
    zphysics_vec3 near_island = bodies[0].position;
    CHECK(zpl_init(&scene, &scratch, bodies, 3, &config));
    for (unsigned tick = 0; tick < config.sleep_ticks; ++tick)
        CHECK(zpl_step(&scene, near_island, &green, config.physics.dt));
    CHECK(bodies[0].sleeping && bodies[1].sleeping);
    CHECK(scene.slots[0].root == scene.slots[1].root);
    CHECK(scene.slots[2].tier == ZPL_PROXY);
    for (unsigned tick = 0; tick < 40; ++tick) {
        CHECK(scene.slots[2].tier == ZPL_PROXY);
        CHECK(zpl_step(&scene, observer, &green, config.physics.dt));
        if (!bodies[1].sleeping) {
            CHECK(!bodies[0].sleeping);
            CHECK(scene.slots[2].preferred == ZPL_PROXY && scene.slots[2].tier == ZPL_FULL);
            CHECK(bodies[2].position.x > bodies[1].position.x + 1);
            return true;
        }
        CHECK(bodies[0].sleeping);
    }
    CHECK(!bodies[1].sleeping);
    return true;
}

static bool supports_1024(void)
{
    enum { capacity = 1024 };
    static zphysics_body crowded[capacity];
    static zss_governor green;
    zss_config policy = zss_default_config();
    zpl_config config = zpl_defaults();
    CHECK(zss_init(&green, &policy));
    for (size_t i = 0; i < capacity; ++i)
        crowded[i] = crate(100 + 2 * (double)i, 0.5, 0);
    CHECK(zpl_init(&scene, &scratch, crowded, capacity, &config));
    CHECK(zpl_step(&scene, observer, &green, config.physics.dt));
    CHECK(scene.telemetry.proxy_count == capacity && scene.telemetry.solver_work_units == 0);
    return true;
}

static bool keeps_reduced_time(void)
{
    static zss_governor green;
    zss_config policy = zss_default_config();
    zpl_config config = zpl_defaults();
    config.physics.gravity = (zphysics_vec3){0};
    config.physics.damping = 0;
    CHECK(zss_init(&green, &policy));
    bodies[0] = crate(40, 0.5, 0);
    bodies[0].velocity.x = 1;
    bodies[1] = crate(500, 0.5, 0);
    bodies[1].motion = ZPHYSICS_STATIC;
    bodies[1].half_extents.x = 1e-7;
    CHECK(zpl_init(&scene, &scratch, bodies, 2, &config));
    for (unsigned tick = 1; tick < config.reduced_divisor; ++tick)
        CHECK(zpl_step(&scene, observer, &green, config.physics.dt));
    CHECK(scene.slots[0].tier == ZPL_REDUCED && bodies[0].position.x == 40);
    zphysics_vec3 near = bodies[0].position;
    CHECK(zpl_focus(&scene, near, &green));
    CHECK(scene.slots[0].tier == ZPL_FULL && bodies[0].position.x == 40);
    CHECK(zpl_step(&scene, near, &green, config.physics.dt));
    double expected = 40 + config.reduced_divisor * config.physics.dt;
    CHECK(fabs(bodies[0].position.x - expected) < 1e-12);
    return true;
}

static bool sideways_gravity_keeps_body_awake(void)
{
    static zss_governor green;
    zss_config policy = zss_default_config();
    zpl_config config = zpl_defaults();
    config.physics.gravity = (zphysics_vec3){0.1, 0, 0};
    config.sleep_ticks = 1;
    bodies[0] = crate(0, 0.5, 0);
    CHECK(zss_init(&green, &policy));
    CHECK(zpl_init(&scene, &scratch, bodies, 1, &config));
    CHECK(zpl_step(&scene, observer, &green, config.physics.dt));
    CHECK(scene.slots[0].tier == ZPL_FULL && bodies[0].velocity.x > 0);
    return true;
}

static bool hardening_tests(void)
{
    return static_anchor_keeps_constraint() && proxy_hits_static_wall() &&
           proxy_projectile_wakes_island();
}

int main(void)
{
    scenario_report first, second;
    if (!run_scenario(&first) || !run_scenario(&second) || !reject_invalid() ||
        !projectile_wakes() || !link_change_wakes() || !supports_1024() ||
        !keeps_reduced_time() || !sideways_gravity_keeps_body_awake() ||
        !impulse_uses_current_time() || !hardening_tests())
        return 1;
    printf("%016" PRIx64 "\n", first.digest);
    return first.digest != scenario_golden || second.digest != scenario_golden;
}
