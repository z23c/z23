/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "fixture.h"
#include <stdio.h>

static bool reach(struct fixture *f, unsigned seat, struct zsb_actor *actor, enum zsb_phase goal)
{
    for (unsigned i = 0; i < 240; ++i) {
        if (binding(f, seat).phase == goal)
            return true;
        if (step(f, seat, actor, ZSB_TICK, NULL) != ZSB_OK)
            return false;
    }
    return false;
}

static bool chair(struct fixture *f)
{
    struct zsb_actor actor;
    if (!fixture_actor(&actor, 0, 1.75, 1, 0.4)
        || step(f, CHAIR, &actor, ZSB_ENTER, NULL) != ZSB_OK
        || !reach(f, CHAIR, &actor, ZSB_SEATED)
        || actor.posture != ZAV_SEATED || actor.world_collision
        || step(f, CHAIR, &actor, ZSB_EXIT, NULL) != ZSB_OK
        || !reach(f, CHAIR, &actor, ZSB_FREE) || !actor.world_collision)
        return false;
    puts("Chair sit and stand passed.");
    return true;
}

static bool driver(struct fixture *f)
{
    struct zsb_actor actor, other;
    if (!fixture_actor(&actor, 1, 1.75, -2, 0) || !fixture_actor(&other, 2, 1.75, -2, 0)
        || step(f, DRIVER, &actor, ZSB_ENTER, NULL) != ZSB_OK
        || !reach(f, DRIVER, &actor, ZSB_SEATED)
        || step(f, DRIVER, &other, ZSB_ENTER, NULL) != ZSB_ERR_OCCUPIED)
        return false;
    f->road.steer = 0.4;
    f->road.throttle = 0.75;
    if (step(f, DRIVER, &actor, ZSB_TICK, NULL) != ZSB_OK)
        return false;
    printf("Driver left grip %.3f %.3f, right pedal %.3f\n",
           actor.targets.left_hand.position.x, actor.targets.left_hand.position.y,
           actor.targets.right_foot.position.y);
    f->car.vx = 15;
    if (step(f, DRIVER, &actor, ZSB_EXIT, NULL) != ZSB_ERR_SPEED)
        return false;
    f->car.vx = 0;
    const struct zchar_aabb wall = driver_wall();
    const struct zchar_world world = {.aabbs = &wall, .aabb_count = 1};
    if (step(f, DRIVER, &actor, ZSB_EXIT, &world) != ZSB_ERR_BLOCKED
        || step(f, DRIVER, &actor, ZSB_EXIT, NULL) != ZSB_OK
        || !reach(f, DRIVER, &actor, ZSB_FREE) || !actor.world_collision)
        return false;
    puts("Driver occupancy and exit checks passed.");
    return true;
}

static bool pilot(struct fixture *f)
{
    struct zsb_actor actor;
    if (!fixture_actor(&actor, 3, 1.75, 8, -19.3)
        || step(f, PILOT, &actor, ZSB_ENTER, NULL) != ZSB_OK
        || step(f, PILOT, &actor, ZSB_ABORT, NULL) != ZSB_OK
        || binding(f, PILOT).phase != ZSB_FREE
        || step(f, PILOT, &actor, ZSB_ENTER, NULL) != ZSB_OK
        || !reach(f, PILOT, &actor, ZSB_SEATED) || actor.posture != ZAV_FLY)
        return false;
    f->flight = (struct zair_controls){.elevator = 1, .rudder = 0.5, .throttle = 0.5};
    if (step(f, PILOT, &actor, ZSB_TICK, NULL) != ZSB_OK)
        return false;
    struct zcontract_vec3d grip = actor.targets.left_hand.position;
    printf("Cockpit abort and re-entry passed. Y-up left grip %.3f %.3f %.3f\n",
           grip.x, grip.y, grip.z);
    return true;
}

int main(void)
{
    struct fixture f;
    return fixture_init(&f) && chair(&f) && driver(&f) && pilot(&f) ? 0 : 1;
}
