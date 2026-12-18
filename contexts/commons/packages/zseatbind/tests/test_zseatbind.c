/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../app/fixture.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define CHECK(test) do { if (!(test)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #test); return false; \
} } while (0)

static void hash_word(struct zcontract_digest *digest, uint64_t word)
{
    unsigned char bytes[8];
    for (unsigned i = 0; i < 8; ++i)
        bytes[i] = (unsigned char)(word >> (8 * i));
    (void)zcontract_digest_update(digest, bytes, sizeof(bytes));
}

static void hash_pose(struct zcontract_digest *digest, struct zsb_pose pose)
{
    const double fields[] = {
        pose.position.x, pose.position.y, pose.position.z,
        pose.orientation.w, pose.orientation.x, pose.orientation.y, pose.orientation.z
    };
    for (unsigned i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i)
        hash_word(digest, (uint64_t)llround(fields[i] * 1e6));
}

static void sample(struct zcontract_digest *digest, struct zsb_binding b,
                   const struct zsb_actor *actor)
{
    hash_word(digest, b.phase);
    hash_word(digest, b.occupant);
    hash_word(digest, (uint64_t)llround(b.door_open * 1e6));
    hash_word(digest, (uint64_t)b.door_locked);
    hash_word(digest, (uint64_t)actor->world_collision);
    hash_word(digest, actor->posture);
    hash_word(digest, actor->targets.mask);
    hash_pose(digest, actor->root);
    hash_pose(digest, actor->pelvis);
    hash_pose(digest, actor->targets.left_hand);
    hash_pose(digest, actor->targets.right_hand);
    hash_pose(digest, actor->targets.left_foot);
    hash_pose(digest, actor->targets.right_foot);
    hash_pose(digest, actor->targets.throttle_hand);
}

static bool reach(struct fixture *f, unsigned seat, struct zsb_actor *actor,
                  enum zsb_phase goal, const struct zchar_world *world,
                  struct zcontract_digest *digest)
{
    for (unsigned i = 0; i < 240; ++i) {
        struct zsb_binding b = binding(f, seat);
        sample(digest, b, actor);
        CHECK(zcontract_si_quat_unit(actor->root.orientation));
        CHECK(zcontract_si_quat_unit(actor->pelvis.orientation));
        CHECK(actor->world_collision == (b.phase < ZSB_ENTERING));
        if (b.phase == goal)
            return true;
        CHECK(step(f, seat, actor, ZSB_TICK, world) == ZSB_OK);
    }
    CHECK(false);
    return false;
}

static bool near(double a, double b)
{
    return fabs(a - b) < 1e-9;
}

static bool point(struct zcontract_vec3d p, double x, double y, double z)
{
    return near(p.x, x) && near(p.y, y) && near(p.z, z);
}

static bool error_atomic(struct fixture *f, unsigned seat, struct zsb_actor *actor,
                         enum zsb_command command, const struct zchar_world *world,
                         enum zsb_err error)
{
    unsigned char before[sizeof(*actor)], slots[sizeof(f->slots)];
    memcpy(before, actor, sizeof(before));
    memcpy(slots, f->slots, sizeof(slots));
    CHECK(step(f, seat, actor, command, world) == error);
    CHECK(memcmp(before, actor, sizeof(before)) == 0);
    CHECK(memcmp(slots, f->slots, sizeof(slots)) == 0);
    return true;
}

static bool chair_cycle(struct fixture *f, struct zcontract_digest *digest)
{
    struct zsb_actor actor;
    const struct zchar_plane floor = {{0, 2, 0}, 0};
    const struct zchar_world world = {.planes = &floor, .plane_count = 1};
    CHECK(fixture_actor(&actor, 0, 1.75, 1, 0.4));
    CHECK(step(f, CHAIR, &actor, ZSB_ENTER, &world) == ZSB_OK);
    CHECK(reach(f, CHAIR, &actor, ZSB_ALIGNING, &world, digest));
    CHECK(actor.posture == ZAV_WALK && actor.character_state == ZCHAR_WALK);
    CHECK(reach(f, CHAIR, &actor, ZSB_SEATED, &world, digest));
    CHECK(actor.posture == ZAV_SEATED && actor.targets.mask == 0);
    CHECK(point(actor.pelvis.position, 1, 0.48, 2));
    CHECK(near(actor.root.position.y, 0.48 - 1.75 * 0.52));
    CHECK(step(f, CHAIR, &actor, ZSB_EXIT, &world) == ZSB_OK);
    CHECK(reach(f, CHAIR, &actor, ZSB_FREE, &world, digest));
    CHECK(actor.posture == ZAV_IDLE && actor.character_state == ZCHAR_IDLE);
    CHECK(point(actor.root.position, 1, 0, 1.2) && !binding(f, CHAIR).occupant);
    return true;
}

static bool road_controls(struct fixture *f, struct zsb_actor *actor,
                          struct zcontract_digest *digest)
{
    f->road = (struct zchassis_input){.steer = 0.4, .throttle = 0.75};
    CHECK(step(f, DRIVER, actor, ZSB_TICK, NULL) == ZSB_OK);
    const double x = 0.2 * cos(0.8), y = 0.2 * sin(0.8);
    CHECK(point(actor->targets.left_hand.position, -x, 1 - y, -0.5));
    CHECK(point(actor->targets.right_hand.position, x, 1 + y, -0.5));
    CHECK(near(hypot(actor->targets.left_hand.position.x,
                     actor->targets.left_hand.position.y - 1), 0.2));
    CHECK(zcontract_si_quat_unit(actor->targets.left_hand.orientation));
    CHECK(point(actor->targets.left_foot.position, -0.2, 0.15, -0.65));
    CHECK(point(actor->targets.right_foot.position, 0.2, 0.075, -0.695));
    sample(digest, binding(f, DRIVER), actor);
    f->road.steer = -0.4;
    f->road.brake = 0.5;
    CHECK(step(f, DRIVER, actor, ZSB_TICK, NULL) == ZSB_OK);
    CHECK(point(actor->targets.left_hand.position, -x, 1 + y, -0.5));
    CHECK(point(actor->targets.right_hand.position, x, 1 - y, -0.5));
    CHECK(point(actor->targets.right_foot.position, 0.08, 0.12, -0.61));
    sample(digest, binding(f, DRIVER), actor);
    f->road.steer = NAN;
    CHECK(error_atomic(f, DRIVER, actor, ZSB_TICK, NULL, ZSB_ERR_INVALID));
    f->road.steer = 0;
    return true;
}

static bool road_exit(struct fixture *f, struct zsb_actor *actor, struct zcontract_digest *digest)
{
    const struct zchar_aabb wall = driver_wall();
    const struct zchar_world blocked = {.aabbs = &wall, .aabb_count = 1};
    f->car.vx = 15;
    CHECK(error_atomic(f, DRIVER, actor, ZSB_EXIT, NULL, ZSB_ERR_SPEED));
    f->car.vx = 0;
    CHECK(error_atomic(f, DRIVER, actor, ZSB_EXIT, &blocked, ZSB_ERR_BLOCKED));
    CHECK(step(f, DRIVER, actor, ZSB_EXIT, NULL) == ZSB_OK);
    CHECK(step(f, DRIVER, actor, ZSB_TICK, NULL) == ZSB_OK);
    CHECK(binding(f, DRIVER).door_open > 0);
    CHECK(step(f, DRIVER, actor, ZSB_TICK, &blocked) == ZSB_OK);
    CHECK(binding(f, DRIVER).phase == ZSB_SEATED && !binding(f, DRIVER).door_locked);
    CHECK(step(f, DRIVER, actor, ZSB_EXIT, NULL) == ZSB_OK);
    CHECK(step(f, DRIVER, actor, ZSB_TICK, NULL) == ZSB_OK);
    CHECK(binding(f, DRIVER).phase == ZSB_EXITING && binding(f, DRIVER).door_open > 0);
    f->car.vx = 15;
    CHECK(step(f, DRIVER, actor, ZSB_TICK, NULL) == ZSB_OK);
    struct zsb_binding b = binding(f, DRIVER);
    CHECK(b.phase == ZSB_SEATED && b.occupant == actor->id);
    CHECK(!b.door_locked && b.door_open == 0 && !actor->world_collision);
    CHECK(actor->posture == ZAV_SEATED);
    f->car.vx = 0;
    CHECK(step(f, DRIVER, actor, ZSB_EXIT, NULL) == ZSB_OK);
    CHECK(reach(f, DRIVER, actor, ZSB_FREE, NULL, digest));
    CHECK(point(actor->root.position, -1.25, 0, 0));
    return true;
}

static bool road_cycle(struct fixture *f, struct zcontract_digest *digest)
{
    struct zsb_actor actor, second;
    CHECK(fixture_actor(&actor, 1, 1.75, -2, 0));
    CHECK(fixture_actor(&second, 2, 1.75, -2, 0));
    CHECK(step(f, DRIVER, &actor, ZSB_ENTER, NULL) == ZSB_OK);
    CHECK(error_atomic(f, DRIVER, &second, ZSB_ENTER, NULL, ZSB_ERR_OCCUPIED));
    CHECK(reach(f, DRIVER, &actor, ZSB_OPENING_DOOR, NULL, digest));
    CHECK(binding(f, DRIVER).door_open == 0 && binding(f, DRIVER).door_locked);
    CHECK(reach(f, DRIVER, &actor, ZSB_ALIGNING, NULL, digest));
    CHECK(binding(f, DRIVER).door_open == 1 && actor.world_collision);
    CHECK(reach(f, DRIVER, &actor, ZSB_SEATED, NULL, digest));
    CHECK(binding(f, DRIVER).door_open == 0 && !binding(f, DRIVER).door_locked);
    CHECK(error_atomic(f, DRIVER, &second, ZSB_ENTER, NULL, ZSB_ERR_OCCUPIED));
    CHECK(road_controls(f, &actor, digest));
    CHECK(road_exit(f, &actor, digest));
    return true;
}

static bool aircraft_cycle(struct fixture *f, struct zcontract_digest *digest)
{
    struct zsb_actor actor;
    CHECK(fixture_actor(&actor, 3, 1.75, 8, -19.3));
    CHECK(step(f, PILOT, &actor, ZSB_ENTER, NULL) == ZSB_OK);
    CHECK(step(f, PILOT, &actor, ZSB_TICK, NULL) == ZSB_OK);
    CHECK(binding(f, PILOT).phase == ZSB_APPROACHING);
    CHECK(step(f, PILOT, &actor, ZSB_ABORT, NULL) == ZSB_OK);
    CHECK(binding(f, PILOT).phase == ZSB_FREE && actor.world_collision);
    sample(digest, binding(f, PILOT), &actor);
    CHECK(step(f, PILOT, &actor, ZSB_ENTER, NULL) == ZSB_OK);
    CHECK(reach(f, PILOT, &actor, ZSB_SEATED, NULL, digest));
    f->flight = (struct zair_controls){.elevator = 1, .rudder = 0.5, .throttle = 0.5};
    CHECK(step(f, PILOT, &actor, ZSB_TICK, NULL) == ZSB_OK);
    CHECK(actor.posture == ZAV_FLY && actor.targets.mask == 31);
    CHECK(point(actor.pelvis.position, 10, 0.7, -20));
    CHECK(point(actor.targets.left_hand.position, 9.8, 0.55, -20.7));
    CHECK(point(actor.targets.right_hand.position, 10.2, 0.55, -20.7));
    CHECK(point(actor.targets.throttle_hand.position, 10.28, 0.68, -20.42));
    CHECK(point(actor.targets.left_foot.position, 9.86, 0.12, -20.55));
    CHECK(point(actor.targets.right_foot.position, 10.14, 0.12, -20.75));
    CHECK(zcontract_si_quat_unit(actor.targets.left_hand.orientation));
    sample(digest, binding(f, PILOT), &actor);
    actor.height_m = 2.1;
    CHECK(step(f, PILOT, &actor, ZSB_TICK, NULL) == ZSB_OK);
    CHECK(point(actor.pelvis.position, 10, 0.7, -20));
    CHECK(point(actor.targets.left_hand.position, 9.8, 0.55, -20.72));
    sample(digest, binding(f, PILOT), &actor);
    return true;
}

static bool exclusion_and_rollback(struct fixture *f, struct zcontract_digest *digest)
{
    struct zsb_definition def = driver_definition();
    def.kind = ZSB_CAR_PASSENGER;
    zcontract_handle spare;
    CHECK(zsb_register(&f->registry, &def, &spare) == ZSB_OK);
    struct zsb_actor actor, second;
    CHECK(fixture_actor(&actor, 4, 1.75, -1.25, 0));
    CHECK(fixture_actor(&second, 5, 1.75, -1.25, 0));
    CHECK(step(f, DRIVER, &actor, ZSB_ENTER, NULL) == ZSB_OK);
    CHECK(zsb_step(&f->registry, spare, &second, ZSB_ENTER, &f->frames[DRIVER], NULL)
          == ZSB_ERR_BUSY);
    CHECK(step(f, CHAIR, &actor, ZSB_ENTER, NULL) == ZSB_ERR_BUSY);
    CHECK(reach(f, DRIVER, &actor, ZSB_OPENING_DOOR, NULL, digest));
    CHECK(step(f, DRIVER, &actor, ZSB_ABORT, NULL) == ZSB_OK);
    CHECK(binding(f, DRIVER).phase == ZSB_FREE && !binding(f, DRIVER).door_locked);
    CHECK(zsb_step(&f->registry, spare, &second, ZSB_ENTER, &f->frames[DRIVER], NULL) == ZSB_OK);
    CHECK(zsb_step(&f->registry, spare, &second, ZSB_ABORT, NULL, NULL) == ZSB_OK);
    CHECK(zsb_unregister(&f->registry, spare) == ZSB_OK);
    CHECK(!zsb_lookup(&f->registry, spare));
    zcontract_handle reused;
    CHECK(zsb_register(&f->registry, &def, &reused) == ZSB_OK && reused != spare);
    CHECK(zsb_step(&f->registry, spare, &actor, ZSB_ENTER, &f->frames[DRIVER], NULL)
          == ZSB_ERR_HANDLE);
    CHECK(step(f, DRIVER, &actor, ZSB_ENTER, NULL) == ZSB_OK);
    CHECK(reach(f, DRIVER, &actor, ZSB_ENTERING, NULL, digest));
    const struct zchar_aabb wall = driver_wall();
    const struct zchar_world blocked = {.aabbs = &wall, .aabb_count = 1};
    f->car.vy = 15;
    CHECK(step(f, DRIVER, &actor, ZSB_TICK, &blocked) == ZSB_OK);
    CHECK(binding(f, DRIVER).phase == ZSB_SEATED && !binding(f, DRIVER).door_locked);
    return true;
}

static bool elevated_exit(void)
{
    struct fixture f;
    struct zsb_actor actor;
    struct zcontract_digest trace;
    zcontract_digest_init(&trace);
    CHECK(fixture_init(&f));
    CHECK(zsb_unregister(&f.registry, f.seats[CHAIR]) == ZSB_OK);
    struct zsb_definition def = chair_definition();
    def.hip.y = 2.8;
    def.alternate_count = 1;
    def.alternate[0] = (struct zcontract_vec3d){0.9, 0, 0};
    CHECK(zsb_register(&f.registry, &def, &f.seats[CHAIR]) == ZSB_OK);
    const struct zchar_aabb wall = {{0.6, 2.1, 1.55}, {1.4, 2.5, 1.65}};
    const struct zchar_world blocked_primary = {.aabbs = &wall, .aabb_count = 1};
    CHECK(fixture_actor(&actor, 0, 1.75, 1, 1.2));
    CHECK(step(&f, CHAIR, &actor, ZSB_ENTER, NULL) == ZSB_OK);
    CHECK(reach(&f, CHAIR, &actor, ZSB_ALIGNING, NULL, &trace));
    CHECK(step(&f, CHAIR, &actor, ZSB_ABORT, NULL) == ZSB_OK && actor.world_collision);
    CHECK(step(&f, CHAIR, &actor, ZSB_ENTER, NULL) == ZSB_OK);
    CHECK(reach(&f, CHAIR, &actor, ZSB_SEATED, NULL, &trace));
    CHECK(step(&f, CHAIR, &actor, ZSB_EXIT, &blocked_primary) == ZSB_OK);
    CHECK(binding(&f, CHAIR).exit_index == 1);
    CHECK(reach(&f, CHAIR, &actor, ZSB_FREE, &blocked_primary, &trace));
    CHECK(point(actor.root.position, 1.9, 0, 2));
    return true;
}

static bool rollback_to_clear_origin(void)
{
    struct fixture f;
    struct zsb_actor actor;
    struct zcontract_digest trace;
    zcontract_digest_init(&trace);
    CHECK(fixture_init(&f));
    f.car.heading = 0.2;
    f.car.pitch = 0.1;
    CHECK(fixture_actor(&actor, 0, 1.75, -2, 0));
    CHECK(step(&f, DRIVER, &actor, ZSB_ENTER, NULL) == ZSB_OK);
    CHECK(reach(&f, DRIVER, &actor, ZSB_ENTERING, NULL, &trace));
    const struct zsb_pose origin = binding(&f, DRIVER).entry_origin;
    CHECK(step(&f, DRIVER, &actor, ZSB_TICK, NULL) == ZSB_OK);
    CHECK(binding(&f, DRIVER).phase == ZSB_ENTERING && !actor.world_collision);
    CHECK(!near(actor.root.position.x, origin.position.x));
    CHECK(!near(actor.root.orientation.x, origin.orientation.x));
    f.car.vx = 15;
    CHECK(step(&f, DRIVER, &actor, ZSB_TICK, NULL) == ZSB_OK);
    const struct zsb_binding b = binding(&f, DRIVER);
    CHECK(b.phase == ZSB_FREE && !b.occupant && !b.door_locked && b.door_open == 0);
    CHECK(actor.world_collision && actor.posture == ZAV_IDLE);
    CHECK(point(actor.root.position, origin.position.x, origin.position.y, origin.position.z));
    CHECK(near(actor.root.orientation.w, origin.orientation.w));
    CHECK(near(actor.root.orientation.x, origin.orientation.x));
    CHECK(near(actor.root.orientation.y, origin.orientation.y));
    CHECK(near(actor.root.orientation.z, origin.orientation.z));
    return true;
}

static bool low_wall_on_rising_exit(void)
{
    struct fixture f;
    struct zsb_actor actor;
    struct zcontract_digest trace;
    zcontract_digest_init(&trace);
    CHECK(fixture_init(&f));
    CHECK(zsb_unregister(&f.registry, f.seats[CHAIR]) == ZSB_OK);
    struct zsb_definition def = chair_definition();
    def.hip.y = 0.51;
    def.alternate_count = 1;
    def.alternate[0] = (struct zcontract_vec3d){4, 2, 0};
    CHECK(zsb_register(&f.registry, &def, &f.seats[CHAIR]) == ZSB_OK);
    CHECK(fixture_actor(&actor, 0, 1.75, 1, 1.2));
    CHECK(step(&f, CHAIR, &actor, ZSB_ENTER, NULL) == ZSB_OK);
    CHECK(reach(&f, CHAIR, &actor, ZSB_SEATED, NULL, &trace));
    const struct zchar_aabb walls[] = {
        {{0.6, 0, 1.1}, {1.4, 2.5, 1.3}},
        {{2.98, 0, 1.9}, {3.02, 0.8, 2.1}}
    };
    const struct zchar_world blocked = {.aabbs = walls, .aabb_count = 2};
    CHECK(error_atomic(&f, CHAIR, &actor, ZSB_EXIT, &blocked, ZSB_ERR_BLOCKED));
    const struct zchar_world clear_alternate = {.aabbs = walls, .aabb_count = 1};
    CHECK(step(&f, CHAIR, &actor, ZSB_EXIT, &clear_alternate) == ZSB_OK);
    CHECK(binding(&f, CHAIR).exit_index == 1);
    CHECK(reach(&f, CHAIR, &actor, ZSB_FREE, &clear_alternate, &trace));
    CHECK(point(actor.root.position, 5, 2, 2) && actor.world_collision);
    return true;
}

int main(void)
{
    struct fixture f;
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    if (!fixture_init(&f) || !chair_cycle(&f, &digest) || !road_cycle(&f, &digest)
        || !aircraft_cycle(&f, &digest) || !exclusion_and_rollback(&f, &digest)
        || !elevated_exit() || !rollback_to_clear_origin() || !low_wall_on_rising_exit())
        return 1;
    const uint64_t golden = UINT64_C(0x512dabc5249efc81);
    uint64_t actual = zcontract_digest_finish(&digest);
    printf("%016" PRIx64 "\n", actual);
    return actual == golden ? 0 : 1;
}
