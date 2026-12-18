/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSB_FIXTURE_H
#define ZSB_FIXTURE_H

#include "zseatbind/zseatbind.h"

enum { CHAIR, DRIVER, PILOT, SEAT_COUNT };
struct fixture {
    struct zsb_registry registry;
    struct zsb_slot slots[SEAT_COUNT + 1];
    zcontract_handle seats[SEAT_COUNT];
    struct zair_state air;
    struct zair_controls flight;
    struct zchassis_state car;
    struct zchassis_input road;
    struct zsb_frame frames[SEAT_COUNT];
};

static inline struct zsb_control control(double x, double y, double z)
{
    return (struct zsb_control){.rest = {{x, y, z}, {1, 0, 0, 0}}};
}

static inline struct zsb_definition chair_definition(void)
{
    return (struct zsb_definition){
        .kind = ZSB_CHAIR, .hip = {0, 0.48, 0}, .backrest_normal = {0, 0, -1},
        .approach = {0, 0, -0.8}
    };
}

static inline struct zsb_definition driver_definition(void)
{
    struct zsb_definition def = {
        .kind = ZSB_CAR_DRIVER, .hip = {0, 0.55, 0}, .backrest_normal = {0, 0, -1},
        .approach = {-1.25, 0, 0},
        .wheel = {
            .center = {0, 1, -0.5}, .axis = {0, 0, -1}, .left_spoke = {-1, 0, 0},
            .radius = 0.2, .steering_ratio = 2.0
        },
        .left_grip = control(0, 0, 0), .right_grip = control(0, 0, 0),
        .left_pedal = control(-0.2, 0.15, -0.65), .right_pedal = control(0.2, 0.15, -0.65),
        .brake_pedal = control(0.08, 0.16, -0.59)
    };
    def.door = zcontract_handle_pack(0, 1, 0x63);
    def.right_pedal.travel = (struct zcontract_vec3d){0, -0.1, -0.06};
    def.brake_pedal.travel = (struct zcontract_vec3d){0, -0.08, -0.04};
    return def;
}

static inline struct zsb_definition pilot_definition(void)
{
    struct zsb_definition def = {
        .kind = ZSB_COCKPIT_PILOT, .hip = {0, 0, 0.7}, .backrest_normal = {1, 0, 0},
        .approach = {-0.7, 1.2, 0}, .stick_pivot = {0.4, 0, 0.55},
        .stick_pitch_rad = ZAV_PI / 2, .stick_roll_rad = ZAV_PI / 4,
        .left_grip = control(0.4, 0.2, 0.85), .right_grip = control(0.4, -0.2, 0.85),
        .throttle_lever = control(0.3, -0.28, 0.68),
        .left_pedal = control(0.65, 0.14, 0.12), .right_pedal = control(0.65, -0.14, 0.12)
    };
    def.left_pedal.travel = def.right_pedal.travel = (struct zcontract_vec3d){0.2, 0, 0};
    def.throttle_lever.travel = (struct zcontract_vec3d){0.24, 0, 0};
    def.left_grip.fit = (struct zcontract_vec3d){0, 0, 0.1};
    return def;
}

static inline bool fixture_init(struct fixture *f)
{
    *f = (struct fixture){
        .air = {.pos_m = {10, 20, 0}, .ori = {0.7071067811865475, 0, 0, 0.7071067811865475}}
    };
    f->frames[CHAIR].furniture = (struct zsb_pose){{1, 0, 2}, {1, 0, 0, 0}};
    f->frames[DRIVER].road = &f->car;
    f->frames[DRIVER].road_input = &f->road;
    f->frames[PILOT].air = &f->air;
    f->frames[PILOT].air_input = &f->flight;
    struct zsb_definition defs[] = {chair_definition(), driver_definition(), pilot_definition()};
    if (zsb_init(&f->registry, f->slots, SEAT_COUNT + 1) != ZSB_OK)
        return false;
    for (unsigned i = 0; i < SEAT_COUNT; ++i) {
        if (zsb_register(&f->registry, &defs[i], &f->seats[i]) != ZSB_OK)
            return false;
    }
    return true;
}

static inline bool fixture_actor(struct zsb_actor *actor, uint32_t id, double height,
                                 double x, double z)
{
    struct zav_avatar avatar;
    struct zchar_controller controller;
    const uint8_t root[ZAV_ROOT_BYTES] = {1};
    if (!zav_init(&avatar, root, "Occupant", height, 0, 30))
        return false;
    zchar_controller_init(&controller, height / 7, height);
    controller.position[0] = x;
    controller.position[2] = z;
    return zsb_actor_init(actor, zcontract_handle_pack(id, 1, ZSB_ACTOR_TAG),
                          &avatar, &controller) == ZSB_OK;
}

static inline struct zsb_binding binding(const struct fixture *f, unsigned seat)
{
    return zsb_lookup(&f->registry, f->seats[seat])->binding;
}

static inline enum zsb_err step(struct fixture *f, unsigned seat, struct zsb_actor *actor,
                                enum zsb_command command, const struct zchar_world *world)
{
    return zsb_step(&f->registry, f->seats[seat], actor, command, &f->frames[seat], world);
}

static inline struct zchar_aabb driver_wall(void)
{
    return (struct zchar_aabb){{-1.45, 0, -0.45}, {-1.05, 2, 0.45}};
}

#endif
