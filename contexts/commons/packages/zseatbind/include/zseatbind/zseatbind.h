/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSEATBIND_H
#define ZSEATBIND_H

#include "zaircraft/zaircraft.h"
#include "zavatar/zavatar.h"
#include "zcharacter/zcharacter.h"
#include "zchassis/zchassis.h"
#include "zcontract/zcontract.h"

enum zsb_kind {
    ZSB_CHAIR, ZSB_COUCH, ZSB_BENCH, ZSB_CAR_DRIVER, ZSB_CAR_PASSENGER,
    ZSB_COCKPIT_PILOT, ZSB_COCKPIT_COPILOT
};
enum zsb_phase {
    ZSB_FREE, ZSB_APPROACHING, ZSB_OPENING_DOOR, ZSB_ALIGNING,
    ZSB_ENTERING, ZSB_SEATED, ZSB_EXITING
};
enum zsb_command { ZSB_TICK, ZSB_ENTER, ZSB_EXIT, ZSB_ABORT };
enum zsb_err {
    ZSB_OK = ZCONTRACT_OK, ZSB_ERR_INVALID = ZCONTRACT_INVALID_ARG,
    ZSB_ERR_CAPACITY = ZCONTRACT_CAPACITY, ZSB_ERR_HANDLE = ZCONTRACT_STALE_HANDLE,
    ZSB_ERR_OCCUPIED = 16, ZSB_ERR_BUSY, ZSB_ERR_SPEED, ZSB_ERR_BLOCKED
};
enum {
    ZSB_ACTOR_TAG = 0x61, ZSB_SEAT_TAG = 0x62, ZSB_EXIT_ALTERNATES = 2,
    ZSB_LEFT_HAND = 1, ZSB_RIGHT_HAND = 2, ZSB_LEFT_FOOT = 4,
    ZSB_RIGHT_FOOT = 8, ZSB_THROTTLE_HAND = 16
};
#define ZSB_DT (1.0 / 60.0)
#define ZSB_MAX_ACCESS_SPEED_MPS 1.0

struct zsb_pose {
    struct zcontract_vec3d position;
    struct zcontract_quatd orientation;
};

/* All geometry is local. Cockpits use +X nose, +Y left, +Z up.
 * Furniture and road seats use -Z forward, -X left, +Y up. */
struct zsb_wheel {
    /* The unit axis points away from the driver along the steering column
     * (-Z for an upright wheel). Positive chassis steer means left and
     * applies -steer * steering_ratio radians about this axis, turning the
     * wheel counter-clockwise as seen by the driver. */
    struct zcontract_vec3d center, axis, left_spoke;
    double radius, steering_ratio;
};
struct zsb_control {
    struct zsb_pose rest;
    struct zcontract_vec3d travel; /* translation at full deflection */
    struct zcontract_vec3d fit;    /* contact offset per unit limb scale above nominal */
};
struct zsb_definition {
    enum zsb_kind kind;
    struct zcontract_vec3d hip, backrest_normal, approach;
    zcontract_handle door; /* optional shared registry-local linkage */
    struct zcontract_vec3d alternate[ZSB_EXIT_ALTERNATES];
    unsigned alternate_count;
    struct zsb_wheel wheel;
    struct zcontract_vec3d stick_pivot;
    double stick_pitch_rad, stick_roll_rad;
    bool right_hand_on_throttle;
    /* Road hand positions come from the wheel. Only grip orientations apply. */
    struct zsb_control left_grip, right_grip, throttle_lever;
    struct zsb_control left_pedal, right_pedal, brake_pedal;
};

/* Fill the fields for the seat kind. Air velocity and rotation are native ENU.
 * Road ground_y supplies the elevation absent from the planar chassis state. */
struct zsb_frame {
    struct zsb_pose furniture;
    double road_ground_y;
    const struct zchassis_state *road;
    const struct zchassis_input *road_input;
    const struct zair_state *air;
    const struct zair_controls *air_input;
};

struct zsb_targets {
    unsigned mask;
    struct zsb_pose left_hand, right_hand, left_foot, right_foot, throttle_hand;
};
struct zsb_actor {
    zcontract_handle id;
    struct zsb_pose root; /* capsule bottom when colliding */
    struct zsb_pose pelvis;
    struct zsb_targets targets;
    double height_m, torso_ratio, limb_ratio, capsule_radius, capsule_height;
    enum zav_posture posture;
    enum zchar_state character_state;
    bool world_collision;
};

/* Registry-owned fields in caller-provided storage. Treat them as read-only. */
struct zsb_binding {
    zcontract_handle occupant;
    enum zsb_phase phase;
    unsigned tick;
    bool door_locked;
    double door_open; /* 0 closed, 1 fully open */
    struct zsb_pose entry_origin;
    unsigned exit_index;
};
struct zsb_slot {
    zcontract_handle handle;
    bool registered;
    struct zsb_definition definition;
    struct zsb_binding binding;
};
struct zsb_registry {
    struct zsb_slot *slots;
    size_t capacity;
};

enum zsb_err zsb_init(struct zsb_registry *registry, struct zsb_slot *slots,
                      size_t capacity);
enum zsb_err zsb_register(struct zsb_registry *registry,
                          const struct zsb_definition *definition,
                          zcontract_handle *seat);
enum zsb_err zsb_unregister(struct zsb_registry *registry, zcontract_handle seat);
const struct zsb_slot *zsb_lookup(const struct zsb_registry *registry,
                                  zcontract_handle seat);
enum zsb_err zsb_actor_init(struct zsb_actor *actor, zcontract_handle id,
                            const struct zav_avatar *avatar,
                            const struct zchar_controller *controller);

/* Advance exactly one 60 Hz tick on ZSB_TICK. ENTER, EXIT and ABORT are requests
 * between ticks. A null world is empty. Errors leave the seat and actor intact.
 * A successful tick can settle into FREE or SEATED if access becomes unsafe.
 * Read the resulting phase. Serialize registry access. */
enum zsb_err zsb_step(struct zsb_registry *registry, zcontract_handle seat,
                      struct zsb_actor *actor, enum zsb_command command,
                      const struct zsb_frame *frame, const struct zchar_world *world);

#endif
