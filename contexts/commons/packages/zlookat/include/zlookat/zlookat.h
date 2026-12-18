/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZLOOKAT_H
#define ZLOOKAT_H

#include "zanim/zanim.h"
#include "zcontract/zcontract.h"
#include "zdualquat/zdualquat.h"

#define ZLOOKAT_MAX_TARGETS 32

enum zlookat_joint {
    ZLOOKAT_TORSO, ZLOOKAT_NECK, ZLOOKAT_HEAD,
    ZLOOKAT_EYE_LEFT, ZLOOKAT_EYE_RIGHT, ZLOOKAT_JOINT_COUNT
};

enum zlookat_target_kind { ZLOOKAT_POINT, ZLOOKAT_DIRECTION };

typedef struct { double yaw, pitch; } zlookat_angles;

typedef struct {
    zlookat_angles min, max;
    double speed_rad_s;
} zlookat_limits;

typedef struct {
    zlookat_limits limits[ZLOOKAT_JOINT_COUNT];
    zdq_vec eye_center_m; /* Neutral eye midpoint relative to the root. */
    double ipd_m;
    double max_total_yaw, max_total_pitch;
    double deadband_rad, hysteresis;
    double jitter_rad;
    uint32_t seed;
} zlookat_config;

typedef struct {
    uint64_t id; /* Nonzero. */
    enum zlookat_target_kind kind;
    zdq_vec world;
    double priority, salience, decay_per_s; /* Each in [0, 1]. */
} zlookat_target;

typedef struct {
    zlookat_angles angles;
    zanim_quat delta;
} zlookat_joint_pose;

typedef struct {
    zlookat_joint_pose torso, neck, head, eye_left, eye_right;
    double gaze_error_rad; /* Larger per-eye error to the effective focus, or zero without selection. */
    uint64_t active_target_id; /* Zero without selection. */
    double blend_weight; /* Included in the joint solve. */
} zlookat_output;

/* Caller-owned, initialized by zlookat_init. Treat members as read-only. */
typedef struct {
    zlookat_config config;
    zlookat_target targets[ZLOOKAT_MAX_TARGETS];
    zlookat_angles angles[ZLOOKAT_JOINT_COUNT];
    size_t count, capacity;
    uint64_t active_target_id;
    double blend_weight;
    zlookat_angles jitter;
    double jitter_time;
    uint32_t rng;
} zlookat_state;

/* +Y up, -Z forward. Positive yaw turns right and positive pitch turns up.
 * Angles are radians. Local rotations apply pitch first, then yaw.
 * Supply disjoint state and output storage. Errors preserve both. */
enum zcontract_err zlookat_defaults(zlookat_config *out);
enum zcontract_err zlookat_init(zlookat_state *state, const zlookat_config *config,
                               size_t capacity);
enum zcontract_err zlookat_set_target(zlookat_state *state, const zlookat_target *target);
enum zcontract_err zlookat_remove_target(zlookat_state *state, uint64_t id);
enum zcontract_err zlookat_step(zlookat_state *state, const zdq_pose *world_from_root,
                               double dt, zlookat_output *out);

#endif
