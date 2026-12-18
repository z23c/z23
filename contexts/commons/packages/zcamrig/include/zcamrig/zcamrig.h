/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCAMRIG_H
#define ZCAMRIG_H

#include <stdbool.h>
#include "zcollision/zcollision.h"
#include "zcontract/zcontract.h"
#include "zscene/zscene.h"

#define ZCAMRIG_PITCH_LIMIT (85.0 * 0.017453292519943295)

enum zcamrig_mode {
    ZCAMRIG_FIRST_PERSON,
    ZCAMRIG_THIRD_PERSON_ORBIT,
    ZCAMRIG_VEHICLE_CHASE,
    ZCAMRIG_CINEMATIC_CUT
};

struct zcamrig_config {
    float probe_radius, desired_arm, shoulder_offset;
    double min_pitch, max_pitch;
    float base_fov, chase_fov, chase_full_speed;
    float look_ahead_seconds, max_look_ahead;
    float angular_rate, chase_rate, blend_rate, fov_rate;
    float recovery_rate, recovery_speed;
};

struct zcamrig_input {
    enum zcamrig_mode mode;
    struct zcol_vec3 eye, velocity;
    double yaw, pitch; /* Radians. At yaw zero, forward is -Z. */
    float head_bob; /* Signed vertical eye offset in metres. Zero disables. */
    bool cut; /* One-tick request for teleport or hard switch. */
};

struct zcamrig_pose {
    struct zcontract_vec3d position, forward, right, up, look_ahead;
    struct zcontract_quatd orientation;
    double view[16]; /* Row-major, acts on column vectors. */
    double pitch, fov, effective_arm, obstruction_ratio;
    bool camera_cut;
};

/* Caller-owned. Start at {0} and change fields only through zcamrig_step. */
struct zcamrig_state {
    struct zcontract_vec3d chase_eye, chase_velocity, previous_eye;
    double yaw, pitch, yaw_velocity, pitch_velocity;
    double blend, fov, arm;
    bool initialized, cinematic, recovering;
};

struct zcamrig_config zcamrig_defaults(void);

/* Entering cinematic mode or setting input.cut snaps tracking for that tick
 * and pulses camera_cut. Cinematic uses the supplied eye with no arm or bob.
 * Later ticks ease angle changes until another cut. Pitch limits still apply.
 * boxes may be NULL for count zero. The eye must admit the probe sphere.
 * On error state and out are unchanged. */
enum zcontract_err zcamrig_step(struct zcamrig_state *state,
                               const struct zcamrig_config *config,
                               const struct zcamrig_input *input,
                               const struct zcol_aabb *boxes, size_t count,
                               double dt, struct zcamrig_pose *out);

/* Writes position and rotation to a root camera node, preserving its scale.
 * Use zscene_update_world_transforms before consuming cached world transforms.
 * Returns ZCONTRACT_INVALID_ARG on invalid pointers/pose, ZCONTRACT_STALE_HANDLE
 * on a stale camera node, ZCONTRACT_UNSUPPORTED if the node has a parent, or
 * ZCONTRACT_CAPACITY when the scene undo log is full (leaving scene unchanged). */
enum zcontract_err zcamrig_sync_scene(const struct zcamrig_pose *pose,
                                     struct zscene *scene, zscene_node_t camera);

#endif
