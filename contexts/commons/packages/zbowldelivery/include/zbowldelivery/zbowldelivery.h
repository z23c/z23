/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBOWLDELIVERY_H
#define ZBOWLDELIVERY_H

#include <zcontract/zcontract.h>

#define ZBD_SUBSTEP_S (1.0 / 480.0)
#define ZBD_LANE_WIDTH_M 1.0541
#define ZBD_BOARD_WIDTH_M (ZBD_LANE_WIDTH_M / 39.0)
#define ZBD_BALL_RADIUS_M 0.1085

typedef struct zcontract_vec3d zbd_vec3;
typedef struct zcontract_quatd zbd_quat;

enum zbd_phase {
    ZBD_PHASE_STANCE, ZBD_PHASE_PUSHAWAY, ZBD_PHASE_BACKSWING,
    ZBD_PHASE_DOWNSWING, ZBD_PHASE_THUMB_CLEAR, ZBD_PHASE_FINGER_LIFT,
    ZBD_PHASE_RELEASED, ZBD_PHASE_FOLLOW_THROUGH
};

struct zbd_segment {
    double length_m, mass_kg, inertia_kg_m2; /* Transverse inertia about the COM. */
};

struct zbd_bowler_spec {
    double shoulder_height_m, shoulder_offset_m; /* Signed for handedness. */
    struct zbd_segment upper_arm, forearm, hand;
    double ball_mass_kg, ball_radius_m, ball_inertia_kg_m2;
    double swing_plane_deg, release_angle_deg, grip_friction;
};

struct zbd_control_input {
    double target_swing_torque, wrist_cup_target, hand_turn_target;
    double elbow_target_deg, wrist_snap_torque;
    double approach_vx_target, approach_vz_target, hip_drop_target_m;
    bool release_trigger;
};

struct zbd_script {
    double wrist_cup_deg, hand_turn_deg, wrist_snap_torque;
};

struct zbd_joint {
    double angle, rate, acceleration; /* Radians and SI derivatives. */
};

struct zbd_arm_state {
    enum zbd_phase phase;
    struct zbd_joint shoulder, elbow, wrist, turn;
    double approach_x, approach_z, approach_vx, approach_vz;
    double approach_ax, approach_az, hip_drop_m, hip_drop_rate, hip_drop_accel;
    double shoulder_torque_nm, effective_inertia, grip_force_n, peak_grip_force_n, backswing_apex_deg;
    uint64_t phase_tick, contact_tick, contact_ticks;
};

struct zbd_arm_pose {
    zbd_vec3 shoulder_pos, elbow_pos, wrist_pos, palm_pos, thumb_pos, finger_pos;
    zbd_quat upper_arm_q, forearm_q, hand_q;
};

struct zbd_ball_state {
    zbd_vec3 pos, vel, omega;
    zbd_quat q;
};

struct zbd_release_handoff {
    zbd_vec3 pos, vel, omega;
    zbd_quat q;
    double start_board, loft_height_m, speed_mps, launch_deg, loft_deg;
    double rev_rpm, axis_rotation_deg, axis_tilt_deg;
    double peak_grip_force_n, backswing_apex_deg;
    bool foul_line_fault;
};

/* Caller owns storage and may copy snapshots. Treat fields as read-only between calls. */
struct zbd_world {
    struct zbd_bowler_spec spec;
    struct zbd_arm_state arm;
    struct zbd_arm_pose pose;
    struct zbd_ball_state ball;
    struct zbd_release_handoff release;
    uint64_t tick;
    unsigned approach_step;
    double pending_s;
    bool release_requested;
    bool initialized;
};

enum zcontract_err zbd_default_spec(double mass_kg, struct zbd_bowler_spec *out);
enum zcontract_err zbd_init(struct zbd_world *world, const struct zbd_bowler_spec *spec);
/* Targets are degrees, Nm and SI translations. Each call accepts 0–50 ms.
 * Substeps consume the most recent input. A trigger persists until thumb exit. */
enum zcontract_err zbd_step_interactive(struct zbd_world *world,
                                       const struct zbd_control_input *input, double dt);
enum zcontract_err zbd_step_scripted(struct zbd_world *world,
                                    const struct zbd_script *script, double dt);
enum zcontract_err zbd_world_digest(const struct zbd_world *world, uint64_t *out);
const char *zbd_phase_name(enum zbd_phase phase);

#endif
