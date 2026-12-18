/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZHANDIK_H
#define ZHANDIK_H

#include <zanim/zanim.h>
#include <zcontract/zcontract.h>
#include <zdualquat/zdualquat.h>
#include <zikchain/zikchain.h>

enum { ZHANDIK_DIGITS = 5, ZHANDIK_JOINTS = 3 };
enum zhandik_digit { ZHANDIK_THUMB, ZHANDIK_INDEX, ZHANDIK_MIDDLE,
                     ZHANDIK_RING, ZHANDIK_PINKY };
enum zhandik_side { ZHANDIK_RIGHT, ZHANDIK_LEFT };
enum zhandik_grasp { ZHANDIK_OPEN, ZHANDIK_POWER_CYLINDER, ZHANDIK_PRECISION_PINCH,
                     ZHANDIK_SPHERICAL, ZHANDIK_FLAT_PALM };
enum zhandik_shape { ZHANDIK_CYLINDER, ZHANDIK_SPHERE, ZHANDIK_BOX, ZHANDIK_PLANE };

struct zhandik_finger {
    zdq_vec base; /* Right-hand bind position in palm space, mirrored by the solver. */
    double length_m[ZHANDIK_JOINTS];
    double bone_radius_m, tip_radius_m;
};

struct zhandik_target {
    enum zhandik_shape shape;
    /* Pose in the requested palm frame, before reach clamping. */
    zdq_vec center;
    zdq_quat rotation; /* Unit quaternion. Cylinder axis +X, plane normal +Y. */
    double radius_m, half_length_m; /* Cylinder uses both, sphere uses radius. */
    zdq_vec half_extents_m; /* Box only. Plane is an infinite half-space. */
};

struct zhandik_request {
    enum zhandik_side side;
    enum zhandik_grasp grasp;
    double weight;
    struct zhandik_finger fingers[ZHANDIK_DIGITS];
    struct zhandik_target target;
    zik_vec shoulder, pole; /* World points. */
    double upper_m, lower_m;
    zdq_vec wrist_goal, surface_normal, forward_hint; /* World space. */
};

struct zhandik_result {
    zdq_pose palm; /* World pose with fingers along -Z and palm facing -Y. */
    zdq_vec elbow, wrist;
    zanim_quat local[ZHANDIK_DIGITS][ZHANDIK_JOINTS]; /* Parent-local x,y,z,w. */
    double flexion_rad[ZHANDIK_DIGITS][ZHANDIK_JOINTS];
    double abduction_rad[ZHANDIK_DIGITS]; /* Rotation about palm +Y. */
    zdq_vec tip_world[ZHANDIK_DIGITS];
    double tip_clearance_m[ZHANDIK_DIGITS]; /* Signed distance less tip radius. */
    double max_gap_m; /* Largest positive fingertip clearance, or zero. */
    double min_clearance_m; /* Minimum signed fingertip clearance. */
    bool reach_saturated; /* Goal lies outside the unmodified reach interval. */
};

/* Populate right-hand bind geometry. Digits are thumb through pinky. */
enum zcontract_err zhandik_default_hand(struct zhandik_finger fingers[ZHANDIK_DIGITS]);

/* Input and output must be disjoint. Errors preserve out. DENIED means the
 * open pose already overlaps the target or the hand itself. Success can
 * have a nonzero gap when the requested preset cannot reach the surface. */
enum zcontract_err zhandik_solve(const struct zhandik_request *request,
                               struct zhandik_result *out);

#endif
