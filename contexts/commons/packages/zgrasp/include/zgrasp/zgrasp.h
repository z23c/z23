/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGRASP_H
#define ZGRASP_H

#include <zcontract/zcontract.h>

typedef struct zcontract_vec3d zg_vec3;
typedef struct { double x, y, z, w; } zg_quat;
typedef struct { zg_vec3 pos; zg_quat quat_xyzw; } zg_pose;
typedef struct { zg_vec3 min, max; } zg_aabb;

typedef enum { ZG_CYLINDER, ZG_BOX, ZG_SPHERE, ZG_TORUS_HANDLE } zg_shape_kind;
typedef enum { ZG_POWER_CYLINDER, ZG_PRECISION_PINCH, ZG_LATERAL_KEY,
               ZG_SPHERICAL_PALM, ZG_TWO_HAND_CARRY } zg_grasp_kind;
typedef enum { ZG_LEFT, ZG_RIGHT } zg_hand_side;
typedef enum { ZG_OK, ZG_INVALID, ZG_UNREACHABLE, ZG_OBSTRUCTED } zg_status;

typedef struct {
    zg_shape_kind kind;
    union {
        struct { double radius_m, half_height_m; } cylinder;
        zg_vec3 box_half_extents_m;
        double sphere_radius_m;
        struct { double major_radius_m, tube_radius_m; } torus;
    };
} zg_shape;

typedef struct {
    zg_pose object_pose;
    zg_shape shape;
    zg_hand_side hand_side;
    zg_vec3 approach_dir; /* World-space direction of hand travel toward the object. */
    double mass_kg, hand_span_m, palm_thickness_m;
    double max_single_hand_kg, max_two_hand_kg, max_carry_span_m;
    const zg_aabb *obstacles;
    size_t obstacle_count;
} zg_request;

typedef struct {
    zg_vec3 contact;
    /* Consecutive centers form capsules of radius pad_radius_m. */
    zg_vec3 centers[2];
} zg_digit;

typedef struct {
    zg_pose wrist;
    zg_hand_side side;
    zg_vec3 palm_center, palm_contact, palm_normal;
    double finger_curl, pad_radius_m;
    zg_digit fingers, thumb;
} zg_hand;

typedef struct {
    zg_grasp_kind kind;
    unsigned hand_count;
    zg_hand hands[2]; /* A carry always uses left then right. */
} zg_grasp;

typedef struct {
    double mass_kg, mu;
    unsigned hand_count;
    double grip_normal_force_n[2]; /* One normal-force budget per active hand. */
    zg_vec3 a_world; /* m/s², +Y up. Does not include gravity. */
} zg_hold_request;

typedef struct {
    double required_tangential_n, available_friction_n, safety_margin;
    bool stable, slipping;
} zg_hold;

/* Every status other than ZG_OK leaves the output bytes unchanged. */
zg_status zg_solve_grasp(const zg_request *request, zg_grasp *out);
zg_status zg_check_hold(const zg_hold_request *request, zg_hold *out);
zg_status zg_signed_distance(const zg_pose *pose, const zg_shape *shape,
                             zg_vec3 world_point, double *out_m);

#endif
