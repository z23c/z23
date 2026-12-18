/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMOTIONMATCH_H
#define ZMOTIONMATCH_H

#include <stddef.h>

#define ZMM_FEATURE_COUNT 24u
#define ZMM_MAX_CHAIN_JOINTS 8u
#define ZMM_MAX_CHAINS 4u
#define ZMM_FABRIK_MAX_ITERATIONS 64u
#define ZMM_NO_POSE ((size_t)-1)

typedef struct {
    float x;
    float y;
    float z;
} zmm_vec3;

/* Two foot positions and velocities, hip velocity, then three x/z/heading samples. */
typedef struct {
    float v[ZMM_FEATURE_COUNT];
} zmm_features;

typedef struct {
    zmm_vec3 offset;
    zmm_vec3 velocity;
} zmm_inertializer;

typedef struct {
    zmm_vec3 joints[ZMM_MAX_CHAIN_JOINTS];
    float bone_lengths[ZMM_MAX_CHAIN_JOINTS - 1u];
    size_t joint_count;
} zmm_chain;

typedef struct {
    zmm_vec3 locked_position;
    float blend;
    unsigned active;
} zmm_foot_lock_state;

/* Scale raw features into dimensionless coordinates. Failure zeroes out. */
int zmm_feature_normalize(const float raw[ZMM_FEATURE_COUNT],
    const float scales[ZMM_FEATURE_COUNT], zmm_features *out);

/* The continuing pose receives a flat cost bonus; ties select the lowest index. */
int zmm_search_pose(const zmm_features *poses, size_t pose_count,
    const zmm_features *query, const float weights[ZMM_FEATURE_COUNT],
    size_t continuing_pose, float hysteresis, size_t *best_pose,
    double *best_cost);

/* Exact critically damped spring integration; omega is in inverse seconds. */
int zmm_inertialize_step(zmm_inertializer *state, float dt, float omega);

/* Solve each root-pinned chain to its corresponding target in bounded iterations. */
int zmm_fabrik_solve(zmm_chain *chains, size_t chain_count,
    const zmm_vec3 *targets, float tolerance, unsigned max_iterations);

/* Blend toward a captured stance plant and blend back to the desired foot. */
int zmm_foot_lock(zmm_foot_lock_state *state, unsigned stance,
    float terrain_height, const zmm_vec3 *desired, float dt,
    float blend_rate, zmm_vec3 *solved);

/* Finite inputs, radians, seconds, Y up. Rotations are active, scalar last.
   Use unit quaternions. Normalization maps degenerate inputs to identity. */
typedef struct { double x, y, z; } zmm_vector;
typedef struct { double x, y, z, w; } zmm_quat;
typedef struct { zmm_vector position; zmm_quat rotation; } zmm_pose;
typedef struct { zmm_vector linear, angular; } zmm_velocity;
typedef struct { zmm_vector position; double yaw; } zmm_root;

zmm_quat zmm_quat_normalize(zmm_quat q);
zmm_quat zmm_quat_mul(zmm_quat a, zmm_quat b);
zmm_quat zmm_quat_conj(zmm_quat q);
/* Rotation vectors use full angle. Log selects the principal rotation. */
zmm_vector zmm_quat_log(zmm_quat q);
zmm_quat zmm_quat_exp(zmm_vector v);
zmm_quat zmm_slerp(zmm_quat a, zmm_quat b, double u);
/* Uniform key times, u in [0,1]. Share each tangent between segments.
   At exactly half a turn, key signs select the direction. */
zmm_quat zmm_squad_tangent(zmm_quat prev, zmm_quat key, zmm_quat next);
zmm_quat zmm_squad_eval(zmm_quat a, zmm_quat b, zmm_quat ta, zmm_quat tb, double u);

typedef struct {
    zmm_vector displacement, rotation;
    zmm_velocity rate;
    double duration;
} zmm_transition;

/* Capture once at the cut. Velocities are in the common parent frame.
   A nonpositive or non-finite duration requests an immediate cut. */
zmm_transition zmm_inertialize_begin(zmm_pose old, zmm_velocity outgoing,
    zmm_pose next, zmm_velocity incoming, double duration);
zmm_pose zmm_inertialize_eval(zmm_transition cut, zmm_pose current, double elapsed);

/* end is the unwarped sample at t1. Continue with the final rigid transform
   after t1. Heading is continuous modulo 2*pi. Requires t0 < t1. */
zmm_root zmm_warp_root(zmm_root sample, zmm_root end, zmm_root target,
    double t0, double t1, double time);
/* Convert a locked world point into an IK target in the warped root frame. */
zmm_vector zmm_contact_local(zmm_root warped, zmm_vector plant);

/* Matching joint order and bind axes. Root displacement is measured from
   ground origin. Local rotations may be retargeted in place. */
int zmm_retarget(double source_height, double target_height, zmm_vector root,
    const zmm_quat *local, size_t count, zmm_vector *scaled, zmm_quat *out);
/* Scale horizontal travel but keep absolute clearance above the new floor. */
zmm_vector zmm_retarget_foot(zmm_vector foot, double ratio,
    double source_floor, double target_floor);

#endif
