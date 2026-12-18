/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCOLLISION_H
#define ZCOLLISION_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct zcol_vec3 {
    float x, y, z;
};

struct zcol_aabb {
    struct zcol_vec3 min, max;
};

struct zcol_sphere {
    struct zcol_vec3 center;
    float radius;
};

struct zcol_capsule {
    struct zcol_vec3 a, b;
    float radius;
};

struct zcol_obb {
    struct zcol_vec3 center;
    struct zcol_vec3 axes[3];
    struct zcol_vec3 half_extents;
};

struct zcol_hull {
    const struct zcol_vec3 *verts;
    uint32_t count;
};

struct zcol_contact {
    bool hit;
    struct zcol_vec3 normal;
    float depth;
    struct zcol_vec3 point;
};

struct zcol_sweep {
    bool hit;
    float toi;
    struct zcol_vec3 normal;
    struct zcol_vec3 point;
};

bool zcol_aabb_test(struct zcol_aabb a, struct zcol_aabb b,
                    struct zcol_contact *out);
bool zcol_sphere_test(struct zcol_sphere a, struct zcol_sphere b,
                      struct zcol_contact *out);
bool zcol_capsule_test(struct zcol_capsule a, struct zcol_capsule b,
                       struct zcol_contact *out);
bool zcol_sat_obb(const struct zcol_obb *a, const struct zcol_obb *b,
                  struct zcol_contact *out);
bool zcol_gjk_overlap(const struct zcol_hull *a, const struct zcol_hull *b);
bool zcol_gjk_epa(const struct zcol_hull *a, const struct zcol_hull *b,
                  struct zcol_contact *out);
bool zcol_sweep_sphere_aabb(struct zcol_sphere s, struct zcol_vec3 delta,
                            struct zcol_aabb box, struct zcol_sweep *out);

/* World-space displacements over the step. Box is stationary. */
bool zcol_sweep_sphere_obb(struct zcol_sphere s, struct zcol_vec3 delta,
                           const struct zcol_obb *box, struct zcol_sweep *out);
bool zcol_sweep_capsule_obb(struct zcol_capsule c, struct zcol_vec3 delta,
                            const struct zcol_obb *box, struct zcol_sweep *out);

struct zcol_motion {
    struct zcol_hull hull; /* world vertices at t=0 */
    struct zcol_vec3 pivot, linear_velocity, angular_velocity;
};

/* Constant world velocities, radians per second. Normal points from b to a. */
bool zcol_ccd_convex_toi(const struct zcol_motion *a, const struct zcol_motion *b,
                         float dt, struct zcol_sweep *out);

struct zcol_manifold_point {
    struct zcol_vec3 point;
    float depth;
    uint32_t feature_id;
};
struct zcol_manifold {
    struct zcol_vec3 normal; /* from b to a */
    uint32_t count;
    struct zcol_manifold_point points[4];
};
bool zcol_manifold_obb(const struct zcol_obb *a, const struct zcol_obb *b,
                       struct zcol_manifold *out);

enum zcol_joint_kind {
    ZCOL_JOINT_BALL, ZCOL_JOINT_HINGE, ZCOL_JOINT_SLIDER, ZCOL_JOINT_WELD
};
struct zcol_body {
    struct zcol_vec3 position, axes[3]; /* right-handed world basis */
    struct zcol_vec3 velocity, angular_velocity;
    float inv_mass;
    struct zcol_vec3 I_inv; /* principal inverse moments in body frame */
};
struct zcol_joint {
    enum zcol_joint_kind kind;
    struct zcol_vec3 anchor_a, anchor_b; /* local offsets */
    struct zcol_vec3 axis; /* common local axis, matching frames at zero */
    float lower, upper; /* radians [-pi,pi] or metres */
    float motor_speed, max_torque;
    float stiffness, damping, rest_length;
    float break_impulse_ns; /* zero disables */
    bool broken;
};
/* Solve once per step before integration, then project positions after integration.
 * False on invalid input, singular constraints or a broken weld. */
bool zcol_joint_velocity(struct zcol_joint *j, struct zcol_body *a,
                         struct zcol_body *b, float dt);
bool zcol_joint_position(const struct zcol_joint *j, struct zcol_body *a,
                         struct zcol_body *b);

struct zcol_shard {
    struct zcol_obb box;
    double mass;
    struct zcol_vec3 velocity;
};
/* Stationary parent. out has count slots (4..16). Scatter is a speed. */
bool zcol_fracture_box(const struct zcol_obb *box, double mass,
                       struct zcol_vec3 impact, struct zcol_vec3 impulse,
                       float scatter, uint32_t count, struct zcol_shard *out);

#ifdef __cplusplus
}
#endif

#endif
