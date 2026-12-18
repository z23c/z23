/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRAGDOLL_H
#define ZRAGDOLL_H

/* Articulated humanoid ragdoll and inverse kinematics. Metres, seconds,
 * +Y up; the rest pose faces +Z with its left side toward +X. All storage
 * is caller-owned and no function allocates. */

#include <stdint.h>

/* Sixteen joint points. Each name is the near end of that body segment
 * (l_forearm is the left elbow, l_foot the left ankle). */
enum zrg_node {
    ZRG_PELVIS, ZRG_SPINE, ZRG_CHEST, ZRG_HEAD,
    ZRG_L_UPPER_ARM, ZRG_L_FOREARM, ZRG_L_HAND,
    ZRG_R_UPPER_ARM, ZRG_R_FOREARM, ZRG_R_HAND,
    ZRG_L_THIGH, ZRG_L_SHIN, ZRG_L_FOOT,
    ZRG_R_THIGH, ZRG_R_SHIN, ZRG_R_FOOT,
    ZRG_NODE_COUNT
};
enum { ZRG_BONE_COUNT = 15, ZRG_STRUT_COUNT = 6, ZRG_HINGE_COUNT = 4,
       ZRG_MAX_CHAIN = 16 };

struct zrg_vec3 { double x, y, z; };
struct zrg_aabb { struct zrg_vec3 min, max; };
struct zrg_bone { uint8_t parent, child; };
/* Elbows and knees: root-mid-end node indices and the flexion limit. */
struct zrg_hinge { uint8_t root, mid, end; double flex_sign, max_flex; };

extern const struct zrg_bone zrg_bones[ZRG_BONE_COUNT];
extern const struct zrg_hinge zrg_hinges[ZRG_HINGE_COUNT];

struct zrg_ragdoll {
    struct zrg_vec3 pos[ZRG_NODE_COUNT], vel[ZRG_NODE_COUNT];
    struct zrg_vec3 rest[ZRG_NODE_COUNT]; /* posture targeted by the drive */
    double inv_mass[ZRG_NODE_COUNT], radius[ZRG_NODE_COUNT];
    double bone_len[ZRG_BONE_COUNT], strut_len[ZRG_STRUT_COUNT];
    /* Unit flexion axis per hinge, carried from step to step. */
    struct zrg_vec3 hinge_axis[ZRG_HINGE_COUNT];
    double active_strength; /* 0 limp .. 1 upright posture drive */
    double floor_y, restitution, friction; /* restitution, friction in 0..1 */
    const struct zrg_aabb *boxes; /* borrowed, may be null if box_count==0 */
    uint32_t box_count;
};

/* Stand the rest pose on floor_y at (x, z). */
bool zrg_init(struct zrg_ragdoll *r, double x, double floor_y, double z);
/* Advance by dt in [1e-6, 0.05]. False leaves the state unchanged. */
bool zrg_step(struct zrg_ragdoll *r, double dt);
/* Radial impulse (newton seconds at the centre, linear falloff). Returns
 * the number of nodes reached. */
uint32_t zrg_blast(struct zrg_ragdoll *r, struct zrg_vec3 centre,
                   double radius, double impulse);
/* FNV-1a-64 over positions, velocities and hinge axes. */
uint64_t zrg_digest(const struct zrg_ragdoll *r);

/* Analytic two-bone solve. pole is a point the middle joint bends toward.
 * An unreachable target is clamped onto the reachable shell. Coordinates and
 * lengths beyond 1e6 m are rejected. */
bool zrg_ik_two_bone(struct zrg_vec3 root, struct zrg_vec3 target,
                     struct zrg_vec3 pole, double len_a, double len_b,
                     struct zrg_vec3 *out_mid, struct zrg_vec3 *out_end);

struct zrg_chain {
    struct zrg_vec3 *joints; /* bones + 1 points; joints[0] stays fixed */
    const double *lengths;   /* one positive length per bone */
    uint32_t bones;          /* 1 .. ZRG_MAX_CHAIN */
    double max_bend;         /* radians between neighbouring bones, 0..pi */
};
/* FABRIK. out_error receives the final tip-to-target distance. False means
 * invalid input, not a missed target. Joint coordinates and lengths beyond
 * 1e6 m are invalid. A chain already on the target is not bent. */
bool zrg_ik_fabrik(const struct zrg_chain *chain, struct zrg_vec3 target,
                   uint32_t max_iterations, double tolerance,
                   double *out_error);

/* Particle chains and breakable fragment graphs (zrag_ prefix).
 * Arrays belong to the caller. Failed calls preserve state and zero output counts. */

enum { ZRAG_MAX_NODES = 32, ZRAG_MAX_FRAGS = 1024 };

struct zrag_vec3 { float x, y, z; };
struct zrag_node {
    struct zrag_vec3 pos, prev_pos, vel;
    float inv_mass, radius;
};
struct zrag_joint {
    uint16_t parent, child;
    float rest_len;
    struct zrag_vec3 ref_axis;
    float max_cone_cos;
};
struct zrag_body {
    struct zrag_node *nodes;
    uint32_t node_count;
    const struct zrag_joint *joints;
    uint32_t joint_count;
};

bool zrag_validate(const struct zrag_body *body);
/* Fixed timestep Verlet. prev_pos supplies motion, vel reports the resulting velocity. */
bool zrag_step(struct zrag_body *body, float floor_y, const float gravity[3],
               float dt_s, uint32_t solver_iters);
bool zrag_blend_pose(struct zrag_body *body, const struct zrag_vec3 *anim_positions,
                     float physics_weight);

struct zrag_bond {
    uint16_t frag_a, frag_b;
    float strength;
    bool broken;
};
struct zrag_fracture {
    uint32_t frag_count;
    const bool *anchored;
    struct zrag_bond *bonds;
    uint32_t bond_count;
    uint16_t *island_ids;
};

bool zrag_fracture_apply_impulse(struct zrag_fracture *frac,
                                 const struct zrag_vec3 *frag_centers,
                                 struct zrag_vec3 impact_point, float impact_radius,
                                 float impulse_mag, uint32_t *out_broken_count);
bool zrag_fracture_compute_islands(struct zrag_fracture *frac,
                                   uint32_t *out_island_count, uint32_t *out_detached_frags);

#endif
