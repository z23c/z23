/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPOSEWARP_H
#define ZPOSEWARP_H

#include "zanim/zanim.h"
#include "zfootik/zfootik.h"
#include "zskinmesh/zskinmesh.h"

typedef enum { ZPW_OK, ZPW_LIMIT, ZPW_INVALID } zpw_status;

/* Rigid local transforms in topological order, at most ZSK_MAX_BONES.
 * Root transforms place the rig in world space. +Y is up, +Z is forward.
 * LIMIT returns a usable constrained pose. INVALID leaves outputs unchanged. */
typedef struct {
    const zanim_bone *bones;
    zanim_trs *local;
    uint32_t count;
} zpw_rig;

typedef struct { uint32_t hip, knee, ankle; } zpw_leg;

/* Spine is a contiguous chain starting below pelvis, with head as a
 * descendant of the last spine joint. Nonnegative weights sum to one. */
typedef struct {
    uint32_t pelvis, head;
    const uint32_t *spine;
    const double *weights;
    size_t count;
} zpw_orientation;

typedef struct {
    zanim_vec3 point, normal; /* world ankle contact and upward normal */
    bool stance;
} zpw_contact;

typedef struct {
    zfootik_foot contact;
    zanim_quat rotation;
    double weight;
} zpw_lock;

typedef struct {
    uint32_t pelvis;
    zpw_leg legs[2];
    double margin, max_drop, release_rate;
} zpw_ground;

typedef struct { zanim_vec3 position; double yaw; } zpw_root;

/* Scale the hip-relative component along horizontal travel. Zero travel or
 * zero clip speed leaves the sampled pose unchanged. Distances are in metres. */
zpw_status zpw_stride_warp(zpw_rig rig, zpw_leg leg, zanim_vec3 travel,
                           double actual_speed, double clip_speed, double margin);

/* Blend is the lower-body steering fraction [0,1]. Aim and yaw are radians.
 * At zero horizontal velocity the pelvis retains its sampled heading. */
zpw_status zpw_orientation_warp(zpw_rig rig, const zpw_orientation *map,
                                 zanim_vec3 velocity, double aim_yaw, double blend);

/* Feed a fresh sampled pose per tick and retain zero-initialized locks across
 * ticks. A stance onset consumes the contact point and normal, then holds
 * that ankle position and terrain-aligned rotation. Swing releases toward
 * the sampled pose at release_rate (inverse seconds). */
zpw_status zpw_ground_and_lock(zpw_rig rig, const zpw_ground *settings,
                               const zpw_contact contacts[2], zpw_lock locks[2],
                               double dt, double *drop);

/* Chain lists direct parent-child joints from shoulder through hand.
 * Weight in [0,1] blends rotations, preserving local offsets and lengths.
 * For positive weights, status describes feasibility at full weight. */
zpw_status zpw_hand_reach(zpw_rig rig, const uint32_t *chain, size_t count,
                          zanim_vec3 target, double weight);

/* Correct a world-space root sample over [0,duration] with a smooth envelope.
 * Time outside the window clamps the correction weight to its endpoints. */
zpw_status zpw_trajectory_warp(zpw_root sample, zpw_root end, zpw_root target,
                               double time, double duration, zpw_root *out);

/* Produce rigid bind-to-pose transforms for skinning. */
zpw_status zpw_skin_palette(zpw_rig rig, zsk_bone *out, size_t capacity);

#endif
