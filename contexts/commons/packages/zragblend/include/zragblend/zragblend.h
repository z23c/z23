/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRAGBLEND_H
#define ZRAGBLEND_H

#include "zanim/zanim.h"
#include "zcontract/zcontract.h"
#include "zdualquat/zdualquat.h"
#include "zragdoll/zragdoll.h"

enum zragblend_mode {
    ZRAGBLEND_KINEMATIC, ZRAGBLEND_PARTIAL_ACTIVE,
    ZRAGBLEND_FULL_RAGDOLL, ZRAGBLEND_RECOVERY_GETUP
};

enum zragblend_facing { ZRAGBLEND_SUPINE, ZRAGBLEND_PRONE };

struct zragblend_config {
    double floor_y;      /* Finite and within +/-999990 m. */
    double rest_energy;  /* Positive joules, summed over the character. */
    double rest_seconds; /* Positive contact and low-energy dwell time. */
    double kp, kd;       /* Unit-inertia gains in [0,400] and [0,40]. */
};

struct zragblend_impact {
    uint32_t node;
    struct zrg_vec3 impulse; /* World-space N s, each component within +/-1e6. */
};

/* Caller-owned value. Treat its fields as read-only after initialization.
 * The ragdoll uses one world-space TRS per ZRG_NODE_COUNT, in zrg_node order.
 * Pelvis local axes are +X left, +Y toward the head and +Z out of the chest.
 * The standard humanoid joint lengths, masses and limits come from zrg_init. */
struct zragblend {
    struct zragblend_config config;
    struct zrg_ragdoll body;
    enum zragblend_mode mode;
    enum zragblend_facing facing;
    bool ready, settled, aligned;
    double weight, energy, rest_time, elapsed, duration; /* Partial uses weights[]. */
    zdq_pose alignment;
    zanim_trs animation[ZRG_NODE_COUNT], physics[ZRG_NODE_COUNT];
    struct zrg_vec3 linear[ZRG_NODE_COUNT], angular[ZRG_NODE_COUNT];
    struct zrg_vec3 spin[ZRG_NODE_COUNT], residual[ZRG_NODE_COUNT];
    struct zrg_vec3 animation_residual[ZRG_NODE_COUNT];
    float weights[ZRG_NODE_COUNT];
};

/* Every pose buffer has count elements. Buffers in each call must be disjoint
 * from one another and from the controller. Errors leave all storage unchanged.
 * Rotations are normalized. Pose translations are bounded to 1e6 m per axis.
 * Initialize from the first world-space sample, with zero velocity. */
enum zcontract_err zragblend_init(struct zragblend *state,
    const struct zragblend_config *config, const zanim_trs *pose, uint32_t count);

/* Advance by dt in [1e-6, 0.05] seconds. All modes accept an animation sample,
 * even during a ballistic fall. Once recovery starts, samples use the chosen
 * clip's coordinate frame, including subsequent kinematic locomotion. */
enum zcontract_err zragblend_tick(struct zragblend *state, const zanim_trs *pose,
    zanim_trs *out, uint32_t count, double dt);

/* Enter from kinematic, or escalate partial to full without reseeding.
 * Weights are required in both modes and each must be in [0,1].
 * Full mode simulates every node. Partial weights of zero pin nodes and emit
 * their exact animation pose. A partial reaction can receive repeated impacts. */
enum zcontract_err zragblend_trigger(struct zragblend *state,
    enum zragblend_mode mode, const float *weights, uint32_t count,
    const struct zragblend_impact *impact);

/* After a full fall settles, choose from the first samples of the face-up and
 * face-down clips (both authored with ground y=0). The selected facing is
 * available in state. Writes the exact settled pose to out at weight 1. */
enum zcontract_err zragblend_getup(struct zragblend *state,
    const zanim_trs *supine, const zanim_trs *prone, zanim_trs *out,
    uint32_t count, double duration);

#endif
