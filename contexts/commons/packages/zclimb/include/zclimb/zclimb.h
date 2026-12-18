/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCLIMB_H
#define ZCLIMB_H

#include "zanim/zanim.h"
#include "zcharacter/zcharacter.h"
#include "zcollision/zcollision.h"
#include "zcontract/zcontract.h"

enum zclimb_mode {
    ZCLIMB_GROUNDED, ZCLIMB_STAIR_STEP, ZCLIMB_VAULT, ZCLIMB_MANTLE,
    ZCLIMB_LADDER, ZCLIMB_LEDGE_SHIMMY, ZCLIMB_AUTO
};

enum zclimb_phase {
    ZCLIMB_IDLE, ZCLIMB_APPROACH, ZCLIMB_ATTACH, ZCLIMB_TRAVERSE,
    ZCLIMB_TOP_OUT, ZCLIMB_RELEASE
};

struct zclimb_ladder {
    struct zcol_vec3 first_rung;
    struct zcol_vec3 axis;   /* Unit up the ladder, may incline. */
    struct zcol_vec3 normal; /* Horizontal unit vector toward the climber. */
    float rung_spacing;      /* Metres along axis, 2..65535 rungs. */
    float width;
    unsigned rung_count;
};

struct zclimb_ledge {
    struct zcol_vec3 first, last; /* Entire rim must lie on one supplied box face. */
    struct zcol_vec3 normal;     /* Horizontal outward cardinal unit vector. */
};

struct zclimb_world {
    const struct zcol_aabb *boxes;
    size_t box_count;
    const struct zclimb_ladder *ladders;
    size_t ladder_count;
    const struct zclimb_ledge *ledges;
    size_t ledge_count;
};

struct zclimb_intent {
    enum zclimb_mode mode; /* AUTO selects stairs, vaults or mantles. */
    struct zcol_vec3 forward; /* Horizontal approach direction. */
};

struct zclimb_input {
    float drive;   /* [-1,1], up a ladder or from first to last on a ledge. */
    float stamina; /* [0,1], zero releases immediately. */
    bool cancel;
};

struct zclimb_anchor {
    struct zcol_vec3 point, normal;
    bool planted;
};

struct zclimb_pose {
    enum zclimb_mode mode;
    enum zclimb_phase phase;
    zanim_trs pelvis;
    struct zcol_vec3 bottom; /* Same convention as zchar_controller.position. */
    struct zclimb_anchor left_hand, right_hand, left_foot, right_foot;
    enum zchar_state character_state;
    bool grounded;
    bool edge_stop;
};

/* Caller-owned, initially zeroed. Treat fields as solver state after begin. */
struct zclimb_state {
    struct zcol_vec3 bottom, segment_start, path[5], rim, normal, tangent;
    struct zclimb_ladder ladder;
    struct zclimb_ledge ledge;
    enum zclimb_mode mode;
    enum zclimb_phase phase;
    float radius, height;
    double progress, segment_travel;
    unsigned segment;
    bool grounded, edge_stop;
};

/* World coordinates are +Y up, metres. Begin copies the selected descriptor.
 * Keep the arrays valid and supply all collidable boxes for every call.
 * Errors leave both state and output untouched. */
enum zcontract_err zclimb_begin(struct zclimb_state *state,
    const struct zclimb_world *world, const struct zchar_controller *character,
    const struct zclimb_intent *intent, struct zclimb_pose *out);

/* RELEASE is a handoff to ordinary character movement at the emitted bottom.
 * A denied top-out leaves the climber attached, allowing descent or release. */
enum zcontract_err zclimb_tick(struct zclimb_state *state,
    const struct zclimb_world *world, const struct zclimb_input *input,
    double dt, struct zclimb_pose *out);

/* Apply a RELEASE pose before resuming zchar_step. */
enum zcontract_err zclimb_handoff(const struct zclimb_pose *pose,
    struct zchar_controller *character);

#endif
