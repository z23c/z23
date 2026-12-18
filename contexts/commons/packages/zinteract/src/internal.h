/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZINTERACT_INTERNAL_H
#define ZINTERACT_INTERNAL_H

#include "zinteract/zinteract.h"

enum {
    ZI_MAGIC = 0x5A494E54u,
    ZI_TAG_TARGET = 1,
    ZI_TAG_SESSION = 2,
    ZI_GATE_HOLD = 0,
    ZI_GATE_BEGIN = 1
};

struct zi_aff_slot {
    struct zi_affordance desc;
    float cooldown_until;
};

struct zi_target {
    zcontract_handle handle;
    zscene_node_t node;
    struct zcol_vec3 point;
    struct zcol_aabb bounds;
    uint32_t flags;
    uint32_t generation;
    uint32_t occupant;
    uint32_t affordance_count;
    struct zi_aff_slot aff[ZI_AFFORDANCE_CAP];
    uint8_t live;
};

struct zi_session {
    uint32_t generation;
    uint32_t index;
    uint32_t actor_id;
    uint32_t target_index;
    uint32_t affordance_index;
    float held_s;
    uint8_t phase;
    uint8_t holds_lock;
    uint8_t live;
};

struct zi_registry {
    uint32_t magic;
    uint32_t target_cap;
    uint32_t target_count;
    uint32_t occ_cap;
    uint32_t occ_count;
    uint32_t session_cap;
    struct zi_target *targets;
    struct zcol_aabb *occluders;
    struct zi_session *sessions;
};

enum zi_err zi_reg_live(const struct zi_registry *reg);
enum zi_err zi_target_slot(const struct zi_registry *reg, zcontract_handle handle, uint32_t *slot);
enum zi_err zi_session_slot(const struct zi_registry *reg, zcontract_handle handle, uint32_t *slot);

bool zi_vfinite(struct zcol_vec3 v);
bool zi_aabb_ok(struct zcol_aabb box);
bool zi_mask_ok(uint32_t have, uint32_t need);
bool zi_locked_blocks(uint32_t flags, uint16_t verb);
enum zi_err zi_actor_ok(const struct zi_actor *actor);
/* Pass NULL to validate the gaze without normalizing it. */
enum zi_err zi_gaze_unit(struct zcol_vec3 gaze, struct zcol_vec3 *out);
bool zi_los_blocked(const struct zcol_aabb *boxes, uint32_t count,
                    struct zcol_vec3 from, struct zcol_vec3 to);
enum zi_err zi_gate(const struct zi_registry *reg, const struct zi_actor *actor,
                    const struct zi_target *target, uint32_t affordance_index,
                    int mode, float *dist_out);
int32_t zi_score(const struct zi_actor *actor, struct zcol_vec3 point, float priority);

void zi_log_write(struct zi_log *log, uint16_t kind, uint16_t verb, uint16_t phase,
                  uint16_t affordance_index, uint32_t actor_id, uint32_t reason,
                  zcontract_handle target, float time_s);

#endif
