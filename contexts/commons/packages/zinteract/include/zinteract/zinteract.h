/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZINTERACT_H
#define ZINTERACT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "zcollision/zcollision.h"
#include "zcontract/zcontract.h"
#include "zscene/zscene.h"

/* Caller-owned discovery, reservation, and execution of affordances.
 * Storage passed to zi_registry_init must be aligned to max_align_t.
 * The registry object lives inside that storage. No library call allocates.
 *
 * Rank key, larger is better:
 *   score_milli = 4 * gaze_milli + 2 * prox_milli + priority_milli
 * gaze_milli and prox_milli are the cosine and the reach fraction clamped
 * to 0..1, then rounded to thousandths. Equal keys break by ascending
 * target index, then ascending affordance index.
 * Reach is measured from the actor position. Facing and occlusion use the
 * gaze origin and gaze direction. Occlusion is a zero-radius sweep against
 * registered solid boxes; a hit along the segment rejects the candidate.
 */

enum zi_verb {
    ZI_OPEN = 1,
    ZI_CLOSE,
    ZI_SIT,
    ZI_PICK_UP,
    ZI_DROP,
    ZI_ACTIVATE,
    ZI_ENTER_VEHICLE,
    ZI_INSPECT,
    ZI_USE_CONTAINER,
    ZI_TALK,
    ZI_LOCK
};

enum zi_phase {
    ZI_IDLE = 0,
    ZI_FOCUSED,
    ZI_HOLDING,
    ZI_EXECUTED,
    ZI_COOLDOWN
};

enum zi_err {
    ZI_OK = ZCONTRACT_OK,
    ZI_ERR_ARG = ZCONTRACT_INVALID_ARG,
    ZI_ERR_RANGE = ZCONTRACT_OUT_OF_RANGE,
    ZI_ERR_FULL = ZCONTRACT_CAPACITY,
    ZI_ERR_DENIED = ZCONTRACT_DENIED,
    ZI_ERR_NOT_FOUND = ZCONTRACT_NOT_FOUND,
    ZI_ERR_STALE = ZCONTRACT_STALE_HANDLE,
    ZI_ERR_STATE = ZCONTRACT_UNSUPPORTED,
    ZI_ERR_OCCUPIED = 32,
    ZI_ERR_COOLDOWN,
    ZI_ERR_REACH,
    ZI_ERR_FACING,
    ZI_ERR_CAPABILITY,
    ZI_ERR_OCCLUDED,
    ZI_ERR_INTERRUPTED
};

enum zi_event_kind {
    ZI_EV_FOCUS = 1,
    ZI_EV_HOLD,
    ZI_EV_EXECUTED,
    ZI_EV_COOLDOWN,
    ZI_EV_CANCEL,
    ZI_EV_INTERRUPT,
    ZI_EV_OCCUPIED
};

enum {
    ZI_AFFORDANCE_CAP = 4,
    ZI_EXCLUSIVE = 1u,
    ZI_NEED_LOS = 2u,
    ZI_LOCKED = 1u,
    ZI_GAZE_WEIGHT = 4,
    ZI_PROX_WEIGHT = 2
};

struct zi_affordance {
    uint16_t verb;
    uint16_t flags;
    float radius;
    float facing_cos;
    float priority;
    float hold_s;
    float cooldown_s;
    uint32_t require_mask;
};

struct zi_target_desc {
    zscene_node_t node;
    struct zcol_vec3 point;
    struct zcol_aabb bounds;
    uint32_t flags;
    uint32_t affordance_count;
    struct zi_affordance affordances[ZI_AFFORDANCE_CAP];
};

struct zi_actor {
    uint32_t id;
    uint32_t capability_mask;
    float time_s;
    float reach;
    struct zcol_vec3 position;
    struct zcol_vec3 gaze_origin;
    struct zcol_vec3 gaze_dir;
};

struct zi_candidate {
    zcontract_handle target;
    uint32_t target_index;
    int32_t score_milli;
    float score;
    float distance;
    uint16_t affordance_index;
    uint16_t verb;
};

struct zi_event {
    uint16_t kind;
    uint16_t verb;
    uint16_t phase;
    uint16_t affordance_index;
    uint32_t actor_id;
    uint32_t reason;
    zcontract_handle target;
    float time_s;
};

struct zi_log {
    struct zi_event *slots;
    uint32_t capacity;
    uint32_t write;
    uint32_t count;
};

struct zi_registry;

size_t zi_registry_bytes(uint32_t target_cap, uint32_t occluder_cap, uint32_t session_cap);
enum zi_err zi_registry_init(void *memory, size_t bytes, uint32_t target_cap,
                             uint32_t occluder_cap, uint32_t session_cap,
                             struct zi_registry **out);

enum zi_err zi_occluder_add(struct zi_registry *reg, struct zcol_aabb box);
enum zi_err zi_target_add(struct zi_registry *reg, const struct zi_target_desc *desc,
                          zcontract_handle *out);
enum zi_err zi_target_set_locked(struct zi_registry *reg, zcontract_handle target, bool locked);
enum zi_err zi_point_from_node(struct zscene *scene, zscene_node_t node, struct zcol_vec3 *out);

enum zi_err zi_query_focus(const struct zi_registry *reg, const struct zi_actor *actor,
                           struct zi_candidate *out, uint32_t cap, uint32_t *out_count);

enum zi_err zi_begin(struct zi_registry *reg, const struct zi_actor *actor,
                     zcontract_handle target, uint32_t affordance_index,
                     struct zi_log *log, zcontract_handle *session_out);
enum zi_err zi_tick(struct zi_registry *reg, zcontract_handle session,
                    const struct zi_actor *actor, float dt, struct zi_log *log);
enum zi_err zi_cancel(struct zi_registry *reg, zcontract_handle session,
                      const struct zi_actor *actor, struct zi_log *log);
enum zi_err zi_complete(struct zi_registry *reg, zcontract_handle session,
                        const struct zi_actor *actor, struct zi_log *log);

enum zi_phase zi_session_phase(const struct zi_registry *reg, zcontract_handle session);
uint32_t zi_log_count(const struct zi_log *log);
const struct zi_event *zi_log_at(const struct zi_log *log, uint32_t oldest);
uint64_t zi_log_digest(const struct zi_log *log);
const char *zi_err_name(enum zi_err err);

#endif
