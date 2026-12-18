/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTRIGGER3D_H
#define ZTRIGGER3D_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "zcollision/zcollision.h"
#include "zcontract/zcontract.h"
#include "zscene/zscene.h"

#ifdef __cplusplus
extern "C" {
#endif

enum ztr3_shape {
    ZTR3_BOX = 0,
    ZTR3_SPHERE = 1,
    ZTR3_CYLINDER = 2,
    ZTR3_CAPSULE = 3
};

enum ztr3_event_kind {
    ZTR3_ENTER = 0,
    ZTR3_STAY = 1,
    ZTR3_EXIT = 2,
    ZTR3_DWELL = 3
};

enum ztr3_status {
    ZTR3_OK = 0,
    ZTR3_INVALID_ARG,
    ZTR3_CAPACITY,
    ZTR3_NOT_FOUND,
    ZTR3_STALE_HANDLE,
    ZTR3_DENIED,
    ZTR3_OVERFLOW
};

struct ztr3_cylinder {
    struct zcol_vec3 center;
    float radius;
    float height;
};

union ztr3_shape_data {
    struct zcol_aabb box;
    struct zcol_sphere sphere;
    struct ztr3_cylinder cylinder;
    struct zcol_capsule capsule;
};

struct ztr3_volume_desc {
    uint64_t volume_id;
    uint64_t actor_mask;
    enum ztr3_shape kind;
    union ztr3_shape_data shape;
    float exit_pad_m;
    double dwell_s;
    double cooldown_s;
    bool enabled;
    bool one_shot;
    const struct zscene *scene;
    zscene_node_t scene_node;
};

struct ztr3_actor {
    uint64_t actor_id;
    uint64_t mask;
    struct zcol_vec3 position;
};

struct ztr3_event {
    uint64_t volume_id;
    uint64_t actor_id;
    enum ztr3_event_kind kind;
    double dwell_elapsed_s;
};

/* Internal records are exposed only so callers can own their storage. */
struct ztr3_volume {
    struct ztr3_volume_desc desc;
    zcontract_handle handle;
    bool live;
    bool retired;
    bool armed;
};

struct ztr3_pair {
    uint64_t volume_id;
    uint64_t actor_id;
    double dwell_elapsed_s;
    double cooldown_remaining_s;
    bool active;
    bool dwell_fired;
};

struct ztr3_system {
    struct ztr3_volume *volumes;
    struct ztr3_pair *pairs;
    uint32_t volume_cap;
    uint32_t pair_cap;
    uint32_t volume_count;
    uint32_t pair_count;
    uint32_t magic;
};

/* All arrays and the system must remain at stable, nonoverlapping addresses. */
enum ztr3_status ztr3_init(struct ztr3_system *sys,
                           struct ztr3_volume *volumes, uint32_t volume_cap,
                           struct ztr3_pair *pairs, uint32_t pair_cap);
enum ztr3_status ztr3_add(struct ztr3_system *sys,
                          const struct ztr3_volume_desc *desc,
                          zcontract_handle *out_handle);
enum ztr3_status ztr3_set_enabled(struct ztr3_system *sys,
                                  zcontract_handle handle, bool enabled);
/* Rearm and discard this volume's occupancy and cooldown history. */
enum ztr3_status ztr3_reset(struct ztr3_system *sys, zcontract_handle handle);
/* Occupied or cooling down volumes must be reset before removal. */
enum ztr3_status ztr3_remove(struct ztr3_system *sys, zcontract_handle handle);

/* Actors are points. Enter uses the exact shape; an occupied pair exits only
 * outside the shape expanded by exit_pad_m. Boundaries are inclusive. A scene
 * node adds its current world translation to local shape coordinates.
 *
 * ENTER starts dwell at zero. Each later continuous STAY adds dt and emits
 * STAY; DWELL accompanies ENTER immediately for a zero threshold, or the STAY
 * that reaches the threshold. It occurs once per stay. One-shot volumes rearm
 * only through reset, but an existing stay still receives STAY/DWELL/EXIT.
 * Cooldown is per pair and starts at EXIT. A cooled actor still inside enters
 * again on that step. Despawn and disable produce EXIT for occupied pairs.
 *
 * Events are sorted by volume_id, actor_id, then numeric event kind. Any bad
 * input, stale scene, arithmetic overflow, or insufficient pair/event capacity
 * returns before changing the system, out_events, or out_count. NULL actors
 * are valid when actor_count is zero; NULL events are valid when event_cap is
 * zero. On success out_count receives the exact emitted count. */
enum ztr3_status ztr3_step(struct ztr3_system *sys,
                           const struct ztr3_actor *actors, size_t actor_count,
                           double dt, struct ztr3_event *out_events,
                           size_t event_cap, size_t *out_count);

const char *ztr3_status_str(enum ztr3_status status);

#ifdef __cplusplus
}
#endif

#endif
