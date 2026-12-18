/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * zdoor: caller-owned physical door registry.
 *
 * One open fraction in [0, 1] drives the door leaf and six coupled
 * projections: collision passage, portal visibility, acoustic occlusion,
 * navigation passability, lighting transmittance, and a versioned
 * persistence record. Storage belongs to the caller. No function allocates.
 */
#ifndef ZDOOR_H
#define ZDOOR_H

#include "zacoustics/zacoustics.h"
#include "zcollision/zcollision.h"
#include "znavmesh/znavmesh.h"
#include "zpersistence/zpersistence.h"
#include "zportal/zportal.h"

#include <stddef.h>
#include <stdint.h>

enum {
    ZDOOR_MAX = 8,
    ZDOOR_ACTORS = 8,
    ZDOOR_SCHEMA = 1,
    ZDOOR_BLOB = 256
};

typedef enum zdoor_kind {
    ZDOOR_HINGED = 1,
    ZDOOR_SLIDING,
    ZDOOR_AUTOMATIC,
    ZDOOR_DOUBLE_HINGED
} zdoor_kind;

typedef enum zdoor_lock {
    ZDOOR_UNLOCKED = 0,
    ZDOOR_LOCKED,
    ZDOOR_JAMMED,
    ZDOOR_BROKEN
} zdoor_lock;

typedef enum zdoor_cmd {
    ZDOOR_OPEN = 1,
    ZDOOR_CLOSE,
    ZDOOR_TOGGLE,
    ZDOOR_UNLOCK,
    ZDOOR_LOCK
} zdoor_cmd;

typedef enum zdoor_status {
    ZDOOR_OK = 0,
    ZDOOR_ERR_ARG,
    ZDOOR_ERR_FULL,
    ZDOOR_ERR_ID,
    ZDOOR_ERR_DENIED,
    ZDOOR_ERR_STATE,
    ZDOOR_ERR_BUFFER,
    ZDOOR_ERR_DEPEND
} zdoor_status;

enum {
    ZDOOR_DIRTY_COLLISION = 1u << 0,
    ZDOOR_DIRTY_PORTAL = 1u << 1,
    ZDOOR_DIRTY_ACOUSTIC = 1u << 2,
    ZDOOR_DIRTY_NAV = 1u << 3,
    ZDOOR_DIRTY_LIGHT = 1u << 4,
    ZDOOR_DIRTY_PERSIST = 1u << 5,
    ZDOOR_DIRTY_ALL = 63u
};

/* Travel is radians for hinged leaves and metres for sliding leaves.
 * pass_u is the open fraction at which the doorway passage clears.
 * axis, closed and slide are unit vectors; closed is perpendicular to axis.
 */
typedef struct zdoor_span {
    float width, height, thick;
    float max_travel;
    float spring, damper, latch;
    float pass_u;
    float near_m, hold_s;
    float closed_db;
    uint32_t key_id;
    uint32_t portal_id;
} zdoor_span;

typedef struct zdoor_pose {
    struct zcol_vec3 hinge;
    struct zcol_vec3 axis;
    struct zcol_vec3 closed;
    struct zcol_vec3 slide;
} zdoor_pose;

typedef struct zdoor_leaf {
    int used;
    zdoor_kind kind;
    zdoor_lock lock;
    zdoor_span spec;
    zdoor_pose pose;
    float open_u, target_u, vel, health, hold_left;
    float occlusion_db, light, nav_cost;
    int blocks, portal_open, nav_passable;
    int home_linked, far_linked, light_invalidate;
    uint32_t dirty;
    uint64_t record_sum;
} zdoor_leaf;

typedef struct zdoor_view {
    float open_u, target_u, health;
    float angle_rad, slide_m;
    float occlusion_db, light_transmittance, nav_cost;
    zdoor_lock lock;
    zdoor_kind kind;
    int blocks, portal_open, nav_passable, light_invalidate;
    uint64_t record_sum;
    uint32_t dirty;
} zdoor_view;

/* Caller-owned. Zero it with zdoor_init. Optional hosts may be null.
 * A bound navmesh must be zeroed. Door i claims tiles (0, i) and (1, i).
 */
typedef struct zdoor_registry {
    zdoor_leaf leaf[ZDOOR_MAX];
    uint32_t count;
    struct zcol_aabb actor[ZDOOR_ACTORS];
    uint32_t actor_n;
    zprt_graph *portals;
    znvm_mesh *nav;
    znvm_search *search;
    znvm_route *route;
    zpers_slot *store;
    uint32_t dirty;
    zdoor_status fault;
} zdoor_registry;

zdoor_status zdoor_init(zdoor_registry *r);
zdoor_status zdoor_bind(zdoor_registry *r, zprt_graph *portals, znvm_mesh *nav,
                        znvm_search *search, znvm_route *route, zpers_slot *store);
zdoor_status zdoor_register(zdoor_registry *r, zdoor_kind kind, zdoor_lock lock,
                            const zdoor_span *spec, const zdoor_pose *pose,
                            uint32_t *id_out);
zdoor_status zdoor_command(zdoor_registry *r, uint32_t id, zdoor_cmd cmd,
                           uint32_t key_id);
zdoor_status zdoor_set_lock(zdoor_registry *r, uint32_t id, zdoor_lock lock);
zdoor_status zdoor_damage(zdoor_registry *r, uint32_t id, float amount);
zdoor_status zdoor_push_actor(zdoor_registry *r, struct zcol_aabb body);
/* Advances every leaf by dt seconds. Fresh dirty bits stay on the registry.
 * Invalid dt leaves the registry unchanged. A projection failure restores
 * every leaf from the start of the step and returns ZDOOR_ERR_DEPEND. */
zdoor_status zdoor_step(zdoor_registry *r, float dt);
void zdoor_ack(zdoor_registry *r);

zdoor_status zdoor_read(const zdoor_registry *r, uint32_t id, zdoor_view *out);
zdoor_status zdoor_blocks_ray(const zdoor_registry *r, uint32_t id,
                              struct zcol_vec3 origin, struct zcol_vec3 delta,
                              int *hit);
zdoor_status zdoor_blocks_capsule(const zdoor_registry *r, uint32_t id,
                                  struct zcol_capsule cap, struct zcol_vec3 delta,
                                  int *hit);

/* Versioned record: schema, id, kind, lock, open fraction, target, velocity,
 * health, hold, and a checksum. Encodes into scratch, commits a bound store,
 * then copies into buf. A zero return leaves buf unchanged. cap may exceed
 * ZDOOR_BLOB when it holds the encoded record.
 */
size_t zdoor_save(zdoor_registry *r, uint32_t id, uint8_t *buf, size_t cap);
zdoor_status zdoor_load(zdoor_registry *r, uint32_t id, const uint8_t *buf,
                        size_t len);
uint64_t zdoor_digest(const zdoor_registry *r);

#endif
