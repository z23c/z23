/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZAFFORDANCE_H
#define ZAFFORDANCE_H

#include <zcontract/zcontract.h>
#include <zscene/zscene.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum zaff_verb {
    ZAFF_OPEN = 1u << 0,
    ZAFF_CLOSE = 1u << 1,
    ZAFF_SIT = 1u << 2,
    ZAFF_ENTER_VEHICLE = 1u << 3,
    ZAFF_EXIT_VEHICLE = 1u << 4,
    ZAFF_PICK_UP = 1u << 5,
    ZAFF_USE = 1u << 6,
    ZAFF_TOGGLE = 1u << 7,
    ZAFF_INSPECT = 1u << 8,
    ZAFF_STORE = 1u << 9,
    ZAFF_CLIMB = 1u << 10,
    ZAFF_REPAIR = 1u << 11,
    ZAFF_VERB_ANY = (1u << 12) - 1u
} zaff_verb;

enum zaff_capability {
    ZAFF_REQUIRES_FREE_HAND = 1u << 0,
    ZAFF_REQUIRES_KEY = 1u << 1,
    ZAFF_REQUIRES_POWER = 1u << 2,
    ZAFF_REQUIRES_STANDING = 1u << 3,
    ZAFF_ALLOWS_NPC = 1u << 4,
    ZAFF_ALLOWS_PLAYER = 1u << 5,
    ZAFF_CAPABILITY_ALL = (1u << 6) - 1u
};

enum {
    ZAFF_MAX_OCCUPANTS = 8,
    ZAFF_MAX_RESERVE_SLOTS = 8
};

typedef uint64_t zaff_id;
typedef uint64_t zaff_claim;

typedef struct zaff_slot {
    zaff_verb verb;
    uint64_t entity_id;
    zscene_node_t node;
    double approach_pos[3];
    double approach_dir[3];
    double radius;
    double cos_half_angle;
    double min_y;
    double max_y;
    /* ZAFF_REQUIRES_KEY requires the actor's key capability even when unlocked. */
    uint32_t requirements;
    uint32_t max_occupants;
    double priority_weight;
    double cooldown_seconds;
    bool enabled;
    /* A locked slot requires both the slot's key requirement and the actor's key. */
    bool locked;
    uint64_t prompt_tag_id;
    uint32_t occupant_count;
    uint64_t occupants[ZAFF_MAX_OCCUPANTS];
    double cooldown_remaining;
} zaff_slot;

typedef struct zaff_actor {
    double pos[3];
    double forward[3];
    uint32_t capabilities;
} zaff_actor;

typedef struct zaff_query_desc {
    zaff_actor actor;
    uint32_t verbs;
    double max_range;
} zaff_query_desc;

typedef struct zaff_candidate {
    zaff_id id;
    zaff_slot slot;          /* Original pose, node-local when slot.node is non-null. */
    double approach_pos[3];  /* World-space position. */
    double approach_dir[3];  /* Normalized world-space direction. */
    double distance_squared;
    double facing;
} zaff_candidate;

struct zaff_record;
struct zaff_reservation;
typedef struct zaff_registry {
    void *storage;
    size_t storage_bytes;
    struct zaff_record *records;
    struct zaff_reservation *reservations;
    struct zscene *scene;
    uint32_t slot_capacity;
    uint32_t claim_capacity;
    uint32_t live_slots;
    uint32_t magic;
} zaff_registry;

/* The registry object and scene stay outside the supplied backing storage. */
size_t zaff_bytes_needed(uint32_t slot_capacity, uint32_t claim_capacity);
enum zcontract_err zaff_init(zaff_registry *reg, void *storage, size_t storage_bytes,
                             uint32_t slot_capacity, uint32_t claim_capacity,
                             struct zscene *scene);

/* A null node selects an explicit world pose. Otherwise the pose is node-local. */
enum zcontract_err zaff_add(zaff_registry *reg, const zaff_slot *slot, zaff_id *out);
enum zcontract_err zaff_get(const zaff_registry *reg, zaff_id id, zaff_slot *out);
enum zcontract_err zaff_set_state(zaff_registry *reg, zaff_id id,
                                  bool enabled, bool locked);
enum zcontract_err zaff_remove_entity(zaff_registry *reg, uint64_t entity_id);

/* Run zscene_update_world_transforms before querying node-backed slots.
 * On success, *out_count is the number written, bounded by out_capacity.
 * A dangling node on a slot that passes the non-geometric filters fails the
 * query with ZCONTRACT_STALE_HANDLE and leaves the caller's outputs untouched.
 * Ranking is priority descending, distance ascending, facing descending, then id.
 */
enum zcontract_err zaff_query(const zaff_registry *reg, const zaff_query_desc *query,
                              zaff_candidate *out, size_t out_capacity,
                              size_t *out_count);

/* One claim atomically owns every requested slot. A zero timeout never expires. */
enum zcontract_err zaff_reserve(zaff_registry *reg, const zaff_id *ids, size_t id_count,
                                uint64_t occupant_id, uint32_t capabilities,
                                double timeout_seconds, zaff_claim *out);
enum zcontract_err zaff_release(zaff_registry *reg, zaff_claim claim);
enum zcontract_err zaff_step(zaff_registry *reg, double dt);

#ifdef __cplusplus
}
#endif
#endif
