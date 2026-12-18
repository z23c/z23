/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCELLPATCH_H
#define ZCELLPATCH_H

#include "zassetgraph/zassetgraph.h"
#include "zcell/zcell.h"
#include "zpersistence/zpersistence.h"
#include "zworldcrdt/zworldcrdt.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ZCP_SCHEMA_VERSION 2u
#define ZCP_OVERLAY_VERSION 1u
#define ZCP_MAX_PATCHES ZCRDT_PENDING
#define ZCP_WIRE_HEADER 128u
#define ZCP_WIRE_RECORD 272u
#define ZCP_WIRE_BYTES (ZCP_WIRE_HEADER + ZCP_MAX_PATCHES * ZCP_WIRE_RECORD + ZAG_HASH_LEN)

typedef enum zcp_status {
    ZCP_OK = 0,
    ZCP_ERR_ARG,
    ZCP_ERR_STATE,
    ZCP_ERR_RANGE,
    ZCP_ERR_ENTITY,
    ZCP_ERR_EXISTS,
    ZCP_ERR_NOT_FOUND,
    ZCP_ERR_FULL,
    ZCP_ERR_DIRTY,
    ZCP_ERR_STALE_BASE,
    ZCP_ERR_CORRUPT,
    ZCP_ERR_UNSUPPORTED,
    ZCP_ERR_CRDT,
    ZCP_ERR_PERSIST,
    ZCP_ERR_ASSET
} zcp_status;

typedef enum zcp_operation {
    ZCP_MOVE = 1,
    ZCP_STRUCTURE,
    ZCP_SPAWN,
    ZCP_DELETE,
    ZCP_PROPERTY
} zcp_operation;

enum {
    ZCP_HAS_TRANSFORM = 1u << 0,
    ZCP_HAS_STRUCTURE = 1u << 1,
    ZCP_HAS_PROPERTY = 1u << 2,
    ZCP_HAS_ASSET = 1u << 3,
    ZCP_IS_SPAWN = 1u << 4, /* Spawn provenance, including on its tombstone. */
    ZCP_ANCHORED_TOMBSTONE = 1u << 31
};

typedef struct zcp_transform {
    double position[3];
    double rotation[4];
    double scale[3];
} zcp_transform;

typedef struct zcp_entity {
    uint64_t entity_id;
    uint32_t subject_id;
    zcp_transform transform;
    uint64_t structure;
    uint64_t property;
    uint8_t asset_hash[ZAG_HASH_LEN];
} zcp_entity;

/* Entities are sorted by nonzero entity_id. The hash covers exactly bytes. */
typedef struct zcp_base_cell {
    zcell_coord coord;
    const uint8_t *bytes;
    size_t byte_count;
    uint8_t base_hash[ZAG_HASH_LEN];
    const zcp_entity *entities;
    size_t entity_count;
} zcp_base_cell;

typedef struct zcp_patch {
    zcrdt_delta delta;
    zcp_transform transform;
    uint64_t structure;
    uint64_t property;
    uint32_t subject_id;
    uint32_t flags;
    uint8_t asset_hash[ZAG_HASH_LEN];
} zcp_patch;

typedef struct zcp_mutation {
    zcp_operation operation;
    uint64_t entity_id;
    uint32_t subject_id;
    zcp_transform transform;
    uint64_t structure;
    uint64_t property;
    uint8_t asset_hash[ZAG_HASH_LEN];
} zcp_mutation;

typedef struct zcp_effects {
    const zag_dag *graph;
    const zag_lightdep *lighting;
    uint32_t *recook;
    size_t recook_capacity;
    uint32_t recook_count;
    zag_invalid *light_invalidations;
    size_t light_capacity;
    uint32_t light_count;
} zcp_effects;

typedef struct zcp_overlay {
    zcrdt_state crdt;
    zcp_patch *patches;
    size_t capacity;
    size_t count;
    zcell_world *cells;
    const zcp_base_cell *base;
    zcell_coord coord;
    uint8_t base_hash[ZAG_HASH_LEN];
    uint64_t saved_digest;
    uint32_t state;
    bool dirty;
} zcp_overlay;

/* The inactive payload bank is replaced before its descriptor is published. */
typedef struct zcp_storage {
    zpers_slot descriptor;
    uint8_t payload[2][ZCP_WIRE_BYTES];
} zcp_storage;

bool zcp_transform_valid(const zcp_transform *transform);
zcp_transform zcp_identity_transform(void);

/* The cell must already be RESIDENT, ACTIVE or DORMANT. All storage is disjoint. */
zcp_status zcp_overlay_init(zcp_overlay *overlay, zcp_patch *patches,
                            size_t capacity, zcell_world *cells,
                            const zcp_base_cell *base, uint64_t peer_id,
                            uint64_t max_drift_ms);
/* For edit and merge, effects may be NULL when invalidation output is unneeded.
 * Otherwise counts are reset on entry and stay zero on failure. */
zcp_status zcp_edit(zcp_overlay *overlay, const zcp_mutation *mutation,
                    uint64_t now_ms, zcp_effects *effects);
zcp_status zcp_resolve(const zcp_overlay *overlay, uint64_t entity_id,
                       zcp_entity *out, bool *present);
zcp_status zcp_compose(const zcp_overlay *overlay, zcp_entity *out,
                       size_t capacity, size_t *count);
uint64_t zcp_overlay_digest(const zcp_overlay *overlay);

/* Merge stages in scratch, drains the journal, and reports effects for changed
 * entities. Subject changes invalidate both the previous and new subjects. */
zcp_status zcp_merge(zcp_overlay *overlay, const zcp_overlay *peer,
                     zcp_patch *scratch, size_t scratch_capacity,
                     uint64_t now_ms, zcp_effects *effects);
zcp_status zcp_compact(zcp_overlay *overlay, zcrdt_hlc through,
                       zcp_patch *scratch, size_t scratch_capacity);

zcp_status zcp_emit_effects(uint32_t subject_id, zcp_effects *effects);
size_t zcp_overlay_encode(const zcp_overlay *overlay, uint8_t *out, size_t capacity);
zcp_status zcp_overlay_decode(zcp_overlay *overlay, const uint8_t *bytes,
                              size_t length, uint64_t now_ms);
void zcp_migrator_init(zpers_migrator *migrator);
zcp_status zcp_flush(zcp_overlay *overlay, zcp_storage *storage);
zcp_status zcp_reload(zcp_overlay *overlay, zcp_patch *patches,
                      size_t capacity, zcell_world *cells,
                      const zcp_base_cell *base, zcp_storage *storage,
                      uint64_t peer_id, uint64_t max_drift_ms,
                      uint64_t now_ms);

/* Clean eviction performs both transitions and clears only the runtime overlay. */
zcp_status zcp_evict(zcp_overlay *overlay);

#ifdef __cplusplus
}
#endif

#endif
