/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCELLPACK_H
#define ZCELLPACK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "zcell/zcell.h"
#include "zchunkcache/zchunkcache.h"
#include "zgeomstream/zgeomstream.h"
#include "zhlod/zhlod.h"
#include "zstream/zstream.h"
#include "ztexstream/ztexstream.h"

#define ZCP_VERSION 1u
#define ZCP_SECTION_COUNT 6u
#define ZCP_ALIGNMENT 8u
#define ZCP_HEADER_BYTES 80u
#define ZCP_ENTRY_BYTES 24u
#define ZCP_PREFIX_BYTES (ZCP_HEADER_BYTES + ZCP_SECTION_COUNT * ZCP_ENTRY_BYTES)

typedef enum zcp_section_id {
    ZCP_GEOMETRY = 0,
    ZCP_PHYSICS_COLLISION = 1,
    ZCP_NAVIGATION = 2,
    ZCP_MATERIALS = 3,
    ZCP_LIGHTING = 4,
    ZCP_ENTITIES = 5
} zcp_section_id;

typedef enum zcp_status {
    ZCP_OK = 0,
    ZCP_ERR_ARGUMENT,
    ZCP_ERR_FORMAT,
    ZCP_ERR_BOUNDS,
    ZCP_ERR_ALIGNMENT,
    ZCP_ERR_DIGEST,
    ZCP_ERR_VERSION,
    ZCP_ERR_CAPACITY,
    ZCP_ERR_STATE,
    ZCP_ERR_BUDGET,
    ZCP_ERR_NOT_FOUND,
    ZCP_ERR_OVERFLOW,
    ZCP_ERR_CACHE
} zcp_status;

typedef enum zcp_residency {
    ZCP_NOT_READY = 0,
    ZCP_COLLISION_READY = 1u << 0,
    ZCP_HLOD_READY = 1u << 1,
    ZCP_FULL_READY = 1u << 2
} zcp_residency;

typedef enum zcp_request_kind {
    ZCP_REQUEST_COLLISION = 0,
    ZCP_REQUEST_HLOD = 1,
    ZCP_REQUEST_FULL = 2
} zcp_request_kind;

typedef zcc_id zcp_digest;

typedef struct zcp_section {
    const uint8_t *data;
    size_t size;
} zcp_section;

typedef struct zcp_view {
    const uint8_t *bytes;
    size_t size;
    zcell_coord cell;
    zcp_digest content;
    uint32_t hlod_size;
    zcp_section sections[ZCP_SECTION_COUNT];
} zcp_view;

int zcp_packed_size(const zcp_section sections[ZCP_SECTION_COUNT],
                    size_t hlod_size, size_t *size);
int zcp_pack(void *destination, size_t capacity, zcell_coord cell,
             const zcp_section sections[ZCP_SECTION_COUNT], size_t hlod_size,
             size_t *written);
int zcp_validate(const void *blob, size_t size, zcp_view *view);
int zcp_section_at(const zcp_view *view, zcp_section_id id,
                   zcp_section *section);
int zcp_hlod_at(const zcp_view *view, zcp_section *section);
int zcp_unpack(const zcp_view *view, zcp_section_id id, void *destination,
               size_t capacity, size_t *written);

typedef struct zcp_request {
    uint64_t operation;
    zcell_coord cell;
    uint64_t offset;
    const uint8_t *source;
    uint32_t bytes;
    uint8_t section;
    uint8_t kind;
} zcp_request;

typedef struct zcp_cell {
    zcp_view package;
    zcc_id chunk_ids[ZCP_SECTION_COUNT];
    uint64_t loaded[ZCP_SECTION_COUNT];
    uint64_t inflight[ZCP_SECTION_COUNT];
    uint64_t last_used;
    uint8_t cached;
    uint8_t wanted;
    uint8_t hlod_state;
    bool registered;
} zcp_cell;

typedef struct zcp_manager_config {
    zcell_config cells;
    zstr_limits stream;
    zts_config textures;
} zcp_manager_config;

typedef struct zcp_storage {
    zcp_cell *cells;
    size_t cell_capacity;
    zcell_record *records;
    size_t record_capacity;
    zcp_request *requests;
    size_t request_capacity;
    uint8_t *cache_slab;
    size_t cache_slab_bytes;
    struct zcc_slot *cache_slots;
    size_t cache_slot_count;
    size_t cache_stride;
} zcp_storage;

typedef struct zcp_manager {
    zcell_world world;
    struct zcc_cache cache;
    zcp_cell *cells;
    size_t cell_capacity;
    size_t cell_count;
    zcp_request *requests;
    size_t request_capacity;
    size_t request_count;
    zstr_limits stream;
    zts_config textures;
    zcell_vec3 velocity;
    uint64_t next_operation;
    uint64_t resident_bytes;
    uint64_t last_used;
    uint64_t issued_total;
    uint64_t completed_total;
    uint64_t cancelled_total;
    uint64_t admission_skipped;
    bool have_velocity;
} zcp_manager;

typedef struct zcp_frame {
    zcp_request *issued;
    size_t issued_capacity;
    size_t issued_count;
    uint64_t *cancelled;
    size_t cancelled_capacity;
    size_t cancelled_count;
    uint64_t bytes_issued;
} zcp_frame;

int zcp_manager_init(zcp_manager *manager, const zcp_manager_config *config,
                     const zcp_storage *storage);
/* The manager borrows blob and its sections without copying them. Caller-owned
 * ZCPK storage must outlive the manager, or remain valid until the cell is
 * unregistered/destroyed before the manager. */
int zcp_manager_add(zcp_manager *manager, const void *blob, size_t size);
const zcp_cell *zcp_manager_cell(const zcp_manager *manager, zcell_coord cell);
zcell_state zcp_manager_state(const zcp_manager *manager, zcell_coord cell);
unsigned zcp_manager_residency(const zcp_manager *manager, zcell_coord cell);
bool zcp_hlod_active(const zcp_manager *manager, zcell_coord cell);

/* The view supplies position and velocity. Package prediction and radii come
 * from manager_config.cells; texture limits constrain material transfers. */
int zcp_manager_tick(zcp_manager *manager, const struct zgs_view *view,
                     zcp_frame *frame);
int zcp_manager_complete(zcp_manager *manager, uint64_t operation,
                         bool success);
int zcp_manager_cancel(zcp_manager *manager, uint64_t operation);

/* Uses the velocity from the latest tick and checks both the containing cell
 * and the cell one grid step ahead. Invalid input or an unknown cell is false. */
bool zcp_collision_ready_at(const zcp_manager *manager, zcell_vec3 position);
uint64_t zcp_manager_digest(const zcp_manager *manager);
const char *zcp_status_string(int status);

#endif
