/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWORLDCELL_H
#define ZWORLDCELL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZWC_NPOS ((size_t)SIZE_MAX)
#define ZWC_REAL_LIMIT 1.0e12

typedef enum {
    ZWC_UNLOADED = 0,
    ZWC_PREFETCHING = 1,
    ZWC_LOADING = 2,
    ZWC_RESIDENT = 3,
    ZWC_ACTIVE = 4,
    ZWC_DEACTIVATING = 5,
    ZWC_EVICTING = 6
} zwc_state;

typedef enum {
    ZWC_OK = 0,
    ZWC_ERR_INVALID = 1,
    ZWC_ERR_CAPACITY = 2,
    ZWC_ERR_BUDGET = 3,
    ZWC_ERR_NOT_FOUND = 4,
    ZWC_ERR_STATE = 5,
    ZWC_ERR_OVERFLOW = 6,
    ZWC_ERR_FLUSH_PENDING = 7,
    ZWC_ERR_PROTECTED = 8
} zwc_status;

typedef struct {
    int32_t x, y, z;
} zwc_coord;

typedef struct {
    double x, y, z;
} zwc_vec3;

typedef struct {
    uint64_t ram_budget, vram_budget;
    double cell_size, lookahead;
} zwc_config;

typedef struct {
    zwc_coord coord;
    zwc_state state;
    uint64_t ram_bytes, vram_bytes;
    uint64_t last_used, flush_order;
    bool dirty, pinned, flush_pending;
} zwc_cell;

typedef struct {
    zwc_cell *cells;
    size_t capacity;
    zwc_config config;
    uint64_t ram_used, vram_used;
    uint64_t use_clock, flush_clock;
    zwc_vec3 position, velocity;
    zwc_coord player_cell;
    uint64_t initialized;
} zwc_manager;

zwc_status zwc_manager_init(zwc_manager *manager, zwc_cell *cells,
                            size_t capacity, zwc_config config);
zwc_status zwc_set_player(zwc_manager *manager, zwc_vec3 position,
                          zwc_vec3 velocity);
zwc_status zwc_position_cell(const zwc_manager *manager, zwc_vec3 position,
                             zwc_coord *out);
size_t zwc_find(const zwc_manager *manager, zwc_coord coord);
const zwc_cell *zwc_cell_at(const zwc_manager *manager, size_t index);

zwc_status zwc_prefetch_order(const zwc_manager *manager,
                              const zwc_coord *candidates, size_t count,
                              size_t *order, size_t order_capacity);
zwc_status zwc_request(zwc_manager *manager, zwc_coord coord,
                       uint64_t ram_bytes, uint64_t vram_bytes,
                       size_t *out_index);

zwc_status zwc_begin_load(zwc_manager *manager, size_t index);
zwc_status zwc_finish_load(zwc_manager *manager, size_t index);
zwc_status zwc_abort_load(zwc_manager *manager, size_t index);
zwc_status zwc_activate(zwc_manager *manager, size_t index);
zwc_status zwc_begin_deactivate(zwc_manager *manager, size_t index);
zwc_status zwc_finish_deactivate(zwc_manager *manager, size_t index);
zwc_status zwc_touch(zwc_manager *manager, size_t index);
zwc_status zwc_set_dirty(zwc_manager *manager, size_t index, bool dirty);
zwc_status zwc_set_pinned(zwc_manager *manager, size_t index, bool pinned);

zwc_status zwc_evict_cell(zwc_manager *manager, size_t index);
zwc_status zwc_make_room(zwc_manager *manager, uint64_t ram_bytes,
                         uint64_t vram_bytes);
zwc_status zwc_next_flush(const zwc_manager *manager, size_t *out_index);
zwc_status zwc_finish_flush(zwc_manager *manager, size_t index);
zwc_status zwc_abort_flush(zwc_manager *manager, size_t index);
zwc_status zwc_finish_eviction(zwc_manager *manager, size_t index);
zwc_status zwc_residency_digest(const zwc_manager *manager, uint64_t *out);

#endif
