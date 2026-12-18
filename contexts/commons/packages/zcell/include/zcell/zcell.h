/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * zcell: open-world spatial cell residency and streaming lifecycle.
 *
 * The world is a signed 3D grid of cubic cells in double precision.
 * zcell decides which cells to load, activate and evict; the host does
 * the actual I/O and reports completion with zcell_transition().
 *
 * All state lives in caller-provided storage; nothing is allocated.
 * Serialize access to each world. Status functions return ZCELL_OK (0)
 * or a nonzero zcell_status, and mutate nothing on failure.
 */
#ifndef ZCELL_H
#define ZCELL_H

#include <stddef.h>
#include <stdint.h>

#define ZCELL_LOAD_SPAN_MAX 16  /* load_radius / cell_size bound */
#define ZCELL_LEAD_SPAN_MAX 32  /* prefetch_lead / cell_size bound */
#define ZCELL_UNLOAD_SPAN_MAX 64 /* unload_radius / cell_size bound */

typedef enum zcell_status {
    ZCELL_OK = 0,
    ZCELL_ERR_ARG,        /* null pointer, NaN/Inf or bad value */
    ZCELL_ERR_CONFIG,     /* rejected configuration */
    ZCELL_ERR_RANGE,      /* position outside the addressable grid */
    ZCELL_ERR_TRANSITION, /* illegal state change */
    ZCELL_ERR_PINNED,
    ZCELL_ERR_DIRTY,
    ZCELL_ERR_BUDGET,
    ZCELL_ERR_FULL,       /* no free record slot */
    ZCELL_ERR_NOT_FOUND,
    ZCELL_ERR_EXISTS
} zcell_status;

/* Lifecycle. Legal moves:
 *   UNLOADED -> PREFETCHING       (zcell_admit)
 *   PREFETCHING -> RESIDENT       (load finished)
 *   PREFETCHING -> EVICTING       (load cancelled)
 *   RESIDENT -> ACTIVE | EVICTING
 *   ACTIVE -> DORMANT
 *   DORMANT -> ACTIVE | EVICTING
 *   EVICTING -> UNLOADED          (host released the memory)
 * Entering EVICTING requires pin_count == 0 and a clean cell. */
typedef enum zcell_state {
    ZCELL_UNLOADED = 0,
    ZCELL_PREFETCHING,
    ZCELL_RESIDENT,
    ZCELL_ACTIVE,
    ZCELL_DORMANT,
    ZCELL_EVICTING,
    ZCELL_STATE_COUNT
} zcell_state;

/* Concentric rings around the player, by cell-center distance. */
typedef enum zcell_ring {
    ZCELL_RING_ACTIVE = 0, /* d <= active_radius */
    ZCELL_RING_LOAD,       /* d <= load_radius */
    ZCELL_RING_HOLD,       /* d <= unload_radius: keep, never newly load */
    ZCELL_RING_OUTSIDE
} zcell_ring;

typedef struct zcell_vec3 {
    double x, y, z;
} zcell_vec3;

typedef struct zcell_coord {
    int64_t x, y, z;
} zcell_coord;

/* Metres, seconds and bytes. Requires
 *   cell_size * sqrt(3)/2 <= active_radius <= load_radius < unload_radius
 * so the player's own cell is always inside the active ring. */
typedef struct zcell_config {
    double cell_size;
    double active_radius;
    double load_radius;
    double unload_radius;
    double prefetch_lead;      /* cap on look-ahead distance, >= 0 */
    double lookahead_seconds;  /* >= 0 */
    uint64_t max_budget_bytes; /* > 0 */
} zcell_config;

typedef struct zcell_record {
    zcell_coord coord;
    uint64_t bytes;
    uint32_t pin_count;
    uint8_t state; /* zcell_state; UNLOADED marks a free slot */
    uint8_t dirty; /* unsaved modification */
} zcell_record;

typedef struct zcell_world {
    zcell_config config;
    zcell_record *records;
    size_t capacity;
    uint64_t resident_bytes; /* every record that is not UNLOADED */
} zcell_world;

typedef struct zcell_candidate {
    zcell_coord coord;
    double distance; /* player to cell center */
    uint8_t tier;    /* 0 own cell, 1 ahead, 2 abeam, 3 behind */
} zcell_candidate;

typedef struct zcell_update_stats {
    size_t activated;
    size_t deactivated;
    size_t evicting;
} zcell_update_stats;

int zcell_config_check(const zcell_config *config);
int zcell_coord_of(const zcell_config *config, zcell_vec3 position,
                   zcell_coord *out);
int zcell_center_of(const zcell_config *config, zcell_coord coord,
                    zcell_vec3 *out);
int zcell_classify(const zcell_config *config, zcell_coord coord,
                   zcell_vec3 player, zcell_ring *out);

int zcell_world_init(zcell_world *world, const zcell_config *config,
                     zcell_record *records, size_t capacity);
/* NULL when the cell is not tracked. */
const zcell_record *zcell_find(const zcell_world *world, zcell_coord coord);

int zcell_transition_legal(zcell_state from, zcell_state to); /* 1 or 0 */
/* Reserve bytes and start loading: UNLOADED -> PREFETCHING. */
int zcell_admit(zcell_world *world, zcell_coord coord, uint64_t bytes);
int zcell_transition(zcell_world *world, zcell_coord coord, zcell_state to);
/* Pins hold a PREFETCHING, RESIDENT, ACTIVE or DORMANT cell. */
int zcell_pin(zcell_world *world, zcell_coord coord);
int zcell_unpin(zcell_world *world, zcell_coord coord);
/* Dirty applies to loaded cells: RESIDENT, ACTIVE or DORMANT. */
int zcell_mark_dirty(zcell_world *world, zcell_coord coord);
int zcell_flush(zcell_world *world, zcell_coord coord);

/* Move the farthest unpinned, clean, non-active cells to EVICTING until
 * incoming_bytes will fit once they unload. Only cells farther than
 * min_distance are eligible, and never the player's own cell. Pass the
 * incoming cell's distance to avoid trading a near cell for a far one,
 * or 0 for plain farthest-first. ZCELL_ERR_BUDGET changes nothing.
 * zcell_admit still refuses until the evictions reach UNLOADED. */
int zcell_make_room(zcell_world *world, zcell_vec3 player,
                    uint64_t incoming_bytes, double min_distance,
                    size_t *evicting);

/* Fill out[] with the best untracked cells to admit, most urgent first:
 * cells within load_radius of the path from player to the predicted
 * position, ordered by tier, then distance. */
int zcell_prefetch_plan(const zcell_world *world, zcell_vec3 player,
                        zcell_vec3 velocity, zcell_candidate *out,
                        size_t capacity, size_t *count);

/* One streaming tick. Activates near cells, puts departed ACTIVE cells
 * to sleep (with a band of unload_radius - load_radius), and moves cells
 * farther than unload_radius from the predicted path to EVICTING. */
int zcell_update(zcell_world *world, zcell_vec3 player, zcell_vec3 velocity,
                 zcell_update_stats *stats);

#endif
