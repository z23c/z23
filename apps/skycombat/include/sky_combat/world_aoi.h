/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#ifndef SKY_COMBAT_WORLD_AOI_H
#define SKY_COMBAT_WORLD_AOI_H

#include "znetplay/znetplay.h"

#define WORLD_AOI_MAX_PLAYERS 256u
#define WORLD_AOI_CELL_MM 2048000
#define WORLD_AOI_GRID_BUCKETS 1024u
#define WORLD_AOI_MAX_ROWS 22u
#define WORLD_AOI_HISTORY_SIZE 64u
#define WORLD_AOI_PACKET_BYTES 1140u

struct world_aoi_bucket {
    int32_t cell[3];
    uint16_t head;
};

struct world_aoi_node {
    uint16_t source_index, next;
};

struct world_aoi_grid {
    const struct znetplay_entity_state *entities;
    size_t count;
    uint32_t ids[WORLD_AOI_MAX_PLAYERS];
    struct world_aoi_node nodes[WORLD_AOI_MAX_PLAYERS];
    struct world_aoi_bucket buckets[WORLD_AOI_GRID_BUCKETS];
};

/* Zero-initialize per viewer and keep between calls. Membership follows
 * entity IDs across rebuilds, including when input rows change order. */
struct world_aoi_viewer {
    size_t count;
    uint64_t selection_tick;
    uint32_t ids[WORLD_AOI_MAX_PLAYERS];
    uint64_t last_included[WORLD_AOI_MAX_PLAYERS];
};

/* Borrow the first 256 input entities until the next rebuild. IDs should be
 * unique for the lifetime of an entity. If duplicated, the first row wins. */
void world_aoi_grid_rebuild(struct world_aoi_grid *g,
                            const struct znetplay_entity_state *entities, size_t count);

/* Call once per simulation tick per viewer. Optional priorities match the
 * rebuild input indices, with larger values ranking first. A present self ID
 * has a guaranteed slot and its position anchors the query. If absent, pass
 * an observer position. The result is sorted by entity ID for delta encoding. */
size_t world_aoi_select(const struct world_aoi_grid *g, struct world_aoi_viewer *viewer,
                        uint32_t self_entity_id, const int32_t observer_pos_mm[3],
                        const uint16_t *priorities,
                        struct znetplay_entity_state out[WORLD_AOI_MAX_ROWS]);

struct world_view_snapshot {
    uint32_t snapshot_id, tick;
    size_t count;
    struct znetplay_entity_state entities[WORLD_AOI_MAX_ROWS];
};

/* Zero-initialize. Keep one history per viewer. Snapshot IDs advance in
 * uint32 serial order (including wrap) with no reuse inside the sent window. */
struct world_viewer_history {
    uint32_t ack_snapshot_id;
    bool has_ack;
    size_t count, next, ack_slot;
    struct world_view_snapshot snapshots[WORLD_AOI_HISTORY_SIZE];
};

/* Record only sent snapshots. Rows must already be strictly sorted by ID. */
bool world_viewer_history_record(struct world_viewer_history *history,
                                 uint32_t snapshot_id, uint32_t tick,
                                 const struct znetplay_entity_state *entities, size_t count);

/* Accept only an ACK for a retained, sent snapshot newer than the last ACK. */
bool world_viewer_history_ack(struct world_viewer_history *history, uint32_t snapshot_id);

/* Pointer remains valid until the slot is overwritten. NULL means send full. */
const struct world_view_snapshot *
world_viewer_history_baseline(const struct world_viewer_history *history);

/* Encode one complete view. An undersized buffer returns ZNETPLAY_ERR_MTU. */
enum znetplay_status world_viewer_history_encode(
    const struct world_viewer_history *history, const struct znetplay_entity_state *entities,
    size_t count, uint32_t tick, uint8_t *out, size_t out_cap,
    struct znetplay_delta_encode_result *result);

#endif
