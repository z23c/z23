/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCITY_H
#define ZCITY_H

#include <stddef.h>
#include <stdint.h>

enum zcity_zone {
    ZCITY_ZONE_PARK = 0, ZCITY_ZONE_RESIDENTIAL = 1, ZCITY_ZONE_COMMERCIAL = 2,
    ZCITY_ZONE_INDUSTRIAL = 3, ZCITY_ZONE_CIVIC = 4
};

enum zcity_room_kind {
    ZCITY_ROOM_LOBBY, ZCITY_ROOM_OFFICE, ZCITY_ROOM_HALL, ZCITY_ROOM_UNIT, ZCITY_ROOM_STAIR
};

enum {
    ZCITY_MAX_NODES = 289, ZCITY_MAX_EDGES = 544, ZCITY_MAX_BLOCKS = 256,
    ZCITY_MAX_BUILDINGS = 1024, ZCITY_MAX_ROOMS = 32768
};

/* Block counts and zero-based downtown block coordinates. */
struct zcity_cfg {
    uint64_t seed;
    uint32_t grid_x, grid_z;
    float block_size_m, road_width_m;
    uint32_t downtown_x, downtown_z;
};

/* All horizontal coordinates and road lengths are in millimeters. */
struct zcity_road_node { uint32_t x, z; };
struct zcity_road_edge {
    uint32_t from, to, length_mm, speed_m_s, lanes, bidirectional;
};

struct zcity_block {
    uint32_t min_x, max_x, min_z, max_z;
    enum zcity_zone zone;
    uint32_t parcel_count;
};

struct zcity_building {
    uint32_t block_id, min_x, max_x, min_z, max_z, floors, height_m;
    enum zcity_zone zone;
    uint32_t entrance_node;
};

/* Bits 0..3 index rooms on this floor. Stairs also join consecutive floors. */
struct zcity_room {
    uint32_t building_id, floor_index, min_x, max_x, min_z, max_z;
    enum zcity_room_kind room_kind;
    uint32_t neighbor_mask;
};

struct zcity_plan {
    struct zcity_road_node *nodes;
    uint32_t node_cap, node_count;
    struct zcity_road_edge *edges;
    uint32_t edge_cap, edge_count;
    struct zcity_block *blocks;
    uint32_t block_cap, block_count;
    struct zcity_building *buildings;
    uint32_t building_cap, building_count;
    struct zcity_room *rooms;
    uint32_t room_cap, room_count;
};

/* Use distinct typed arrays. Only counted records are valid after a call. */
bool zcity_generate(const struct zcity_cfg *cfg, struct zcity_plan *plan);
bool zcity_validate_connectivity(const struct zcity_plan *plan);
bool zcity_shortest_route(const struct zcity_plan *plan, uint32_t start_node,
                          uint32_t goal_node, uint32_t *out_nodes, uint32_t out_cap,
                          uint32_t *out_len, float *out_travel_s);
uint64_t zcity_digest(const struct zcity_plan *plan);
bool zcity_summary_json(const struct zcity_plan *plan, char *out, size_t cap);

/* Detailed layout. grid.road_width_m is the local street width.
 * Additional dimensions are whole millimeters. X east, Z south. */
struct zcity_layout_cfg {
    struct zcity_cfg grid;
    double arterial_width_mm, sidewalk_mm, min_lot_w, max_lot_w, setback_mm;
};

enum zcity_use {
    ZCITY_DOWNTOWN_TOWER, ZCITY_MIDRISE_MIXED, ZCITY_RESIDENTIAL_HOUSE,
    ZCITY_PARK_PLAZA, ZCITY_INDUSTRIAL_HANGAR
};
enum zcity_roof { ZCITY_FLAT, ZCITY_GABLE, ZCITY_HIP, ZCITY_STEPPED_TOWER };
enum zcity_front { ZCITY_NORTH, ZCITY_SOUTH };

/* Directed lane between intersections. Coordinates can extend west or
 * north of the origin. Each street edge owns two consecutive lanes. */
struct zcity_lane {
    uint32_t from, to, width_mm;
    int32_t x0, z0, x1, z1;
    bool arterial;
};

/* A park has building_id UINT32_MAX and no door or roof. */
struct zcity_lot {
    uint32_t block_id, min_x, max_x, min_z, max_z;
    enum zcity_front front;
    enum zcity_use use;
    uint32_t building_id, door_x, door_z;
    enum zcity_roof roof;
};

struct zcity_layout {
    struct zcity_plan plan;
    struct zcity_lane *lanes;
    uint32_t lane_cap, lane_count;
    struct zcity_lot *lots;
    uint32_t lot_cap, lot_count;
};

bool zcity_layout_generate(const struct zcity_layout_cfg *cfg, struct zcity_layout *layout);
uint64_t zcity_layout_digest(const struct zcity_layout *layout);

#endif
