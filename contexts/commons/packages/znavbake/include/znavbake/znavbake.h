/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZNAVBAKE_H
#define ZNAVBAKE_H

#include "zcell/zcell.h"
#include "znavgraph/znavgraph.h"
#include "znavmesh/znavmesh.h"

enum {
    ZNB_GRAPH_NODES = ZNVM_NODES,
    ZNB_GRAPH_EDGES = ZNVM_TILES * ZNVM_POLYS * (ZNVM_POLYS - 1)
        + 4 * ZNVM_GRID * (ZNVM_GRID - 1) * ZNVM_POLYS * ZNVM_POLYS,
    ZNB_WORLD_SIDE = ZNVM_GRID * ZNVM_SIDE
};

typedef enum { ZNB_OK, ZNB_INVALID, ZNB_NO_SPACE } znb_status;
typedef struct { double x, y, z; } znb_vec;
typedef struct { znb_vec min, max; } znb_box;
/* Walkable triangles have an upward normal, with a, b, c wound CCW from +Z. */
typedef struct { znb_vec a, b, c; } znb_triangle;

typedef struct {
    int tiles_x, tiles_y;
    double agent_radius_m, agent_height_m, max_slope_deg, max_climb_m;
} znb_config;

typedef struct {
    const znb_triangle *triangles;
    size_t triangle_count;
    const znb_box *boxes;
    size_t box_count;
} znb_geometry;

typedef enum { ZNB_BOX, ZNB_CYLINDER, ZNB_DOOR, ZNB_BUILDING } znb_obstacle_kind;
/* Cylinder bounds are square in XY. An open door clears its obstruction.
 * Set updated bounds for a moving leaf that still obstructs passage. */
typedef struct {
    znb_obstacle_kind kind;
    znb_box bounds;
    bool open;
} znb_obstacle;

typedef struct {
    znb_obstacle obstacle;
    bool used;
} znb_obstacle_slot;

/* Treat the fields as private. Serialize access and keep storage disjoint
 * and at stable addresses. */
typedef struct {
    znb_config config;
    znvm_mesh *mesh;
    struct znavgraph_graph *graph;
    znb_obstacle_slot *obstacles;
    size_t obstacle_capacity;
    zcell_world cells;
    zcell_record records[ZNVM_TILES];
    size_t rebuild_cursor;
    double border[ZNVM_TILES][4][ZNVM_SIDE];
    uint32_t edge_base[ZNVM_TILES][3];
} znb_cache;

typedef struct {
    znvm_tile tile;
    double heights[ZNVM_SIDE][ZNVM_SIDE];
} znb_candidate;

typedef struct {
    double field[ZNB_WORLD_SIDE][ZNB_WORLD_SIDE];
    znb_candidate staged[ZNVM_TILES];
} znb_workspace;

/* Initialization clears the mesh. Graph capacity can be sized with 8 nodes
 * and 56 directed edges per tile plus 128 directed edges per cardinal tile
 * pair. All configured tiles start dirty. */
znb_status znb_init(znb_cache *cache, const znb_config *config, znvm_mesh *mesh,
                    struct znavgraph_graph *graph, struct znavgraph_node *nodes,
                    size_t node_capacity, struct znavgraph_edge *edges,
                    size_t edge_capacity, znb_obstacle_slot *obstacles,
                    size_t obstacle_capacity);

znb_status znb_set_obstacle(znb_cache *cache, size_t slot,
                            const znb_obstacle *obstacle);
znb_status znb_set_door(znb_cache *cache, size_t slot, bool open);
znb_status znb_remove_obstacle(znb_cache *cache, size_t slot);
bool znb_tile_dirty(const znb_cache *cache, int tx, int ty);
/* Invalidate the old and new bounds of each changed triangle or box.
 * Pass a vertical sheet at a tile seam with its own zero-width bound. */
znb_status znb_mark_geometry(znb_cache *cache, const znb_box *bounds);

/* Geometry is borrowed. NULL arrays are valid at count zero. Failed tiles
 * retain their installed polygons and dirty state. */
znb_status znb_bake_tile(znb_cache *cache, const znb_geometry *geometry,
                         int tx, int ty, znb_workspace *work);
/* Budget counts attempted dirty tiles. The scan resumes after the previous
 * attempt until the queue clears. Returns the first failure, if any, and
 * reports successful rebuilds. */
znb_status znb_rebuild_dirty(znb_cache *cache, const znb_geometry *geometry,
                             size_t budget, znb_workspace *work, size_t *rebuilt);

#endif
