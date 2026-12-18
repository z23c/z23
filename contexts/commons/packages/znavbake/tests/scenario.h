/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZNB_SCENARIO_H
#define ZNB_SCENARIO_H

#include "znavbake/znavbake.h"
#include "zpathfind/zpathfind.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define ZNB_QUAD(x0, y0, x1, y1, z0, z1) \
    {{x0, y0, z0}, {x1, y0, z1}, {x1, y1, z1}}, \
    {{x0, y0, z0}, {x1, y1, z1}, {x0, y1, z0}}

static const znb_triangle scenario_triangles[] = {
    ZNB_QUAD(0, 0, 32, 16, 0, 0),
    ZNB_QUAD(2, 19, 8, 23, 0, 2.25),
    ZNB_QUAD(10, 19, 13, 23, 0, 6.5),
    ZNB_QUAD(2, 25, 8, 32, 0, 0),
    ZNB_QUAD(17, 18, 30, 26, 0, 0),
};

static const znb_box scenario_boxes[] = {
    {{12, 0, 0}, {13, 5, 3}},
    {{12, 11, 0}, {13, 16, 3}},
    {{2, 28.25, 0}, {4.35, 28.75, 3}},
    {{4.65, 28.25, 0}, {8, 28.75, 3}},
    {{21, 20, 1}, {25, 24, 1.5}},
};

static const znb_geometry scenario_geometry = {
    .triangles = scenario_triangles,
    .triangle_count = sizeof scenario_triangles / sizeof *scenario_triangles,
    .boxes = scenario_boxes,
    .box_count = sizeof scenario_boxes / sizeof *scenario_boxes,
};

static const znb_config scenario_config = {
    .tiles_x = 2,
    .tiles_y = 2,
    .agent_radius_m = 0.25,
    .agent_height_m = 1.8,
    .max_slope_deg = 40,
    .max_climb_m = 0.5,
};

static const znb_obstacle scenario_door = {
    .kind = ZNB_DOOR,
    .bounds = {{12, 5, 0}, {13, 11, 3}},
    .open = true,
};

static const znb_obstacle scenario_crate = {
    .kind = ZNB_BOX,
    .bounds = {{7, 6, 0}, {8, 9, 2}},
};

static const znb_obstacle scenario_cylinder = {
    .kind = ZNB_CYLINDER,
    .bounds = {{23, 7, 0}, {24, 8, 2}},
};

enum { SCENARIO_WIDTH = 2 * ZNVM_SIDE, SCENARIO_CELLS = SCENARIO_WIDTH * ZNVM_SIDE };

static struct {
    znvm_mesh mesh;
    struct znavgraph_graph graph;
    struct znavgraph_node nodes[ZNB_GRAPH_NODES];
    struct znavgraph_edge edges[ZNB_GRAPH_EDGES];
    znb_obstacle_slot obstacles[4];
    znb_cache cache;
    znb_workspace workspace;
    znvm_search search;
    znvm_route route;
    struct znavgraph_search_node search_nodes[ZNB_GRAPH_NODES];
    uint32_t heap[ZNB_GRAPH_NODES];
    uint32_t adjacency[ZNB_GRAPH_EDGES];
    uint32_t path_nodes[ZNB_GRAPH_NODES];
    unsigned char walls[SCENARIO_CELLS];
    zp_node grid_nodes[SCENARIO_CELLS];
    size_t grid_path[SCENARIO_CELLS];
} scenario;

#define ZNB_EXPECT(check) do { \
    if (!(check)) { \
        fprintf(stderr, "Scenario check failed on line %d: %s\n", __LINE__, #check); \
        return false; \
    } \
} while (0)

static znvm_status scenario_path(double x0, double y0, double x1, double y1)
{
    return znvm_path(&scenario.mesh, (znvm_vec){x0, y0}, (znvm_vec){x1, y1},
                     &scenario.search, &scenario.route);
}

static unsigned scenario_dirty_mask(void)
{
    unsigned mask = 0;
    for (int y = 0; y < 2; ++y) {
        for (int x = 0; x < 2; ++x) {
            if (znb_tile_dirty(&scenario.cache, x, y))
                mask |= 1u << (2 * y + x);
        }
    }
    return mask;
}

static bool scenario_rebuild(size_t budget, size_t expected)
{
    size_t rebuilt = 0;
    ZNB_EXPECT(znb_rebuild_dirty(&scenario.cache, &scenario_geometry, budget,
                                 &scenario.workspace, &rebuilt) == ZNB_OK);
    ZNB_EXPECT(rebuilt == expected);
    return true;
}

static bool scenario_polygon_contains(const znvm_polygon *poly, znvm_vec point)
{
    for (size_t i = 0; i < poly->count; ++i) {
        const znvm_vec a = poly->v[i];
        const znvm_vec b = poly->v[(i + 1) % poly->count];
        if ((b.x - a.x) * (point.y - a.y) < (b.y - a.y) * (point.x - a.x))
            return false;
    }
    return true;
}

static uint32_t scenario_room_node(int tile_x, znvm_vec point)
{
    const znvm_tile *tile = &scenario.mesh.tiles[tile_x];
    for (size_t i = 0; i < tile->count; ++i) {
        if (scenario_polygon_contains(&tile->poly[i], point))
            return (uint32_t)(tile_x * ZNVM_POLYS + i);
    }
    return ZNAVGRAPH_NONE;
}

static bool scenario_grid_route(bool reachable)
{
    for (int y = 0; y < ZNVM_SIDE; ++y) {
        for (int x = 0; x < SCENARIO_WIDTH; ++x) {
            const znvm_vec center = {x + 0.5, y + 0.5};
            scenario.walls[y * SCENARIO_WIDTH + x] =
                scenario_room_node(x / ZNVM_SIDE, center) == ZNAVGRAPH_NONE;
        }
    }
    const zp_grid grid = {SCENARIO_WIDTH, ZNVM_SIDE, scenario.walls};
    size_t count = zp_search(grid, 8 * SCENARIO_WIDTH + 5, 8 * SCENARIO_WIDTH + 20,
                             ZP_ASTAR, scenario.grid_nodes, SCENARIO_CELLS,
                             scenario.grid_path, SCENARIO_CELLS);
    return (count > 0) == reachable && (!reachable || zp_clear(grid, scenario.grid_path, count));
}

static bool scenario_graph_route(enum znavgraph_status expected)
{
    uint32_t start = scenario_room_node(0, (znvm_vec){5.5, 8.5});
    uint32_t goal = scenario_room_node(1, (znvm_vec){20.5, 8.5});
    struct znavgraph_workspace workspace = {
        .nodes = scenario.search_nodes,
        .node_capacity = ZNB_GRAPH_NODES,
        .heap = scenario.heap,
        .adjacency = scenario.adjacency,
        .edge_capacity = ZNB_GRAPH_EDGES,
    };
    struct znavgraph_path path = {
        .nodes = scenario.path_nodes,
        .node_capacity = ZNB_GRAPH_NODES,
    };
    ZNB_EXPECT(start != ZNAVGRAPH_NONE && goal != ZNAVGRAPH_NONE);
    ZNB_EXPECT(znavgraph_find_path(&scenario.graph, start, goal, &workspace, &path)
               == expected);
    return true;
}

static bool scenario_check_terrain(void)
{
    ZNB_EXPECT(scenario_path(3.5, 21.5, 6.5, 21.5) == ZNVM_OK);
    ZNB_EXPECT(scenario_path(11.5, 21.5, 12.5, 21.5) == ZNVM_ERR_NO_PATH);
    ZNB_EXPECT(scenario_path(18.5, 21.5, 18.5, 23.5) == ZNVM_OK);
    ZNB_EXPECT(scenario_path(18.5, 22.5, 22.5, 22.5) == ZNVM_ERR_NO_PATH);
    ZNB_EXPECT(scenario_path(3.5, 26.5, 6.5, 26.5) == ZNVM_OK);
    ZNB_EXPECT(scenario_path(3.5, 30.5, 6.5, 30.5) == ZNVM_OK);
    ZNB_EXPECT(scenario_path(4.5, 26.5, 4.5, 30.5) == ZNVM_ERR_NO_PATH);
    return true;
}

static bool scenario_begin(void)
{
    ZNB_EXPECT(znb_init(&scenario.cache, &scenario_config, &scenario.mesh,
                       &scenario.graph, scenario.nodes, ZNB_GRAPH_NODES,
                       scenario.edges, ZNB_GRAPH_EDGES, scenario.obstacles,
                       sizeof scenario.obstacles / sizeof *scenario.obstacles) == ZNB_OK);
    ZNB_EXPECT(znb_set_obstacle(&scenario.cache, 0, &scenario_door) == ZNB_OK);
    ZNB_EXPECT(scenario_dirty_mask() == 15);
    ZNB_EXPECT(scenario_rebuild(4, 4));
    ZNB_EXPECT(scenario_dirty_mask() == 0);
    ZNB_EXPECT(scenario_path(5.5, 8.5, 20.5, 8.5) == ZNVM_OK);
    ZNB_EXPECT(scenario_graph_route(ZNAVGRAPH_OK));
    ZNB_EXPECT(scenario_grid_route(true));
    ZNB_EXPECT(scenario_check_terrain());
    ZNB_EXPECT(scenario_path(20.5, 7.5, 23.5, 7.5) == ZNVM_OK);
    return true;
}

static bool scenario_same_tile(const znvm_tile *a, const znvm_tile *b)
{
    return a->tx == b->tx && a->ty == b->ty && a->count == b->count
        && memcmp(a->poly, b->poly, a->count * sizeof a->poly[0]) == 0;
}

static bool scenario_check_crate(const znvm_tile *open_tile)
{
    ZNB_EXPECT(scenario_path(5.5, 7.5, 7.5, 7.5) == ZNVM_OK);
    ZNB_EXPECT(znb_set_obstacle(&scenario.cache, 1, &scenario_crate) == ZNB_OK);
    ZNB_EXPECT(scenario_dirty_mask() == 1);
    ZNB_EXPECT(scenario_rebuild(1, 1));
    ZNB_EXPECT(scenario_path(5.5, 7.5, 7.5, 7.5) == ZNVM_ERR_NO_PATH);
    ZNB_EXPECT(znb_remove_obstacle(&scenario.cache, 1) == ZNB_OK);
    ZNB_EXPECT(scenario_dirty_mask() == 1);
    ZNB_EXPECT(scenario_rebuild(1, 1));
    ZNB_EXPECT(scenario_same_tile(open_tile, &scenario.mesh.tiles[0]));
    ZNB_EXPECT(scenario_path(5.5, 7.5, 7.5, 7.5) == ZNVM_OK);
    return true;
}

static bool scenario_close(void)
{
    ZNB_EXPECT(znb_set_door(&scenario.cache, 0, false) == ZNB_OK);
    ZNB_EXPECT(scenario_dirty_mask() == 1);
    ZNB_EXPECT(znb_set_obstacle(&scenario.cache, 1, &scenario_cylinder) == ZNB_OK);
    ZNB_EXPECT(scenario_dirty_mask() == 3);
    ZNB_EXPECT(scenario_rebuild(1, 1));
    ZNB_EXPECT(scenario_dirty_mask() == 2);
    ZNB_EXPECT(scenario_path(5.5, 8.5, 20.5, 8.5) == ZNVM_ERR_NO_PATH);
    ZNB_EXPECT(scenario_graph_route(ZNAVGRAPH_UNREACHABLE));
    ZNB_EXPECT(scenario_grid_route(false));
    ZNB_EXPECT(scenario_path(20.5, 7.5, 23.5, 7.5) == ZNVM_OK);
    ZNB_EXPECT(scenario_rebuild(1, 1));
    ZNB_EXPECT(scenario_dirty_mask() == 0);
    ZNB_EXPECT(scenario_path(20.5, 7.5, 23.5, 7.5) == ZNVM_ERR_NO_PATH);
    ZNB_EXPECT(scenario_grid_route(false));
    return true;
}

static bool scenario_restore(void)
{
    ZNB_EXPECT(znb_set_door(&scenario.cache, 0, true) == ZNB_OK);
    ZNB_EXPECT(znb_remove_obstacle(&scenario.cache, 1) == ZNB_OK);
    ZNB_EXPECT(scenario_dirty_mask() == 3);
    ZNB_EXPECT(scenario_rebuild(2, 2));
    ZNB_EXPECT(scenario_dirty_mask() == 0);
    ZNB_EXPECT(scenario_path(5.5, 8.5, 20.5, 8.5) == ZNVM_OK);
    ZNB_EXPECT(scenario_graph_route(ZNAVGRAPH_OK));
    ZNB_EXPECT(scenario_grid_route(true));
    return true;
}

static bool scenario_reject_invalid(void)
{
    znb_obstacle inverted = scenario_crate;
    znb_config invalid_config = scenario_config;
    znb_triangle invalid_triangle = scenario_triangles[0];
    const znb_geometry invalid_geometry = {&invalid_triangle, 1, NULL, 0};
    inverted.bounds.min.x = inverted.bounds.max.x + 1;
    invalid_config.agent_radius_m = NAN;
    ZNB_EXPECT(znb_init(&scenario.cache, &scenario_config, &scenario.mesh,
                       &scenario.graph, scenario.nodes, 0, scenario.edges,
                       ZNB_GRAPH_EDGES, scenario.obstacles, 4) == ZNB_INVALID);
    ZNB_EXPECT(znb_init(&scenario.cache, &invalid_config, &scenario.mesh,
                       &scenario.graph, scenario.nodes, ZNB_GRAPH_NODES, scenario.edges,
                       ZNB_GRAPH_EDGES, scenario.obstacles, 4) == ZNB_INVALID);
    invalid_config.agent_radius_m = INFINITY;
    ZNB_EXPECT(znb_init(&scenario.cache, &invalid_config, &scenario.mesh,
                       &scenario.graph, scenario.nodes, ZNB_GRAPH_NODES, scenario.edges,
                       ZNB_GRAPH_EDGES, scenario.obstacles, 4) == ZNB_INVALID);
    ZNB_EXPECT(znb_set_obstacle(&scenario.cache, 1, &inverted) == ZNB_INVALID);
    ZNB_EXPECT(znb_set_obstacle(&scenario.cache, 1, NULL) == ZNB_INVALID);
    ZNB_EXPECT(znb_bake_tile(&scenario.cache, &scenario_geometry, 2, 0,
                            &scenario.workspace) == ZNB_INVALID);
    ZNB_EXPECT(znb_bake_tile(&scenario.cache, NULL, 0, 0,
                            &scenario.workspace) == ZNB_INVALID);
    invalid_triangle.a.x = NAN;
    ZNB_EXPECT(znb_bake_tile(&scenario.cache, &invalid_geometry, 0, 0,
                            &scenario.workspace) == ZNB_INVALID);
    invalid_triangle.a.x = INFINITY;
    ZNB_EXPECT(znb_bake_tile(&scenario.cache, &invalid_geometry, 0, 0,
                            &scenario.workspace) == ZNB_INVALID);
    ZNB_EXPECT(scenario_dirty_mask() == 0);
    return true;
}

static uint64_t scenario_hash(uint64_t digest, uint64_t value)
{
    for (unsigned byte = 0; byte < 8; ++byte) {
        digest = (digest ^ (uint8_t)value) * UINT64_C(1099511628211);
        value >>= 8;
    }
    return digest;
}

static uint64_t scenario_hash_tile(uint64_t digest, const znvm_tile *tile)
{
    digest = scenario_hash(digest, tile->count);
    for (size_t i = 0; i < tile->count; ++i) {
        const znvm_polygon *poly = &tile->poly[i];
        digest = scenario_hash(digest, poly->count);
        for (size_t j = 0; j < poly->count; ++j) {
            digest = scenario_hash(digest, (uint64_t)poly->v[j].x);
            digest = scenario_hash(digest, (uint64_t)poly->v[j].y);
        }
    }
    return digest;
}

static uint64_t scenario_hash_mesh(uint64_t digest)
{
    for (int y = 0; y < 2; ++y) {
        for (int x = 0; x < 2; ++x)
            digest = scenario_hash_tile(digest, &scenario.mesh.tiles[y * ZNVM_GRID + x]);
    }
    return digest;
}

static bool scenario_run(uint64_t *digest)
{
    ZNB_EXPECT(scenario_begin());
    const znvm_tile door_tile = scenario.mesh.tiles[0];
    const znvm_tile crate_tile = scenario.mesh.tiles[1];
    uint64_t open_digest = scenario_hash_mesh(UINT64_C(14695981039346656037));
    ZNB_EXPECT(scenario_check_crate(&door_tile));
    ZNB_EXPECT(scenario_close());
    uint64_t closed_digest = scenario_hash_mesh(open_digest);
    ZNB_EXPECT(scenario_restore());
    ZNB_EXPECT(scenario_same_tile(&door_tile, &scenario.mesh.tiles[0]));
    ZNB_EXPECT(scenario_same_tile(&crate_tile, &scenario.mesh.tiles[1]));
    ZNB_EXPECT(scenario_reject_invalid());
    *digest = scenario_hash_mesh(closed_digest);
    return true;
}

#endif
