/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scenario.h"

static bool test_triangle_clearance(void)
{
    const znb_triangle triangles[] = {
        ZNB_QUAD(0, 0, 8, 8, 0, 0),
        ZNB_QUAD(9, 0, 13, 8, 0, 4),
        {{2.1, 2.1, -0.1}, {2.4, 2.1, 0.1}, {2.4, 2.4, 0.1}},
        {{2.625, 3.125, 0.125}, {2.875, 3.125, 0.375}, {2.875, 3.5, 0.375}},
    };
    const znb_geometry geometry = {
        .triangles = triangles, .triangle_count = sizeof triangles / sizeof *triangles,
    };
    const znb_config config = {
        .tiles_x = 1, .tiles_y = 1, .agent_height_m = 1.8,
        .max_slope_deg = 45, .max_climb_m = 1,
    };
    ZNB_EXPECT(znb_init(&scenario.cache, &config, &scenario.mesh, &scenario.graph,
                        scenario.nodes, ZNB_GRAPH_NODES, scenario.edges, ZNB_GRAPH_EDGES,
                        scenario.obstacles, 4) == ZNB_OK);
    ZNB_EXPECT(znb_bake_tile(&scenario.cache, &geometry, 0, 0, &scenario.workspace) == ZNB_OK);
    ZNB_EXPECT(scenario_path(9.5, 1.5, 12.5, 1.5) == ZNVM_OK);
    ZNB_EXPECT(scenario_path(3.5, 2.5, 4.5, 2.5) == ZNVM_OK);
    ZNB_EXPECT(scenario_path(2.5, 2.5, 3.5, 2.5) == ZNVM_ERR_NO_PATH);
    ZNB_EXPECT(scenario_path(2.5, 3.5, 3.5, 3.5) == ZNVM_ERR_NO_PATH);

    const znb_triangle ceiling = {{1, 1, 3}, {1, 8, 3}, {8, 1, 3}};
    const znb_geometry ceiling_only = {.triangles = &ceiling, .triangle_count = 1};
    ZNB_EXPECT(znb_bake_tile(&scenario.cache, &ceiling_only, 0, 0,
                             &scenario.workspace) == ZNB_OK);
    ZNB_EXPECT(scenario.mesh.tiles[0].count == 0);
    return true;
}

static bool test_seam_wall(const znb_geometry *floor, const znb_geometry *with_wall)
{
    const znb_box wall = {{16, 0, 0}, {16, 16, 3}};
    size_t rebuilt;
    ZNB_EXPECT(znb_mark_geometry(&scenario.cache, &wall) == ZNB_OK);
    ZNB_EXPECT(scenario_dirty_mask() == 2);
    ZNB_EXPECT(znb_rebuild_dirty(&scenario.cache, with_wall, 1, &scenario.workspace,
                                 &rebuilt) == ZNB_OK);
    ZNB_EXPECT(rebuilt == 1);
    ZNB_EXPECT(scenario_path(5.5, 8.5, 20.5, 8.5) == ZNVM_ERR_NO_PATH);
    ZNB_EXPECT(scenario_graph_route(ZNAVGRAPH_UNREACHABLE));
    ZNB_EXPECT(znb_mark_geometry(&scenario.cache, &wall) == ZNB_OK);
    ZNB_EXPECT(znb_rebuild_dirty(&scenario.cache, floor, 1, &scenario.workspace,
                                 &rebuilt) == ZNB_OK);
    ZNB_EXPECT(rebuilt == 1);
    ZNB_EXPECT(scenario_graph_route(ZNAVGRAPH_OK));
    return true;
}

static bool test_seam(void)
{
    znb_triangle slabs[] = {
        ZNB_QUAD(0, 0, 16, 16, 0, 0),
        ZNB_QUAD(16, 0, 32, 16, 0.75, 0.75),
        {{16, 0, 0}, {16, 16, 0}, {16, 16, 3}},
        {{16, 0, 0}, {16, 16, 3}, {16, 0, 3}},
    };
    const znb_geometry geometry = {.triangles = slabs, .triangle_count = 4};
    znb_config config = scenario_config;
    config.agent_radius_m = 0;
    config.tiles_y = 1;
    ZNB_EXPECT(znb_init(&scenario.cache, &config, &scenario.mesh, &scenario.graph,
                        scenario.nodes, ZNB_GRAPH_NODES, scenario.edges, ZNB_GRAPH_EDGES,
                        scenario.obstacles, 4) == ZNB_OK);
    size_t rebuilt;
    ZNB_EXPECT(znb_rebuild_dirty(&scenario.cache, &geometry, 2, &scenario.workspace,
                                 &rebuilt) == ZNB_OK);
    ZNB_EXPECT(rebuilt == 2);
    ZNB_EXPECT(scenario_path(5.5, 8.5, 10.5, 8.5) == ZNVM_OK);
    ZNB_EXPECT(scenario_path(20.5, 8.5, 25.5, 8.5) == ZNVM_OK);
    ZNB_EXPECT(scenario_path(5.5, 8.5, 20.5, 8.5) == ZNVM_ERR_NO_PATH);
    ZNB_EXPECT(scenario_graph_route(ZNAVGRAPH_UNREACHABLE));

    for (size_t i = 2; i < 4; ++i) {
        slabs[i].a.z = 0.25;
        slabs[i].b.z = 0.25;
        slabs[i].c.z = 0.25;
    }
    const znb_box edit = {{16, 0, 0.25}, {32, 16, 0.75}};
    ZNB_EXPECT(znb_mark_geometry(&scenario.cache, &edit) == ZNB_OK);
    ZNB_EXPECT(scenario_dirty_mask() == 2);
    ZNB_EXPECT(znb_rebuild_dirty(&scenario.cache, &geometry, 1, &scenario.workspace,
                                 &rebuilt) == ZNB_OK);
    ZNB_EXPECT(rebuilt == 1);
    ZNB_EXPECT(scenario_path(5.5, 8.5, 20.5, 8.5) == ZNVM_OK);
    ZNB_EXPECT(scenario_graph_route(ZNAVGRAPH_OK));
    const znb_geometry with_wall = {.triangles = slabs, .triangle_count = 6};
    return test_seam_wall(&geometry, &with_wall);
}

/* Run after the seam test so both tiles have walkable polygons to preserve. */
static bool test_overflow_progress(void)
{
    znb_triangle triangles[2 + 2 * (ZNVM_POLYS + 1)] = {
        ZNB_QUAD(18, 0, 32, 16, 0, 0),
    };
    for (size_t i = 0; i < ZNVM_POLYS + 1; ++i) {
        double x = 1.0 + 3 * (i % 3);
        double y = 1.0 + 3 * (i / 3);
        triangles[2 + 2 * i] = (znb_triangle){{x, y, 0}, {x + 1, y, 0}, {x + 1, y + 1, 0}};
        triangles[3 + 2 * i] = (znb_triangle){{x, y, 0}, {x + 1, y + 1, 0}, {x, y + 1, 0}};
    }
    const znb_geometry geometry = {
        .triangles = triangles, .triangle_count = sizeof triangles / sizeof *triangles,
    };
    const znvm_tile old_left = scenario.mesh.tiles[0];
    const znvm_tile old_right = scenario.mesh.tiles[1];
    const uint64_t generation = znavgraph_generation(&scenario.graph);
    const znb_box edit = {{0, 0, 0}, {32, 16, 1}};
    ZNB_EXPECT(znb_mark_geometry(&scenario.cache, &edit) == ZNB_OK);
    size_t rebuilt = 2;
    ZNB_EXPECT(znb_rebuild_dirty(&scenario.cache, &geometry, 1, &scenario.workspace,
                                 &rebuilt) == ZNB_NO_SPACE);
    ZNB_EXPECT(rebuilt == 0);
    ZNB_EXPECT(scenario_dirty_mask() == 3);
    ZNB_EXPECT(scenario_same_tile(&old_left, &scenario.mesh.tiles[0]));
    ZNB_EXPECT(scenario_same_tile(&old_right, &scenario.mesh.tiles[1]));
    ZNB_EXPECT(znavgraph_generation(&scenario.graph) == generation);
    ZNB_EXPECT(scenario_graph_route(ZNAVGRAPH_OK));

    ZNB_EXPECT(znb_rebuild_dirty(&scenario.cache, &geometry, 1, &scenario.workspace,
                                 &rebuilt) == ZNB_OK);
    ZNB_EXPECT(rebuilt == 1);
    ZNB_EXPECT(scenario_dirty_mask() == 1);
    ZNB_EXPECT(scenario_same_tile(&old_left, &scenario.mesh.tiles[0]));
    ZNB_EXPECT(!scenario_same_tile(&old_right, &scenario.mesh.tiles[1]));
    ZNB_EXPECT(scenario_path(20.5, 8.5, 25.5, 8.5) == ZNVM_OK);
    ZNB_EXPECT(scenario_graph_route(ZNAVGRAPH_UNREACHABLE));

    ZNB_EXPECT(znb_mark_geometry(&scenario.cache, &edit) == ZNB_OK);
    ZNB_EXPECT(znb_rebuild_dirty(&scenario.cache, &geometry, 2, &scenario.workspace,
                                 &rebuilt) == ZNB_NO_SPACE);
    ZNB_EXPECT(rebuilt == 1);
    ZNB_EXPECT(scenario_dirty_mask() == 1);
    return true;
}

int main(void)
{
    uint64_t digest;
    if (!scenario_run(&digest))
        return 1;
    if (digest != UINT64_C(0x1dc378f77cc605c6)) {
        fprintf(stderr, "Unexpected scenario digest %016" PRIx64 "\n", digest);
        return 1;
    }
    if (!test_triangle_clearance() || !test_seam() || !test_overflow_progress())
        return 1;
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
