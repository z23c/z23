/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "znav/znav.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

static int failures;

static void expect(int condition, const char *name)
{
    if (condition)
        return;
    fprintf(stderr, "fail: %s\n", name);
    failures++;
}

static void self_grid(void)
{
    struct znav_grid grid = {4, 4, NULL, 0};
    struct znav_node nodes[16];
    uint32_t open[16];
    uint32_t path[16];
    struct znav_workspace work = {nodes, 16, open, 16, 0};
    size_t count = 0;
    expect(znav_find_path_grid(&grid, 0, 15, true, &work, path, 16, &count) ==
           ZNAV_OK, "app grid search");
    expect(count == 4 && path[0] == 0 && path[3] == 15,
           "app grid diagonal");
    expect(znav_smooth_grid_path(&grid, path, count, open, 16, &count) == ZNAV_OK,
           "app grid smoothing");
    expect(count == 2 && open[0] == 0 && open[1] == 15,
           "app grid direct path");
}

static void self_mesh(void)
{
    struct znav_vec2 vertices[6] = {
        {0, 0}, {1, 0}, {2, 0}, {0, 1}, {1, 1}, {2, 1}
    };
    uint32_t indices[8] = {0, 1, 4, 3, 1, 2, 5, 4};
    struct znav_polygon polygons[2] = {{0, 4, 1.0}, {4, 4, 1.0}};
    struct znav_portal portal = {0, 1, 4, 1};
    struct znav_mesh mesh = {vertices, 6, indices, 8, polygons, 2, &portal, 1};
    struct znav_node nodes[2];
    uint32_t open[2];
    uint32_t polygon_path[2];
    uint32_t portal_path[1];
    struct znav_workspace work = {nodes, 2, open, 2, 0};
    struct znav_mesh_path path = {polygon_path, 2, 0, portal_path, 1, 0};
    struct znav_vec2 start = {0.25, 0.5};
    struct znav_vec2 goal = {1.75, 0.5};
    struct znav_vec2 output[3];
    size_t count = 0;
    expect(znav_find_path_mesh(&mesh, 0, 1, &goal, &work, &path) == ZNAV_OK,
           "app mesh search");
    expect(znav_smooth_path(&mesh, &start, &goal, path.polygons,
                            path.polygon_count, path.portals, path.portal_count,
                            output, 3, &count) == ZNAV_OK,
           "app mesh smoothing");
    expect(count == 2 && output[0].x == start.x && output[1].x == goal.x,
           "app mesh direct path");
}

static void self_crowd(void)
{
    struct znav_agent agents[2];
    struct znav_agent next[2];
    struct znav_crowd_config config = {0.05, 8.0, 5.0, 2.0, 4.0};
    int step;
    memset(agents, 0, sizeof agents);
    agents[0].position.x = -1.0;
    agents[0].preferred_velocity.x = 1.0;
    agents[0].radius = 0.25;
    agents[0].max_speed = 1.0;
    agents[1].position.x = 1.0;
    agents[1].preferred_velocity.x = -1.0;
    agents[1].radius = 0.25;
    agents[1].max_speed = 1.0;
    for (step = 0; step < 30; step++)
        expect(znav_crowd_step(agents, 2, NULL, 0, &config, next),
               "app crowd step");
    expect(hypot(agents[0].position.x - agents[1].position.x,
                 agents[0].position.y - agents[1].position.y) >= 0.5,
           "app crowd separation");
    expect(fabs(agents[0].position.y) + fabs(agents[1].position.y) > 0.1,
           "app crowd avoidance");
}

/* Two unit cells and a doorway-height step, through the navmesh API. */
static void self_navmesh(void)
{
    struct znav_vec2 vertices[6] = {
        {0, 0}, {1, 0}, {2, 0}, {0, 1}, {1, 1}, {2, 1}
    };
    uint32_t indices[8] = {0, 1, 4, 3, 1, 2, 5, 4};
    struct znav_polygon polygons[2] = {{0, 4, 1.0}, {4, 4, 1.0}};
    struct znav_portal portal = {0, 1, 4, 1};
    struct znav_mesh mesh = {vertices, 6, indices, 8, polygons, 2, &portal, 1};
    uint16_t blockers[2] = {0, 0};
    uint32_t adjacency_start[3];
    uint32_t adjacency[2];
    struct znav_navmesh nav = {
        .mesh = &mesh, .blockers = blockers,
        .area_cost = {1.0, 2.0, 8.0, 1.5},
        .adjacency_start = adjacency_start, .adjacency_start_capacity = 3,
        .adjacency = adjacency, .adjacency_capacity = 2};
    struct znav_node nodes[2];
    uint32_t open[2];
    uint32_t polygon_path[2];
    uint32_t step_path[2];
    struct znav_workspace work = {nodes, 2, open, 2, 0};
    struct znav_corridor corridor = {polygon_path, step_path, 2, 0};
    struct znav_vec3 start = {0.25, 0.5, 0.0};
    struct znav_vec3 goal = {1.75, 0.5, 0.0};
    struct znav_vec3 output[3];
    size_t count = 0;
    expect(znav_navmesh_build(&nav) == ZNAV_OK, "app navmesh build");
    expect(znav_mesh_find_corridor(&nav, &start, &goal, &work, &corridor) ==
           ZNAV_OK && corridor.count == 2, "app corridor");
    expect(znav_funnel_pull(&nav, &start, &goal, &corridor, output, 3,
                            &count) == ZNAV_OK && count == 2, "app pull");
    expect(znav_mesh_block(&nav, 1, true), "app block");
    expect(znav_mesh_find_corridor(&nav, &start, &goal, &work, &corridor) ==
           ZNAV_UNREACHABLE, "app blocked goal");
}

static void self_crowd_orca(void)
{
    struct znav_agent agents[2];
    struct znav_agent next[2];
    struct znav_crowd_config config = {0.05, 8.0, 5.0, 2.0, 0.0};
    int step;
    memset(agents, 0, sizeof agents);
    for (step = 0; step < 2; step++) {
        double side = step == 0 ? -1.0 : 1.0;
        agents[step].position.x = side;
        agents[step].preferred_velocity.x = -side;
        agents[step].radius = 0.25;
        agents[step].max_speed = 1.0;
    }
    for (step = 0; step < 60; step++)
        expect(znav_crowd_step_orca(agents, 2, NULL, 0, &config, next),
               "app orca step");
    expect(agents[0].position.x > 0.5 && agents[1].position.x < -0.5,
           "app orca agents pass");
}

static int selftest(void)
{
    self_grid();
    self_mesh();
    self_crowd();
    self_navmesh();
    self_crowd_orca();
    if (failures != 0) {
        fprintf(stderr, "znav selftest failed: %d\n", failures);
        return 1;
    }
    puts("znav selftest ok");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "selftest") == 0)
        return selftest();
    fputs("usage: znav selftest\n", stderr);
    return 2;
}
