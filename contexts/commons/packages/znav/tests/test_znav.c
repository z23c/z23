/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "znav/znav.h"

#include <float.h>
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

static int path_equals(const uint32_t *path, size_t count,
                       const uint32_t *expected, size_t expected_count)
{
    return count == expected_count && memcmp(path, expected,
                                             count * sizeof *path) == 0;
}

static double point_distance(struct znav_vec2 a, struct znav_vec2 b)
{
    return hypot(a.x - b.x, a.y - b.y);
}

static struct znav_workspace make_work(struct znav_node *nodes,
                                       uint32_t *open, size_t count)
{
    struct znav_workspace work;
    work.nodes = nodes;
    work.node_count = count;
    work.open = open;
    work.open_capacity = count;
    work.open_size = 0;
    return work;
}

#include "test_grid.h"
#include "test_mesh.h"
#include "test_crowd.h"
#include "test_navmesh.h"
#include "test_orca.h"

int main(void)
{
    test_grid_diagonal();
    test_grid_weighted();
    test_grid_blocked();
    test_grid_supercover_corner();
    test_grid_cost_overflow();
    test_grid_invalid();
    test_grid_smoothing();
    test_mesh_line();
    test_mesh_corner();
    test_mesh_single();
    test_crowd_head_on();
    test_crowd_obstacle();
    test_crowd_obstacle_pinch();
    test_crowd_coincident();
    test_crowd_invalid();
    test_navmesh_suite();
    test_orca_suite();
    if (failures != 0) {
        fprintf(stderr, "znav tests failed: %d\n", failures);
        return 1;
    }
    puts("znav tests ok");
    return 0;
}
