/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Grid suite; included by test_znav.c. */
static void test_grid_diagonal(void)
{
    double weights[25];
    struct znav_node nodes[25];
    uint32_t open[25];
    uint32_t path[25];
    uint32_t expected[5] = {0, 6, 12, 18, 24};
    struct znav_grid grid = {5, 5, weights, 25};
    struct znav_workspace work = make_work(nodes, open, 25);
    size_t count = 0;
    size_t i;
    for (i = 0; i < 25; i++)
        weights[i] = 1.0;
    expect(znav_find_path_grid(&grid, 0, 24, true, &work, path, 25, &count) ==
           ZNAV_OK, "grid diagonal status");
    expect(path_equals(path, count, expected, 5), "grid deterministic diagonal");
    expect(znav_find_path_grid(&grid, 0, 24, true, &work, path, 4, &count) ==
           ZNAV_NO_SPACE, "grid short output");
    expect(count == 5, "grid required output count");
}

static void test_grid_weighted(void)
{
    double weights[9] = {1, 10, 1, 1, 1, 1, 1, 1, 1};
    struct znav_node nodes[9];
    uint32_t open[9];
    uint32_t path[9];
    uint32_t expected[5] = {0, 3, 4, 5, 2};
    struct znav_grid grid = {3, 3, weights, 9};
    struct znav_workspace work = make_work(nodes, open, 9);
    size_t count = 0;
    expect(znav_find_path_grid(&grid, 0, 2, false, &work, path, 9, &count) ==
           ZNAV_OK, "weighted status");
    expect(path_equals(path, count, expected, 5), "weighted detour");
}

static void test_grid_blocked(void)
{
    double weights[9] = {1, 0, 1, 0, 1, 1, 1, 1, 1};
    struct znav_node nodes[9];
    uint32_t open[9];
    uint32_t path[9];
    struct znav_grid grid = {3, 3, weights, 9};
    struct znav_workspace work = make_work(nodes, open, 9);
    size_t count = 0;
    expect(znav_find_path_grid(&grid, 0, 4, true, &work, path, 9, &count) ==
           ZNAV_UNREACHABLE, "no corner cutting");
    expect(!znav_grid_line_of_sight(&grid, 0, 4), "visibility corner");
    weights[1] = 1.0;
    weights[3] = 1.0;
    expect(znav_grid_line_of_sight(&grid, 0, 4), "visibility open diagonal");
    weights[4] = 0.0;
    expect(!znav_grid_line_of_sight(&grid, 0, 4), "visibility blocked end");
    expect(znav_find_path_grid(&grid, 0, 4, true, &work, path, 9, &count) ==
           ZNAV_UNREACHABLE, "blocked goal");
}

static void test_grid_supercover_corner(void)
{
    double weights[16];
    struct znav_grid grid = {8, 2, weights, 16};
    size_t i;
    for (i = 0; i < 16; i++)
        weights[i] = 1.0;
    weights[11] = 0.0;
    expect(!znav_grid_line_of_sight(&grid, 0, 15),
           "supercover blocked corner forward");
    expect(!znav_grid_line_of_sight(&grid, 15, 0),
           "supercover blocked corner reverse");
}

static void test_grid_cost_overflow(void)
{
    double weights[3] = {1.0, DBL_MAX, DBL_MAX};
    struct znav_node nodes[3];
    uint32_t open[3];
    uint32_t path[3];
    struct znav_grid grid = {3, 1, weights, 3};
    struct znav_workspace work = make_work(nodes, open, 3);
    size_t count = 0;
    expect(znav_find_path_grid(&grid, 0, 2, false, &work, path, 3, &count) ==
           ZNAV_INVALID, "grid overflowing cost");
    expect(count == 0, "grid overflow clears count");
}

static void test_grid_invalid(void)
{
    double weights[3] = {1.0, 1.0, 1.0};
    struct znav_node nodes[3];
    uint32_t open[3];
    uint32_t path[3];
    struct znav_grid grid = {3, 1, weights, 3};
    struct znav_workspace work = make_work(nodes, open, 3);
    size_t count = 9;
    work.open_capacity = 2;
    expect(znav_find_path_grid(&grid, 0, 2, false, &work, path, 3, &count) ==
           ZNAV_INVALID, "short heap");
    expect(count == 0, "invalid clears count");
    work.open_capacity = 3;
    work.open = open;
    weights[1] = 0.5;
    expect(znav_find_path_grid(&grid, 0, 2, false, &work, path, 3, &count) ==
           ZNAV_INVALID, "subunit weight");
    weights[1] = NAN;
    expect(znav_find_path_grid(&grid, 0, 2, false, &work, path, 3, &count) ==
           ZNAV_INVALID, "nonfinite weight");
    expect(znav_find_path_grid(&grid, 0, 2, false, &work, path, 3, NULL) ==
           ZNAV_INVALID, "null count");
}

static void test_grid_smoothing(void)
{
    struct znav_grid grid = {5, 5, NULL, 0};
    uint32_t path[5] = {0, 1, 2, 7, 12};
    uint32_t output[5];
    size_t count = 0;
    expect(znav_smooth_grid_path(&grid, path, 5, output, 5, &count) == ZNAV_OK,
           "smooth grid status");
    expect(count == 2 && output[0] == 0 && output[1] == 12,
           "smooth grid farthest visible");
    expect(znav_smooth_grid_path(&grid, path, 5, output, 1, &count) ==
           ZNAV_NO_SPACE, "smooth grid capacity");
    expect(znav_smooth_grid_path(&grid, NULL, 0, output, 5, &count) == ZNAV_OK &&
           count == 0, "smooth empty grid path");
}
