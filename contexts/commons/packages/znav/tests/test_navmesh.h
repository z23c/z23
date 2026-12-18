/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Navigation mesh suite; included by test_znav.c. */

#include "test_cells.h"

static double polyline(const struct znav_vec3 *points, size_t count)
{
    double total = 0.0;
    size_t i;
    for (i = 1; i < count; i++)
        total += hypot(points[i].x - points[i - 1].x,
                       points[i].y - points[i - 1].y);
    return total;
}

static double centroid_length(struct znav_vec3 start, struct znav_vec3 goal)
{
    struct znav_vec3 last = start;
    double total = 0.0;
    size_t i;
    for (i = 0; i < cells.corridor.count; i++) {
        uint32_t first = 4 * cells.corridor.polygons[i];
        struct znav_vec2 corner = cells.vertices[cells.indices[first]];
        double x = corner.x + 0.5;
        double y = corner.y + 0.5;
        total += hypot(x - last.x, y - last.y);
        last = (struct znav_vec3){x, y, 0.0};
    }
    return total + hypot(goal.x - last.x, goal.y - last.y);
}

static int point_is(struct znav_vec3 p, double x, double y)
{
    return p.x == x && p.y == y;
}

static void test_navmesh_l_shape(void)
{
    static const char *const rows[5] = {
        "#####", "....#", "....#", "....#", "....#"};
    struct znav_vec3 start = {0.5, 0.5, 0.0};
    struct znav_vec3 goal = {4.5, 4.5, 0.0};
    struct znav_vec3 out[16];
    size_t count;
    cell_build(rows, 5, 5);
    expect(znav_navmesh_build(&cells.nav) == ZNAV_OK, "L build");
    expect(cell_route(start, goal, out, 16, &count) == ZNAV_OK, "L route");
    expect(count == 3 && point_is(out[1], 4, 1), "L touches inner corner");
    expect(polyline(out, count) < centroid_length(start, goal) - 0.1,
           "L shorter than centroids");
}

static void test_navmesh_u_shape(void)
{
    static const char *const rows[5] = {
        "#####", "#...#", "#...#", "#...#", "#...#"};
    struct znav_vec3 start = {0.5, 3.5, 0.0};
    struct znav_vec3 goal = {4.5, 3.5, 0.0};
    struct znav_vec3 out[16];
    size_t count;
    cell_build(rows, 5, 5);
    expect(znav_navmesh_build(&cells.nav) == ZNAV_OK, "U build");
    expect(cell_route(start, goal, out, 16, &count) == ZNAV_OK, "U route");
    expect(count == 4 && point_is(out[1], 1, 1) && point_is(out[2], 4, 1),
           "U touches both inner corners");
    expect(polyline(out, count) < centroid_length(start, goal) - 0.1,
           "U shorter than centroids");
    expect(cell_route(goal, start, out, 16, &count) == ZNAV_OK &&
           count == 4 && point_is(out[1], 4, 1) && point_is(out[2], 1, 1),
           "U reverse");
    expect(cell_route(start, goal, out, 2, &count) == ZNAV_NO_SPACE &&
           count == 4, "pull reports required capacity");
    cells.corridor.capacity = 3;
    expect(cell_route(start, goal, out, 16, &count) == ZNAV_NO_SPACE &&
           cells.corridor.count == 0, "short corridor buffer publishes none");
}

static const char *const loop_rows[3] = {"#####", "#...#", "#####"};

static void test_navmesh_reroute(void)
{
    struct znav_vec3 start = {0.5, 0.5, 0.0};
    struct znav_vec3 goal = {4.5, 0.5, 0.0};
    struct znav_vec2 car = {2.5, 0.5};
    struct znav_vec2 debris = {2.5, 2.5};
    struct znav_vec3 out[16];
    struct znav_corridor stale;
    size_t count;
    cell_build(loop_rows, 5, 3);
    expect(znav_navmesh_build(&cells.nav) == ZNAV_OK, "loop build");
    expect(cell_route(start, goal, out, 16, &count) == ZNAV_OK && count == 2,
           "direct hallway");
    stale = cells.corridor;
    expect(znav_mesh_mark_obstacle(&cells.nav, &car, 0.2, true) == 1,
           "car blocks one polygon");
    expect(znav_funnel_pull(&cells.nav, &start, &goal, &stale, out, 16,
                            &count) == ZNAV_UNREACHABLE, "stale corridor");
    expect(cell_route(start, goal, out, 16, &count) == ZNAV_OK && count == 4 &&
           point_is(out[1], 1, 2) && point_is(out[2], 4, 2),
           "reroute via alternate hallway");
    expect(znav_mesh_mark_obstacle(&cells.nav, &debris, 0.2, true) == 1,
           "debris blocks the alternate");
    expect(cell_route(start, goal, out, 16, &count) == ZNAV_UNREACHABLE &&
           cells.corridor.count == 0, "all blocked fails closed");
    expect(znav_mesh_mark_obstacle(&cells.nav, &car, 0.2, false) == 1 &&
           cell_route(start, goal, out, 16, &count) == ZNAV_OK && count == 2,
           "unblock restores direct");
    expect(!znav_mesh_block(&cells.nav, 2, false), "no blocker underflow");
}

static void test_navmesh_areas(void)
{
    struct znav_vec3 start = {0.5, 0.5, 0.0};
    struct znav_vec3 goal = {4.5, 0.5, 0.0};
    struct znav_vec3 out[16];
    size_t count;
    cell_build(loop_rows, 5, 3);
    cells.areas[2] = ZNAV_AREA_WATER;
    expect(znav_navmesh_build(&cells.nav) == ZNAV_OK, "area build");
    expect(cell_route(start, goal, out, 16, &count) == ZNAV_OK && count == 4,
           "costly water avoided");
    cells.nav.area_cost[ZNAV_AREA_WATER] = 1.0;
    expect(znav_navmesh_build(&cells.nav) == ZNAV_OK, "area rebuild");
    expect(cell_route(start, goal, out, 16, &count) == ZNAV_OK && count == 2,
           "cheap water crossed");
}

static void test_navmesh_link(void)
{
    static const char *const rows[1] = {"##.##"};
    struct znav_offmesh_link jump = {1, 2, {1.8, 0.5, 0.0}, {3.2, 0.5, 2.0},
                                     3.0, false};
    double heights[12] = {0, 0, 0, 2, 2, 2, 0, 0, 0, 2, 2, 2};
    struct znav_vec3 start = {0.5, 0.5, 0.0};
    struct znav_vec3 goal = {4.5, 0.5, 2.0};
    struct znav_vec3 out[8];
    size_t count;
    cell_build(rows, 5, 1);
    cells.nav.heights = heights;
    cells.nav.links = &jump;
    cells.nav.link_count = 1;
    expect(znav_navmesh_build(&cells.nav) == ZNAV_OK, "link build");
    expect(cell_route(start, goal, out, 8, &count) == ZNAV_OK && count == 4 &&
           point_is(out[1], 1.8, 0.5) && point_is(out[2], 3.2, 0.5) &&
           out[2].z == 2.0 && out[3].z == 2.0, "jump link path");
    expect(cell_route(goal, start, out, 8, &count) == ZNAV_UNREACHABLE,
           "one-way link");
    jump.bidirectional = true;
    expect(znav_navmesh_build(&cells.nav) == ZNAV_OK &&
           cell_route(goal, start, out, 8, &count) == ZNAV_OK && count == 4 &&
           point_is(out[1], 3.2, 0.5), "two-way link");
    jump.cost = 0.5;
    expect(znav_navmesh_build(&cells.nav) == ZNAV_INVALID,
           "link cheaper than its length");
}

static void test_navmesh_invalid(void)
{
    struct znav_vec3 inside = {1.5, 1.5, 0.0};
    struct znav_vec3 outside = {9.0, 9.0, 0.0};
    uint32_t swap;
    cell_build(loop_rows, 5, 3);
    expect(znav_navmesh_build(&cells.nav) == ZNAV_OK, "invalid base");
    expect(znav_mesh_locate(&cells.nav, &inside) == ZNAV_NO_POLYGON &&
           znav_mesh_locate(&cells.nav, &outside) == ZNAV_NO_POLYGON,
           "locate off mesh");
    cells.adjacency_start[1] = UINT32_MAX;
    cells.nav.adjacency_capacity = 1;
    expect(znav_navmesh_build(&cells.nav) == ZNAV_NO_SPACE,
           "short adjacency");
    expect(cells.adjacency_start[1] == UINT32_MAX,
           "failed build leaves the table");
    cells.nav.adjacency_capacity = 64;
    cells.nav.area_cost[0] = 0.5;
    expect(znav_navmesh_build(&cells.nav) == ZNAV_INVALID, "cheap area");
    cells.nav.area_cost[0] = 1.0;
    swap = cells.portals[0].vertex_a;
    cells.portals[0].vertex_a = cells.portals[0].vertex_b;
    cells.portals[0].vertex_b = swap;
    expect(znav_navmesh_build(&cells.nav) == ZNAV_INVALID,
           "reversed portal rejected");
}

static void test_navmesh_full_size(void)
{
    struct znav_vec3 start = {0.5, 0.5, 0.0};
    struct znav_vec3 goal = {31.5, 31.5, 0.0};
    struct znav_vec3 out[8];
    size_t count;
    cell_build(NULL, 32, 32);
    expect(cells.mesh.polygon_count == ZNAV_NAVMESH_MAX_POLYGONS &&
           znav_navmesh_build(&cells.nav) == ZNAV_OK, "1024 polygons");
    expect(cell_route(start, goal, out, 8, &count) == ZNAV_OK &&
           count >= 2 && polyline(out, count) < 50.0, "1024 route");
}

/* Ends that share x and y must keep their own heights. */
static void test_navmesh_heights(void)
{
    static const char *const rows[5] = {
        "#####", "....#", "....#", "....#", "....#"};
    double heights[36] = {0};
    struct znav_vec3 start = {0.5, 0.5, 0.25};
    struct znav_vec3 above = {0.5, 0.5, 1.0};
    struct znav_vec3 goal = {4.5, 4.5, 3.0};
    struct znav_vec3 out[8];
    size_t count;
    cell_build(rows, 5, 5);
    heights[1 * 6 + 4] = 7.0; /* the inner corner at (4, 1) */
    cells.nav.heights = heights;
    expect(znav_navmesh_build(&cells.nav) == ZNAV_OK, "height build");
    expect(cell_route(start, goal, out, 8, &count) == ZNAV_OK && count == 3 &&
           out[0].z == 0.25 && out[1].z == 7.0 && out[2].z == 3.0,
           "waypoint heights");
    expect(cell_route(start, above, out, 8, &count) == ZNAV_OK &&
           count == 2 && out[0].z == 0.25 && out[1].z == 1.0,
           "same ground point, two heights");
}

/* A ramp from 0 to 10 above a flat floor at 8, under one point. */
static void test_navmesh_locate_floors(void)
{
    struct znav_vec2 vertices[4] = {{0, 0}, {10, 0}, {10, 1}, {0, 1}};
    struct znav_vec2 both[8];
    uint32_t indices[8] = {0, 1, 2, 3, 4, 5, 6, 7};
    double heights[8] = {0, 10, 10, 0, 8, 8, 8, 8};
    struct znav_polygon polygons[2] = {{0, 4, 1.0}, {4, 4, 1.0}};
    struct znav_mesh mesh = {both, 8, indices, 8, polygons, 2, NULL, 0};
    struct znav_navmesh nav = {.mesh = &mesh, .heights = heights};
    struct znav_vec3 high = {9.5, 0.5, 9.5};
    struct znav_vec3 low = {9.5, 0.5, 8.2};
    memcpy(both, vertices, sizeof vertices);
    memcpy(both + 4, vertices, sizeof vertices);
    expect(znav_mesh_locate(&nav, &high) == 0 &&
           znav_mesh_locate(&nav, &low) == 1, "ramp height under point");
}

static void test_navmesh_bad_polygons(void)
{
    struct znav_vec2 star[5] = {
        {0, 3}, {1.8, -2.4}, {-2.9, 0.9}, {2.9, 0.9}, {-1.8, -2.4}};
    struct znav_vec2 dart[4] = {{0, 0}, {4, 0}, {1, 1}, {0, 4}};
    struct znav_vec2 seven[7] = {
        {0, 0}, {2, 0}, {3, 1}, {3, 2}, {2, 3}, {0, 3}, {-1, 1}};
    uint32_t indices[7] = {0, 1, 2, 3, 4, 5, 6};
    struct znav_polygon polygon = {0, 5, 1.0};
    struct znav_mesh mesh = {star, 5, indices, 5, &polygon, 1, NULL, 0};
    uint32_t start[2];
    uint8_t area = ZNAV_AREA_COUNT;
    struct znav_navmesh nav = {
        .mesh = &mesh, .area_cost = {1, 1, 1, 1},
        .adjacency_start = start, .adjacency_start_capacity = 2};
    expect(znav_navmesh_build(&nav) == ZNAV_INVALID, "star polygon");
    mesh.vertices = dart;
    mesh.vertex_count = mesh.index_count = polygon.vertex_count = 4;
    expect(znav_navmesh_build(&nav) == ZNAV_INVALID, "concave polygon");
    mesh.vertices = seven;
    mesh.vertex_count = mesh.index_count = polygon.vertex_count = 7;
    expect(znav_navmesh_build(&nav) == ZNAV_INVALID, "seven vertices");
    mesh.vertex_count = mesh.index_count = polygon.vertex_count = 3;
    expect(znav_navmesh_build(&nav) == ZNAV_OK, "lone triangle");
    nav.areas = &area;
    expect(znav_navmesh_build(&nav) == ZNAV_INVALID, "unknown area");
}

/* Both ends on the portal shared by polygons 0 and 1: no corner detour. */
static void test_navmesh_shared_edge(void)
{
    static const char *const rows[1] = {"##"};
    struct znav_vec3 ends[2] = {{1.0, 0.5, 0.0}, {1.0, 0.25, 0.0}};
    uint32_t polygons[2][2] = {{0, 1}, {1, 0}};
    uint32_t step = 0;
    struct znav_vec3 out[8];
    size_t count;
    int i;
    cell_build(rows, 2, 1);
    expect(znav_navmesh_build(&cells.nav) == ZNAV_OK, "edge build");
    for (i = 0; i < 4; i++) {
        struct znav_corridor c = {polygons[i / 2], &step, 2, 2};
        struct znav_vec3 a = ends[i % 2];
        struct znav_vec3 b = ends[1 - i % 2];
        expect(znav_funnel_pull(&cells.nav, &a, &b, &c, out, 8, &count) ==
               ZNAV_OK && count == 2 && point_is(out[0], a.x, a.y) &&
               point_is(out[1], b.x, b.y), "shared edge is direct");
    }
}

/* One-element arrays, so a read of the second entry trips ASan. */
static void test_navmesh_short_corridor(void)
{
    static const char *const rows[1] = {"##"};
    struct znav_vec3 start = {0.5, 0.5, 0.0};
    struct znav_vec3 goal = {1.5, 0.5, 0.0};
    uint32_t polygon[1] = {0};
    uint32_t step[1] = {0};
    struct znav_corridor c = {polygon, step, 1, 2};
    struct znav_vec3 out[4];
    size_t count = 9;
    cell_build(rows, 2, 1);
    expect(znav_navmesh_build(&cells.nav) == ZNAV_OK, "short build");
    expect(znav_funnel_pull(&cells.nav, &start, &goal, &c, out, 4, &count) ==
           ZNAV_INVALID && count == 0, "count above capacity rejected");
    expect(znav_mesh_find_corridor(&cells.nav, &start, &goal, &cells.work,
                                   &c) == ZNAV_NO_SPACE && c.count == 0,
           "short corridor leaves no count");
    expect(znav_funnel_pull(&cells.nav, &start, &goal, &c, out, 4, &count) ==
           ZNAV_INVALID && count == 0, "failed corridor rejected");
}

static void test_navmesh_failed_rebuild(void)
{
    struct znav_vec3 start = {0.5, 0.5, 0.0};
    struct znav_vec3 goal = {4.5, 0.5, 0.0};
    struct znav_vec3 out[8];
    size_t count;
    cell_build(loop_rows, 5, 3);
    expect(znav_navmesh_build(&cells.nav) == ZNAV_OK &&
           cell_route(start, goal, out, 8, &count) == ZNAV_OK, "first build");
    cells.nav.area_cost[0] = 0.5;
    expect(znav_navmesh_build(&cells.nav) == ZNAV_INVALID, "bad rebuild");
    expect(znav_funnel_pull(&cells.nav, &start, &goal, &cells.corridor, out,
                            8, &count) == ZNAV_INVALID && count == 0,
           "unbuilt pull rejected");
    expect(znav_mesh_find_corridor(&cells.nav, &start, &goal, &cells.work,
                                   &cells.corridor) == ZNAV_INVALID &&
           cells.corridor.count == 0, "unbuilt search rejected");
}

static void test_navmesh_suite(void)
{
    test_navmesh_l_shape();
    test_navmesh_u_shape();
    test_navmesh_reroute();
    test_navmesh_areas();
    test_navmesh_link();
    test_navmesh_invalid();
    test_navmesh_full_size();
    test_navmesh_heights();
    test_navmesh_locate_floors();
    test_navmesh_bad_polygons();
    test_navmesh_shared_edge();
    test_navmesh_failed_rebuild();
    test_navmesh_short_corridor();
}
