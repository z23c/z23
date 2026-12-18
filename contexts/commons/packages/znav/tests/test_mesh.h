/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Flat mesh suite; included by test_znav.c. */
static void line_mesh(struct znav_mesh *mesh, struct znav_vec2 *vertices,
                      uint32_t *indices, struct znav_polygon *polygons,
                      struct znav_portal *portals)
{
    const double coordinates[8][2] = {
        {0, 0}, {1, 0}, {2, 0}, {3, 0},
        {0, 1}, {1, 1}, {2, 1}, {3, 1}
    };
    uint32_t polygon_indices[12] = {0, 1, 5, 4, 1, 2, 6, 5, 2, 3, 7, 6};
    size_t i;
    for (i = 0; i < 8; i++) {
        vertices[i].x = coordinates[i][0];
        vertices[i].y = coordinates[i][1];
    }
    memcpy(indices, polygon_indices, sizeof polygon_indices);
    for (i = 0; i < 3; i++) {
        polygons[i].first_vertex = (uint32_t)(i * 4);
        polygons[i].vertex_count = 4;
        polygons[i].weight = 1.0;
    }
    portals[0] = (struct znav_portal){0, 1, 5, 1};
    portals[1] = (struct znav_portal){1, 2, 6, 2};
    mesh->vertices = vertices;
    mesh->vertex_count = 8;
    mesh->indices = indices;
    mesh->index_count = 12;
    mesh->polygons = polygons;
    mesh->polygon_count = 3;
    mesh->portals = portals;
    mesh->portal_count = 2;
}

static void test_mesh_line(void)
{
    struct znav_vec2 vertices[8];
    uint32_t indices[12];
    struct znav_polygon polygons[3];
    struct znav_portal portals[2];
    struct znav_mesh mesh;
    struct znav_node nodes[3];
    uint32_t open[3];
    uint32_t polygon_path[3];
    uint32_t portal_path[2];
    struct znav_workspace work = make_work(nodes, open, 3);
    struct znav_mesh_path path = {polygon_path, 3, 0, portal_path, 2, 0};
    struct znav_vec2 goal = {2.75, 0.5};
    struct znav_vec2 start = {0.25, 0.5};
    struct znav_vec2 output[4];
    size_t output_count = 0;
    line_mesh(&mesh, vertices, indices, polygons, portals);
    expect(znav_find_path_mesh(&mesh, 0, 2, &goal, &work, &path) == ZNAV_OK,
           "mesh line status");
    expect(path.polygon_count == 3 && path.portal_count == 2 &&
           polygon_path[0] == 0 && polygon_path[1] == 1 && polygon_path[2] == 2 &&
           portal_path[0] == 0 && portal_path[1] == 1, "mesh line corridor");
    expect(znav_smooth_path(&mesh, &start, &goal, polygon_path,
                            path.polygon_count, portal_path, path.portal_count,
                            output, 4, &output_count) == ZNAV_OK,
           "mesh line smoothing status");
    expect(output_count == 2 && output[0].x == start.x && output[1].x == goal.x,
           "mesh line direct waypoints");
    path.polygon_capacity = 2;
    expect(znav_find_path_mesh(&mesh, 0, 2, &goal, &work, &path) ==
           ZNAV_NO_SPACE, "mesh short corridor");
    expect(path.polygon_count == 3 && path.portal_count == 2,
           "mesh required corridor capacity");
}

static void corner_mesh(struct znav_mesh *mesh, struct znav_vec2 *vertices,
                        uint32_t *indices, struct znav_polygon *polygons,
                        struct znav_portal *portals)
{
    const double coordinates[8][2] = {
        {0, 0}, {1, 0}, {1, 1}, {0, 1},
        {0, 2}, {1, 2}, {2, 1}, {2, 2}
    };
    uint32_t polygon_indices[12] = {0, 1, 2, 3, 3, 2, 5, 4, 2, 6, 7, 5};
    size_t i;
    for (i = 0; i < 8; i++) {
        vertices[i].x = coordinates[i][0];
        vertices[i].y = coordinates[i][1];
    }
    memcpy(indices, polygon_indices, sizeof polygon_indices);
    for (i = 0; i < 3; i++) {
        polygons[i].first_vertex = (uint32_t)(i * 4);
        polygons[i].vertex_count = 4;
        polygons[i].weight = 1.0;
    }
    portals[0] = (struct znav_portal){0, 1, 3, 2};
    portals[1] = (struct znav_portal){1, 2, 5, 2};
    mesh->vertices = vertices;
    mesh->vertex_count = 8;
    mesh->indices = indices;
    mesh->index_count = 12;
    mesh->polygons = polygons;
    mesh->polygon_count = 3;
    mesh->portals = portals;
    mesh->portal_count = 2;
}

static void test_mesh_corner(void)
{
    struct znav_vec2 vertices[8];
    uint32_t indices[12];
    struct znav_polygon polygons[3];
    struct znav_portal portals[2];
    struct znav_mesh mesh;
    struct znav_node nodes[3];
    uint32_t open[3];
    uint32_t polygon_path[3];
    uint32_t portal_path[2];
    struct znav_workspace work = make_work(nodes, open, 3);
    struct znav_mesh_path path = {polygon_path, 3, 0, portal_path, 2, 0};
    struct znav_vec2 start = {0.5, 0.2};
    struct znav_vec2 goal = {1.75, 1.75};
    struct znav_vec2 output[4];
    size_t count = 0;
    corner_mesh(&mesh, vertices, indices, polygons, portals);
    expect(znav_find_path_mesh(&mesh, 0, 2, &goal, &work, &path) == ZNAV_OK,
           "mesh corner path");
    expect(znav_smooth_path(&mesh, &start, &goal, polygon_path,
                            path.polygon_count, portal_path, path.portal_count,
                            output, 4, &count) == ZNAV_OK,
           "mesh corner smoothing");
    expect(count == 3 && output[1].x == 1.0 && output[1].y == 1.0,
           "funnel inner corner");
    expect(znav_smooth_path(&mesh, &start, &goal, polygon_path,
                            path.polygon_count, portal_path, path.portal_count,
                            output, 2, &count) == ZNAV_NO_SPACE,
           "funnel output capacity");
    polygons[1].weight = 0.0;
    expect(znav_find_path_mesh(&mesh, 0, 2, &goal, &work, &path) ==
           ZNAV_UNREACHABLE, "mesh blocked polygon");
}

static void test_mesh_single(void)
{
    struct znav_vec2 vertices[3] = {{0, 0}, {2, 0}, {0, 2}};
    uint32_t indices[3] = {0, 1, 2};
    struct znav_polygon polygon = {0, 3, 1.0};
    struct znav_mesh mesh = {vertices, 3, indices, 3, &polygon, 1, NULL, 0};
    struct znav_node node[1];
    uint32_t open[1];
    uint32_t polygon_path[1];
    struct znav_workspace work = make_work(node, open, 1);
    struct znav_mesh_path path = {polygon_path, 1, 0, NULL, 0, 0};
    struct znav_vec2 start = {0.1, 0.1};
    struct znav_vec2 goal = {0.2, 0.2};
    struct znav_vec2 output[2];
    size_t count = 0;
    expect(znav_find_path_mesh(&mesh, 0, 0, &goal, &work, &path) == ZNAV_OK &&
           path.polygon_count == 1 && path.portal_count == 0,
           "single polygon path");
    expect(znav_smooth_path(&mesh, &start, &goal, path.polygons,
                            path.polygon_count, path.portals, path.portal_count,
                            output, 2, &count) == ZNAV_OK && count == 2,
           "single polygon smoothing");
#if SIZE_MAX > UINT32_MAX
    {
        struct znav_vec2 wide_vertices[4] = {{0, 0}, {1, 0}, {0, 1}, {1, 1}};
        uint32_t wide_indices[6] = {0, 1, 2, 1, 3, 2};
        struct znav_polygon wide_polygons[2] = {{0, 3, 1.0}, {3, 3, 1.0}};
        struct znav_portal wide_portal = {0, 1, 1, 2};
        struct znav_node wide_nodes[2];
        uint32_t wide_open[2];
        uint32_t wide_polygons_out[2];
        uint32_t wide_portals_out[1];
        struct znav_workspace wide_work = make_work(wide_nodes, wide_open, 2);
        struct znav_mesh_path wide_path = {wide_polygons_out, 2, 0,
                                           wide_portals_out, 1, 0};
        struct znav_mesh wide_mesh = {wide_vertices, 4, wide_indices, 6,
                                      wide_polygons, 2, &wide_portal, 1};
        struct znav_vec2 wide_goal = {0.8, 0.8};
        expect(znav_find_path_mesh(&wide_mesh, 0, 1, &wide_goal, &wide_work,
                                   &wide_path) == ZNAV_OK &&
               wide_path.polygon_count == 2 && wide_path.portal_count == 1,
               "neighbor portal fixture");
        wide_mesh.portal_count = (size_t)UINT32_MAX + 1;
        expect(znav_find_path_mesh(&wide_mesh, 0, 1, &wide_goal, &wide_work,
                                   &wide_path) == ZNAV_INVALID,
               "mesh excessive portal count");
    }
#endif
}
