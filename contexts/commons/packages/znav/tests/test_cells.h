/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Cell-map navigation mesh fixture; included by test_navmesh.h. */

enum {
    CELL_POLYGONS = 1024,
    CELL_VERTICES = 33 * 33,
    CELL_PORTALS = 2 * CELL_POLYGONS
};

/* A navigation mesh of unit quads drawn from rows of '#' and '.'. */
struct cell_mesh {
    struct znav_vec2 vertices[CELL_VERTICES];
    uint32_t indices[4 * CELL_POLYGONS];
    struct znav_polygon polygons[CELL_POLYGONS];
    struct znav_portal portals[CELL_PORTALS];
    uint32_t cell[CELL_POLYGONS];
    uint8_t areas[CELL_POLYGONS];
    uint16_t blockers[CELL_POLYGONS];
    uint32_t adjacency_start[CELL_POLYGONS + 1];
    uint32_t adjacency[2 * (CELL_PORTALS + 4)];
    struct znav_node nodes[CELL_POLYGONS];
    uint32_t open[CELL_POLYGONS];
    uint32_t polygon_path[CELL_POLYGONS];
    uint32_t step_path[CELL_POLYGONS];
    struct znav_mesh mesh;
    struct znav_navmesh nav;
    struct znav_workspace work;
    struct znav_corridor corridor;
};

static struct cell_mesh cells;

static void cell_add(uint32_t x, uint32_t y, uint32_t width)
{
    uint32_t at = (uint32_t)cells.mesh.polygon_count++;
    uint32_t v = y * (width + 1) + x;
    uint32_t *out = &cells.indices[4 * at];
    out[0] = v;
    out[1] = v + 1;
    out[2] = v + width + 2;
    out[3] = v + width + 1;
    cells.polygons[at] = (struct znav_polygon){4 * at, 4, 1.0};
    cells.cell[y * width + x] = at;
}

/* Portals to the right and upper neighbours, left endpoint first. */
static void cell_join(uint32_t x, uint32_t y, uint32_t width, uint32_t height)
{
    uint32_t a = cells.cell[y * width + x];
    uint32_t v = y * (width + 1) + x;
    if (x + 1 < width && cells.cell[y * width + x + 1] != ZNAV_NO_POLYGON)
        cells.portals[cells.mesh.portal_count++] = (struct znav_portal){
            a, cells.cell[y * width + x + 1], v + width + 2, v + 1};
    if (y + 1 < height && cells.cell[(y + 1) * width + x] != ZNAV_NO_POLYGON)
        cells.portals[cells.mesh.portal_count++] = (struct znav_portal){
            a, cells.cell[(y + 1) * width + x], v + width + 1, v + width + 2};
}

/* rows[0] is y == 0. */
static void cell_build(const char *const *rows, uint32_t width,
                       uint32_t height)
{
    uint32_t x;
    uint32_t y;
    memset(&cells, 0, sizeof cells);
    for (y = 0; y <= height; y++)
        for (x = 0; x <= width; x++)
            cells.vertices[y * (width + 1) + x] =
                (struct znav_vec2){x, y};
    for (y = 0; y < height; y++) {
        for (x = 0; x < width; x++) {
            cells.cell[y * width + x] = ZNAV_NO_POLYGON;
            if (!rows || rows[y][x] == '#')
                cell_add(x, y, width);
        }
    }
    for (y = 0; y < height; y++)
        for (x = 0; x < width; x++)
            if (cells.cell[y * width + x] != ZNAV_NO_POLYGON)
                cell_join(x, y, width, height);
    cells.mesh.vertices = cells.vertices;
    cells.mesh.vertex_count = (size_t)(width + 1) * (height + 1);
    cells.mesh.indices = cells.indices;
    cells.mesh.index_count = 4 * cells.mesh.polygon_count;
    cells.mesh.polygons = cells.polygons;
    cells.mesh.portals = cells.portals;
    cells.nav = (struct znav_navmesh){
        .mesh = &cells.mesh, .areas = cells.areas, .blockers = cells.blockers,
        .area_cost = {1.0, 2.0, 10.0, 1.5},
        .adjacency_start = cells.adjacency_start,
        .adjacency_start_capacity = CELL_POLYGONS + 1,
        .adjacency = cells.adjacency,
        .adjacency_capacity = sizeof cells.adjacency / sizeof *cells.adjacency};
    cells.work = make_work(cells.nodes, cells.open, CELL_POLYGONS);
    cells.corridor = (struct znav_corridor){cells.polygon_path,
                                            cells.step_path, CELL_POLYGONS, 0};
}

static enum znav_status cell_route(struct znav_vec3 start,
                                   struct znav_vec3 goal,
                                   struct znav_vec3 *out, size_t capacity,
                                   size_t *count)
{
    enum znav_status status = znav_mesh_find_corridor(
        &cells.nav, &start, &goal, &cells.work, &cells.corridor);
    *count = 0;
    if (status != ZNAV_OK)
        return status;
    return znav_funnel_pull(&cells.nav, &start, &goal, &cells.corridor, out,
                            capacity, count);
}
