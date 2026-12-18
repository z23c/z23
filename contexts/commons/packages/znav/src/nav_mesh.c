/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Navigation mesh validation, adjacency, point location and obstacles. */
#include "znav/znav.h"
#include "znav_internal.h"

static struct znav_vec2 znavi_corner(const struct znav_mesh *mesh,
                                     const struct znav_polygon *p, uint32_t i)
{
    return mesh->vertices[mesh->indices[p->first_vertex + i % p->vertex_count]];
}

static double znavi_cross(struct znav_vec2 o, struct znav_vec2 a,
                          struct znav_vec2 b)
{
    return (a.x - o.x) * (b.y - o.y) - (a.y - o.y) * (b.x - o.x);
}

/* Also true of a polygon's own boundary. */
static int znavi_inside(const struct znav_mesh *mesh, uint32_t polygon,
                        struct znav_vec2 point)
{
    const struct znav_polygon *p = &mesh->polygons[polygon];
    int positive = 0;
    int negative = 0;
    uint32_t i;
    for (i = 0; i < p->vertex_count; i++) {
        double c = znavi_cross(znavi_corner(mesh, p, i),
                               znavi_corner(mesh, p, i + 1), point);
        positive |= c > 1.0e-9;
        negative |= c < -1.0e-9;
        if (positive && negative)
            return 0;
    }
    return 1;
}

/* Every vertex on one side of every edge; this also rejects star shapes. */
static int znavi_convex(const struct znav_mesh *mesh,
                        const struct znav_polygon *p)
{
    int positive = 0;
    int negative = 0;
    uint32_t i;
    uint32_t j;
    for (i = 0; i < p->vertex_count; i++) {
        for (j = 0; j < p->vertex_count; j++) {
            double c = znavi_cross(znavi_corner(mesh, p, i),
                                   znavi_corner(mesh, p, i + 1),
                                   znavi_corner(mesh, p, j));
            positive |= c > 1.0e-9;
            negative |= c < -1.0e-9;
        }
    }
    return positive != negative;
}

static int znavi_has_vertex(const struct znav_mesh *mesh, uint32_t polygon,
                            uint32_t vertex)
{
    const struct znav_polygon *p = &mesh->polygons[polygon];
    uint32_t i;
    for (i = 0; i < p->vertex_count; i++) {
        if (mesh->indices[p->first_vertex + i] == vertex)
            return 1;
    }
    return 0;
}

/* Both endpoints are shared, and vertex_a is left of the a-to-b crossing. */
static int znavi_portal_ok(const struct znav_mesh *mesh,
                           const struct znav_portal *p)
{
    const struct znav_polygon *a = &mesh->polygons[p->polygon_a];
    struct znav_vec2 centre = {0.0, 0.0};
    uint32_t i;
    if (!znavi_has_vertex(mesh, p->polygon_a, p->vertex_a) ||
        !znavi_has_vertex(mesh, p->polygon_a, p->vertex_b) ||
        !znavi_has_vertex(mesh, p->polygon_b, p->vertex_a) ||
        !znavi_has_vertex(mesh, p->polygon_b, p->vertex_b))
        return 0;
    for (i = 0; i < a->vertex_count; i++) {
        centre.x += znavi_corner(mesh, a, i).x / a->vertex_count;
        centre.y += znavi_corner(mesh, a, i).y / a->vertex_count;
    }
    return znavi_cross(centre, mesh->vertices[p->vertex_b],
                       mesh->vertices[p->vertex_a]) > 0.0;
}

static int znavi_geometry_ok(const struct znav_navmesh *nav)
{
    const struct znav_mesh *mesh = nav->mesh;
    size_t i;
    for (i = 0; i < mesh->polygon_count; i++) {
        if (mesh->polygons[i].vertex_count > ZNAV_NAVMESH_MAX_VERTICES ||
            !znavi_convex(mesh, &mesh->polygons[i]) ||
            (nav->areas && nav->areas[i] >= ZNAV_AREA_COUNT))
            return 0;
    }
    for (i = 0; i < mesh->portal_count; i++) {
        if (!znavi_portal_ok(mesh, &mesh->portals[i]))
            return 0;
    }
    for (i = 0; nav->heights && i < mesh->vertex_count; i++) {
        if (!isfinite(nav->heights[i]))
            return 0;
    }
    return 1;
}

static int znavi_link_ok(const struct znav_navmesh *nav,
                         const struct znav_offmesh_link *link)
{
    struct znav_vec2 from = {link->from.x, link->from.y};
    struct znav_vec2 to = {link->to.x, link->to.y};
    double length = hypot(hypot(to.x - from.x, to.y - from.y),
                          link->to.z - link->from.z);
    size_t n = nav->mesh->polygon_count;
    if (link->from_polygon >= n || link->to_polygon >= n ||
        link->from_polygon == link->to_polygon || !isfinite(length) ||
        !isfinite(link->cost) || link->cost < length)
        return 0;
    return znavi_inside(nav->mesh, link->from_polygon, from) &&
           znavi_inside(nav->mesh, link->to_polygon, to);
}

static int znavi_nav_ok(const struct znav_navmesh *nav)
{
    size_t i;
    if (!nav || !znavi_mesh_valid(nav->mesh) ||
        nav->mesh->polygon_count > ZNAV_NAVMESH_MAX_POLYGONS ||
        (nav->link_count > 0 && !nav->links) ||
        nav->link_count >= ZNAV_STEP_LINK ||
        nav->mesh->portal_count >= ZNAV_STEP_LINK || !znavi_geometry_ok(nav))
        return 0;
    for (i = 0; i < ZNAV_AREA_COUNT; i++) {
        if (!isfinite(nav->area_cost[i]) || nav->area_cost[i] < 1.0)
            return 0;
    }
    for (i = 0; i < nav->link_count; i++) {
        if (!znavi_link_ok(nav, &nav->links[i]))
            return 0;
    }
    return 1;
}

/* Visits every directed edge. With out == NULL only counts per polygon;
 * otherwise start[p] is the next free slot of polygon p. */
static void znavi_edges(const struct znav_navmesh *nav, uint32_t *start,
                        uint32_t *out)
{
    size_t i;
    for (i = 0; i < nav->mesh->portal_count + nav->link_count; i++) {
        size_t link = i - nav->mesh->portal_count;
        int portal = i < nav->mesh->portal_count;
        uint32_t a = portal ? nav->mesh->portals[i].polygon_a
                            : nav->links[link].from_polygon;
        uint32_t b = portal ? nav->mesh->portals[i].polygon_b
                            : nav->links[link].to_polygon;
        uint32_t step = portal ? (uint32_t)i : ZNAV_STEP_LINK | (uint32_t)link;
        if (out)
            out[start[a]] = step;
        start[a]++;
        if (!portal && !nav->links[link].bidirectional)
            continue;
        if (out)
            out[start[b]] = step;
        start[b]++;
    }
}

static size_t znavi_edge_total(const struct znav_navmesh *nav)
{
    size_t total = 2 * (nav->mesh->portal_count + nav->link_count);
    size_t i;
    for (i = 0; i < nav->link_count; i++)
        total -= nav->links[i].bidirectional ? 0 : 1;
    return total;
}

enum znav_status znav_navmesh_build(struct znav_navmesh *nav)
{
    size_t n;
    size_t i;
    size_t edges;
    uint32_t total = 0;
    if (!nav)
        return ZNAV_INVALID;
    nav->built = false;
    if (!znavi_nav_ok(nav) || !nav->adjacency_start)
        return ZNAV_INVALID;
    n = nav->mesh->polygon_count;
    edges = znavi_edge_total(nav);
    if (nav->adjacency_start_capacity < n + 1 ||
        edges > nav->adjacency_capacity || (edges > 0 && !nav->adjacency))
        return ZNAV_NO_SPACE;
    for (i = 0; i <= n; i++)
        nav->adjacency_start[i] = 0;
    znavi_edges(nav, nav->adjacency_start, NULL);
    for (i = 0; i <= n; i++) {
        uint32_t degree = nav->adjacency_start[i];
        nav->adjacency_start[i] = total;
        total += degree;
    }
    znavi_edges(nav, nav->adjacency_start, nav->adjacency);
    /* Filling advanced each start to the next polygon's start. */
    for (i = n; i > 0; i--)
        nav->adjacency_start[i] = nav->adjacency_start[i - 1];
    nav->adjacency_start[0] = 0;
    nav->built = true;
    return ZNAV_OK;
}

/* Height of the polygon's surface under point, from its triangle fan. */
static double znavi_floor_height(const struct znav_navmesh *nav,
                                 uint32_t polygon, struct znav_vec2 point)
{
    const struct znav_mesh *mesh = nav->mesh;
    const struct znav_polygon *p = &mesh->polygons[polygon];
    const uint32_t *index = &mesh->indices[p->first_vertex];
    uint32_t i;
    if (!nav->heights)
        return 0.0;
    for (i = 1; i + 1 < p->vertex_count; i++) {
        struct znav_vec2 a = mesh->vertices[index[0]];
        struct znav_vec2 b = mesh->vertices[index[i]];
        struct znav_vec2 c = mesh->vertices[index[i + 1]];
        double area = znavi_cross(a, b, c);
        double wb = area != 0.0 ? znavi_cross(a, point, c) / area : -1.0;
        double wc = area != 0.0 ? znavi_cross(a, b, point) / area : -1.0;
        if (wb >= -1.0e-9 && wc >= -1.0e-9 && wb + wc <= 1.0 + 1.0e-9)
            return (1.0 - wb - wc) * nav->heights[index[0]] +
                   wb * nav->heights[index[i]] +
                   wc * nav->heights[index[i + 1]];
    }
    return nav->heights[index[0]];
}

uint32_t znav_mesh_locate(const struct znav_navmesh *nav,
                          const struct znav_vec3 *point)
{
    uint32_t best = ZNAV_NO_POLYGON;
    double best_gap = INFINITY;
    struct znav_vec2 ground;
    size_t i;
    if (!nav || !nav->mesh || !point ||
        !isfinite(point->x + point->y + point->z))
        return ZNAV_NO_POLYGON;
    ground = (struct znav_vec2){point->x, point->y};
    for (i = 0; i < nav->mesh->polygon_count; i++) {
        double gap;
        if (!znavi_inside(nav->mesh, (uint32_t)i, ground))
            continue;
        gap = fabs(point->z - znavi_floor_height(nav, (uint32_t)i, ground));
        if (gap < best_gap) {
            best_gap = gap;
            best = (uint32_t)i;
        }
    }
    return best;
}

bool znav_mesh_block(struct znav_navmesh *nav, uint32_t polygon, bool blocked)
{
    if (!nav || !nav->mesh || !nav->blockers ||
        polygon >= nav->mesh->polygon_count ||
        nav->blockers[polygon] == (blocked ? UINT16_MAX : 0))
        return false;
    nav->blockers[polygon] =
        (uint16_t)(nav->blockers[polygon] + (blocked ? 1 : -1));
    return true;
}

static int znavi_disc_overlaps(const struct znav_mesh *mesh, uint32_t polygon,
                               struct znav_vec2 centre, double radius)
{
    const struct znav_polygon *p = &mesh->polygons[polygon];
    uint32_t i;
    if (znavi_inside(mesh, polygon, centre))
        return 1;
    for (i = 0; i < p->vertex_count; i++) {
        struct znav_vec2 a = znavi_corner(mesh, p, i);
        struct znav_vec2 b = znavi_corner(mesh, p, i + 1);
        double dx = b.x - a.x;
        double dy = b.y - a.y;
        double length = dx * dx + dy * dy;
        double t = length > 0.0
            ? ((centre.x - a.x) * dx + (centre.y - a.y) * dy) / length : 0.0;
        t = t < 0.0 ? 0.0 : t > 1.0 ? 1.0 : t;
        if (hypot(centre.x - a.x - t * dx, centre.y - a.y - t * dy) < radius)
            return 1;
    }
    return 0;
}

size_t znav_mesh_mark_obstacle(struct znav_navmesh *nav,
                               const struct znav_vec2 *center, double radius,
                               bool blocked)
{
    size_t changed = 0;
    size_t i;
    if (!nav || !nav->mesh || !znav_finite_vec(center) ||
        !isfinite(radius) || radius < 0.0)
        return 0;
    for (i = 0; i < nav->mesh->polygon_count; i++) {
        if (znavi_disc_overlaps(nav->mesh, (uint32_t)i, *center, radius) &&
            znav_mesh_block(nav, (uint32_t)i, blocked))
            changed++;
    }
    return changed;
}
