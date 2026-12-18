/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "znav/znav.h"
#include "znav_internal.h"

#include <math.h>

static int znav_mesh_shape(const struct znav_mesh *mesh)
{
    if (!mesh || !mesh->vertices || !mesh->indices || !mesh->polygons ||
        (mesh->portal_count > 0 && !mesh->portals))
        return 0;
    if (mesh->polygon_count == 0 || mesh->polygon_count > UINT32_MAX ||
        mesh->portal_count > UINT32_MAX)
        return 0;
    return mesh->vertex_count <= UINT32_MAX && mesh->index_count <= UINT32_MAX;
}

static int znav_mesh_vertices_valid(const struct znav_mesh *mesh)
{
    size_t i;
    for (i = 0; i < mesh->vertex_count; i++) {
        if (!znav_finite_vec(&mesh->vertices[i]))
            return 0;
    }
    return 1;
}

static int znav_mesh_polygons_valid(const struct znav_mesh *mesh)
{
    size_t i;
    for (i = 0; i < mesh->polygon_count; i++) {
        const struct znav_polygon *p = &mesh->polygons[i];
        size_t j;
        if (p->vertex_count < 3 || p->first_vertex > mesh->index_count ||
            p->vertex_count > mesh->index_count - p->first_vertex)
            return 0;
        if (!isfinite(p->weight) || p->weight < 0.0 ||
            (p->weight > 0.0 && p->weight < 1.0))
            return 0;
        for (j = 0; j < p->vertex_count; j++) {
            if (mesh->indices[p->first_vertex + j] >= mesh->vertex_count)
                return 0;
        }
    }
    return 1;
}

static int znav_mesh_portals_valid(const struct znav_mesh *mesh)
{
    size_t i;
    for (i = 0; i < mesh->portal_count; i++) {
        const struct znav_portal *p = &mesh->portals[i];
        if (p->polygon_a >= mesh->polygon_count ||
            p->polygon_b >= mesh->polygon_count ||
            p->polygon_a == p->polygon_b ||
            p->vertex_a >= mesh->vertex_count ||
            p->vertex_b >= mesh->vertex_count || p->vertex_a == p->vertex_b)
            return 0;
    }
    return 1;
}

int znavi_mesh_valid(const struct znav_mesh *mesh)
{
    return znav_mesh_shape(mesh) && znav_mesh_vertices_valid(mesh) &&
           znav_mesh_polygons_valid(mesh) && znav_mesh_portals_valid(mesh);
}

static struct znav_vec2 znav_centroid(const struct znav_mesh *mesh,
                                      uint32_t polygon)
{
    const struct znav_polygon *p = &mesh->polygons[polygon];
    struct znav_vec2 result = {0.0, 0.0};
    uint32_t i;
    for (i = 0; i < p->vertex_count; i++) {
        struct znav_vec2 v = mesh->vertices[mesh->indices[p->first_vertex + i]];
        result.x += v.x;
        result.y += v.y;
    }
    result.x /= p->vertex_count;
    result.y /= p->vertex_count;
    return result;
}

static enum znav_status znav_mesh_relax(const struct znav_mesh *mesh,
                                        struct znav_workspace *work,
                                        uint32_t current, uint32_t next,
                                        uint32_t portal,
                                        const struct znav_vec2 *goal)
{
    struct znav_node *node = &work->nodes[next];
    double cost = znav_distance(znav_centroid(mesh, current),
                                znav_centroid(mesh, next));
    double g = work->nodes[current].g + cost * mesh->polygons[next].weight;
    if (node->state == 2 || mesh->polygons[next].weight == 0.0)
        return ZNAV_OK;
    if (!isfinite(g))
        return ZNAV_INVALID;
    if (node->state == 1 && g >= node->g)
        return ZNAV_OK;
    node->g = g;
    node->h = znav_distance(znav_centroid(mesh, next), *goal);
    node->f = g + node->h;
    node->parent = current;
    node->parent_portal = portal;
    if (node->state == 1)
        znavi_heap_up(work, node->heap_index);
    else
        znavi_heap_push(work, next);
    return ZNAV_OK;
}

static enum znav_status znav_mesh_visit(const struct znav_mesh *mesh,
                                        struct znav_workspace *work,
                                        uint32_t current,
                                        const struct znav_vec2 *goal)
{
    size_t i;
    for (i = 0; i < mesh->portal_count; i++) {
        const struct znav_portal *p = &mesh->portals[i];
        enum znav_status status = ZNAV_OK;
        if (p->polygon_a == current)
            status = znav_mesh_relax(mesh, work, current, p->polygon_b,
                                     (uint32_t)i, goal);
        else if (p->polygon_b == current)
            status = znav_mesh_relax(mesh, work, current, p->polygon_a,
                                     (uint32_t)i, goal);
        if (status != ZNAV_OK)
            return status;
    }
    return ZNAV_OK;
}

static size_t znav_mesh_result_count(const struct znav_workspace *work,
                                     uint32_t start, uint32_t goal)
{
    size_t count = 0;
    uint32_t at = goal;
    while (count <= work->node_count) {
        count++;
        if (at == start)
            return count;
        at = work->nodes[at].parent;
        if (at == UINT32_MAX)
            break;
    }
    return 0;
}

static void znav_mesh_result_fill(const struct znav_workspace *work,
                                  uint32_t start, uint32_t goal,
                                  struct znav_mesh_path *path, size_t count)
{
    size_t at_index = count;
    uint32_t at = goal;
    while (at_index > 0) {
        at_index--;
        path->polygons[at_index] = at;
        if (at != start) {
            path->portals[at_index - 1] = work->nodes[at].parent_portal;
            at = work->nodes[at].parent;
        }
    }
}

static enum znav_status znav_mesh_result(struct znav_workspace *work,
                                         uint32_t start, uint32_t goal,
                                         struct znav_mesh_path *path)
{
    size_t count = znav_mesh_result_count(work, start, goal);
    if (count == 0)
        return ZNAV_INVALID;
    path->polygon_count = count;
    path->portal_count = count - 1;
    if (!path->polygons || path->polygon_capacity < count ||
        (count > 1 && !path->portals) || path->portal_capacity < count - 1)
        return ZNAV_NO_SPACE;
    znav_mesh_result_fill(work, start, goal, path, count);
    return ZNAV_OK;
}

enum znav_status znav_find_path_mesh(const struct znav_mesh *mesh,
                                     uint32_t start_polygon,
                                     uint32_t goal_polygon,
                                     const struct znav_vec2 *goal,
                                     struct znav_workspace *work,
                                     struct znav_mesh_path *path)
{
    if (!path || !znav_finite_vec(goal))
        return ZNAV_INVALID;
    path->polygon_count = 0;
    path->portal_count = 0;
    if (!znavi_mesh_valid(mesh) || start_polygon >= mesh->polygon_count ||
        goal_polygon >= mesh->polygon_count ||
        !znavi_work_valid(work, mesh->polygon_count))
        return ZNAV_INVALID;
    if (mesh->polygons[start_polygon].weight == 0.0 ||
        mesh->polygons[goal_polygon].weight == 0.0)
        return ZNAV_UNREACHABLE;
    znavi_work_reset(work, mesh->polygon_count);
    work->nodes[start_polygon].g = 0.0;
    work->nodes[start_polygon].h =
        znav_distance(znav_centroid(mesh, start_polygon), *goal);
    work->nodes[start_polygon].f = work->nodes[start_polygon].h;
    znavi_heap_push(work, start_polygon);
    while (work->open_size > 0) {
        uint32_t current = znavi_heap_pop(work);
        if (current == goal_polygon)
            return znav_mesh_result(work, start_polygon, goal_polygon, path);
        work->nodes[current].state = 2;
        {
            enum znav_status status = znav_mesh_visit(mesh, work, current, goal);
            if (status != ZNAV_OK)
                return status;
        }
    }
    return ZNAV_UNREACHABLE;
}
