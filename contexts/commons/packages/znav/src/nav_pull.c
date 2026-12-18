/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* String-pulling over a navigation mesh corridor with off-mesh links. */
#include "znav/znav.h"
#include "znav_internal.h"

/* count keeps growing past capacity so the caller learns the need. */
struct znavi_path_sink {
    struct znavi_sink sink;
    const struct znav_navmesh *nav;
    struct znav_vec3 from;
    struct znav_vec3 to;
    struct znav_vec3 last;
    bool leg_started; /* the next emit is not this leg's start */
    struct znav_vec3 *output;
    size_t capacity;
    size_t count;
};

static void znavi_path_put(struct znavi_path_sink *path, struct znav_vec3 p)
{
    if (path->count > 0 && path->last.x == p.x && path->last.y == p.y &&
        path->last.z == p.z)
        return;
    if (path->count < path->capacity)
        path->output[path->count] = p;
    path->last = p;
    path->count++;
}

static enum znav_status znavi_path_emit(struct znavi_sink *sink,
                                        struct znav_vec2 point,
                                        uint32_t vertex)
{
    struct znavi_path_sink *path = (struct znavi_path_sink *)sink;
    struct znav_vec3 out = {point.x, point.y, 0.0};
    if (vertex != UINT32_MAX)
        out.z = path->nav->heights ? path->nav->heights[vertex] : 0.0;
    else if (!path->leg_started)
        out.z = path->from.z;
    else
        out.z = path->to.z;
    path->leg_started = true;
    znavi_path_put(path, out);
    return ZNAV_OK;
}

static int znavi_portal_joins(const struct znav_mesh *mesh, uint32_t step,
                              uint32_t from, uint32_t to)
{
    const struct znav_portal *p;
    if (step >= mesh->portal_count)
        return 0;
    p = &mesh->portals[step];
    return (p->polygon_a == from && p->polygon_b == to) ||
           (p->polygon_b == from && p->polygon_a == to);
}

static int znavi_step_valid(const struct znav_navmesh *nav, uint32_t step,
                            uint32_t from, uint32_t to)
{
    const struct znav_offmesh_link *link;
    uint32_t index = step & ~ZNAV_STEP_LINK;
    if (!(step & ZNAV_STEP_LINK))
        return znavi_portal_joins(nav->mesh, step, from, to);
    if (index >= nav->link_count)
        return 0;
    link = &nav->links[index];
    if (link->from_polygon == from && link->to_polygon == to)
        return 1;
    return link->bidirectional && link->to_polygon == from &&
           link->from_polygon == to;
}

static enum znav_status znavi_pull_check(const struct znav_navmesh *nav,
                                         const struct znav_corridor *c)
{
    size_t i;
    if (!c || !c->polygons || c->count == 0 || (c->count > 1 && !c->steps) ||
        c->count > c->capacity || c->count > nav->mesh->polygon_count)
        return ZNAV_INVALID;
    for (i = 0; i < c->count; i++) {
        uint32_t polygon = c->polygons[i];
        if (polygon >= nav->mesh->polygon_count)
            return ZNAV_INVALID;
        if (nav->mesh->polygons[polygon].weight == 0.0 ||
            (nav->blockers && nav->blockers[polygon] > 0))
            return ZNAV_UNREACHABLE;
    }
    for (i = 0; i + 1 < c->count; i++) {
        if (!znavi_step_valid(nav, c->steps[i], c->polygons[i],
                              c->polygons[i + 1]))
            return ZNAV_INVALID;
    }
    return ZNAV_OK;
}

/* Funnels polygons first..last, which are joined by portals only. */
static enum znav_status znavi_pull_leg(struct znavi_path_sink *path,
                                       const struct znav_corridor *c,
                                       size_t first, size_t last)
{
    struct znav_vec2 from = {path->from.x, path->from.y};
    struct znav_vec2 to = {path->to.x, path->to.y};
    path->leg_started = false;
    return znavi_funnel_run(path->nav->mesh, &from, &to, c->polygons + first,
                            last > first ? c->steps + first : NULL,
                            last - first, &path->sink);
}

static enum znav_status znavi_pull_legs(struct znavi_path_sink *path,
                                        const struct znav_corridor *c,
                                        struct znav_vec3 goal)
{
    size_t first = 0;
    size_t i;
    for (i = 0; i + 1 < c->count; i++) {
        const struct znav_offmesh_link *link;
        int forward;
        enum znav_status status;
        if (!(c->steps[i] & ZNAV_STEP_LINK))
            continue;
        link = &path->nav->links[c->steps[i] & ~ZNAV_STEP_LINK];
        forward = link->from_polygon == c->polygons[i];
        path->to = forward ? link->from : link->to;
        status = znavi_pull_leg(path, c, first, i);
        if (status != ZNAV_OK)
            return status;
        path->from = forward ? link->to : link->from;
        first = i + 1;
    }
    path->to = goal;
    return znavi_pull_leg(path, c, first, c->count - 1);
}

enum znav_status znav_funnel_pull(const struct znav_navmesh *nav,
                                  const struct znav_vec3 *start,
                                  const struct znav_vec3 *goal,
                                  const struct znav_corridor *corridor,
                                  struct znav_vec3 *output,
                                  size_t output_capacity,
                                  size_t *output_count)
{
    struct znavi_path_sink path = {.sink = {znavi_path_emit}, .nav = nav,
                                   .output = output,
                                   .capacity = output_capacity};
    enum znav_status status;
    if (!output_count)
        return ZNAV_INVALID;
    *output_count = 0;
    if (!nav || !nav->mesh || !nav->built || !start || !goal || !output ||
        !isfinite(start->x + start->y + start->z) ||
        !isfinite(goal->x + goal->y + goal->z))
        return ZNAV_INVALID;
    status = znavi_pull_check(nav, corridor);
    if (status != ZNAV_OK)
        return status;
    path.from = *start;
    status = znavi_pull_legs(&path, corridor, *goal);
    if (status != ZNAV_OK)
        return status;
    *output_count = path.count;
    return path.count > output_capacity ? ZNAV_NO_SPACE : ZNAV_OK;
}
