/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Weighted A* over navigation mesh polygons, with portal midpoints and
 * off-mesh link ends as the travel points. */
#include "znav/znav.h"
#include "znav_internal.h"

struct znavi_search {
    const struct znav_navmesh *nav;
    struct znav_workspace *work;
    struct znav_vec2 start;
    struct znav_vec2 goal;
    uint32_t start_polygon;
    uint32_t goal_polygon;
};

static int znavi_open_polygon(const struct znav_navmesh *nav, uint32_t polygon)
{
    return nav->mesh->polygons[polygon].weight > 0.0 &&
           !(nav->blockers && nav->blockers[polygon] > 0);
}

static double znavi_unit_cost(const struct znav_navmesh *nav, uint32_t polygon)
{
    int area = nav->areas ? nav->areas[polygon] : ZNAV_AREA_ROAD;
    return nav->mesh->polygons[polygon].weight * nav->area_cost[area];
}

static struct znav_vec2 znavi_midpoint(const struct znav_mesh *mesh,
                                       uint32_t portal)
{
    const struct znav_portal *p = &mesh->portals[portal];
    struct znav_vec2 a = mesh->vertices[p->vertex_a];
    struct znav_vec2 b = mesh->vertices[p->vertex_b];
    return (struct znav_vec2){0.5 * (a.x + b.x), 0.5 * (a.y + b.y)};
}

/* Where the best known route enters polygon. */
static struct znav_vec2 znavi_entry(const struct znavi_search *s,
                                    uint32_t polygon)
{
    uint32_t step = s->work->nodes[polygon].parent_portal;
    const struct znav_offmesh_link *link;
    if (polygon == s->start_polygon)
        return s->start;
    if (!(step & ZNAV_STEP_LINK))
        return znavi_midpoint(s->nav->mesh, step);
    link = &s->nav->links[step & ~ZNAV_STEP_LINK];
    if (link->to_polygon == polygon)
        return (struct znav_vec2){link->to.x, link->to.y};
    return (struct znav_vec2){link->from.x, link->from.y};
}

/* Resolves one adjacency entry: the neighbour, the cost of reaching its
 * entry point from the current one, and that entry point. */
static uint32_t znavi_edge(const struct znavi_search *s, uint32_t current,
                           uint32_t step, double *cost, struct znav_vec2 *entry)
{
    struct znav_vec2 here = znavi_entry(s, current);
    double unit = znavi_unit_cost(s->nav, current);
    const struct znav_offmesh_link *link;
    struct znav_vec3 out;
    struct znav_vec3 in;
    int forward;
    if (!(step & ZNAV_STEP_LINK)) {
        const struct znav_portal *p = &s->nav->mesh->portals[step];
        *entry = znavi_midpoint(s->nav->mesh, step);
        *cost = znav_distance(here, *entry) * unit;
        return p->polygon_a == current ? p->polygon_b : p->polygon_a;
    }
    link = &s->nav->links[step & ~ZNAV_STEP_LINK];
    forward = link->from_polygon == current;
    out = forward ? link->from : link->to;
    in = forward ? link->to : link->from;
    *entry = (struct znav_vec2){in.x, in.y};
    *cost = znav_distance(here, (struct znav_vec2){out.x, out.y}) * unit +
            link->cost;
    return forward ? link->to_polygon : link->from_polygon;
}

static enum znav_status znavi_relax(struct znavi_search *s, uint32_t current,
                                    uint32_t step)
{
    struct znav_vec2 entry;
    double cost;
    double h;
    uint32_t next = znavi_edge(s, current, step, &cost, &entry);
    struct znav_node *node = &s->work->nodes[next];
    double g = s->work->nodes[current].g + cost;
    if (node->state == 2 || !znavi_open_polygon(s->nav, next))
        return ZNAV_OK;
    h = znav_distance(entry, s->goal);
    if (next == s->goal_polygon) {
        g += h * znavi_unit_cost(s->nav, next);
        h = 0.0;
    }
    if (!isfinite(g + h))
        return ZNAV_INVALID;
    if (node->state == 1 && g >= node->g)
        return ZNAV_OK;
    node->g = g;
    node->h = h;
    node->f = g + h;
    node->parent = current;
    node->parent_portal = step;
    if (node->state == 1) {
        /* h follows the entry point, so f can rise while g falls. */
        znavi_heap_up(s->work, node->heap_index);
        znavi_heap_down(s->work, node->heap_index);
    } else {
        znavi_heap_push(s->work, next);
    }
    return ZNAV_OK;
}

static enum znav_status znavi_result(const struct znavi_search *s,
                                     struct znav_corridor *corridor)
{
    const struct znav_node *nodes = s->work->nodes;
    size_t count = 1;
    size_t i;
    uint32_t at;
    for (at = s->goal_polygon; at != s->start_polygon; at = nodes[at].parent)
        count++;
    if (!corridor->polygons || corridor->capacity < count ||
        (count > 1 && !corridor->steps))
        return ZNAV_NO_SPACE;
    at = s->goal_polygon;
    for (i = count - 1; i > 0; i--) {
        corridor->polygons[i] = at;
        corridor->steps[i - 1] = nodes[at].parent_portal;
        at = nodes[at].parent;
    }
    corridor->polygons[0] = at;
    corridor->count = count;
    return ZNAV_OK;
}

static enum znav_status znavi_run(struct znavi_search *s,
                                  struct znav_corridor *corridor)
{
    struct znav_workspace *work = s->work;
    znavi_work_reset(work, s->nav->mesh->polygon_count);
    work->nodes[s->start_polygon].g = 0.0;
    work->nodes[s->start_polygon].h = znav_distance(s->start, s->goal);
    work->nodes[s->start_polygon].f = work->nodes[s->start_polygon].h;
    znavi_heap_push(work, s->start_polygon);
    while (work->open_size > 0) {
        uint32_t current = znavi_heap_pop(work);
        uint32_t edge;
        if (current == s->goal_polygon)
            return znavi_result(s, corridor);
        work->nodes[current].state = 2;
        for (edge = s->nav->adjacency_start[current];
             edge < s->nav->adjacency_start[current + 1]; edge++) {
            enum znav_status status =
                znavi_relax(s, current, s->nav->adjacency[edge]);
            if (status != ZNAV_OK)
                return status;
        }
    }
    return ZNAV_UNREACHABLE;
}

static int znavi_query_ok(const struct znav_navmesh *nav,
                          const struct znav_vec3 *start,
                          const struct znav_vec3 *goal,
                          struct znav_workspace *work)
{
    if (!nav || !nav->mesh || !nav->built || !nav->adjacency_start ||
        !start || !goal)
        return 0;
    if (!nav->adjacency && nav->adjacency_start[nav->mesh->polygon_count])
        return 0;
    return isfinite(start->x + start->y + start->z) &&
           isfinite(goal->x + goal->y + goal->z) &&
           znavi_work_valid(work, nav->mesh->polygon_count);
}

enum znav_status znav_mesh_find_corridor(const struct znav_navmesh *nav,
                                         const struct znav_vec3 *start,
                                         const struct znav_vec3 *goal,
                                         struct znav_workspace *work,
                                         struct znav_corridor *corridor)
{
    struct znavi_search s = {.nav = nav, .work = work};
    if (!corridor)
        return ZNAV_INVALID;
    corridor->count = 0;
    if (!znavi_query_ok(nav, start, goal, work))
        return ZNAV_INVALID;
    s.start = (struct znav_vec2){start->x, start->y};
    s.goal = (struct znav_vec2){goal->x, goal->y};
    s.start_polygon = znav_mesh_locate(nav, start);
    s.goal_polygon = znav_mesh_locate(nav, goal);
    if (s.start_polygon == ZNAV_NO_POLYGON ||
        s.goal_polygon == ZNAV_NO_POLYGON ||
        !znavi_open_polygon(nav, s.start_polygon) ||
        !znavi_open_polygon(nav, s.goal_polygon))
        return ZNAV_UNREACHABLE;
    return znavi_run(&s, corridor);
}
