/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Funnel string-pulling shared by the flat mesh and navigation mesh APIs. */
#include "znav/znav.h"
#include "znav_internal.h"

enum { ZNAVI_RIGHT = 0, ZNAVI_LEFT = 1 };

struct znavi_side {
    struct znav_vec2 point;
    uint32_t vertex;
    size_t index;
};

struct znavi_funnel {
    const struct znav_mesh *mesh;
    const struct znav_vec2 *start;
    const struct znav_vec2 *goal;
    const uint32_t *polygons;
    const uint32_t *portal_ids;
    size_t portal_count;
    struct znav_vec2 apex;
    struct znavi_side side[2];
};

static double znavi_tri_area(struct znav_vec2 a, struct znav_vec2 b,
                             struct znav_vec2 c)
{
    return (c.x - a.x) * (b.y - a.y) - (b.x - a.x) * (c.y - a.y);
}

static int znavi_same_point(struct znav_vec2 a, struct znav_vec2 b)
{
    return a.x == b.x && a.y == b.y;
}

/* Portal at: 0 is the start, portal_count + 1 the goal. */
static void znavi_endpoints(const struct znavi_funnel *f, size_t at,
                            struct znavi_side out[2])
{
    const struct znav_portal *p;
    int forward;
    if (at == 0 || at == f->portal_count + 1) {
        out[0] = (struct znavi_side){at == 0 ? *f->start : *f->goal,
                                     UINT32_MAX, at};
        out[1] = out[0];
        return;
    }
    p = &f->mesh->portals[f->portal_ids[at - 1]];
    forward = p->polygon_a == f->polygons[at - 1];
    out[ZNAVI_LEFT].vertex = forward ? p->vertex_a : p->vertex_b;
    out[ZNAVI_RIGHT].vertex = forward ? p->vertex_b : p->vertex_a;
    for (int i = 0; i < 2; i++) {
        out[i].point = f->mesh->vertices[out[i].vertex];
        out[i].index = at;
    }
}

/* Narrows one side of the funnel. Returns 1 when that side crossed the
 * other, so the other side's point is the next corner. */
static int znavi_narrow(struct znavi_funnel *f, int which,
                        const struct znavi_side *next)
{
    double sign = which == ZNAVI_RIGHT ? 1.0 : -1.0;
    struct znavi_side *mine = &f->side[which];
    const struct znavi_side *other = &f->side[1 - which];
    if (!(sign * znavi_tri_area(f->apex, mine->point, next->point) <= 0.0))
        return 0;
    if (znavi_same_point(f->apex, mine->point) ||
        sign * znavi_tri_area(f->apex, other->point, next->point) > 0.0) {
        *mine = *next;
        return 0;
    }
    return 1;
}

/* Returns the side that became a corner, or -1. */
static int znavi_advance(struct znavi_funnel *f, size_t at)
{
    struct znavi_side next[2];
    znavi_endpoints(f, at, next);
    if (znavi_narrow(f, ZNAVI_RIGHT, &next[ZNAVI_RIGHT]))
        return ZNAVI_LEFT;
    if (znavi_narrow(f, ZNAVI_LEFT, &next[ZNAVI_LEFT]))
        return ZNAVI_RIGHT;
    return -1;
}

/* True when point lies on the segment of portal, within locate tolerance. */
static int znavi_on_portal(const struct znav_mesh *mesh, uint32_t portal,
                           struct znav_vec2 point)
{
    const struct znav_portal *p = &mesh->portals[portal];
    struct znav_vec2 a = mesh->vertices[p->vertex_a];
    struct znav_vec2 b = mesh->vertices[p->vertex_b];
    double dx = b.x - a.x;
    double dy = b.y - a.y;
    double length = dx * dx + dy * dy;
    double t = length > 0.0
        ? ((point.x - a.x) * dx + (point.y - a.y) * dy) / length : 0.0;
    t = t < 0.0 ? 0.0 : t > 1.0 ? 1.0 : t;
    return hypot(point.x - a.x - t * dx, point.y - a.y - t * dy) <= 1.0e-9;
}

enum znav_status znavi_funnel_run(const struct znav_mesh *mesh,
                                  const struct znav_vec2 *start,
                                  const struct znav_vec2 *goal,
                                  const uint32_t *polygons,
                                  const uint32_t *portal_ids,
                                  size_t portal_count,
                                  struct znavi_sink *sink)
{
    /* An end on the portal next to it already touches the neighbour, and a
     * funnel apex on a portal is degenerate: drop those portals. */
    while (portal_count > 0 && znavi_on_portal(mesh, portal_ids[0], *start)) {
        polygons++;
        portal_ids++;
        portal_count--;
    }
    while (portal_count > 0 &&
           znavi_on_portal(mesh, portal_ids[portal_count - 1], *goal))
        portal_count--;
    struct znavi_funnel f = {mesh, start, goal, polygons, portal_ids,
                             portal_count, *start,
                             {{*start, UINT32_MAX, 0},
                              {*start, UINT32_MAX, 0}}};
    size_t i = 1;
    size_t restarts = 0;
    enum znav_status status = sink->emit(sink, *start, UINT32_MAX);
    while (status == ZNAV_OK && i <= portal_count + 1) {
        int corner = znavi_advance(&f, i);
        struct znavi_side turn;
        if (corner < 0) {
            i++;
            continue;
        }
        turn = f.side[corner];
        status = sink->emit(sink, turn.point, turn.vertex);
        f.apex = turn.point;
        f.side[ZNAVI_RIGHT] = turn;
        f.side[ZNAVI_LEFT] = turn;
        i = turn.index + 1;
        /* A corner index never repeats on valid geometry. */
        if (++restarts > portal_count + 1)
            return ZNAV_INVALID;
    }
    if (status != ZNAV_OK)
        return status;
    return sink->emit(sink, *goal, UINT32_MAX);
}

struct znavi_flat_sink {
    struct znavi_sink sink;
    struct znav_vec2 *output;
    size_t capacity;
    size_t *count;
};

static enum znav_status znavi_flat_emit(struct znavi_sink *sink,
                                        struct znav_vec2 point,
                                        uint32_t vertex)
{
    struct znavi_flat_sink *flat = (struct znavi_flat_sink *)sink;
    (void)vertex;
    if (*flat->count > 0 &&
        znavi_same_point(flat->output[*flat->count - 1], point))
        return ZNAV_OK;
    if (*flat->count >= flat->capacity)
        return ZNAV_NO_SPACE;
    flat->output[(*flat->count)++] = point;
    return ZNAV_OK;
}

static int znavi_corridor_valid(const struct znav_mesh *mesh,
                                const uint32_t *polygons, size_t polygon_count,
                                const uint32_t *portal_ids, size_t portal_count)
{
    size_t i;
    if (!polygons || polygon_count == 0 || polygon_count != portal_count + 1 ||
        (portal_count > 0 && !portal_ids))
        return 0;
    for (i = 0; i < polygon_count; i++) {
        const struct znav_portal *p;
        if (polygons[i] >= mesh->polygon_count ||
            mesh->polygons[polygons[i]].weight == 0.0)
            return 0;
        if (i + 1 == polygon_count)
            break;
        if (portal_ids[i] >= mesh->portal_count)
            return 0;
        p = &mesh->portals[portal_ids[i]];
        if (!((p->polygon_a == polygons[i] && p->polygon_b == polygons[i + 1]) ||
              (p->polygon_b == polygons[i] && p->polygon_a == polygons[i + 1])))
            return 0;
    }
    return 1;
}

enum znav_status znav_smooth_path(const struct znav_mesh *mesh,
                                  const struct znav_vec2 *start,
                                  const struct znav_vec2 *goal,
                                  const uint32_t *polygons,
                                  size_t polygon_count,
                                  const uint32_t *portal_ids,
                                  size_t portal_count,
                                  struct znav_vec2 *output,
                                  size_t output_capacity,
                                  size_t *output_count)
{
    struct znavi_flat_sink flat = {{znavi_flat_emit}, output,
                                   output_capacity, output_count};
    if (!output_count)
        return ZNAV_INVALID;
    *output_count = 0;
    if (!znavi_mesh_valid(mesh) || !znav_finite_vec(start) ||
        !znav_finite_vec(goal) || !output ||
        !znavi_corridor_valid(mesh, polygons, polygon_count, portal_ids,
                              portal_count))
        return ZNAV_INVALID;
    return znavi_funnel_run(mesh, start, goal, polygons, portal_ids,
                            portal_count, &flat.sink);
}
