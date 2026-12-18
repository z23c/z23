/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztn_internal.h"
#include <float.h>
#include <math.h>

struct search {
    const ztn_net *net;
    struct ztn_index index;
    ztn_scratch work;
    uint32_t vehicle_class;
    size_t heap_size;
};

static bool comes_first(const struct search *s, size_t a, size_t b)
{
    double a_score = s->work.edges[a].score, b_score = s->work.edges[b].score;
    if (a_score != b_score) return a_score < b_score;
    /* Each arrival edge has a unique ID, including at a shared node. */
    return s->net->edges[a].edge_id < s->net->edges[b].edge_id;
}

static void heap_place(struct search *s, size_t position, size_t edge)
{
    s->work.edges[position].heap_edge = edge;
    s->work.edges[edge].heap_index = position;
}

static void heap_update(struct search *s, size_t edge)
{
    ztn_edge_work *work = s->work.edges;
    size_t pos = work[edge].heap_index;
    if (pos == ZTN_NONE) pos = s->heap_size++;
    while (pos > 0) {
        size_t parent = (pos - 1) / 2;
        size_t parent_edge = work[parent].heap_edge;
        if (!comes_first(s, edge, parent_edge)) break;
        heap_place(s, pos, parent_edge);
        pos = parent;
    }
    heap_place(s, pos, edge);
}

static size_t heap_pop(struct search *s)
{
    ztn_edge_work *work = s->work.edges;
    size_t first = work[0].heap_edge;
    work[first].heap_index = ZTN_NONE;
    size_t last = work[--s->heap_size].heap_edge;
    if (!s->heap_size) return first;

    size_t pos = 0;
    while (pos < s->heap_size / 2) {
        size_t child = 2 * pos + 1;
        size_t next = work[child].heap_edge;
        if (child + 1 < s->heap_size && comes_first(s, work[child + 1].heap_edge, next))
            next = work[++child].heap_edge;
        if (!comes_first(s, next, last)) break;
        heap_place(s, pos, next);
        pos = child;
    }
    heap_place(s, pos, last);
    return first;
}

static double estimate(const struct search *s, size_t node, size_t goal)
{
    if (s->index.max_speed == 0.0 || s->index.distance_scale == 0.0) return 0.0;
    double distance = ztn_distance(&s->net->nodes[node], &s->net->nodes[goal]);
    if (!isfinite(distance)) return 0.0;
    /* Round down through the projection, including at subnormal magnitudes. */
    double scaled = nextafter(distance * s->index.distance_scale, 0.0);
    double time = (scaled / s->index.max_speed) * (1.0 - 8.0 * DBL_EPSILON);
    return isfinite(time) ? nextafter(time, 0.0) : 0.0;
}

static void prepare_search(struct search *s, size_t goal)
{
    const ztn_net *net = s->net;
    for (size_t i = 0; i < net->node_count; ++i)
        s->work.nodes[i] = (ztn_node_work){ZTN_NONE, estimate(s, i, goal)};
    for (size_t i = 0; i < net->edge_count; ++i) {
        const ztn_edge *e = &net->edges[i];
        size_t from = ztn_node_index(net, e->from_node);
        size_t to = ztn_node_index(net, e->to_node);
        s->work.edges[i] = (ztn_edge_work){
            .next_edge = s->work.nodes[from].first_edge, .to = to,
            .heap_index = ZTN_NONE, .time = ztn_edge_time(net, e)
        };
        s->work.nodes[from].first_edge = i;
    }
}

static void relax(struct search *s, size_t in, size_t out)
{
    const ztn_edge *e = &s->net->edges[out];
    if (e->closed_flag || !(e->vehicle_class_mask & s->vehicle_class)) return;

    double elapsed = 0.0;
    if (in != ZTN_NONE) {
        const ztn_turn *t = ztn_lookup_turn(s->net, s->net->edges[in].edge_id, e->edge_id);
        if (t && !(t->allowed_mask & s->vehicle_class)) return;
        elapsed = s->work.edges[in].elapsed;
        if (t) elapsed += t->turn_penalty_s;
    }

    ztn_edge_work *w = &s->work.edges[out];
    elapsed += w->time;
    if (w->reached && elapsed >= w->elapsed) return;
    w->reached = true;
    w->predecessor = in;
    w->elapsed = elapsed;
    w->score = elapsed + s->work.nodes[w->to].estimate;
    heap_update(s, out);
}

static void expand(struct search *s, size_t node, size_t in)
{
    for (size_t out = s->work.nodes[node].first_edge; out != ZTN_NONE;
         out = s->work.edges[out].next_edge)
        relax(s, in, out);
}

static enum zcontract_err write_route(const struct search *s, size_t last, ztn_route *route)
{
    double time = s->work.edges[last].elapsed;
    if (!isfinite(time)) return ZCONTRACT_OVERFLOW;
    size_t count = 0;
    for (size_t i = last; i != ZTN_NONE; i = s->work.edges[i].predecessor)
        ++count;
    if (route->capacity < count) return ZCONTRACT_CAPACITY;
    for (size_t i = last, j = count; i != ZTN_NONE; i = s->work.edges[i].predecessor)
        route->edge_ids[--j] = s->net->edges[i].edge_id;
    route->count = count;
    route->travel_time_s = time;
    return ZCONTRACT_OK;
}

enum zcontract_err ztn_find_route(const ztn_net *net, uint32_t start_node,
                                 uint32_t goal_node, uint32_t vehicle_class,
                                 ztn_scratch scratch, ztn_route *route)
{
    if (!vehicle_class || (vehicle_class & (vehicle_class - 1))) return ZCONTRACT_INVALID_ARG;
    struct search s = {.net = net, .work = scratch, .vehicle_class = vehicle_class};
    enum zcontract_err status = ztn_validate(net, scratch, route, &s.index);
    if (status != ZCONTRACT_OK) return status;
    size_t start = ztn_node_index(net, start_node);
    size_t goal = ztn_node_index(net, goal_node);
    if (start == ZTN_NONE || goal == ZTN_NONE) return ZCONTRACT_INVALID_ARG;
    if (start == goal) {
        route->count = 0;
        route->travel_time_s = 0.0;
        return ZCONTRACT_OK;
    }

    prepare_search(&s, goal);
    expand(&s, start, ZTN_NONE);
    while (s.heap_size) {
        size_t edge = heap_pop(&s), node = s.work.edges[edge].to;
        if (node == goal) return write_route(&s, edge, route);
        expand(&s, node, edge);
    }
    return ZCONTRACT_NOT_FOUND;
}
