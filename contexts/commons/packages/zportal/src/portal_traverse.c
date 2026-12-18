/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Level-ordered fixed-point traversal. Each room keeps the union of every
 * rectangle that reaches it and is revisited only when that union grows,
 * so loops terminate and no recursion is needed.
 */
#include "zprt_internal.h"

typedef struct walk {
    const zprt_graph *g;
    const zprt_camera *cam;
    zprt_room_vis *rooms;
    zprt_result res;
} walk;

static bool merge_rect(zprt_room_vis *room, const zprt_rect *r)
{
    if (!room->visible) {
        room->rect = *r;
        return true;
    }
    zprt_rect u = {fminf(room->rect.min_x, r->min_x),
                   fminf(room->rect.min_y, r->min_y),
                   fmaxf(room->rect.max_x, r->max_x),
                   fmaxf(room->rect.max_y, r->max_y)};
    bool grew = u.min_x < room->rect.min_x || u.min_y < room->rect.min_y ||
                u.max_x > room->rect.max_x || u.max_y > room->rect.max_y;
    room->rect = u;
    return grew;
}

/* Can a sight line cross this portal when leaving room `from`? */
static bool passable(const zprt_camera *cam, const zprt_portal *p,
                     uint32_t from)
{
    if (!p->desc.open)
        return false;
    double dist = zprt_box_distance(&p->bounds, cam->eye);
    if (p->desc.max_view_dist > 0.0f && dist > p->desc.max_view_dist)
        return false;
    double side = (double)p->normal.x * cam->eye.x +
                  (double)p->normal.y * cam->eye.y +
                  (double)p->normal.z * cam->eye.z - p->offset;
    return from == p->desc.cell_a ? side <= cam->near_margin
                                  : side >= -cam->near_margin;
}

/* Returns the number of rooms newly appended to next. */
static uint32_t expand(walk *w, uint32_t from, uint32_t depth, uint32_t *next,
                       uint32_t count)
{
    uint32_t id = w->g->cells[from].first_portal;
    while (id != ZPRT_NONE) {
        const zprt_portal *p = &w->g->portals[id];
        bool is_a = p->desc.cell_a == from;
        uint32_t to = is_a ? p->desc.cell_b : p->desc.cell_a;
        id = is_a ? p->next_a : p->next_b;
        w->res.portals_tested++;
        zprt_rect r;
        if (!passable(w->cam, p, from) ||
            !zprt_project_unchecked(w->cam, p, &w->rooms[from].rect, &r) ||
            !merge_rect(&w->rooms[to], &r))
            continue;
        zprt_room_vis *room = &w->rooms[to];
        if (!room->visible) {
            room->visible = true;
            room->depth = depth;
        }
        if (!room->queued) {
            room->queued = true;
            next[count++] = to;
        }
    }
    return count;
}

/* Depth bound hit: give every room behind open portals the whole viewport.
 * Rooms first reached here get their shortest doorway count from start. */
static void flood_open(walk *w, uint32_t start, uint32_t *queue)
{
    uint32_t head = 0, tail = 0, level_end = 1, next_depth = 1;
    for (uint32_t i = 0; i < w->g->cell_count; i++)
        w->rooms[i].queued = false;
    queue[tail++] = start;
    w->rooms[start].queued = true;
    while (head < tail) {
        if (head == level_end)
            level_end = tail, next_depth++;
        uint32_t from = queue[head++];
        uint32_t id = w->g->cells[from].first_portal;
        while (id != ZPRT_NONE) {
            const zprt_portal *p = &w->g->portals[id];
            bool is_a = p->desc.cell_a == from;
            uint32_t to = is_a ? p->desc.cell_b : p->desc.cell_a;
            id = is_a ? p->next_a : p->next_b;
            zprt_room_vis *room = &w->rooms[to];
            if (!p->desc.open || room->queued)
                continue;
            if (!room->visible)
                room->depth = next_depth;
            room->visible = true;
            room->queued = true;
            room->rect = w->cam->viewport;
            queue[tail++] = to;
        }
    }
    for (uint32_t i = 0; i < w->g->cell_count; i++)
        w->rooms[i].queued = false;
}

static void run(walk *w, uint32_t start, const zprt_traversal *t)
{
    uint32_t n = w->g->cell_count;
    uint32_t *cur = t->work, *next = t->work + n, count = 1;
    for (uint32_t i = 0; i < n; i++)
        w->rooms[i] = (zprt_room_vis){0};
    w->rooms[start] =
        (zprt_room_vis){.rect = w->cam->viewport, .visible = true};
    cur[0] = start;
    /* One extra round detects whether the bound actually cut anything. */
    while (count && w->res.rounds <= t->max_depth) {
        uint32_t made = 0, depth = ++w->res.rounds;
        for (uint32_t i = 0; i < count; i++) {
            w->rooms[cur[i]].queued = false;
            made = expand(w, cur[i], depth, next, made);
        }
        uint32_t *swap = cur;
        cur = next, next = swap, count = made;
    }
    if (w->res.rounds > t->max_depth && count) {
        w->res.truncated = true;
        flood_open(w, start, t->work);
    }
    for (uint32_t i = 0; i < n; i++)
        w->res.visible_count += w->rooms[i].visible;
}

static zprt_status check_buffers(const zprt_graph *g, const zprt_camera *cam,
                                 const zprt_traversal *t,
                                 const zprt_result *out)
{
    const void *ptr[] = {t->rooms, t->work, out, cam, g->cells, g->portals,
                         g, t};
    const size_t len[] = {
        (size_t)t->room_cap * sizeof *t->rooms,
        (size_t)t->work_cap * sizeof *t->work,
        sizeof *out, sizeof *cam,
        (size_t)g->cell_cap * sizeof *g->cells,
        (size_t)g->portal_cap * sizeof *g->portals,
        sizeof *g, sizeof *t};
    /* The first three are written; none may overlap anything else. */
    for (int i = 0; i < 3; i++)
        for (int j = i + 1; j < 8; j++)
            if (zprt_overlaps(ptr[i], len[i], ptr[j], len[j]))
                return ZPRT_ERR_ALIAS;
    return ZPRT_OK;
}

zprt_status zprt_traverse(const zprt_graph *g, const zprt_camera *cam,
                          uint32_t start_cell, const zprt_traversal *t,
                          zprt_result *result_out)
{
    if (!g || !cam || !t || !result_out || !t->rooms || !t->work)
        return ZPRT_ERR_ARG;
    if (start_cell >= g->cell_count)
        return ZPRT_ERR_INDEX;
    if (t->room_cap < g->cell_count || t->work_cap / 2 < g->cell_count)
        return ZPRT_ERR_ARG;
    if (!zprt_camera_valid(cam) || t->max_depth < 1 ||
        t->max_depth > ZPRT_MAX_DEPTH)
        return ZPRT_ERR_CAMERA;
    zprt_status st = check_buffers(g, cam, t, result_out);
    if (st != ZPRT_OK)
        return st;
    walk w = {.g = g, .cam = cam, .rooms = t->rooms};
    run(&w, start_cell, t);
    *result_out = w.res;
    return ZPRT_OK;
}
