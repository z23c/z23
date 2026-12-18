// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
// Spanning-tree doorways over shared walls, then exterior windows.
#include "zbld_internal.h"

struct wall {
    enum zbld_side side; // side of the first room
    int32_t line, lo, hi;
};

static int32_t least(int32_t a, int32_t b) { return a < b ? a : b; }
static int32_t most(int32_t a, int32_t b) { return a > b ? a : b; }

static bool shared_wall(struct zbld_box a, struct zbld_box b, struct wall *w)
{
    if (a.x1 == b.x0 || b.x1 == a.x0) {
        bool east = a.x1 == b.x0;
        *w = (struct wall){east ? ZBLD_EAST : ZBLD_WEST, east ? a.x1 : a.x0,
                           most(a.y0, b.y0), least(a.y1, b.y1)};
    } else if (a.y1 == b.y0 || b.y1 == a.y0) {
        bool north = a.y1 == b.y0;
        *w = (struct wall){north ? ZBLD_NORTH : ZBLD_SOUTH, north ? a.y1 : a.y0,
                           most(a.x0, b.x0), least(a.x1, b.x1)};
    } else {
        return false;
    }
    return w->hi > w->lo;
}

// A stairwell opens only from its floor landing, the wall facing the street.
static bool passable(const struct zbld_job *j, uint32_t from, uint32_t to, struct wall *w)
{
    const struct zbld_room *a = &j->b->store.rooms[from], *b = &j->b->store.rooms[to];
    if (!shared_wall(zbld_box_of(&a->area), zbld_box_of(&b->area), w) ||
        w->hi - w->lo < j->door + 2 * ZBLD_JAMB)
        return false;
    if (a->role == ZBLD_STAIRWELL)
        return w->side == ZBLD_SOUTH;
    return b->role != ZBLD_STAIRWELL || w->side == ZBLD_NORTH;
}

static enum zbld_status add_door(struct zbld_job *j, int32_t room, int32_t other,
                                 const struct wall *w)
{
    struct zbld_building *b = j->b;
    if (b->door_count >= b->store.door_cap)
        return ZBLD_NO_CAPACITY;
    b->store.doors[b->door_count++] = (struct zbld_door){
        room, other, w->side, zbld_to_m(w->line),
        zbld_to_m(w->lo + (w->hi - w->lo - j->door) / 2), zbld_to_m(j->door)};
    return ZBLD_OK;
}

// Ground floor enters from the street; upper floors enter from the stairs.
static enum zbld_status root_of(struct zbld_job *j, uint32_t first, uint32_t *root)
{
    const struct zbld_building *b = j->b;
    for (uint32_t i = first; i < b->room_count; ++i) {
        const struct zbld_room *r = &b->store.rooms[i];
        if (r->floor == 0 && r->role == ZBLD_ENTRY_HALL) {
            struct zbld_box box = zbld_box_of(&r->area);
            struct wall front = {ZBLD_SOUTH, 0, box.x0, box.x1};
            *root = i;
            return add_door(j, (int32_t)i, ZBUILDING_OUTSIDE, &front);
        }
        if (r->floor > 0 && r->role == ZBLD_STAIRWELL) {
            *root = i;
            return ZBLD_OK;
        }
    }
    return ZBLD_UNREACHABLE;
}

// Breadth-first search places exactly one door per newly reached room.
enum zbld_status zbld_connect_floor(struct zbld_job *j, uint32_t first)
{
    bool seen[ZBLD_MAX_ROOMS] = {false};
    uint32_t queue[ZBLD_MAX_ROOMS], root = 0, tail = 0;
    enum zbld_status status = root_of(j, first, &root);
    if (status != ZBLD_OK)
        return status;
    seen[root] = true;
    queue[tail++] = root;
    for (uint32_t head = 0; head < tail; ++head) {
        uint32_t from = queue[head];
        if (from != root && j->b->store.rooms[from].role == ZBLD_STAIRWELL)
            continue;
        for (uint32_t to = first; to < j->b->room_count; ++to) {
            struct wall w;
            if (seen[to] || !passable(j, from, to, &w))
                continue;
            status = add_door(j, (int32_t)from, (int32_t)to, &w);
            if (status != ZBLD_OK)
                return status;
            seen[to] = true;
            queue[tail++] = to;
        }
    }
    return tail == j->b->room_count - first ? ZBLD_OK : ZBLD_UNREACHABLE;
}

static bool has_front_door(const struct zbld_building *b, uint32_t room, enum zbld_side side)
{
    for (uint32_t i = 0; i < b->door_count; ++i) {
        const struct zbld_door *d = &b->store.doors[i];
        if (d->other == ZBUILDING_OUTSIDE && d->room == (int32_t)room && d->side == side)
            return true;
    }
    return false;
}

static enum zbld_status add_window(struct zbld_job *j, uint32_t room, const struct wall *w)
{
    struct zbld_building *b = j->b;
    int32_t width = least(1200, w->hi - w->lo - 600);
    if (width < 600 || has_front_door(b, room, w->side))
        return ZBLD_OK;
    if (b->window_count >= b->store.window_cap)
        return ZBLD_NO_CAPACITY;
    b->store.windows[b->window_count++] = (struct zbld_window){
        (int32_t)room, w->side, zbld_to_m(w->line),
        zbld_to_m(w->lo + (w->hi - w->lo - width) / 2), zbld_to_m(width),
        zbld_to_m(ZBLD_SILL), zbld_to_m(ZBLD_HEADER)};
    return ZBLD_OK;
}

static enum zbld_status room_windows(struct zbld_job *j, uint32_t room)
{
    struct zbld_box r = zbld_box_of(&j->b->store.rooms[room].area);
    const struct wall walls[4] = {
        {ZBLD_SOUTH, r.y0, r.x0, r.x1}, {ZBLD_EAST, r.x1, r.y0, r.y1},
        {ZBLD_NORTH, r.y1, r.x0, r.x1}, {ZBLD_WEST, r.x0, r.y0, r.y1}};
    const bool outside[4] = {r.y0 == 0, r.x1 == j->width, r.y1 == j->depth, r.x0 == 0};
    enum zbld_status status = ZBLD_OK;
    for (int side = 0; side < 4 && status == ZBLD_OK; ++side)
        if (outside[side])
            status = add_window(j, room, &walls[side]);
    return status;
}

enum zbld_status zbld_place_windows(struct zbld_job *j, uint32_t first)
{
    enum zbld_status status = ZBLD_OK;
    for (uint32_t i = first; i < j->b->room_count && status == ZBLD_OK; ++i)
        if (j->b->store.rooms[i].role != ZBLD_STAIRWELL)
            status = room_windows(j, i);
    return status;
}
