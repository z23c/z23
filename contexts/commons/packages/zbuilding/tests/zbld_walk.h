// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
// Grid walk proving that fixtures never cut one doorway off from another.
#ifndef ZBLD_WALK_H
#define ZBLD_WALK_H

#include <assert.h>
#include "zbuilding/zbuilding.h"

enum { ZT_GRID = 140 }; // 50 mm cells cover a 7 m room

static struct zbld_rect zt_swing(const struct zbld_door *d)
{
    double a = d->start, b = d->start + d->width;
    if (d->side == ZBLD_EAST || d->side == ZBLD_WEST)
        return (struct zbld_rect){d->line - d->width, a, d->line + d->width, b};
    return (struct zbld_rect){a, d->line - d->width, b, d->line + d->width};
}

// A walker of radius 250 mm stands half a metre inside each doorway.
static void zt_stand(const struct zbld_rect *r, const struct zbld_door *d,
                     double *x, double *y)
{
    double mid = d->start + d->width / 2;
    bool vertical = d->side == ZBLD_EAST || d->side == ZBLD_WEST;
    double inward = (vertical ? r->x0 : r->y0) == d->line ? 0.5 : -0.5;
    *x = vertical ? d->line + inward : mid;
    *y = vertical ? mid : d->line + inward;
}

static bool zt_free(const struct zbld_building *b, int32_t room, double x, double y)
{
    const struct zbld_rect *r = &b->store.rooms[room].area;
    if (x < r->x0 + 0.25 || x > r->x1 - 0.25 || y < r->y0 + 0.25 || y > r->y1 - 0.25)
        return false;
    for (uint32_t i = 0; i < b->fixture_count; ++i) {
        const struct zbld_fixture *f = &b->store.fixtures[i];
        if (f->room == room && x > f->area.x0 - 0.25 && x < f->area.x1 + 0.25 &&
            y > f->area.y0 - 0.25 && y < f->area.y1 + 0.25)
            return false;
    }
    return true;
}

static void zt_flood(const struct zbld_building *b, int32_t room, int start,
                     unsigned char *seen)
{
    static int queue[ZT_GRID * ZT_GRID];
    const struct zbld_rect *r = &b->store.rooms[room].area;
    int tail = 0;
    queue[tail++] = start;
    seen[start] = 1;
    for (int head = 0; head < tail; ++head) {
        int cx = queue[head] % ZT_GRID, cy = queue[head] / ZT_GRID;
        const int nx[] = {cx + 1, cx - 1, cx, cx}, ny[] = {cy, cy, cy + 1, cy - 1};
        for (int k = 0; k < 4; ++k) {
            if (nx[k] < 0 || ny[k] < 0 || nx[k] >= ZT_GRID || ny[k] >= ZT_GRID)
                continue;
            int at = ny[k] * ZT_GRID + nx[k];
            if (!seen[at] && zt_free(b, room, r->x0 + nx[k] * 0.05,
                                     r->y0 + ny[k] * 0.05)) {
                seen[at] = 1;
                queue[tail++] = at;
            }
        }
    }
}

static void zt_walk_room(const struct zbld_building *b, int32_t room)
{
    static unsigned char seen[ZT_GRID * ZT_GRID];
    const struct zbld_rect *r = &b->store.rooms[room].area;
    bool started = false;
    for (int i = 0; i < ZT_GRID * ZT_GRID; ++i)
        seen[i] = 0;
    for (uint32_t i = 0; i < b->door_count; ++i) {
        const struct zbld_door *d = &b->store.doors[i];
        if (d->room != room && d->other != room)
            continue;
        double x, y;
        zt_stand(r, d, &x, &y);
        int at = (int)((y - r->y0) / 0.05 + 0.5) * ZT_GRID +
                 (int)((x - r->x0) / 0.05 + 0.5);
        assert(zt_free(b, room, x, y));
        if (!started)
            zt_flood(b, room, at, seen);
        started = true;
        assert(seen[at]);
    }
    assert(started);
}

static void zt_walkable(const struct zbld_building *b)
{
    for (uint32_t i = 0; i < b->room_count; ++i)
        zt_walk_room(b, (int32_t)i);
}

#endif
