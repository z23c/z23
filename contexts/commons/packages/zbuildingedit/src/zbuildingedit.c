/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

static void seed_floor(zbe_building *b, unsigned index)
{
    zbe_floor *f = &b->floors[index];
    memset(f, 0, sizeof *f);
    f->room_count = 1;
    f->rooms[0] = (zbe_room){1, ZBE_LOBBY, 0, b->width_m, 0, b->depth_m};
}

bool zbe_init(zbe_building *b, double width_m, double depth_m, double story_h_m,
              unsigned stories, zbe_roof roof, double min_room_m)
{
    zbe_building next;
    memset(&next, 0, sizeof next);
    next.width_m = width_m;
    next.depth_m = depth_m;
    next.story_h_m = story_h_m;
    next.min_room_m = min_room_m;
    next.story_count = stories;
    next.roof = roof;
    if (!b || !zbe_dimensions(&next))
        return false;
    for (unsigned i = 0; i < stories; ++i)
        seed_floor(&next, i);
    memcpy(b, &next, sizeof next);
    return true;
}

bool zbe_history_init(zbe_history *h, zbe_building *b, zbe_building *entries, size_t capacity)
{
    if (!h || !entries || !capacity || capacity > SIZE_MAX / sizeof *entries || !zbe_geometry(b))
        return false;
    *h = (zbe_history){b, entries, capacity, 0, 0};
    return true;
}

static bool history_valid(const zbe_building *b, const zbe_history *h)
{
    return b && h && h->building == b && h->entries && h->cursor <= h->count &&
           h->count <= h->capacity;
}

static bool can_edit(const zbe_building *b, const zbe_history *h)
{
    return history_valid(b, h) && h->cursor < h->capacity && zbe_geometry(b);
}

static bool commit_edit(zbe_building *b, zbe_history *h, const zbe_building *next)
{
    if (!zbe_geometry(next))
        return false;
    memcpy(&h->entries[h->cursor], b, sizeof *b);
    memcpy(b, next, sizeof *b);
    h->count = ++h->cursor;
    return true;
}

static void exchange(zbe_building *b, zbe_building *entry)
{
    zbe_building saved;
    memcpy(&saved, b, sizeof saved);
    memcpy(b, entry, sizeof *b);
    memcpy(entry, &saved, sizeof *entry);
}

bool zbe_undo(zbe_building *b, zbe_history *h)
{
    if (!history_valid(b, h) || !h->cursor)
        return false;
    exchange(b, &h->entries[--h->cursor]);
    return true;
}

bool zbe_redo(zbe_building *b, zbe_history *h)
{
    if (!history_valid(b, h) || h->cursor == h->count)
        return false;
    exchange(b, &h->entries[h->cursor++]);
    return true;
}

static void split_openings(zbe_building *b, unsigned floor, const zbe_room *old,
                           const zbe_room *high, zbe_axis along, double cut)
{
    zbe_floor *f = &b->floors[floor];
    for (unsigned i = 0; i < f->opening_count; ++i) {
        zbe_opening *o = &f->openings[i];
        if (o->room_id != old->room_id)
            continue;
        zbe_wall wall = zbe_room_wall(b, old, o->edge);
        if (wall.along == along) {
            double start = zbe_opening_span(wall, o).lo;
            if (start >= cut) {
                o->room_id = high->room_id;
                o->offset_m = start - cut;
            }
        } else if (o->edge == ZBE_EAST || o->edge == ZBE_NORTH) {
            o->room_id = high->room_id;
        }
    }
}

static void split_landings(zbe_building *b, unsigned floor, uint32_t old_id,
                           uint32_t high_id, zbe_axis along, double cut)
{
    for (unsigned i = 0; i < b->stair_count; ++i) {
        zbe_stair *s = &b->stairs[i];
        double start = along == ZBE_X ? s->x0 : s->z0;
        if (start < cut)
            continue;
        if (s->lower_floor == floor && s->lower_room_id == old_id)
            s->lower_room_id = high_id;
        if (s->lower_floor + 1 == floor && s->upper_room_id == old_id)
            s->upper_room_id = high_id;
    }
}

bool zbe_split_room(zbe_building *b, zbe_history *h, unsigned floor, uint32_t room_id,
                    zbe_axis along, double cut, uint32_t high_id, zbe_usage high_usage)
{
    if (!can_edit(b, h) || floor >= b->story_count || (along != ZBE_X && along != ZBE_Z))
        return false;
    const zbe_floor *f = &b->floors[floor];
    int index = zbe_room_index(f, room_id);
    if (index < 0 || f->room_count == ZBE_MAX_ROOMS)
        return false;
    zbe_building next;
    memcpy(&next, b, sizeof next);
    zbe_floor *target = &next.floors[floor];
    zbe_room *low = &target->rooms[index];
    zbe_room *high = &target->rooms[target->room_count++];
    *high = *low;
    high->room_id = high_id;
    high->usage = high_usage;
    if (along == ZBE_X) {
        low->x1 = cut;
        high->x0 = cut;
    } else {
        low->z1 = cut;
        high->z0 = cut;
    }
    split_openings(&next, floor, &f->rooms[index], high, along, cut);
    split_landings(&next, floor, room_id, high_id, along, cut);
    return commit_edit(b, h, &next);
}

bool zbe_set_room_usage(zbe_building *b, zbe_history *h, unsigned floor, uint32_t room_id,
                        zbe_usage usage)
{
    if (!can_edit(b, h) || floor >= b->story_count)
        return false;
    int index = zbe_room_index(&b->floors[floor], room_id);
    if (index < 0)
        return false;
    zbe_building next;
    memcpy(&next, b, sizeof next);
    next.floors[floor].rooms[index].usage = usage;
    return commit_edit(b, h, &next);
}

bool zbe_place_opening(zbe_building *b, zbe_history *h, unsigned floor, const zbe_opening *o)
{
    if (!o || !can_edit(b, h) || floor >= b->story_count)
        return false;
    if (b->floors[floor].opening_count == ZBE_MAX_OPENINGS)
        return false;
    zbe_building next;
    memcpy(&next, b, sizeof next);
    zbe_floor *f = &next.floors[floor];
    f->openings[f->opening_count++] = *o;
    return commit_edit(b, h, &next);
}

bool zbe_add_stair(zbe_building *b, zbe_history *h, const zbe_stair *s)
{
    if (!s || !can_edit(b, h) || b->stair_count == ZBE_MAX_STAIRS)
        return false;
    zbe_building next;
    memcpy(&next, b, sizeof next);
    next.stairs[next.stair_count++] = *s;
    return commit_edit(b, h, &next);
}

bool zbe_set_stories(zbe_building *b, zbe_history *h, unsigned stories)
{
    if (!zbe_story_count(stories) || !history_valid(b, h) || !zbe_geometry(b))
        return false;
    if (stories == b->story_count)
        return true;
    if (h->cursor == h->capacity)
        return false;
    zbe_building next;
    memcpy(&next, b, sizeof next);
    for (unsigned i = b->story_count; i < stories; ++i)
        seed_floor(&next, i);
    for (unsigned i = stories; i < b->story_count; ++i)
        memset(&next.floors[i], 0, sizeof next.floors[i]);
    next.stair_count = 0;
    for (unsigned i = 0; i < b->stair_count; ++i)
        if (b->stairs[i].lower_floor < stories - 1)
            next.stairs[next.stair_count++] = b->stairs[i];
    for (unsigned i = next.stair_count; i < b->stair_count; ++i)
        memset(&next.stairs[i], 0, sizeof next.stairs[i]);
    next.story_count = stories;
    return commit_edit(b, h, &next);
}
