/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <math.h>

bool zbe_story_count(unsigned count)
{
    return count >= 1 && count <= ZBE_MAX_STORIES;
}

static bool positive(double value)
{
    return isfinite(value) && value > 0;
}

bool zbe_dimensions(const zbe_building *b)
{
    if (!zbe_story_count(b->story_count) || b->roof < ZBE_FLAT || b->roof > ZBE_MANSARD)
        return false;
    if (!positive(b->min_room_m) || !positive(b->story_h_m) ||
        !positive(b->width_m) || !positive(b->depth_m))
        return false;
    if (b->width_m < b->min_room_m || b->depth_m < b->min_room_m)
        return false;
    return positive(b->width_m * b->depth_m * b->story_count) &&
           positive(2 * (b->width_m + b->depth_m) * b->story_h_m * b->story_count);
}

int zbe_room_index(const zbe_floor *f, uint32_t id)
{
    for (unsigned i = 0; i < f->room_count; ++i)
        if (f->rooms[i].room_id == id)
            return (int)i;
    return -1;
}

static bool interval_overlap(double a0, double a1, double b0, double b1)
{
    return a0 < b1 && b0 < a1;
}

static bool spans_overlap(double a, double a_size, double b, double b_size)
{
    return a <= b ? a_size > b - a : b_size > a - b;
}

static bool inside(double lo, double hi, double outer_lo, double outer_hi)
{
    return lo >= outer_lo && hi <= outer_hi && lo < hi;
}

static bool room_valid(const zbe_building *b, const zbe_room *r)
{
    return r->room_id && r->usage >= ZBE_LIVING && r->usage <= ZBE_HALLWAY &&
           inside(r->x0, r->x1, 0, b->width_m) &&
           inside(r->z0, r->z1, 0, b->depth_m) &&
           r->x1 - r->x0 >= b->min_room_m && r->z1 - r->z0 >= b->min_room_m;
}

static bool rooms_conflict(const zbe_room *a, const zbe_room *b)
{
    return a->room_id == b->room_id ||
           (interval_overlap(a->x0, a->x1, b->x0, b->x1) &&
            interval_overlap(a->z0, a->z1, b->z0, b->z1));
}

zbe_wall zbe_room_wall(const zbe_building *b, const zbe_room *r, zbe_edge edge)
{
    switch (edge) {
    case ZBE_WEST:  return (zbe_wall){ZBE_Z, r->x0, r->z0, r->z1, r->x0 == 0};
    case ZBE_EAST:  return (zbe_wall){ZBE_Z, r->x1, r->z0, r->z1, r->x1 == b->width_m};
    case ZBE_SOUTH: return (zbe_wall){ZBE_X, r->z0, r->x0, r->x1, r->z0 == 0};
    case ZBE_NORTH: return (zbe_wall){ZBE_X, r->z1, r->x0, r->x1, r->z1 == b->depth_m};
    }
    return (zbe_wall){0};
}

zbe_span zbe_opening_span(zbe_wall wall, const zbe_opening *o)
{
    double start = wall.lo + o->offset_m;
    return (zbe_span){start, start + o->width_m, o->sill_height_m,
                      o->sill_height_m + o->height_m};
}

int zbe_wall_neighbor(const zbe_building *b, const zbe_floor *f, const zbe_opening *o,
                      zbe_wall wall, zbe_span span)
{
    /* Opposite edges are consecutive pairs. */
    zbe_edge opposite = (zbe_edge)(o->edge ^ 1);
    for (unsigned i = 0; i < f->room_count; ++i) {
        zbe_wall other = zbe_room_wall(b, &f->rooms[i], opposite);
        if (other.line == wall.line && inside(span.lo, span.hi, other.lo, other.hi) &&
            o->width_m <= other.hi - span.lo)
            return (int)i;
    }
    return -1;
}

static bool opening_valid(const zbe_building *b, const zbe_floor *f, const zbe_opening *o)
{
    if (o->edge < ZBE_WEST || o->edge > ZBE_NORTH ||
        o->kind < ZBE_DOOR || o->kind > ZBE_ARCHWAY)
        return false;
    int owner = zbe_room_index(f, o->room_id);
    if (owner < 0 || !(o->offset_m >= 0) || (o->kind != ZBE_WINDOW && o->sill_height_m != 0))
        return false;
    zbe_wall wall = zbe_room_wall(b, &f->rooms[owner], o->edge);
    zbe_span span = zbe_opening_span(wall, o);
    if (!inside(span.lo, span.hi, wall.lo, wall.hi) ||
        !inside(span.bottom, span.top, 0, b->story_h_m) ||
        o->width_m > (wall.hi - wall.lo) - o->offset_m ||
        o->width_m > wall.hi - span.lo ||
        o->height_m > b->story_h_m - o->sill_height_m)
        return false;
    return wall.exterior || zbe_wall_neighbor(b, f, o, wall, span) >= 0;
}

static bool openings_conflict(const zbe_building *b, const zbe_floor *f,
                              const zbe_opening *a, const zbe_opening *c)
{
    zbe_wall aw = zbe_room_wall(b, &f->rooms[zbe_room_index(f, a->room_id)], a->edge);
    zbe_wall cw = zbe_room_wall(b, &f->rooms[zbe_room_index(f, c->room_id)], c->edge);
    if (aw.along != cw.along || aw.line != cw.line)
        return false;
    zbe_span as = zbe_opening_span(aw, a);
    zbe_span cs = zbe_opening_span(cw, c);
    return spans_overlap(as.lo, a->width_m, cs.lo, c->width_m) &&
           spans_overlap(as.bottom, a->height_m, cs.bottom, c->height_m);
}

static bool strip_covered(const zbe_floor *f, double x, double depth)
{
    double z = 0;
    while (z < depth) {
        unsigned i = 0;
        while (i < f->room_count) {
            const zbe_room *r = &f->rooms[i];
            if (r->x0 <= x && x < r->x1 && r->z0 == z) {
                z = r->z1;
                break;
            }
            ++i;
        }
        if (i == f->room_count)
            return false;
    }
    return true;
}

static bool floor_covered(const zbe_building *b, const zbe_floor *f)
{
    if (!strip_covered(f, 0, b->depth_m))
        return false;
    for (unsigned i = 0; i < f->room_count; ++i) {
        const zbe_room *r = &f->rooms[i];
        if (!strip_covered(f, r->x0, b->depth_m))
            return false;
        if (r->x1 < b->width_m && !strip_covered(f, r->x1, b->depth_m))
            return false;
    }
    return true;
}

static bool floor_valid(const zbe_building *b, const zbe_floor *f)
{
    if (!f->room_count || f->room_count > ZBE_MAX_ROOMS || f->opening_count > ZBE_MAX_OPENINGS)
        return false;
    for (unsigned i = 0; i < f->room_count; ++i) {
        if (!room_valid(b, &f->rooms[i]))
            return false;
        for (unsigned j = 0; j < i; ++j)
            if (rooms_conflict(&f->rooms[i], &f->rooms[j]))
                return false;
    }
    for (unsigned i = 0; i < f->opening_count; ++i) {
        if (!opening_valid(b, f, &f->openings[i]))
            return false;
        for (unsigned j = 0; j < i; ++j)
            if (openings_conflict(b, f, &f->openings[i], &f->openings[j]))
                return false;
    }
    return floor_covered(b, f);
}

static bool landing_valid(const zbe_floor *f, uint32_t id, const zbe_stair *s)
{
    int index = zbe_room_index(f, id);
    if (index < 0)
        return false;
    const zbe_room *r = &f->rooms[index];
    return inside(s->x0, s->x1, r->x0, r->x1) && inside(s->z0, s->z1, r->z0, r->z1);
}

static bool stair_valid(const zbe_building *b, const zbe_stair *s)
{
    return s->lower_floor < b->story_count - 1 &&
           (s->kind == ZBE_STAIR || s->kind == ZBE_ELEVATOR) &&
           landing_valid(&b->floors[s->lower_floor], s->lower_room_id, s) &&
           landing_valid(&b->floors[s->lower_floor + 1], s->upper_room_id, s);
}

bool zbe_geometry(const zbe_building *b)
{
    if (!b || !zbe_dimensions(b) || b->stair_count > ZBE_MAX_STAIRS)
        return false;
    for (unsigned i = 0; i < b->story_count; ++i)
        if (!floor_valid(b, &b->floors[i]))
            return false;
    for (unsigned i = 0; i < b->stair_count; ++i)
        if (!stair_valid(b, &b->stairs[i]))
            return false;
    return true;
}
