// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
// Switchback stair sizing and fixtures that keep doorways clear.
#include "zbld_internal.h"

#include <math.h>

bool zbld_solve_stair(double floor_height, double slab_thickness, struct zbld_stair *out)
{
    if (!out)
        return false;
    *out = (struct zbld_stair){0};
    if (!isfinite(floor_height) || !isfinite(slab_thickness) ||
        floor_height < 2.3 || floor_height > 5.0 ||
        slab_thickness < 0.05 || slab_thickness > 0.6)
        return false;
    // Test the real clearance: rounding first would lift 2.0996 m to 2.1 m.
    // The 1e-9 only absorbs binary error, as in 2.3 - 0.2.
    if (floor_height - slab_thickness < 2.1 - 1e-9)
        return false;
    int32_t height = zbld_to_mm(floor_height);
    int32_t headroom = height - zbld_to_mm(slab_thickness);
    int32_t steps = (height + 189) / 190; // risers stay at or below 190 mm
    // Twice the rise plus the tread aims at a 630 mm stride.
    int32_t tread = 630 - (2 * height + steps / 2) / steps;
    tread = tread < 250 ? 250 : tread > 320 ? 320 : tread;
    int32_t flight = (steps + 1) / 2; // risers in the longer first flight
    *out = (struct zbld_stair){
        .lower = ZBUILDING_OUTSIDE, .upper = ZBUILDING_OUTSIDE,
        .steps = (uint32_t)steps, .riser = floor_height / steps,
        .tread = zbld_to_m(tread), .flight_run = zbld_to_m((flight - 1) * tread),
        .run = zbld_to_m((steps - 2) * tread), .flight_width = zbld_to_m(ZBLD_FLIGHT),
        .headroom = zbld_to_m(headroom)};
    return true;
}

struct item { int32_t along, deep, height; };
static const struct item items[] = {
    [ZBLD_TV_FRAME] = {1400, 80, 800}, [ZBLD_SOFA] = {1800, 900, 850},
    [ZBLD_ARCADE_CABINET] = {800, 900, 1800}, [ZBLD_TABLE] = {1200, 800, 750}};

struct list { int count; enum zbld_fixture_kind kind[3]; };
static const struct list furniture[] = {
    [ZBLD_ENTRY_HALL] = {1, {ZBLD_TABLE}},
    [ZBLD_LIVING_ROOM] = {3, {ZBLD_TV_FRAME, ZBLD_SOFA, ZBLD_TABLE}},
    [ZBLD_ARCADE_ROOM] = {3, {ZBLD_ARCADE_CABINET, ZBLD_ARCADE_CABINET,
                              ZBLD_ARCADE_CABINET}},
    [ZBLD_KITCHEN] = {1, {ZBLD_TABLE}},
    [ZBLD_BEDROOM] = {1, {ZBLD_TV_FRAME}},
    [ZBLD_HALLWAY] = {0, {0}},
    [ZBLD_STAIRWELL] = {0, {0}}};

static bool overlaps(struct zbld_box a, struct zbld_box b)
{
    return a.x0 < b.x1 && b.x0 < a.x1 && a.y0 < b.y1 && b.y0 < a.y1;
}

// The swing zone is a door-width square on each side of the doorway.
static struct zbld_box swing(const struct zbld_door *d, struct zbld_box room)
{
    int32_t line = zbld_to_mm(d->line), from = zbld_to_mm(d->start);
    int32_t wide = zbld_to_mm(d->width), to = from + wide;
    if (d->side == ZBLD_EAST || d->side == ZBLD_WEST) {
        int32_t x = room.x0 == line ? line : line - wide;
        return (struct zbld_box){x, from, x + wide, to};
    }
    int32_t y = room.y0 == line ? line : line - wide;
    return (struct zbld_box){from, y, to, y + wide};
}

static bool clear_of_doors(const struct zbld_building *b, uint32_t room,
                           struct zbld_box box)
{
    struct zbld_box r = zbld_box_of(&b->store.rooms[room].area);
    for (uint32_t i = 0; i < b->door_count; ++i) {
        const struct zbld_door *d = &b->store.doors[i];
        if ((d->room == (int32_t)room || d->other == (int32_t)room) &&
            overlaps(box, swing(d, r)))
            return false;
    }
    return true;
}

static bool clear_of_fixtures(const struct zbld_building *b, uint32_t room,
                              struct zbld_box box)
{
    struct zbld_box wide = {box.x0 - ZBLD_AISLE, box.y0 - ZBLD_AISLE,
                            box.x1 + ZBLD_AISLE, box.y1 + ZBLD_AISLE};
    for (uint32_t i = 0; i < b->fixture_count; ++i) {
        const struct zbld_fixture *f = &b->store.fixtures[i];
        if (f->room == (int32_t)room && overlaps(wide, zbld_box_of(&f->area)))
            return false;
    }
    return true;
}

// A wall-hung frame must not cover a window on the same wall.
static bool clear_of_windows(const struct zbld_building *b, uint32_t room,
                             enum zbld_side side, struct zbld_box box)
{
    bool vertical = side == ZBLD_EAST || side == ZBLD_WEST;
    int32_t lo = vertical ? box.y0 : box.x0, hi = vertical ? box.y1 : box.x1;
    for (uint32_t i = 0; i < b->window_count; ++i) {
        const struct zbld_window *w = &b->store.windows[i];
        int32_t from = zbld_to_mm(w->start);
        if (w->room == (int32_t)room && w->side == side && lo < from + zbld_to_mm(w->width) &&
            from < hi)
            return false;
    }
    return true;
}

// Spot 0..2 slides along one wall: start, centre, end.
static struct zbld_box against(struct zbld_box r, enum zbld_side side, int spot,
                               const struct item *it)
{
    bool vertical = side == ZBLD_EAST || side == ZBLD_WEST;
    int32_t from = vertical ? r.y0 : r.x0, to = vertical ? r.y1 : r.x1;
    int32_t a = from + (to - from - it->along) * spot / 2;
    if (side == ZBLD_SOUTH)
        return (struct zbld_box){a, r.y0, a + it->along, r.y0 + it->deep};
    if (side == ZBLD_NORTH)
        return (struct zbld_box){a, r.y1 - it->deep, a + it->along, r.y1};
    if (side == ZBLD_WEST)
        return (struct zbld_box){r.x0, a, r.x0 + it->deep, a + it->along};
    return (struct zbld_box){r.x1 - it->deep, a, r.x1, a + it->along};
}

static bool inside(struct zbld_box outer, struct zbld_box b)
{
    return b.x0 >= outer.x0 && b.y0 >= outer.y0 && b.x1 <= outer.x1 && b.y1 <= outer.y1;
}

static bool find_spot(const struct zbld_building *b, uint32_t room,
                      enum zbld_fixture_kind kind, struct zbld_box inner,
                      struct zbld_box *out)
{
    const struct item *it = &items[kind];
    for (int n = 0; n < 12; ++n) {
        enum zbld_side side = (enum zbld_side)(n / 3);
        struct zbld_box box = against(inner, side, n % 3, it);
        if (!inside(inner, box) || !clear_of_doors(b, room, box) ||
            !clear_of_fixtures(b, room, box))
            continue;
        if (kind == ZBLD_TV_FRAME && !clear_of_windows(b, room, side, box))
            continue;
        *out = box;
        return true;
    }
    return false;
}

// An item with no clear spot is left out; it never overlaps to fit.
static enum zbld_status furnish_room(struct zbld_job *j, uint32_t room)
{
    struct zbld_building *b = j->b;
    struct zbld_box r = zbld_box_of(&b->store.rooms[room].area);
    struct zbld_box inner = {r.x0 + ZBLD_INSET, r.y0 + ZBLD_INSET,
                             r.x1 - ZBLD_INSET, r.y1 - ZBLD_INSET};
    const struct list *list = &furniture[b->store.rooms[room].role];
    for (int i = 0; i < list->count; ++i) {
        struct zbld_box box;
        if (!find_spot(b, room, list->kind[i], inner, &box))
            continue;
        if (b->fixture_count >= b->store.fixture_cap)
            return ZBLD_NO_CAPACITY;
        b->store.fixtures[b->fixture_count++] = (struct zbld_fixture){
            (int32_t)room, list->kind[i], zbld_rect_of(box),
            zbld_to_m(items[list->kind[i]].height)};
    }
    return ZBLD_OK;
}

enum zbld_status zbld_furnish(struct zbld_job *j)
{
    enum zbld_status status = ZBLD_OK;
    for (uint32_t i = 0; i < j->b->room_count && status == ZBLD_OK; ++i)
        status = furnish_room(j, i);
    return status;
}
