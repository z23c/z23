// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
// Interior generator cases, compiled as part of test_zbuilding.c.
#ifndef ZBLD_CASES_H
#define ZBLD_CASES_H

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include "zbuilding/zbuilding.h"
#include "zbld_walk.h"

static struct zbld_room zt_rooms[ZBLD_MAX_ROOMS];
static struct zbld_door zt_doors[ZBLD_MAX_ROOMS];
static struct zbld_window zt_windows[4 * ZBLD_MAX_ROOMS];
static struct zbld_stair zt_stairs[ZBLD_MAX_FLOORS];
static struct zbld_fixture zt_fixtures[3 * ZBLD_MAX_ROOMS];

static struct zbld_storage zt_store(void)
{
    return (struct zbld_storage){
        zt_rooms, zt_doors, zt_windows, zt_stairs, zt_fixtures,
        ZBLD_MAX_ROOMS, ZBLD_MAX_ROOMS, 4 * ZBLD_MAX_ROOMS, ZBLD_MAX_FLOORS,
        3 * ZBLD_MAX_ROOMS};
}

static struct zbld_params zt_params(double w, double d, uint32_t floors, uint64_t seed)
{
    return (struct zbld_params){w, d, 2.6, 6.5, 3.0, 0.2, 1.0, floors, seed};
}

static double zt_overlap(const struct zbld_rect *a, const struct zbld_rect *b)
{
    double x = (a->x1 < b->x1 ? a->x1 : b->x1) - (a->x0 > b->x0 ? a->x0 : b->x0);
    double y = (a->y1 < b->y1 ? a->y1 : b->y1) - (a->y0 > b->y0 ? a->y0 : b->y0);
    return x > 0 && y > 0 ? x * y : 0;
}

static void zt_partition(const struct zbld_building *b)
{
    for (uint32_t f = 0; f < b->params.floors; ++f) {
        double area = 0;
        for (uint32_t i = 0; i < b->room_count; ++i) {
            const struct zbld_rect *r = &b->store.rooms[i].area;
            if (b->store.rooms[i].floor != f)
                continue;
            assert(r->x0 >= 0 && r->y0 >= 0 && r->x1 <= b->params.width &&
                   r->y1 <= b->params.depth);
            assert(r->x1 - r->x0 >= b->params.min_room_dim - 1e-9 &&
                   r->x1 - r->x0 <= b->params.max_room_dim + 1e-9);
            assert(r->y1 - r->y0 >= b->params.min_room_dim - 1e-9 &&
                   r->y1 - r->y0 <= b->params.max_room_dim + 1e-9);
            area += (r->x1 - r->x0) * (r->y1 - r->y0);
            for (uint32_t k = i + 1; k < b->room_count; ++k)
                if (b->store.rooms[k].floor == f)
                    assert(zt_overlap(r, &b->store.rooms[k].area) == 0);
        }
        assert(fabs(area - b->params.width * b->params.depth) < 1e-6);
    }
}

// The wall on `side` of a room: its fixed coordinate and extent.
static void zt_edge(const struct zbld_rect *r, enum zbld_side side, double *line,
                    double *lo, double *hi)
{
    bool vertical = side == ZBLD_EAST || side == ZBLD_WEST;
    *line = side == ZBLD_SOUTH ? r->y0 : side == ZBLD_NORTH ? r->y1
          : side == ZBLD_WEST ? r->x0 : r->x1;
    *lo = vertical ? r->y0 : r->x0;
    *hi = vertical ? r->y1 : r->x1;
}

static void zt_door(const struct zbld_building *b, const struct zbld_door *d)
{
    double line, lo, hi;
    zt_edge(&b->store.rooms[d->room].area, d->side, &line, &lo, &hi);
    assert(d->width >= 1.0 && d->line == line);
    assert(d->start >= lo + 0.1 - 1e-9 && d->start + d->width <= hi - 0.1 + 1e-9);
    if (d->other == ZBUILDING_OUTSIDE) {
        assert(d->side == ZBLD_SOUTH && line == 0);
        return;
    }
    // The stairwell opens only onto its floor landing, the street-facing wall.
    if (b->store.rooms[d->room].role == ZBLD_STAIRWELL)
        assert(d->side == ZBLD_SOUTH);
    if (b->store.rooms[d->other].role == ZBLD_STAIRWELL)
        assert(d->side == ZBLD_NORTH);
    enum zbld_side facing = (enum zbld_side)((d->side + 2) % 4);
    assert(b->store.rooms[d->other].floor == b->store.rooms[d->room].floor);
    zt_edge(&b->store.rooms[d->other].area, facing, &line, &lo, &hi);
    assert(d->line == line);
    assert(d->start >= lo + 0.1 - 1e-9 && d->start + d->width <= hi - 0.1 + 1e-9);
}

// Independent search from the street through doors and stairs only.
static void zt_reachable(const struct zbld_building *b)
{
    bool seen[ZBLD_MAX_ROOMS] = {false};
    int fronts = 0;
    for (uint32_t i = 0; i < b->door_count; ++i) {
        zt_door(b, &b->store.doors[i]);
        if (b->store.doors[i].other == ZBUILDING_OUTSIDE) {
            assert(b->store.rooms[b->store.doors[i].room].floor == 0);
            assert(b->store.rooms[b->store.doors[i].room].role == ZBLD_ENTRY_HALL);
            seen[b->store.doors[i].room] = true;
            ++fronts;
        }
    }
    assert(fronts == 1);
    for (uint32_t pass = 0; pass < b->room_count; ++pass) {
        for (uint32_t i = 0; i < b->door_count; ++i) {
            const struct zbld_door *d = &b->store.doors[i];
            if (d->other != ZBUILDING_OUTSIDE && (seen[d->room] || seen[d->other]))
                seen[d->room] = seen[d->other] = true;
        }
        for (uint32_t i = 0; i < b->stair_count; ++i) {
            const struct zbld_stair *s = &b->store.stairs[i];
            if (seen[s->lower] || seen[s->upper])
                seen[s->lower] = seen[s->upper] = true;
        }
    }
    for (uint32_t i = 0; i < b->room_count; ++i)
        assert(seen[i]);
}

static void zt_window_openings(const struct zbld_building *b)
{
    for (uint32_t i = 0; i < b->window_count; ++i) {
        const struct zbld_window *w = &b->store.windows[i];
        double line, lo, hi;
        zt_edge(&b->store.rooms[w->room].area, w->side, &line, &lo, &hi);
        double edge = w->side == ZBLD_EAST ? b->params.width
                    : w->side == ZBLD_NORTH ? b->params.depth : 0;
        assert(w->line == line && line == edge);
        assert(w->start >= lo && w->start + w->width <= hi);
        assert(w->sill > 0 && w->header > w->sill &&
               w->header <= b->params.floor_height - b->params.slab_thickness);
        for (uint32_t k = 0; k < b->door_count; ++k) {
            const struct zbld_door *d = &b->store.doors[k];
            assert(!(d->other == ZBUILDING_OUTSIDE && d->room == w->room &&
                     d->side == w->side));
        }
    }
}

static void zt_stair_geometry(const struct zbld_building *b)
{
    assert(b->stair_count == b->params.floors - 1);
    for (uint32_t i = 0; i < b->stair_count; ++i) {
        const struct zbld_stair *s = &b->store.stairs[i];
        const struct zbld_room *low = &b->store.rooms[s->lower];
        const struct zbld_room *up = &b->store.rooms[s->upper];
        assert(low->role == ZBLD_STAIRWELL && up->role == ZBLD_STAIRWELL);
        assert(up->floor == low->floor + 1);
        assert(!memcmp(&low->area, &up->area, sizeof low->area));
        assert(fabs(s->steps * s->riser - b->params.floor_height) < 1e-6);
        assert(s->riser >= 0.15 && s->riser <= 0.20);
        assert(s->tread >= 0.25 && s->tread <= 0.32 && s->headroom >= 2.1);
        assert(low->area.x1 - low->area.x0 >= 2 * s->flight_width);
        assert(low->area.y1 - low->area.y0 >= s->flight_run + 2.3 - 1e-9);
    }
}

// A wall frame never covers a window; fixtures keep a 0.7 m aisle apart.
static void zt_spacing(const struct zbld_building *b, const struct zbld_fixture *f)
{
    for (uint32_t k = 0; k < b->fixture_count; ++k) {
        const struct zbld_fixture *o = &b->store.fixtures[k];
        struct zbld_rect wide = {f->area.x0 - 0.7 + 1e-9, f->area.y0 - 0.7 + 1e-9,
                                 f->area.x1 + 0.7 - 1e-9, f->area.y1 + 0.7 - 1e-9};
        if (o != f && o->room == f->room)
            assert(zt_overlap(&wide, &o->area) == 0);
    }
    for (uint32_t k = 0; f->kind == ZBLD_TV_FRAME && k < b->window_count; ++k) {
        const struct zbld_window *w = &b->store.windows[k];
        double a = w->start, c = w->start + w->width, in = w->line;
        bool vertical = w->side == ZBLD_EAST || w->side == ZBLD_WEST;
        struct zbld_rect strip = vertical ? (struct zbld_rect){in - 0.2, a, in + 0.2, c}
                                          : (struct zbld_rect){a, in - 0.2, c, in + 0.2};
        if (w->room == f->room)
            assert(zt_overlap(&strip, &f->area) == 0);
    }
}

static void zt_fixtures_clear(const struct zbld_building *b)
{
    for (uint32_t i = 0; i < b->fixture_count; ++i) {
        const struct zbld_fixture *f = &b->store.fixtures[i];
        const struct zbld_rect *r = &b->store.rooms[f->room].area;
        assert(f->area.x0 >= r->x0 + 0.1 - 1e-9 && f->area.x1 <= r->x1 - 0.1 + 1e-9);
        assert(f->area.y0 >= r->y0 + 0.1 - 1e-9 && f->area.y1 <= r->y1 - 0.1 + 1e-9);
        zt_spacing(b, f);
        for (uint32_t k = i + 1; k < b->fixture_count; ++k)
            if (b->store.fixtures[k].room == f->room)
                assert(zt_overlap(&f->area, &b->store.fixtures[k].area) == 0);
        for (uint32_t k = 0; k < b->door_count; ++k) {
            const struct zbld_door *d = &b->store.doors[k];
            if (d->room != f->room && d->other != f->room)
                continue;
            struct zbld_rect swing = zt_swing(d);
            assert(zt_overlap(&f->area, &swing) == 0);
        }
    }
}

static void zt_sweep(void)
{
    static const double size[][2] = {{9, 11}, {12, 10}, {18, 14}, {20, 16}};
    uint32_t fixtures = 0, roles = 0;
    for (int k = 0; k < 4; ++k)
        for (uint64_t seed = 0; seed < 10; ++seed)
            for (uint32_t floors = 1; floors <= 3; ++floors) {
                struct zbld_params p = zt_params(size[k][0], size[k][1], floors, seed);
                struct zbld_storage s = zt_store();
                struct zbld_building b;
                assert(zbld_generate(&p, &s, &b) == ZBLD_OK);
                zt_partition(&b);
                zt_reachable(&b);
                zt_window_openings(&b);
                zt_stair_geometry(&b);
                zt_fixtures_clear(&b);
                zt_walkable(&b);
                fixtures += b.fixture_count;
                for (uint32_t i = 0; i < b.room_count; ++i)
                    roles |= 1u << b.store.rooms[i].role;
            }
    assert(fixtures > 100);
    assert(roles == (1u << (ZBLD_STAIRWELL + 1)) - 1); // every role occurs
}

static void zt_rejects(struct zbld_params p, struct zbld_storage s,
                       enum zbld_status expected)
{
    struct zbld_building b;
    memset(&b, 1, sizeof b);
    assert(zbld_generate(&p, &s, &b) == expected);
    assert(!b.room_count && !b.door_count && !zbld_digest(&b));
}

static void zt_fail_closed(void)
{
    struct zbld_params good = zt_params(12, 10, 2, 7);
    struct zbld_storage s = zt_store();
    struct zbld_params p = good;
    p.width = NAN;
    zt_rejects(p, s, ZBLD_BAD_INPUT);
    p = good, p.depth = INFINITY;
    zt_rejects(p, s, ZBLD_BAD_INPUT);
    p = good, p.width = 12.00001;
    zt_rejects(p, s, ZBLD_BAD_INPUT);
    p = good, p.door_width = 0.9;
    zt_rejects(p, s, ZBLD_BAD_INPUT);
    p = good, p.min_room_dim = 2.0;
    zt_rejects(p, s, ZBLD_BAD_INPUT);
    p = good, p.max_room_dim = 5.0;
    zt_rejects(p, s, ZBLD_BAD_INPUT);
    p = good, p.floors = 0;
    zt_rejects(p, s, ZBLD_BAD_INPUT);
    p = good, p.floors = ZBLD_MAX_FLOORS + 1;
    zt_rejects(p, s, ZBLD_BAD_INPUT);
    p = good, p.width = 2;
    zt_rejects(p, s, ZBLD_TOO_SMALL);
    p = good, p.width = 4;
    zt_rejects(p, s, ZBLD_TOO_SMALL);
    p = good, p.floor_height = 2.3, p.slab_thickness = 0.3;
    zt_rejects(p, s, ZBLD_NO_STAIR);
    p = good, p.min_room_dim = 2.4, p.max_room_dim = 4.8, p.floor_height = 5;
    zt_rejects(p, s, ZBLD_NO_STAIR);
    struct zbld_storage t = s;
    t.room_cap = 0;
    zt_rejects(good, t, ZBLD_NO_CAPACITY);
    t = s, t.fixtures = NULL;
    zt_rejects(good, t, ZBLD_NO_CAPACITY);
    t = s, t.room_cap = 3;
    zt_rejects(good, t, ZBLD_NO_CAPACITY);
    t = s, t.door_cap = 1;
    zt_rejects(good, t, ZBLD_NO_CAPACITY);
    t = s, t.window_cap = 1;
    zt_rejects(good, t, ZBLD_NO_CAPACITY);
    t = s, t.fixture_cap = 1;
    zt_rejects(good, t, ZBLD_NO_CAPACITY);
    good.floors = 3;
    t = s, t.stair_cap = 1;
    zt_rejects(good, t, ZBLD_NO_CAPACITY);
    struct zbld_building b;
    t = s, t.doors = (struct zbld_door *)(void *)zt_rooms;
    b.room_count = 99;
    assert(zbld_generate(&good, &t, &b) == ZBLD_ALIASED && b.room_count == 99);
    assert(zbld_generate(NULL, &s, &b) == ZBLD_BAD_INPUT);
    assert(zbld_generate(&good, NULL, &b) == ZBLD_BAD_INPUT);
    assert(zbld_generate(&good, &s, NULL) == ZBLD_BAD_INPUT);
    struct zbld_stair stair;
    assert(!zbld_solve_stair(NAN, 0.2, &stair) && !stair.steps);
    assert(!zbld_solve_stair(3.0, 0.2, NULL));
    for (int mm = 2300; mm <= 5000; ++mm) {
        assert(zbld_solve_stair(mm / 1000.0, 0.15, &stair));
        assert(stair.riser >= 0.15 && stair.riser <= 0.20);
        assert(stair.tread >= 0.25 && stair.tread <= 0.32 && stair.headroom >= 2.1);
        assert(fabs(stair.steps * stair.riser - mm / 1000.0) < 1e-6);
    }
}

// Pinned so that a second compiler or optimiser must reproduce the layout.
static void zt_determinism(void)
{
    struct zbld_params p = zt_params(18, 14, 3, 42);
    struct zbld_storage s = zt_store();
    struct zbld_building b;
    assert(zbld_generate(&p, &s, &b) == ZBLD_OK);
    uint64_t first = zbld_digest(&b);
    memset(zt_rooms, 0xa5, sizeof zt_rooms);
    assert(zbld_generate(&p, &s, &b) == ZBLD_OK && zbld_digest(&b) == first);
    zt_fixtures[0].height += 0.1;
    assert(zbld_digest(&b) != first);
    p.seed = 43;
    assert(zbld_generate(&p, &s, &b) == ZBLD_OK && zbld_digest(&b) != first);
    printf("zbld-digest %016llx\n", (unsigned long long)first);
    fflush(stdout);
    assert(first == UINT64_C(0xc2232fe7f48676d9));
}

// An aliased call leaves the building untouched, whatever else is wrong.
static void zt_alias_first(void)
{
    struct zbld_storage s = zt_store(), t = s;
    struct zbld_building b = {0}, before;
    b.params = zt_params(12, 10, 2, 7);
    b.room_count = 99;
    memcpy(&before, &b, sizeof b);
    t.room_cap = 0;
    assert(zbld_generate(&b.params, &t, &b) == ZBLD_ALIASED);
    assert(!memcmp(&before, &b, sizeof b));
    t = s, t.fixtures = NULL;
    assert(zbld_generate(&b.params, &t, &b) == ZBLD_ALIASED);
    assert(!memcmp(&before, &b, sizeof b));
    assert(zbld_generate(&b.params, NULL, &b) == ZBLD_ALIASED);
    assert(!memcmp(&before, &b, sizeof b));
    assert(zbld_generate(NULL, &b.store, &b) == ZBLD_ALIASED);
    assert(!memcmp(&before, &b, sizeof b));
}

static void zt_null_clears(void)
{
    struct zbld_params p = zt_params(12, 10, 2, 7);
    struct zbld_storage s = zt_store();
    for (int k = 0; k < 3; ++k) {
        struct zbld_building b;
        memset(&b, 1, sizeof b);
        assert(zbld_generate(k == 1 ? &p : NULL, k == 0 ? &s : NULL, &b) ==
               ZBLD_BAD_INPUT);
        assert(!b.room_count && !b.door_count && !b.window_count && !b.stair_count &&
               !b.fixture_count && !b.params.floors && !b.store.rooms);
    }
}

static void zt_low_ceiling(void)
{
    struct zbld_params p = zt_params(12, 10, 1, 7);
    struct zbld_storage s = zt_store();
    struct zbld_building b;
    p.floor_height = 2.3, p.slab_thickness = 0.3;
    zt_rejects(p, s, ZBLD_BAD_INPUT);
    p.slab_thickness = 0.201;
    zt_rejects(p, s, ZBLD_BAD_INPUT);
    p.slab_thickness = 0.2; // exactly 2.1 m, short by one bit in binary
    assert(zbld_generate(&p, &s, &b) == ZBLD_OK && b.window_count);
    for (uint32_t i = 0; i < b.window_count; ++i)
        assert(b.store.windows[i].header <= p.floor_height - p.slab_thickness + 1e-9);
}

static void zt_headroom_unrounded(void)
{
    static const double low[][2] = {{2.2996, 0.2}, {2.3, 0.2004}, {2.3995, 0.3}};
    struct zbld_stair stair;
    for (int i = 0; i < 3; ++i) {
        memset(&stair, 1, sizeof stair);
        assert(!zbld_solve_stair(low[i][0], low[i][1], &stair));
        assert(!stair.steps && stair.headroom == 0);
    }
    assert(zbld_solve_stair(2.3, 0.2, &stair) && stair.headroom >= 2.1);
    assert(zbld_solve_stair(2.4, 0.3, &stair) && stair.headroom >= 2.1);
}

static void zbld_cases(void)
{
    zt_sweep();
    zt_fail_closed();
    zt_alias_first();
    zt_null_clears();
    zt_low_ceiling();
    zt_headroom_unrounded();
    zt_determinism();
}

#endif
