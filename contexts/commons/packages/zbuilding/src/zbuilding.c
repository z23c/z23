// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
// Fail-closed interior generation entry point and layout fingerprint.
#include "zbld_internal.h"

#include <math.h>

// Accept only finite lengths in range that are whole millimetres.
static bool length(double metres, double lo, double hi)
{
    if (!isfinite(metres) || metres < lo || metres > hi)
        return false;
    double error = metres * 1000.0 - zbld_to_mm(metres);
    return error < 1e-6 && error > -1e-6;
}

static bool params_valid(const struct zbld_params *p)
{
    bool sizes = length(p->width, 0.001, 100) && length(p->depth, 0.001, 100) &&
                 length(p->door_width, 1.0, 1.2) && length(p->floor_height, 2.3, 5.0) &&
                 length(p->slab_thickness, 0.05, 0.6);
    if (!sizes || !length(p->max_room_dim, 0.001, 100) ||
        p->floors < 1 || p->floors > ZBLD_MAX_FLOORS)
        return false;
    // Half of the minimum room must still hold a door and both jambs.
    double smallest = 2 * (p->door_width + 2 * zbld_to_m(ZBLD_JAMB));
    return length(p->min_room_dim, smallest - 1e-9, 50) &&
           p->max_room_dim >= 2 * p->min_room_dim;
}

struct range { uintptr_t at; size_t bytes; };

// A null or empty range is never written, so it cannot alias anything.
static bool disjoint(const struct range *r, int n)
{
    for (int i = 0; i < n; ++i)
        for (int k = i + 1; k < n; ++k)
            if (r[i].at && r[i].bytes && r[k].at && r[k].bytes &&
                r[i].at < r[k].at + r[k].bytes && r[k].at < r[i].at + r[i].bytes)
                return false;
    return true;
}

// Runs before anything is validated or written. Params and storage may be null.
static bool aliased(const struct zbld_params *p, const struct zbld_storage *s,
                    const struct zbld_building *out)
{
    const struct zbld_storage v = s ? *s : (struct zbld_storage){0};
    const struct range r[] = {
        {(uintptr_t)p, sizeof *p}, {(uintptr_t)s, sizeof *s},
        {(uintptr_t)out, sizeof *out},
        {(uintptr_t)v.rooms, v.room_cap * sizeof *v.rooms},
        {(uintptr_t)v.doors, v.door_cap * sizeof *v.doors},
        {(uintptr_t)v.windows, v.window_cap * sizeof *v.windows},
        {(uintptr_t)v.stairs, v.stair_cap * sizeof *v.stairs},
        {(uintptr_t)v.fixtures, v.fixture_cap * sizeof *v.fixtures}};
    return !disjoint(r, (int)(sizeof r / sizeof *r));
}

static bool has_capacity(const struct zbld_storage *s)
{
    return s->rooms && s->doors && s->windows && s->stairs && s->fixtures &&
           s->room_cap && s->door_cap && s->window_cap && s->stair_cap &&
           s->fixture_cap;
}

static enum zbld_status prepare(struct zbld_job *j)
{
    const struct zbld_params *p = &j->b->params;
    *j = (struct zbld_job){
        .b = j->b, .width = zbld_to_mm(p->width), .depth = zbld_to_mm(p->depth),
        .lo = zbld_to_mm(p->min_room_dim), .hi = zbld_to_mm(p->max_room_dim),
        .door = zbld_to_mm(p->door_width), .rng = p->seed};
    if (j->width < j->lo || j->depth < j->lo)
        return ZBLD_TOO_SMALL;
    // Stairs check their own headroom; one storey must still clear its windows.
    if (p->floors == 1)
        return p->floor_height - p->slab_thickness < zbld_to_m(ZBLD_HEADER) - 1e-9
                   ? ZBLD_BAD_INPUT : ZBLD_OK;
    struct zbld_stair stair;
    if (!zbld_solve_stair(p->floor_height, p->slab_thickness, &stair))
        return ZBLD_NO_STAIR;
    int32_t along = ZBLD_LANDING + zbld_to_mm(stair.flight_run) + ZBLD_TURN;
    j->stair_w = j->lo > ZBLD_STAIR_WIDE ? j->lo : ZBLD_STAIR_WIDE;
    j->stair_d = j->lo > along ? j->lo : along;
    if (j->stair_w > j->hi || j->stair_d > j->hi)
        return ZBLD_NO_STAIR;
    if (j->width - j->stair_w < j->lo || j->depth - j->stair_d < j->lo)
        return ZBLD_TOO_SMALL;
    return ZBLD_OK;
}

static enum zbld_status add_stairs(struct zbld_job *j)
{
    struct zbld_building *b = j->b;
    int32_t below = ZBUILDING_OUTSIDE;
    for (uint32_t i = 0; i < b->room_count; ++i) {
        if (b->store.rooms[i].role != ZBLD_STAIRWELL)
            continue;
        if (below != ZBUILDING_OUTSIDE) {
            struct zbld_stair *s = &b->store.stairs[b->stair_count];
            if (b->stair_count >= b->store.stair_cap)
                return ZBLD_NO_CAPACITY;
            if (!zbld_solve_stair(b->params.floor_height, b->params.slab_thickness, s))
                return ZBLD_NO_STAIR;
            s->lower = below;
            s->upper = (int32_t)i;
            ++b->stair_count;
        }
        below = (int32_t)i;
    }
    return ZBLD_OK;
}

static enum zbld_status build(struct zbld_job *j)
{
    enum zbld_status status = prepare(j);
    for (uint32_t f = 0; status == ZBLD_OK && f < j->b->params.floors; ++f) {
        uint32_t first = j->b->room_count;
        status = zbld_layout_floor(j, f);
        if (status != ZBLD_OK)
            break;
        zbld_assign_roles(j, first);
        status = zbld_connect_floor(j, first);
        if (status == ZBLD_OK)
            status = zbld_place_windows(j, first);
    }
    if (status == ZBLD_OK)
        status = add_stairs(j);
    if (status == ZBLD_OK)
        status = zbld_furnish(j);
    return status;
}

enum zbld_status zbld_generate(const struct zbld_params *params,
                               const struct zbld_storage *storage,
                               struct zbld_building *out)
{
    if (!out)
        return ZBLD_BAD_INPUT;
    if (aliased(params, storage, out))
        return ZBLD_ALIASED; // writing anything could damage the caller's input
    *out = (struct zbld_building){0};
    if (!params || !storage)
        return ZBLD_BAD_INPUT;
    if (!has_capacity(storage))
        return ZBLD_NO_CAPACITY;
    if (!params_valid(params))
        return ZBLD_BAD_INPUT;
    out->params = *params;
    out->store = *storage;
    struct zbld_job job = {.b = out};
    enum zbld_status status = build(&job);
    if (status != ZBLD_OK)
        *out = (struct zbld_building){0};
    return status;
}

// FNV-1a-64 over little-endian millimetre integers. It detects drift between
// builds; it is not a cryptographic commitment.
static void mix(uint64_t *hash, uint64_t value)
{
    for (int i = 0; i < 8; ++i)
        *hash = (*hash ^ ((value >> (8 * i)) & 0xff)) * UINT64_C(1099511628211);
}

static void mix_m(uint64_t *hash, double metres)
{
    mix(hash, (uint64_t)zbld_to_mm(metres));
}

static void mix_rect(uint64_t *hash, const struct zbld_rect *r)
{
    mix_m(hash, r->x0);
    mix_m(hash, r->y0);
    mix_m(hash, r->x1);
    mix_m(hash, r->y1);
}

static void mix_openings(uint64_t *hash, const struct zbld_building *b)
{
    for (uint32_t i = 0; i < b->door_count; ++i) {
        const struct zbld_door *d = &b->store.doors[i];
        mix(hash, (uint64_t)d->room);
        mix(hash, (uint64_t)d->other);
        mix(hash, d->side);
        mix_m(hash, d->line);
        mix_m(hash, d->start);
        mix_m(hash, d->width);
    }
    for (uint32_t i = 0; i < b->window_count; ++i) {
        const struct zbld_window *w = &b->store.windows[i];
        mix(hash, (uint64_t)w->room);
        mix(hash, w->side);
        mix_m(hash, w->line);
        mix_m(hash, w->start);
        mix_m(hash, w->width);
        mix_m(hash, w->sill);
        mix_m(hash, w->header);
    }
}

static void mix_contents(uint64_t *hash, const struct zbld_building *b)
{
    for (uint32_t i = 0; i < b->stair_count; ++i) {
        const struct zbld_stair *s = &b->store.stairs[i];
        mix(hash, (uint64_t)s->lower);
        mix(hash, (uint64_t)s->upper);
        mix(hash, s->steps);
        mix_m(hash, s->tread);
        mix_m(hash, s->headroom);
    }
    for (uint32_t i = 0; i < b->fixture_count; ++i) {
        const struct zbld_fixture *f = &b->store.fixtures[i];
        mix(hash, (uint64_t)f->room);
        mix(hash, f->kind);
        mix_rect(hash, &f->area);
        mix_m(hash, f->height);
    }
}

uint64_t zbld_digest(const struct zbld_building *b)
{
    if (!b || !b->room_count)
        return 0;
    uint64_t hash = UINT64_C(14695981039346656037);
    mix_m(&hash, b->params.width);
    mix_m(&hash, b->params.depth);
    mix_m(&hash, b->params.floor_height);
    mix(&hash, b->params.floors);
    const uint32_t counts[] = {b->room_count, b->door_count, b->window_count,
                               b->stair_count, b->fixture_count};
    for (int i = 0; i < 5; ++i)
        mix(&hash, counts[i]);
    for (uint32_t i = 0; i < b->room_count; ++i) {
        mix_rect(&hash, &b->store.rooms[i].area);
        mix(&hash, b->store.rooms[i].floor);
        mix(&hash, b->store.rooms[i].role);
    }
    mix_openings(&hash, b);
    mix_contents(&hash, b);
    return hash;
}
