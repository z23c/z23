/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Memory-budgeted farthest-first eviction and predictive prefetch. */
#include "zcell_internal.h"

#include <math.h>
#include <stdbool.h>

typedef struct eviction {
    zcell_vec3 player;
    zcell_coord home;
    double min_distance;
} eviction;

static bool evictable(const zcell_world *world, const zcell_record *r,
                      const eviction *e)
{
    if (r->state != ZCELL_PREFETCHING && r->state != ZCELL_RESIDENT &&
        r->state != ZCELL_DORMANT)
        return false;
    if (r->pin_count > 0 || r->dirty)
        return false;
    if (zcell_coord_compare(r->coord, e->home) == 0)
        return false;
    return zcell_distance(&world->config, r->coord, e->player) >
           e->min_distance;
}

/* Farthest eligible record; equal distances break by coordinate. */
static zcell_record *farthest(const zcell_world *world, const eviction *e)
{
    zcell_record *best = NULL;
    double best_d = -1.0;
    for (size_t i = 0; i < world->capacity; ++i) {
        zcell_record *r = &world->records[i];
        if (!evictable(world, r, e))
            continue;
        double d = zcell_distance(&world->config, r->coord, e->player);
        if (d > best_d ||
            (d >= best_d && zcell_coord_compare(r->coord, best->coord) > 0)) {
            best = r;
            best_d = d;
        }
    }
    return best;
}

/* Bytes that must newly leave before incoming fits. */
static uint64_t shortfall(const zcell_world *world, uint64_t incoming)
{
    uint64_t staying = world->resident_bytes;
    for (size_t i = 0; i < world->capacity; ++i)
        if (world->records[i].state == ZCELL_EVICTING)
            staying -= world->records[i].bytes;
    uint64_t room = world->config.max_budget_bytes - incoming;
    return staying > room ? staying - room : 0;
}

static bool enough(const zcell_world *world, const eviction *e, uint64_t need)
{
    uint64_t available = 0;
    for (size_t i = 0; i < world->capacity && available < need; ++i)
        if (evictable(world, &world->records[i], e))
            available += world->records[i].bytes;
    return available >= need;
}

int zcell_make_room(zcell_world *world, zcell_vec3 player,
                    uint64_t incoming_bytes, double min_distance,
                    size_t *evicting)
{
    if (!world || !evicting || !isfinite(min_distance) || min_distance < 0.0)
        return ZCELL_ERR_ARG;
    eviction e = {.player = player, .min_distance = min_distance};
    int status = zcell_coord_of(&world->config, player, &e.home);
    if (status != ZCELL_OK)
        return status;
    if (incoming_bytes > world->config.max_budget_bytes)
        return ZCELL_ERR_BUDGET;
    uint64_t need = shortfall(world, incoming_bytes);
    if (!enough(world, &e, need))
        return ZCELL_ERR_BUDGET;
    size_t moved = 0;
    for (uint64_t freed = 0; freed < need; ++moved) {
        zcell_record *r = farthest(world, &e);
        if (!r)
            break;
        freed += r->bytes;
        zcell_apply(world, r, ZCELL_EVICTING);
    }
    *evicting = moved;
    return ZCELL_OK;
}

typedef struct planner {
    const zcell_world *world;
    zcell_path path;
    zcell_candidate *out;
    size_t capacity;
    size_t count;
} planner;

static uint8_t tier_of(const planner *p, zcell_coord coord)
{
    if (zcell_coord_compare(coord, p->path.home) == 0)
        return 0;
    zcell_vec3 c;
    (void)zcell_center_of(&p->world->config, coord, &c);
    double along = (c.x - p->path.start.x) * p->path.velocity.x +
                   (c.y - p->path.start.y) * p->path.velocity.y +
                   (c.z - p->path.start.z) * p->path.velocity.z;
    if (along > 0.0)
        return 1;
    return along < 0.0 ? 3 : 2;
}

static bool before(const zcell_candidate *a, const zcell_candidate *b)
{
    if (a->tier != b->tier)
        return a->tier < b->tier;
    if (a->distance < b->distance)
        return true;
    if (a->distance > b->distance)
        return false;
    return zcell_coord_compare(a->coord, b->coord) < 0;
}

/* Bounded insertion: keep only the best `capacity` candidates. */
static void offer(planner *p, zcell_coord coord)
{
    const zcell_config *cfg = &p->world->config;
    if (zcell_path_distance(cfg, coord, &p->path) > cfg->load_radius)
        return;
    zcell_candidate c = {.coord = coord,
                         .distance = zcell_distance(cfg, coord, p->path.start),
                         .tier = tier_of(p, coord)};
    bool full = p->count == p->capacity;
    if (full && !before(&c, &p->out[p->count - 1]))
        return;
    if (zcell_lookup(p->world, coord))
        return;
    size_t i = full ? p->count - 1 : p->count++;
    for (; i > 0 && before(&c, &p->out[i - 1]); --i)
        p->out[i] = p->out[i - 1];
    p->out[i] = c;
}

static void scan(planner *p, zcell_coord lo, zcell_coord hi)
{
    for (int64_t z = lo.z; z <= hi.z; ++z)
        for (int64_t y = lo.y; y <= hi.y; ++y)
            for (int64_t x = lo.x; x <= hi.x; ++x)
                offer(p, (zcell_coord){x, y, z});
}

static int64_t lower(int64_t a, int64_t b)
{
    return a < b ? a : b;
}

static int64_t higher(int64_t a, int64_t b)
{
    return a > b ? a : b;
}

static int64_t clamp_index(int64_t i)
{
    return higher(-ZCELL_INDEX_MAX, lower(i, ZCELL_INDEX_MAX));
}

int zcell_prefetch_plan(const zcell_world *world, zcell_vec3 player,
                        zcell_vec3 velocity, zcell_candidate *out,
                        size_t capacity, size_t *count)
{
    if (!world || !out || !count || capacity == 0)
        return ZCELL_ERR_ARG;
    planner p = {.world = world, .out = out, .capacity = capacity};
    int status = zcell_path_make(&world->config, player, velocity, &p.path);
    if (status != ZCELL_OK)
        return status;
    zcell_coord a = p.path.home, b;
    status = zcell_coord_of(&world->config, p.path.end, &b);
    if (status != ZCELL_OK)
        return status;
    int64_t span = (int64_t)ceil(world->config.load_radius /
                                 world->config.cell_size) + 1;
    zcell_coord lo = {lower(a.x, b.x) - span, lower(a.y, b.y) - span,
                      lower(a.z, b.z) - span};
    zcell_coord hi = {higher(a.x, b.x) + span, higher(a.y, b.y) + span,
                      higher(a.z, b.z) + span};
    lo = (zcell_coord){clamp_index(lo.x), clamp_index(lo.y),
                       clamp_index(lo.z)};
    hi = (zcell_coord){clamp_index(hi.x), clamp_index(hi.y),
                       clamp_index(hi.z)};
    scan(&p, lo, hi);
    *count = p.count;
    return ZCELL_OK;
}
