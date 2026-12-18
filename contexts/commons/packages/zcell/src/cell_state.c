/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Fail-closed cell state machine, admission and pinning. */
#include "zcell_internal.h"

#include <stdbool.h>

#define BIT(state) (1u << (state))

static const unsigned legal[ZCELL_STATE_COUNT] = {
    [ZCELL_UNLOADED] = BIT(ZCELL_PREFETCHING),
    [ZCELL_PREFETCHING] = BIT(ZCELL_RESIDENT) | BIT(ZCELL_EVICTING),
    [ZCELL_RESIDENT] = BIT(ZCELL_ACTIVE) | BIT(ZCELL_EVICTING),
    [ZCELL_ACTIVE] = BIT(ZCELL_DORMANT),
    [ZCELL_DORMANT] = BIT(ZCELL_ACTIVE) | BIT(ZCELL_EVICTING),
    [ZCELL_EVICTING] = BIT(ZCELL_UNLOADED),
};

static const unsigned pinnable = BIT(ZCELL_PREFETCHING) | BIT(ZCELL_RESIDENT) |
                                 BIT(ZCELL_ACTIVE) | BIT(ZCELL_DORMANT);
static const unsigned loaded = BIT(ZCELL_RESIDENT) | BIT(ZCELL_ACTIVE) |
                               BIT(ZCELL_DORMANT);

int zcell_transition_legal(zcell_state from, zcell_state to)
{
    if ((unsigned)from >= ZCELL_STATE_COUNT ||
        (unsigned)to >= ZCELL_STATE_COUNT)
        return 0;
    return (legal[from] & BIT(to)) != 0;
}

static bool same(zcell_coord a, zcell_coord b)
{
    return a.x == b.x && a.y == b.y && a.z == b.z;
}

zcell_record *zcell_lookup(const zcell_world *world, zcell_coord coord)
{
    for (size_t i = 0; i < world->capacity; ++i) {
        zcell_record *r = &world->records[i];
        if (r->state != ZCELL_UNLOADED && same(r->coord, coord))
            return r;
    }
    return NULL;
}

const zcell_record *zcell_find(const zcell_world *world, zcell_coord coord)
{
    return world ? zcell_lookup(world, coord) : NULL;
}

static zcell_record *free_slot(const zcell_world *world)
{
    for (size_t i = 0; i < world->capacity; ++i)
        if (world->records[i].state == ZCELL_UNLOADED)
            return &world->records[i];
    return NULL;
}

static bool in_axis(int64_t i)
{
    return i >= -ZCELL_INDEX_MAX && i <= ZCELL_INDEX_MAX;
}

static bool in_grid(zcell_coord c)
{
    return in_axis(c.x) && in_axis(c.y) && in_axis(c.z);
}

int zcell_admit(zcell_world *world, zcell_coord coord, uint64_t bytes)
{
    if (!world || bytes == 0)
        return ZCELL_ERR_ARG;
    if (!in_grid(coord))
        return ZCELL_ERR_RANGE;
    if (zcell_lookup(world, coord))
        return ZCELL_ERR_EXISTS;
    if (bytes > world->config.max_budget_bytes - world->resident_bytes)
        return ZCELL_ERR_BUDGET;
    zcell_record *r = free_slot(world);
    if (!r)
        return ZCELL_ERR_FULL;
    *r = (zcell_record){.coord = coord, .bytes = bytes,
                        .state = ZCELL_PREFETCHING};
    world->resident_bytes += bytes;
    return ZCELL_OK;
}

void zcell_apply(zcell_world *world, zcell_record *record, zcell_state to)
{
    if (to == ZCELL_UNLOADED) {
        world->resident_bytes -= record->bytes;
        *record = (zcell_record){0};
        return;
    }
    record->state = (uint8_t)to;
}

int zcell_transition(zcell_world *world, zcell_coord coord, zcell_state to)
{
    if (!world)
        return ZCELL_ERR_ARG;
    zcell_record *r = zcell_lookup(world, coord);
    if (!r)
        return ZCELL_ERR_NOT_FOUND;
    if (!zcell_transition_legal((zcell_state)r->state, to))
        return ZCELL_ERR_TRANSITION;
    if (to == ZCELL_EVICTING && r->pin_count > 0)
        return ZCELL_ERR_PINNED;
    if (to == ZCELL_EVICTING && r->dirty)
        return ZCELL_ERR_DIRTY;
    zcell_apply(world, r, to);
    return ZCELL_OK;
}

/* Find a tracked cell whose state is in the allowed set. */
static int held(zcell_world *world, zcell_coord coord, unsigned allowed,
                zcell_record **out)
{
    if (!world)
        return ZCELL_ERR_ARG;
    zcell_record *r = zcell_lookup(world, coord);
    if (!r)
        return ZCELL_ERR_NOT_FOUND;
    if (!(allowed & BIT(r->state)))
        return ZCELL_ERR_TRANSITION;
    *out = r;
    return ZCELL_OK;
}

int zcell_pin(zcell_world *world, zcell_coord coord)
{
    zcell_record *r;
    int status = held(world, coord, pinnable, &r);
    if (status != ZCELL_OK)
        return status;
    if (r->pin_count == UINT32_MAX)
        return ZCELL_ERR_FULL;
    r->pin_count++;
    return ZCELL_OK;
}

int zcell_unpin(zcell_world *world, zcell_coord coord)
{
    zcell_record *r;
    int status = held(world, coord, pinnable, &r);
    if (status != ZCELL_OK)
        return status;
    if (r->pin_count == 0)
        return ZCELL_ERR_ARG;
    r->pin_count--;
    return ZCELL_OK;
}

static int set_dirty(zcell_world *world, zcell_coord coord, uint8_t dirty)
{
    zcell_record *r;
    int status = held(world, coord, loaded, &r);
    if (status == ZCELL_OK)
        r->dirty = dirty;
    return status;
}

int zcell_mark_dirty(zcell_world *world, zcell_coord coord)
{
    return set_dirty(world, coord, 1);
}

int zcell_flush(zcell_world *world, zcell_coord coord)
{
    return set_dirty(world, coord, 0);
}
