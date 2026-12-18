/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zentitylife/zentitylife.h"

#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>

#define GOLDEN_DIGEST UINT64_C(0xdba62797ebb3be27)
#define OK(call) assert((call) == ZCONTRACT_OK)
#define DENIED(call, error) assert((call) == (error))

enum { CAPACITY = 8, CELL_CAPACITY = 4, EVENT_CAPACITY = 128 };

typedef struct fixture {
    zel_world world;
    zel_entity entities[CAPACITY];
    zel_cell cells[CELL_CAPACITY];
    uint32_t queue[CAPACITY];
    zel_event events[EVENT_CAPACITY];
} fixture;

static const zcell_coord origin = {0, 0, 0};
static const zcell_coord east = {1, 0, 0};

static void initialize(fixture *f)
{
    OK(zel_init(&f->world, f->entities, CAPACITY, f->cells, CELL_CAPACITY,
                f->queue, CAPACITY, f->events, EVENT_CAPACITY));
}

static void spawn_family(fixture *f, zcontract_handle family[3])
{
    OK(zel_spawn(&f->world, ZEL_ROOT, UINT64_C(0x100000001), origin,
                 &family[0]));
    OK(zel_spawn(&f->world, family[0], UINT64_C(0x100000002), origin,
                 &family[1]));
    OK(zel_spawn(&f->world, family[0], UINT64_C(0x100000003), origin,
                 &family[2]));
    OK(zel_activate(&f->world, family[0]));
}

static void expect_state(fixture *f, const zcontract_handle family[3],
                         zel_state_t state)
{
    for (unsigned i = 0; i < 3; ++i) {
        zel_entity_view view;
        OK(zel_get(&f->world, family[i], &view));
        assert(view.handle == family[i]);
        assert(view.state == state);
        assert(view.scene_node == UINT64_C(0x100000001) + i);
        if (i)
            assert(view.parent == family[0]);
    }
}

static void initial_events(fixture *f, const zcontract_handle family[3])
{
    zel_event events[6];
    uint32_t count = 0;
    OK(zel_drain_events(&f->world, events, 6, &count));
    assert(count == 6);
    for (uint32_t i = 0; i < count; ++i) {
        assert(events[i].sequence == i + 1u);
        assert(events[i].entity == family[i % 3u]);
        assert(events[i].type == (i < 3 ? ZEL_EVENT_SPAWN
                                       : ZEL_EVENT_ACTIVATE));
    }
}

static void lifecycle_scenario(fixture *f)
{
    zcontract_handle family[3];
    spawn_family(f, family);
    assert(zel_cell_count(&f->world, origin) == 3);
    assert(f->world.active_count == 3);
    expect_state(f, family, ZEL_ACTIVE);
    initial_events(f, family);

    OK(zel_reparent(&f->world, family[2], ZEL_ROOT));
    OK(zel_reparent(&f->world, family[2], family[0]));
    zel_event ignored[16];
    uint32_t count;
    OK(zel_drain_events(&f->world, ignored, 8, &count));
    assert(count == 2 && ignored[0].type == ZEL_EVENT_REPARENT);

    for (unsigned i = 0; i < 3; ++i)
        OK(zel_migrate_cell(&f->world, family[i], east));
    assert(zel_cell_count(&f->world, origin) == 0);
    assert(zel_cell_count(&f->world, east) == 3);
    assert(f->world.migration_count == 3);
    assert(f->world.cell_count == 1);
    assert(f->world.cells[0].migrations_in == 3);
    assert(f->world.cells[0].migrations_out == 0);
    expect_state(f, family, ZEL_ACTIVE);

    OK(zel_deactivate(&f->world, family[0]));
    expect_state(f, family, ZEL_DORMANT);
    assert(zel_cell_count(&f->world, east) == 0);
    DENIED(zel_activate(&f->world, family[1]), ZCONTRACT_DENIED);
    OK(zel_activate(&f->world, family[0]));
    expect_state(f, family, ZEL_ACTIVE);
    assert(zel_cell_count(&f->world, east) == 3);
    DENIED(zel_reparent(&f->world, family[0], family[1]), ZCONTRACT_DENIED);
    zel_entity_view view;
    OK(zel_get(&f->world, family[0], &view));
    assert(view.parent == ZEL_ROOT);

    uint64_t before = zel_digest(&f->world);
    OK(zel_drain_events(&f->world, ignored, 9, &count));
    assert(count == 9);
    assert(before == zel_digest(&f->world));

    OK(zel_mark_destroy(&f->world, family[0]));
    expect_state(f, family, ZEL_DESTROYING);
    assert(zel_cell_count(&f->world, east) == 0);
    assert(zel_cell_resident_count(&f->world, east) == 3);
    zcontract_handle listed[3];
    DENIED(zel_list_in_cell(&f->world, east, listed, 2, &count),
           ZCONTRACT_CAPACITY);
    assert(count == 3);
    OK(zel_list_in_cell(&f->world, east, listed, 3, &count));
    assert(count == 3 && listed[0] == family[0]);
    assert(before != zel_digest(&f->world));

    uint32_t reclaimed = 0;
    OK(zel_flush_destroyed(&f->world, &reclaimed));
    assert(reclaimed == 3 && f->world.entity_count == 0);
    assert(zel_cell_resident_count(&f->world, east) == 0);
    assert(f->world.cell_count == 0 && !f->world.cells[0].used);
    OK(zel_drain_events(&f->world, ignored, 8, &count));
    assert(count == 6);
    for (uint32_t i = 0; i < 3; ++i) {
        assert(ignored[i].type == ZEL_EVENT_DESTROY);
        assert(ignored[i].entity == family[i]);
        assert(ignored[i + 3].type == ZEL_EVENT_DEAD);
        assert(ignored[i + 3].entity == family[2u - i]);
        DENIED(zel_state(&f->world, family[i], &(zel_state_t){0}),
               ZCONTRACT_STALE_HANDLE);
    }

    zcontract_handle replacement;
    OK(zel_spawn(&f->world, ZEL_ROOT, UINT64_C(0x100000009), east,
                 &replacement));
    struct zcontract_parts old_parts = zcontract_handle_unpack(family[0]);
    struct zcontract_parts new_parts = zcontract_handle_unpack(replacement);
    assert(old_parts.index == new_parts.index);
    assert(new_parts.generation > old_parts.generation);
    DENIED(zel_activate(&f->world, family[0]), ZCONTRACT_STALE_HANDLE);
}

static void cell_reclamation(void)
{
    fixture f;
    zcontract_handle entity;
    zcell_coord cell = origin;
    initialize(&f);
    OK(zel_spawn(&f.world, ZEL_ROOT, 1, cell, &entity));
    for (uint32_t i = 1; i < CELL_CAPACITY + 2u; ++i) {
        zcell_coord previous = cell;
        cell = (zcell_coord){(int64_t)i, 0, 0};
        OK(zel_migrate_cell(&f.world, entity, cell));
        assert(zel_cell_resident_count(&f.world, previous) == 0);
        assert(zel_cell_resident_count(&f.world, cell) == 1);
        assert(f.world.cell_count == 1 && f.world.cells[0].used);
        assert(f.world.cells[0].coord.x == cell.x);
        assert(f.entities[zcontract_handle_unpack(entity).index].cell_index == 0);
    }
    assert(f.world.migration_count == CELL_CAPACITY + 1u);
    OK(zel_mark_destroy(&f.world, entity));
    uint32_t reclaimed;
    OK(zel_flush_destroyed(&f.world, &reclaimed));
    assert(reclaimed == 1 && f.world.cell_count == 0);
    assert(!f.world.cells[0].used);
    assert(zel_cell_resident_count(&f.world, cell) == 0);
}

static void capacity_and_ring(void)
{
    fixture f;
    OK(zel_init(&f.world, f.entities, CAPACITY, f.cells, 1, f.queue,
                CAPACITY, f.events, 2));
    zcontract_handle entity[3];
    for (unsigned i = 0; i < 3; ++i)
        OK(zel_spawn(&f.world, ZEL_ROOT, i + 1u, origin, &entity[i]));
    assert(f.world.event_dropped == 1);
    uint64_t digest = zel_digest(&f.world);
    DENIED(zel_migrate_cell(&f.world, entity[0], east), ZCONTRACT_CAPACITY);
    assert(digest == zel_digest(&f.world));
    zel_event events[2];
    uint32_t count;
    OK(zel_drain_events(&f.world, events, 2, &count));
    assert(count == 2 && events[0].sequence == 2 && events[1].sequence == 3);
    assert(digest == zel_digest(&f.world));
}

static void ancestry_cycles(void)
{
    fixture f;
    zcontract_handle grandparent, parent, child;
    initialize(&f);
    OK(zel_spawn(&f.world, ZEL_ROOT, 1, origin, &grandparent));
    OK(zel_spawn(&f.world, grandparent, 2, origin, &parent));
    OK(zel_spawn(&f.world, parent, 3, origin, &child));
    DENIED(zel_reparent(&f.world, grandparent, child), ZCONTRACT_DENIED);
    DENIED(zel_reparent(&f.world, grandparent, grandparent), ZCONTRACT_DENIED);
    zel_entity_view view;
    OK(zel_get(&f.world, grandparent, &view));
    assert(view.parent == ZEL_ROOT && view.state == ZEL_SPAWNING);
    OK(zel_get(&f.world, parent, &view));
    assert(view.parent == grandparent && view.state == ZEL_SPAWNING);
    OK(zel_get(&f.world, child, &view));
    assert(view.parent == parent && view.state == ZEL_SPAWNING);
}

static void generation_retirement(void)
{
    fixture f;
    initialize(&f);
    f.entities[0].handle = zcontract_handle_pack(
        0, ZCONTRACT_GENERATION_MAX, ZEL_HANDLE_TYPE);
    zcontract_handle retired;
    OK(zel_spawn(&f.world, ZEL_ROOT, 1, origin, &retired));
    OK(zel_mark_destroy(&f.world, retired));
    uint32_t count;
    OK(zel_flush_destroyed(&f.world, &count));
    assert(count == 1 && f.world.retired_count == 1);
    zel_entity_view view;
    DENIED(zel_get(&f.world, retired, &view), ZCONTRACT_STALE_HANDLE);
    DENIED(zel_activate(&f.world, retired), ZCONTRACT_STALE_HANDLE);
    DENIED(zel_migrate_cell(&f.world, retired, east), ZCONTRACT_STALE_HANDLE);
    zcontract_handle replacement;
    OK(zel_spawn(&f.world, ZEL_ROOT, 2, origin, &replacement));
    assert(zcontract_handle_unpack(replacement).index != 0);
    assert(f.world.free_count == CAPACITY - 2u);
    DENIED(zel_get(&f.world, retired, &view), ZCONTRACT_STALE_HANDLE);
    DENIED(zel_activate(&f.world, retired), ZCONTRACT_STALE_HANDLE);
}

static void nested_destroy(void)
{
    fixture f;
    zcontract_handle family[3];
    initialize(&f);
    spawn_family(&f, family);
    initial_events(&f, family);
    OK(zel_mark_destroy(&f.world, family[1]));
    OK(zel_mark_destroy(&f.world, family[0]));
    assert(f.world.destroy_count == 3);
    zel_event events[3];
    uint32_t count;
    OK(zel_drain_events(&f.world, events, 3, &count));
    assert(count == 3);
    const unsigned destroy_order[3] = {1, 0, 2};
    for (uint32_t i = 0; i < 3; ++i) {
        assert(events[i].sequence == 7u + i);
        assert(events[i].type == ZEL_EVENT_DESTROY);
        assert(events[i].entity == family[destroy_order[i]]);
    }
    uint32_t reclaimed;
    OK(zel_flush_destroyed(&f.world, &reclaimed));
    assert(reclaimed == 3 && f.world.entity_count == 0);
    assert(f.world.root_first == UINT32_MAX && f.world.root_last == UINT32_MAX);
    OK(zel_drain_events(&f.world, events, 3, &count));
    assert(count == 3);
    const unsigned dead_order[3] = {2, 0, 1};
    for (uint32_t i = 0; i < 3; ++i) {
        assert(events[i].sequence == 10u + i);
        assert(events[i].type == ZEL_EVENT_DEAD);
        assert(events[i].entity == family[dead_order[i]]);
        DENIED(zel_state(&f.world, family[i], &(zel_state_t){0}),
               ZCONTRACT_STALE_HANDLE);
    }
}

int main(void)
{
    fixture f;
    DENIED(zel_init(&f.world, f.entities, CAPACITY, f.cells, CELL_CAPACITY,
                    f.queue, CAPACITY - 1u, f.events, EVENT_CAPACITY),
           ZCONTRACT_INVALID_ARG);
    initialize(&f);
    lifecycle_scenario(&f);
    cell_reclamation();
    capacity_and_ring();
    ancestry_cycles();
    generation_retirement();
    nested_destroy();
    uint64_t digest = zel_digest(&f.world);
    assert(digest == GOLDEN_DIGEST);
    printf("zentitylife tests passed digest=%016" PRIx64 "\n", digest);
    return 0;
}
