/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zentitylife/zentitylife.h"

#include <inttypes.h>
#include <stdio.h>

#define CHECK(call) do { if (!(call)) return __LINE__; } while (0)
#define OK(call) CHECK((call) == ZCONTRACT_OK)

typedef struct app_world {
    zel_world world;
    zel_entity entities[8];
    zel_cell cells[4];
    uint32_t queue[8];
    zel_event events[64];
} app_world;

static app_world app;
static const zcell_coord origin = {0, 0, 0};
static const zcell_coord east = {1, 0, 0};

static int check_state(const zcontract_handle family[3], zel_state_t state)
{
    for (unsigned i = 0; i < 3; ++i) {
        zel_entity_view view;
        OK(zel_get(&app.world, family[i], &view));
        CHECK(view.state == state && view.handle == family[i]);
        CHECK(view.scene_node == UINT64_C(0x100000001) + i);
        CHECK(i == 0 ? view.parent == ZEL_ROOT : view.parent == family[0]);
    }
    return 0;
}

static int spawn_and_activate(zcontract_handle family[3])
{
    OK(zel_init(&app.world, app.entities, 8, app.cells, 4, app.queue, 8,
                app.events, 64));
    OK(zel_spawn(&app.world, ZEL_ROOT, UINT64_C(0x100000001), origin,
                 &family[0]));
    OK(zel_spawn(&app.world, family[0], UINT64_C(0x100000002), origin,
                 &family[1]));
    OK(zel_spawn(&app.world, family[0], UINT64_C(0x100000003), origin,
                 &family[2]));
    OK(zel_activate(&app.world, family[0]));
    CHECK(zel_cell_count(&app.world, origin) == 3);
    CHECK(check_state(family, ZEL_ACTIVE) == 0);
    zel_event events[6];
    uint32_t count;
    OK(zel_drain_events(&app.world, events, 6, &count));
    CHECK(count == 6);
    for (uint32_t i = 0; i < 6; ++i) {
        CHECK(events[i].sequence == i + 1u);
        CHECK(events[i].type == (i < 3 ? ZEL_EVENT_SPAWN
                                      : ZEL_EVENT_ACTIVATE));
    }
    return 0;
}

static int migrate_and_cycle(const zcontract_handle family[3])
{
    for (unsigned i = 0; i < 3; ++i)
        OK(zel_migrate_cell(&app.world, family[i], east));
    CHECK(zel_cell_count(&app.world, origin) == 0);
    CHECK(zel_cell_count(&app.world, east) == 3);
    CHECK(check_state(family, ZEL_ACTIVE) == 0);
    OK(zel_deactivate(&app.world, family[0]));
    CHECK(check_state(family, ZEL_DORMANT) == 0);
    OK(zel_activate(&app.world, family[0]));
    CHECK(check_state(family, ZEL_ACTIVE) == 0);
    CHECK(zel_reparent(&app.world, family[0], family[1]) == ZCONTRACT_DENIED);
    return 0;
}

static int destroy_and_reuse(const zcontract_handle family[3], uint64_t *digest)
{
    OK(zel_mark_destroy(&app.world, family[0]));
    CHECK(check_state(family, ZEL_DESTROYING) == 0);
    CHECK(zel_cell_resident_count(&app.world, east) == 3);
    uint32_t reclaimed;
    OK(zel_flush_destroyed(&app.world, &reclaimed));
    CHECK(reclaimed == 3);
    for (unsigned i = 0; i < 3; ++i) {
        zel_state_t state;
        CHECK(zel_state(&app.world, family[i], &state) ==
              ZCONTRACT_STALE_HANDLE);
    }
    zcontract_handle replacement;
    OK(zel_spawn(&app.world, ZEL_ROOT, UINT64_C(0x100000009), east,
                 &replacement));
    CHECK(zcontract_handle_unpack(replacement).generation >
          zcontract_handle_unpack(family[0]).generation);
    *digest = zel_digest(&app.world);
    return 0;
}

int main(void)
{
    zcontract_handle family[3];
    uint64_t digest;
    int status = spawn_and_activate(family);
    if (!status)
        status = migrate_and_cycle(family);
    if (!status)
        status = destroy_and_reuse(family, &digest);
    if (status)
        return status;
    printf("digest=%016" PRIx64 "\n", digest);
    return 0;
}
