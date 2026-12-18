/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zinteriorstream/zinteriorstream.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zis_building building = {
        .building_id = 1, .interior_byte_cost = 1024,
        .exterior_aabb = {{-2, 0, 0}, {2, 3, 4}},
        .portal_count = 1, .portals = {{{0, 0, 0}, 0, true, false}}
    };
    zis_world world;
    zis_cmd load, evict;
    zis_rank work;
    zis_plan plan = {.load_cmds = &load, .evict_cmds = &evict, .work = &work,
                     .load_capacity = 1, .evict_capacity = 1, .work_capacity = 1};
    zis_view view = {{0, 0, -6}, {0, 0, 4}};
    if (zis_world_init(&world, (zis_config){3, 8, 1, 1024, 1}, &building, 1) != ZIS_OK ||
        zis_plan_frame(&world, &view, &plan) != ZIS_OK || plan.load_count != 1 ||
        zis_commit_load(&world, load, ZIS_RESIDENT_PROXY) != ZIS_OK ||
        zis_commit_load(&world, load, ZIS_RESIDENT_FULL) != ZIS_OK ||
        zis_set_occupancy(&world, building.building_id, true, 0) != ZIS_OK)
        return 1;
    printf("Building %" PRIu64 " is ready and pinned (%" PRIu64 " bytes)\n",
           building.building_id, world.telemetry.resident_bytes);
    return 0;
}
