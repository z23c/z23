/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zbuildingedit/zbuildingedit.h"
#include <inttypes.h>
#include <stdio.h>

static zbe_building house, entries[5];

int main(void)
{
    zbe_history history;
    zbe_report report;
    const zbe_opening entrance = {1, ZBE_SOUTH, ZBE_DOOR, 1, 1, 2, 0};
    const zbe_opening passage = {1, ZBE_EAST, ZBE_ARCHWAY, 2, 1, 2, 0};
    const zbe_opening window = {2, ZBE_SOUTH, ZBE_WINDOW, 1, 2, 1, 1};
    const zbe_stair stair = {0, 1, 1, ZBE_STAIR, 1, 3, 2, 5};
    if (!zbe_init(&house, 12, 10, 3, 2, ZBE_GABLE, 1) ||
        !zbe_history_init(&history, &house, entries, 5) ||
        !zbe_split_room(&house, &history, 0, 1, ZBE_X, 4, 2, ZBE_LIVING) ||
        !zbe_place_opening(&house, &history, 0, &entrance) ||
        !zbe_place_opening(&house, &history, 0, &passage) ||
        !zbe_place_opening(&house, &history, 0, &window) ||
        !zbe_add_stair(&house, &history, &stair) ||
        !zbe_validate(&house, &report))
        return 1;

    printf("{\"valid\":%s,\"floor_area_m2\":%.1f,\"exterior_wall_area_m2\":%.1f,"
           "\"glazing_ratio\":%.6f,\"door_count\":%u,\"window_count\":%u,"
           "\"reachable_rooms\":%u,\"unreachable_rooms\":%u,\"digest\":\"%016" PRIx64 "\"}\n",
           report.valid ? "true" : "false", report.floor_area_m2, report.exterior_wall_area_m2,
           report.glazing_ratio, report.door_count, report.window_count,
           report.reachable_rooms, report.unreachable_rooms, report.digest);
    return report.valid ? 0 : 1;
}
