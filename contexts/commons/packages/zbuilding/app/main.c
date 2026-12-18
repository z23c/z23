// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#include "zbuilding/zbuilding.h"
#include <stdio.h>

static int interior(void)
{
    static struct zbld_room rooms[ZBLD_MAX_ROOMS];
    static struct zbld_door doors[ZBLD_MAX_ROOMS];
    static struct zbld_window windows[4 * ZBLD_MAX_ROOMS];
    static struct zbld_stair stairs[ZBLD_MAX_FLOORS];
    static struct zbld_fixture fixtures[3 * ZBLD_MAX_ROOMS];
    const struct zbld_storage store = {
        rooms, doors, windows, stairs, fixtures,
        ZBLD_MAX_ROOMS, ZBLD_MAX_ROOMS, 4 * ZBLD_MAX_ROOMS, ZBLD_MAX_FLOORS,
        3 * ZBLD_MAX_ROOMS};
    const struct zbld_params params = {18, 14, 2.6, 6.5, 3.0, 0.2, 1.0, 3, 42};
    struct zbld_building b;
    if (zbld_generate(&params, &store, &b) != ZBLD_OK) {
        fputs("Could not generate the interior.\n", stderr);
        return 1;
    }
    return printf("rooms=%u doors=%u windows=%u stairs=%u fixtures=%u digest=%016llx\n",
                  b.room_count, b.door_count, b.window_count, b.stair_count,
                  b.fixture_count, (unsigned long long)zbld_digest(&b)) < 0;
}

int main(void)
{
    struct zbuilding_plan house;
    zbuilding_example_house(&house);
    char json[1024];
    if (!zbuilding_format_json(&house, json, sizeof json)) {
        fputs("Could not summarize the house.\n", stderr);
        return 1;
    }
    if (puts(json) < 0)
        return 1;
    return interior();
}
