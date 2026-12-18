/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcity/zcity.h"

#include <stdio.h>

int main(void)
{
    struct zcity_road_node nodes[25];
    struct zcity_road_edge edges[40];
    struct zcity_block blocks[16];
    struct zcity_building buildings[128];
    static struct zcity_room rooms[4096];
    struct zcity_plan city = {nodes, 25, 0, edges, 40, 0, blocks, 16, 0,
                              buildings, 128, 0, rooms, 4096, 0};
    struct zcity_cfg cfg = {197, 4, 4, 80, 12, 2, 2};
    char summary[192];
    uint32_t path[25], length;
    float seconds;
    if (!zcity_generate(&cfg, &city) || !zcity_validate_connectivity(&city)
        || !zcity_shortest_route(&city, 0, 24, path, 25, &length, &seconds)
        || !zcity_summary_json(&city, summary, sizeof summary)) {
        fputs("City generation or route failed\n", stderr);
        return 1;
    }
    puts(summary);
    printf("Route (%.3f s)", (double)seconds);
    for (uint32_t i = 0; i < length; ++i) printf(" %lu", (unsigned long)path[i]);
    puts("");
    struct zcity_lane lanes[80];
    struct zcity_lot lots[128];
    struct zcity_layout layout = {city, lanes, 80, 0, lots, 128, 0};
    struct zcity_layout_cfg detail = {cfg, 16000, 2000, 12000, 22000, 1500};
    if (!zcity_layout_generate(&detail, &layout)) {
        fputs("Detailed layout failed\n", stderr);
        return 1;
    }
    printf("%u lanes, %u lots, digest %llu\n", layout.lane_count, layout.lot_count,
           (unsigned long long)zcity_layout_digest(&layout));
    return 0;
}
